package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.util.HashMap;
import java.util.Map;

/**
 * Append-only executable arena stored at the very beginning of .eh_frame.
 *
 * <p>Format (little-endian):
 * <ul>
 *   <li>Global header (8 bytes): magic[4] + patch_idx(u16) + patch_size(u16)</li>
 *   <li>Entry header (16 bytes): entry_size(u16) + entry_idx(u16) + instance_id(u64) + reserved(u32)</li>
 * </ul>
 *
 * <p>Invariant: everything executable (and any control-flow metadata consumed by executables)
 * must be emitted through this arena. Entries are never overwritten; idempotency is achieved by
 * scanning for an existing {@code instanceId}.
 */
final class EhFramePatchArena {
    private static final byte[] MAGIC = new byte[]{0x7f, 'P', 'C', 'H'};
    // Treat MAGIC as a versioned magic (v1). If we ever change the on-disk header,
    // we must also bump this magic so old/new formats don't get confused.

    private static final int HEADER_SIZE = 8;
    private static final int ENTRY_HEADER_SIZE = 16;
    private static final int ALIGN = 16;

    // Debug-only context so arena parsing errors can report which ELF was being inspected.
    private static final ThreadLocal<String> DEBUG_ELF_PATH = new ThreadLocal<>();

    static void setDebugElfPath(String path) {
        if (path == null || path.isBlank()) {
            DEBUG_ELF_PATH.remove();
        } else {
            DEBUG_ELF_PATH.set(path);
        }
    }

    static void clearDebugElfPath() {
        DEBUG_ELF_PATH.remove();
    }

    private static boolean arenaDebugEnabled() {
        return Boolean.getBoolean("awdp.arena.debug");
    }

    static final class ArenaBounds {
        final long ehFrameOff;
        final long ehFrameSize;
        final long ptLoadOff;
        final long ptLoadFileSz;
        final long nextSectionOff;
        final int hardMax; // u16-limited usable bytes from eh_frame.sh_offset
        final int oldHardMax; // legacy u16-limited eh_frame.sh_size
        final int slackBytes;

        ArenaBounds(long ehFrameOff,
                   long ehFrameSize,
                   long ptLoadOff,
                   long ptLoadFileSz,
                   long nextSectionOff,
                   int hardMax,
                   int oldHardMax,
                   int slackBytes) {
            this.ehFrameOff = ehFrameOff;
            this.ehFrameSize = ehFrameSize;
            this.ptLoadOff = ptLoadOff;
            this.ptLoadFileSz = ptLoadFileSz;
            this.nextSectionOff = nextSectionOff;
            this.hardMax = hardMax;
            this.oldHardMax = oldHardMax;
            this.slackBytes = slackBytes;
        }
    }

    /**
     * Compute usable bytes for the arena starting at eh_frame.sh_offset.
     *
     * <p>Usable range is:
     *   [eh_frame.sh_offset, min(covering PT_LOAD end, next section offset))
     * and then clamped to u16 (0xffff) because arena patch_size is stored as u16.
     */
    static ArenaBounds computeBounds(ElfBinary elf, ElfBinary.Section ehFrame) {
        long ehOff = ehFrame != null ? ehFrame.offset : 0;
        long ehSize = ehFrame != null ? ehFrame.size : 0;
        ProgramHeader load = (elf != null && ehFrame != null)
                ? elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size)
                : null;

        long ptOff = load != null ? load.offset : -1;
        long ptSz = load != null ? load.filesz : -1;
        long ptEnd;
        try {
            ptEnd = load != null ? Math.addExact(load.offset, load.filesz) : Math.addExact(ehOff, ehSize);
        } catch (ArithmeticException ex) {
            ptEnd = Long.MAX_VALUE;
        }

        long next = elf != null ? elf.nextSectionOffsetAfter(ehOff) : Long.MAX_VALUE;
        long limit = Math.min(ptEnd, next);
        long usableBytes = limit > ehOff ? (limit - ehOff) : 0;

        int oldHardMax = (int) Math.min(0xffffL, Math.max(0, ehSize));
        int hardMax = (int) Math.min(0xffffL, Math.max(0, usableBytes));
        int slack = Math.max(0, hardMax - oldHardMax);

        if (arenaDebugEnabled() || DebugFlags.PATCH_DEBUG) {
            System.err.println("[arena][bounds]" +
                    " eh_frame(sh_offset=0x" + Long.toHexString(ehOff) +
                    ",sh_size=0x" + Long.toHexString(ehSize) + ")" +
                    " pt_load(p_offset=" + (ptOff >= 0 ? ("0x" + Long.toHexString(ptOff)) : "<none>") +
                    ",p_filesz=" + (ptSz >= 0 ? ("0x" + Long.toHexString(ptSz)) : "<none>") + ")" +
                    " next_sh_offset=" + (next != Long.MAX_VALUE ? ("0x" + Long.toHexString(next)) : "<none>") +
                    " patchSize(old=0x" + Integer.toHexString(oldHardMax) +
                    ",new=0x" + Integer.toHexString(hardMax) +
                    ") slack=0x" + Integer.toHexString(slack));
        }

        return new ArenaBounds(ehOff, ehSize, ptOff, ptSz, next, hardMax, oldHardMax, slack);
    }

    interface PayloadBuilder {
        int size();

        byte[] build(long payloadVaddr) throws IOException;
    }

    static final class AllocResult {
        final long codeOff;
        final int codeSize;
        final boolean reused;
        final long codeVa;
        final int entryIndex;

        AllocResult(long codeOff, int codeSize, boolean reused, long codeVa, int entryIndex) {
            this.codeOff = codeOff;
            this.codeSize = codeSize;
            this.reused = reused;
            this.codeVa = codeVa;
            this.entryIndex = entryIndex;
        }
    }

    static AllocResult append(FileChannel ch,
                              ElfBinary.Section ehFrame,
                              ArenaBounds bounds,
                              long instanceId,
                              PayloadBuilder builder) throws IOException {
        if (ch == null || ehFrame == null || builder == null) {
            throw new IOException("missing arena args");
        }
        int hardMax = bounds != null ? bounds.hardMax : (int) Math.min(0xffffL, ehFrame.size);
        int payloadSize = builder.size();
        if (payloadSize <= 0) {
            throw new IOException("invalid payload size");
        }

        try (FileLock lock = ch.lock(ehFrame.offset, ehFrame.size, false)) {
            HeaderState hdrState = readHeader(ch, ehFrame, hardMax);
            if (hdrState.corrupt) {
                throw new IOException("arena corrupt: " + hdrState.corruptReason);
            }
            Header hdr = hdrState.header;
            if (!hdr.present) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[arena] init header at .eh_frame start");
                }
                writeHeader(ch, ehFrame, new Header(true, 0, HEADER_SIZE));
                hdr = new Header(true, 0, HEADER_SIZE);
            }

            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[arena][append] begin idx=" + hdr.patchIdx +
                        " size=0x" + Integer.toHexString(hdr.patchSize) +
                        " instance=0x" + Long.toHexString(instanceId));
            }

            long existingPayloadOff = findInstance(ch, ehFrame, hdr.patchIdx, hdr.patchSize, hardMax, instanceId);
            if (existingPayloadOff != 0) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[arena][append][reuse] instance=0x" + Long.toHexString(instanceId) +
                            " payloadOff=0x" + Long.toHexString(existingPayloadOff) +
                            " payloadVa=0x" + Long.toHexString(ehFrame.addr + existingPayloadOff));
                }
                return new AllocResult(existingPayloadOff, payloadSize, true,
                        ehFrame.addr + existingPayloadOff, -1);
            }

            long entryOff = alignUp(hdr.patchSize, ALIGN);
            long payloadOff = entryOff + ENTRY_HEADER_SIZE;
            ensureCapacity(hardMax, payloadOff, payloadSize);
            long entryEnd = entryOff + (long) ENTRY_HEADER_SIZE + (long) payloadSize;
            if (entryEnd > Integer.MAX_VALUE) {
                throw new IOException("arena patch_size overflow");
            }
            if (entryEnd > hardMax) {
                throw new IOException("arena out of .eh_frame bounds");
            }

            byte[] payload = builder.build(ehFrame.addr + payloadOff);
            if (payload == null || payload.length != payloadSize) {
                throw new IOException("payload builder size mismatch");
            }

            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[arena][append][alloc] entryIdx=" + hdr.patchIdx +
                        " entryOff=0x" + Long.toHexString(entryOff) +
                        " entrySize=0x" + Integer.toHexString(ENTRY_HEADER_SIZE + payloadSize) +
                        " entryEnd=0x" + Long.toHexString(entryEnd) +
                        " payloadVa=0x" + Long.toHexString(ehFrame.addr + payloadOff));
            }

            // Commit order: write entry header + payload, then update global header LAST.
            writeEntryHeader(ch, ehFrame, entryOff, ENTRY_HEADER_SIZE + payloadSize, hdr.patchIdx, instanceId);
            ch.write(ByteBuffer.wrap(payload), ehFrame.offset + payloadOff);
            writeHeader(ch, ehFrame, new Header(true, hdr.patchIdx + 1, (int) entryEnd));

            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[arena][append][commit] idx=" + (hdr.patchIdx + 1) +
                        " size=0x" + Integer.toHexString((int) entryEnd));
            }

            return new AllocResult(payloadOff, payloadSize, false, ehFrame.addr + payloadOff, hdr.patchIdx);
        }
    }

    static AllocResult preview(FileChannel ch,
                               ElfBinary.Section ehFrame,
                               ArenaBounds bounds,
                               int payloadSize,
                               long instanceId) throws IOException {
        if (ch == null || ehFrame == null) {
            throw new IOException("missing arena args");
        }
        if (payloadSize <= 0) {
            throw new IOException("invalid payload size");
        }

        int hardMax = bounds != null ? bounds.hardMax : (int) Math.min(0xffffL, ehFrame.size);

        HeaderState hdrState = readHeader(ch, ehFrame, hardMax);
        if (hdrState.corrupt) {
            throw new IOException("arena corrupt: " + hdrState.corruptReason);
        }
        Header hdr = hdrState.header;
        int patchIdx = hdr.present ? hdr.patchIdx : 0;
        int patchSize = hdr.present ? hdr.patchSize : HEADER_SIZE;

        long existingPayloadOff = findInstance(ch, ehFrame, patchIdx, patchSize, hardMax, instanceId);
        if (existingPayloadOff != 0) {
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[arena][preview][reuse] instance=0x" + Long.toHexString(instanceId) +
                        " payloadOff=0x" + Long.toHexString(existingPayloadOff) +
                        " payloadVa=0x" + Long.toHexString(ehFrame.addr + existingPayloadOff));
            }
            return new AllocResult(existingPayloadOff, payloadSize, true,
                    ehFrame.addr + existingPayloadOff, -1);
        }

        long entryOff = alignUp(patchSize, ALIGN);
        long payloadOff = entryOff + ENTRY_HEADER_SIZE;
        ensureCapacity(hardMax, payloadOff, payloadSize);
        long entryEnd = entryOff + (long) ENTRY_HEADER_SIZE + (long) payloadSize;
        if (entryEnd > Integer.MAX_VALUE) {
            throw new IOException("arena patch_size overflow");
        }
        if (entryEnd > hardMax) {
            throw new IOException("arena out of .eh_frame bounds");
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[arena][preview][alloc] before idx=" + patchIdx +
                    " size=0x" + Integer.toHexString(patchSize) +
                    " -> entryOff=0x" + Long.toHexString(entryOff) +
                    " payloadVa=0x" + Long.toHexString(ehFrame.addr + payloadOff));
        }

        return new AllocResult(payloadOff, payloadSize, false, ehFrame.addr + payloadOff, patchIdx);
    }

    static PreviewSession openPreviewSession(FileChannel ch, ElfBinary.Section ehFrame, ArenaBounds bounds) throws IOException {
        if (ch == null || ehFrame == null) {
            throw new IOException("missing arena args");
        }
        int hardMax = bounds != null ? bounds.hardMax : (int) Math.min(0xffffL, ehFrame.size);
        HeaderState hdrState = readHeader(ch, ehFrame, hardMax);
        if (hdrState.corrupt) {
            throw new IOException("arena corrupt: " + hdrState.corruptReason);
        }
        Header hdr = hdrState.header;
        int patchIdx = hdr.present ? hdr.patchIdx : 0;
        int patchSize = hdr.present ? hdr.patchSize : HEADER_SIZE;
        return new PreviewSession(ch, ehFrame, hdr.present, patchIdx, patchSize, patchIdx, patchSize, hardMax);
    }

    static final class PreviewSession {
        private final FileChannel ch;
        private final ElfBinary.Section ehFrame;
        private final boolean diskHeaderPresent;
        private final int diskPatchIdx;
        private final int diskPatchSize;
        private int patchIdx;
        private int patchSize;
        private final int hardMax;
        private final Map<Long, Long> cachedPayloadOffByInstance = new HashMap<>();

        private PreviewSession(FileChannel ch,
                               ElfBinary.Section ehFrame,
                               boolean diskHeaderPresent,
                               int diskPatchIdx,
                               int diskPatchSize,
                               int patchIdx,
                               int patchSize,
                               int hardMax) {
            this.ch = ch;
            this.ehFrame = ehFrame;
            this.diskHeaderPresent = diskHeaderPresent;
            this.diskPatchIdx = diskPatchIdx;
            this.diskPatchSize = diskPatchSize;
            this.patchIdx = patchIdx;
            this.patchSize = patchSize;
            this.hardMax = hardMax;
        }

        int currentPatchIdx() {
            return patchIdx;
        }

        int currentPatchSize() {
            return patchSize;
        }

        AllocResult reserve(int payloadSize, long instanceId) throws IOException {
            if (payloadSize <= 0) {
                throw new IOException("invalid payload size");
            }
            Long cached = cachedPayloadOffByInstance.get(instanceId);
            if (cached != null) {
                return new AllocResult(cached, payloadSize, true, ehFrame.addr + cached, -1);
            }

            // Only scan instances that actually exist on disk. During preview, patchSize/patchIdx
            // may grow without any on-disk writes, so scanning using the preview patchSize would
            // mis-parse original .eh_frame contents.
            if (diskHeaderPresent) {
                long existingPayloadOff = findInstance(ch, ehFrame, diskPatchIdx, diskPatchSize, hardMax, instanceId);
                if (existingPayloadOff != 0) {
                    cachedPayloadOffByInstance.put(instanceId, existingPayloadOff);
                    return new AllocResult(existingPayloadOff, payloadSize, true,
                            ehFrame.addr + existingPayloadOff, -1);
                }
            }

            long entryOff = alignUp(patchSize, ALIGN);
            long payloadOff = entryOff + ENTRY_HEADER_SIZE;
            ensureCapacity(hardMax, payloadOff, payloadSize);
            long entryEnd = entryOff + (long) ENTRY_HEADER_SIZE + (long) payloadSize;
            if (entryEnd > Integer.MAX_VALUE) {
                throw new IOException("arena patch_size overflow");
            }
            if (entryEnd > hardMax) {
                throw new IOException("arena out of .eh_frame bounds");
            }

            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[arena][preview][reserve] idx=" + patchIdx +
                        " size=0x" + Integer.toHexString(patchSize) +
                        " -> entryOff=0x" + Long.toHexString(entryOff) +
                        " payloadVa=0x" + Long.toHexString(ehFrame.addr + payloadOff) +
                        " instance=0x" + Long.toHexString(instanceId));
            }

            cachedPayloadOffByInstance.put(instanceId, payloadOff);
            int entryIndex = patchIdx;
            patchIdx++;
            patchSize = (int) entryEnd;
            return new AllocResult(payloadOff, payloadSize, false, ehFrame.addr + payloadOff, entryIndex);
        }
    }

    private static HeaderState readHeader(FileChannel ch, ElfBinary.Section ehFrame, int hardMax) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        int n = ch.read(buf, ehFrame.offset);
        if (n != HEADER_SIZE) {
            // Short read: treat as no arena.
            return HeaderState.absent();
        }
        buf.flip();
        byte[] magic = new byte[4];
        buf.get(magic);
        boolean magicHit = magic[0] == MAGIC[0] && magic[1] == MAGIC[1] && magic[2] == MAGIC[2] && magic[3] == MAGIC[3];
        int idx = Short.toUnsignedInt(buf.getShort());
        int size = Short.toUnsignedInt(buf.getShort());
        if (!magicHit) {
            return HeaderState.absent();
        }

        // Sanity checks (must all pass to consider arena present).
        if (hardMax < HEADER_SIZE) {
            return HeaderState.corrupt("hardMax_too_small");
        }
        if (size < HEADER_SIZE) {
            return HeaderState.corrupt("header_size_invalid");
        }
        if (size > hardMax) {
            return HeaderState.corrupt("header_size_out_of_bounds");
        }
        // idx is u16, so it is always 0..0xffff. Keep a lightweight plausibility rule:
        // idx cannot exceed size/ALIGN by too much, otherwise header likely garbage.
        int maxReasonableIdx = (size + (ALIGN - 1)) / ALIGN;
        if (idx > maxReasonableIdx + 4) {
            return HeaderState.corrupt("header_idx_unreasonable");
        }

        return HeaderState.present(idx, size);
    }

    private static void writeHeader(FileChannel ch, ElfBinary.Section ehFrame, Header hdr) throws IOException {
        if (hdr.patchSize > 0xffff || hdr.patchIdx > 0xffff) {
            throw new IOException("arena header overflow");
        }
        ByteBuffer buf = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.put(MAGIC);
        buf.putShort((short) hdr.patchIdx);
        buf.putShort((short) hdr.patchSize);
        buf.flip();
        ch.write(buf, ehFrame.offset);
    }

    private static void writeEntryHeader(FileChannel ch,
                                         ElfBinary.Section ehFrame,
                                         long entryOff,
                                         int entrySize,
                                         int entryIdx,
                                         long instanceId) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(ENTRY_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putShort((short) entrySize);
        buf.putShort((short) entryIdx);
        buf.putLong(instanceId);
        buf.putInt(0);
        buf.flip();
        ch.write(buf, ehFrame.offset + entryOff);
    }

    private static long findInstance(FileChannel ch,
                                     ElfBinary.Section ehFrame,
                                     int headerPatchIdx,
                                     int patchSize,
                                     int hardMax,
                                     long instanceId) throws IOException {
        long off = alignUp(HEADER_SIZE, ALIGN);
        int entryIndex = 0;
        while (off + ENTRY_HEADER_SIZE <= patchSize) {
            EntryHeader e = readEntryHeader(ch, ehFrame, off);
            validateEntryBounds(ehFrame, headerPatchIdx, patchSize, hardMax, entryIndex, off, e);
            if (e.instanceId == instanceId) {
                return off + ENTRY_HEADER_SIZE;
            }
            off = alignUp(off + e.size, ALIGN);
            entryIndex++;
        }
        return 0;
    }

    private static EntryHeader readEntryHeader(FileChannel ch, ElfBinary.Section ehFrame, long entryOff) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(ENTRY_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(buf, ehFrame.offset + entryOff) != ENTRY_HEADER_SIZE) {
            throw new IOException("short read");
        }
        buf.flip();
        int size = Short.toUnsignedInt(buf.getShort());
        buf.getShort(); // entry_idx
        long inst = buf.getLong();
        buf.getInt();
        return new EntryHeader(size, inst);
    }

    private static void validateEntryBounds(ElfBinary.Section ehFrame,
                                            int headerPatchIdx,
                                            int patchSize,
                                            int hardMax,
                                            int entryIndex,
                                            long entryOff,
                                            EntryHeader e) throws IOException {
        if ((entryOff & (ALIGN - 1)) != 0) {
            throw new IOException("arena entry not aligned");
        }
        if (e.size < ENTRY_HEADER_SIZE) {
            throw new IOException("arena entry size invalid");
        }
        long end = entryOff + (long) e.size;
        if (end > patchSize) {
            if (arenaDebugEnabled()) {
                String elf = DEBUG_ELF_PATH.get();
                System.err.println("[arena][corrupt] reason=entry_exceeds_patch_size" +
                        " elf=" + (elf != null ? elf : "<unknown>") +
                        " ehFrame(off=0x" + Long.toHexString(ehFrame.offset) +
                        ",vaddr=0x" + Long.toHexString(ehFrame.addr) +
                        ",size=0x" + Long.toHexString(ehFrame.size) + ")" +
                        " hdr(idx=" + headerPatchIdx + ",patchSize=0x" + Integer.toHexString(patchSize) + ")" +
                        " entry(i=" + entryIndex + ",off=0x" + Long.toHexString(entryOff) +
                        ",size=0x" + Integer.toHexString(e.size) +
                        ",end=0x" + Long.toHexString(end) +
                        ",instance=0x" + Long.toHexString(e.instanceId) + ")");
            }
            throw new IOException("arena entry exceeds patch_size");
        }
        if (end > hardMax) {
            if (arenaDebugEnabled()) {
                String elf = DEBUG_ELF_PATH.get();
                System.err.println("[arena][corrupt] reason=entry_exceeds_eh_frame" +
                        " elf=" + (elf != null ? elf : "<unknown>") +
                        " ehFrame(off=0x" + Long.toHexString(ehFrame.offset) +
                        ",vaddr=0x" + Long.toHexString(ehFrame.addr) +
                        ",size=0x" + Long.toHexString(ehFrame.size) +
                        ")" +
                        " hardMax=0x" + Integer.toHexString(hardMax) +
                        " hdr(idx=" + headerPatchIdx + ",patchSize=0x" + Integer.toHexString(patchSize) + ")" +
                        " entry(i=" + entryIndex + ",off=0x" + Long.toHexString(entryOff) +
                        ",size=0x" + Integer.toHexString(e.size) +
                        ",end=0x" + Long.toHexString(end) +
                        ",instance=0x" + Long.toHexString(e.instanceId) + ")");
            }
            throw new IOException("arena entry exceeds .eh_frame bounds");
        }
    }

    static final class ArenaInspection {
        final boolean headerPresent; // valid header (magic+sanity)
        final boolean magicHit;      // magic matched (even if corrupt)
        final int patchIdx;
        final int patchSize;
        final int hardMax;
        final int entryCount;
        final boolean corrupt;
        final String corruptReason;
        final int corruptEntryIndex;
        final long corruptEntryOff;
        final int corruptEntrySize;
        final long corruptEntryEnd;

        ArenaInspection(boolean headerPresent,
                        boolean magicHit,
                        int patchIdx,
                        int patchSize,
                        int hardMax,
                        int entryCount,
                        boolean corrupt,
                        String corruptReason,
                        int corruptEntryIndex,
                        long corruptEntryOff,
                        int corruptEntrySize,
                        long corruptEntryEnd) {
            this.headerPresent = headerPresent;
            this.magicHit = magicHit;
            this.patchIdx = patchIdx;
            this.patchSize = patchSize;
            this.hardMax = hardMax;
            this.entryCount = entryCount;
            this.corrupt = corrupt;
            this.corruptReason = corruptReason;
            this.corruptEntryIndex = corruptEntryIndex;
            this.corruptEntryOff = corruptEntryOff;
            this.corruptEntrySize = corruptEntrySize;
            this.corruptEntryEnd = corruptEntryEnd;
        }
    }

    /**
     * Read-only inspector used by debug tooling and analysis-stage diagnostics.
     * Uses the exact same header parsing and entry bound checks as preview/append.
     */
    static ArenaInspection inspect(FileChannel ch, ElfBinary.Section ehFrame, ArenaBounds bounds) throws IOException {
        int hardMax = bounds != null ? bounds.hardMax : (int) Math.min(0xffffL, ehFrame.size);
        HeaderState hdrState;
        try {
            hdrState = readHeader(ch, ehFrame, hardMax);
        } catch (IOException ex) {
            return new ArenaInspection(false, false, 0, 0, hardMax, 0, true, "header:" + ex.getMessage(), -1, 0, 0, 0);
        }
        if (hdrState.corrupt) {
            return new ArenaInspection(false, true, 0, HEADER_SIZE, hardMax, 0, true, "header:" + hdrState.corruptReason, -1, 0, 0, 0);
        }
        Header hdr = hdrState.header;
        if (!hdr.present) {
            return new ArenaInspection(false, false, 0, HEADER_SIZE, hardMax, 0, false, null, -1, 0, 0, 0);
        }

        long off = alignUp(HEADER_SIZE, ALIGN);
        int entryIndex = 0;
        while (off + ENTRY_HEADER_SIZE <= hdr.patchSize) {
            EntryHeader e = readEntryHeader(ch, ehFrame, off);
            long end = off + (long) e.size;
            try {
                validateEntryBounds(ehFrame, hdr.patchIdx, hdr.patchSize, hardMax, entryIndex, off, e);
            } catch (IOException ex) {
                String why = ex.getMessage();
                return new ArenaInspection(true, true, hdr.patchIdx, hdr.patchSize, hardMax, entryIndex,
                        true, why, entryIndex, off, e.size, end);
            }
            off = alignUp(off + e.size, ALIGN);
            entryIndex++;
        }

        return new ArenaInspection(true, true, hdr.patchIdx, hdr.patchSize, hardMax, entryIndex, false, null, -1, 0, 0, 0);
    }

    private static void ensureCapacity(int hardMax, long payloadOff, int payloadSize) throws IOException {
        if (payloadOff < 0 || payloadSize < 0) {
            throw new IOException("invalid arena offsets");
        }
        long end = payloadOff + (long) payloadSize;
        if (end > hardMax) {
            throw new IOException("arena out of .eh_frame bounds");
        }
    }

    private static long alignUp(long v, int align) {
        long mask = align - 1;
        return (v + mask) & ~mask;
    }

    private static final class Header {
        final boolean present;
        final int patchIdx;
        final int patchSize;

        Header(boolean present, int patchIdx, int patchSize) {
            this.present = present;
            this.patchIdx = patchIdx;
            this.patchSize = patchSize;
        }
    }

    private static final class EntryHeader {
        final int size;
        final long instanceId;

        EntryHeader(int size, long instanceId) {
            this.size = size;
            this.instanceId = instanceId;
        }
    }

    private EhFramePatchArena() {
    }

    private static final class HeaderState {
        final Header header;
        final boolean corrupt;
        final String corruptReason;

        private HeaderState(Header header, boolean corrupt, String corruptReason) {
            this.header = header;
            this.corrupt = corrupt;
            this.corruptReason = corruptReason;
        }

        static HeaderState present(int idx, int size) {
            return new HeaderState(new Header(true, idx, size), false, null);
        }

        static HeaderState absent() {
            return new HeaderState(new Header(false, 0, 0), false, null);
        }

        static HeaderState corrupt(String reason) {
            if (arenaDebugEnabled()) {
                String elf = DEBUG_ELF_PATH.get();
                System.err.println("[arena][corrupt] reason=header_invalid" +
                        " elf=" + (elf != null ? elf : "<unknown>") +
                        " detail=" + reason);
            }
            return new HeaderState(new Header(false, 0, 0), true, reason);
        }
    }
}
