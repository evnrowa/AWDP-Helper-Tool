package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

final class EhFrameAllocator {
    static final int HEADER_SIZE = 0x20;
    static final int INDEX_SIZE = 0x18;
    private static final byte[] MAGIC = "AWDP_EHF".getBytes(StandardCharsets.US_ASCII);

    private final FileChannel channel;
    private final ElfBinary.Section ehFrame;
    private final boolean writable;
    private long cursor;
    private int count;
    private final List<IndexEntry> entries = new ArrayList<>();

    static final class AllocResult {
        final long codeOff;
        final int codeSize;
        final boolean reused;
        final long codeVa;

        AllocResult(long codeOff, int codeSize, boolean reused, long codeVa) {
            this.codeOff = codeOff;
            this.codeSize = codeSize;
            this.reused = reused;
            this.codeVa = codeVa;
        }
    }

    private static final class IndexEntry {
        final long key;
        final long codeOff;
        final int codeSize;

        IndexEntry(long key, long codeOff, int codeSize) {
            this.key = key;
            this.codeOff = codeOff;
            this.codeSize = codeSize;
        }
    }

    private EhFrameAllocator(FileChannel channel, ElfBinary.Section ehFrame, boolean writable) {
        this.channel = channel;
        this.ehFrame = ehFrame;
        this.writable = writable;
    }

    static EhFrameAllocator open(FileChannel channel, ElfBinary.Section ehFrame, boolean writable) throws IOException {
        EhFrameAllocator alloc = new EhFrameAllocator(channel, ehFrame, writable);
        alloc.loadOrInit();
        return alloc;
    }

    AllocResult allocateOrReuse(long key, byte[] shellcode, int codeSize) throws IOException {
        if (codeSize <= 0) {
            throw new IOException("invalid shellcode size");
        }
        for (IndexEntry e : entries) {
            if (e.key == key) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[ehf] reuse key=0x" + Long.toHexString(key) +
                            " off=0x" + Long.toHexString(e.codeOff) +
                            " size=0x" + Integer.toHexString(e.codeSize));
                }
                return new AllocResult(e.codeOff, e.codeSize, true, ehFrame.addr + e.codeOff);
            }
        }
        long allocOff = alignUp(cursor, 8);
        long end = allocOff + (long) codeSize;
        long indexEnd = HEADER_SIZE + (long) (count + 1) * INDEX_SIZE;
        if (end > ehFrame.size || indexEnd > ehFrame.size) {
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[ehf] fail reason=eh_frame_too_small need=0x" +
                        Long.toHexString(Math.max(end, indexEnd)) +
                        " have=0x" + Long.toHexString(ehFrame.size));
            }
            throw new IOException(".eh_frame too small for overwrite injection");
        }
        if (writable) {
            if (shellcode == null || shellcode.length != codeSize) {
                throw new IOException("shellcode size mismatch");
            }
            long fileOff = ehFrame.offset + allocOff;
            channel.write(ByteBuffer.wrap(shellcode), fileOff);
            writeIndex(count, key, allocOff, codeSize);
            count++;
            cursor = end;
            writeHeader();
        } else {
            entries.add(new IndexEntry(key, allocOff, codeSize));
            count++;
            cursor = end;
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[ehf] alloc key=0x" + Long.toHexString(key) +
                    " off=0x" + Long.toHexString(allocOff) +
                    " size=0x" + Integer.toHexString(codeSize) +
                    " cursor->0x" + Long.toHexString(cursor) +
                    " count->" + count);
        }
        return new AllocResult(allocOff, codeSize, false, ehFrame.addr + allocOff);
    }

    private void loadOrInit() throws IOException {
        if (ehFrame.size < HEADER_SIZE) {
            throw new IOException("invalid .eh_frame size");
        }
        ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        channel.read(hdr, ehFrame.offset);
        hdr.flip();
        byte[] magic = new byte[8];
        hdr.get(magic);
        boolean matches = true;
        for (int i = 0; i < MAGIC.length; i++) {
            if (magic[i] != MAGIC[i]) {
                matches = false;
                break;
            }
        }
        if (!matches) {
            cursor = alignUp(HEADER_SIZE, 8);
            count = 0;
            if (writable) {
                writeHeader();
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[ehf] init cursor=0x" + Long.toHexString(cursor) + " count=0");
            }
            return;
        }
        cursor = hdr.getLong();
        count = hdr.getInt();
        hdr.getInt(); // pad
        loadIndex();
    }

    private void loadIndex() throws IOException {
        long indexOff = ehFrame.offset + HEADER_SIZE;
        long indexBytes = (long) count * INDEX_SIZE;
        if (indexOff + indexBytes > ehFrame.offset + ehFrame.size) {
            throw new IOException("ehf header/index out of bounds");
        }
        ByteBuffer buf = ByteBuffer.allocate((int) indexBytes).order(ByteOrder.LITTLE_ENDIAN);
        channel.read(buf, indexOff);
        buf.flip();
        for (int i = 0; i < count; i++) {
            long key = buf.getLong();
            long off = buf.getLong();
            int size = buf.getInt();
            buf.getInt();
            entries.add(new IndexEntry(key, off, size));
        }
    }

    private void writeHeader() throws IOException {
        ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        hdr.put(MAGIC);
        hdr.putLong(cursor);
        hdr.putInt(count);
        hdr.putInt(0);
        while (hdr.position() < HEADER_SIZE) {
            hdr.put((byte) 0);
        }
        hdr.flip();
        channel.write(hdr, ehFrame.offset);
    }

    private void writeIndex(int idx, long key, long codeOff, int codeSize) throws IOException {
        long indexOff = ehFrame.offset + HEADER_SIZE + (long) idx * INDEX_SIZE;
        ByteBuffer buf = ByteBuffer.allocate(INDEX_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putLong(key);
        buf.putLong(codeOff);
        buf.putInt(codeSize);
        buf.putInt(0);
        buf.flip();
        channel.write(buf, indexOff);
    }

    private static long alignUp(long v, int align) {
        long mask = align - 1;
        return (v + mask) & ~mask;
    }
}
