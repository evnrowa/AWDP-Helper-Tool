package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.nio.file.StandardOpenOption;

/**
 * Manages per-hook control-flow patches.
 *
 * <p>Invariant (required design):
 * <ul>
 *   <li>Anything executable must come from {@link EhFramePatchArena}.</li>
 *   <li>The canonical identity boundary is {@link #patchInstanceId(PatchPlan)} (PatchInstanceId).</li>
 *   <li>One logical chain per hook. The hook site jumps to a dispatcher inside the arena.</li>
 *   <li>Chain membership is persisted as append-only arena entries (no mutable in-arena pointers).</li>
 * </ul>
 */
final class PatchChainManager {
    // New chain node payload (little-endian): u32 'NODE', u32 ver=2, u64 hookDelta, u64 patchBodyDelta
    static final int ARENA_NODE_PAYLOAD_SIZE = 24;

    // Deterministic salts for deriving PatchInstanceId for internal chain blobs.
    // NOTE: These salts intentionally encode the dispatcher/node format version.
    // We bumped them when switching the in-arena metadata from absolute VAs to arena-relative deltas
    // to make the payload PIE/ASLR safe.
    private static final long DISPATCHER_SALT = 0xD1D2_0000_0000_0000L;
    private static final long NODE_SALT = 0xD3D4_0000_0000_0000L;

    static final int DISPATCHER_SIZE = buildDispatcher(0, 0, 0, 0, false).length;

    static ArenaCostEstimate estimateChainedArenaBytes(java.io.File elfFile,
                                                      ElfBinary elf,
                                                      ElfBinary.Section ehFrame,
                                                      EhFramePatchArena.ArenaBounds bounds,
                                                      long hookVaddr,
                                                      long resumeVaddr,
                                                      long patchInstanceId,
                                                      int bodyPayloadSize) {
        if (elfFile == null || !elfFile.isFile() || elf == null || ehFrame == null || bodyPayloadSize <= 0) {
            return null;
        }

        // For selector budgeting we want a deterministic, exact byte-growth estimate based on the
        // arena layout rules (global header + per-entry header + 16-byte alignment). This must
        // work even when the chain would exceed bounds (so we can prove/print the real required
        // bytes instead of falling back to a worst-case constant).
        final int align = 16;
        final int entryHeaderBytes = 16;
        final int headerBytes = 8;

        try (FileChannel ch = FileChannel.open(elfFile.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.ArenaInspection ins = EhFramePatchArena.inspect(ch, ehFrame, bounds);
            if (ins.corrupt) {
                return null;
            }
            int start = ins.headerPresent ? ins.patchSize : headerBytes;
            int cur = start;

            int alignWaste = 0;

            int before;
            int after;
            int dispDelta;
            int bodyDelta;
            int nodeDelta;

            before = cur;
            cur = simulateAppend(cur, DISPATCHER_SIZE, align, entryHeaderBytes);
            after = cur;
            dispDelta = after - before;
            alignWaste += alignmentWasteForAppend(before, align);

            before = cur;
            cur = simulateAppend(cur, bodyPayloadSize, align, entryHeaderBytes);
            after = cur;
            bodyDelta = after - before;
            alignWaste += alignmentWasteForAppend(before, align);

            before = cur;
            cur = simulateAppend(cur, ARENA_NODE_PAYLOAD_SIZE, align, entryHeaderBytes);
            after = cur;
            nodeDelta = after - before;
            alignWaste += alignmentWasteForAppend(before, align);

            int end = cur;
            int total = end - start;
            return new ArenaCostEstimate(total,
                    dispDelta,
                    bodyDelta,
                    nodeDelta,
                    alignWaste,
                    false,
                    false,
                    false,
                    start,
                    end);
        } catch (Exception ex) {
            return null;
        }
    }

    private static int alignmentWasteForAppend(int currentPatchSize, int align) {
        int aligned = (currentPatchSize + (align - 1)) & ~(align - 1);
        return Math.max(0, aligned - currentPatchSize);
    }

    private static int simulateAppend(int currentPatchSize, int payloadSize, int align, int entryHeaderBytes) {
        int entryOff = (currentPatchSize + (align - 1)) & ~(align - 1);
        long end = (long) entryOff + (long) entryHeaderBytes + (long) payloadSize;
        if (end > Integer.MAX_VALUE) {
            // keep behavior consistent with arena implementation: overflow is considered invalid
            return Integer.MAX_VALUE;
        }
        return (int) end;
    }

    private static final Map<Path, PatchChainManager> BY_PATH = new HashMap<>();

    static synchronized PatchChainManager forPath(Path path) {
        Path key = path.toAbsolutePath().normalize();
        PatchChainManager mgr = BY_PATH.get(key);
        if (mgr == null) {
            mgr = new PatchChainManager();
            BY_PATH.put(key, mgr);
        }
        return mgr;
    }

    static long dispatcherInstanceId(long hookVaddr, long resumeVaddr) {
        // include resumeVaddr to avoid accidental reuse across different hook-length/resume changes
        return mix64(hookVaddr ^ (resumeVaddr << 1) ^ DISPATCHER_SALT);
    }

    static long chainNodeInstanceId(long hookVaddr, long patchInstanceId) {
        return mix64(hookVaddr ^ patchInstanceId ^ NODE_SALT);
    }

    static long patchInstanceId(PatchPlan plan) {
        if (plan == null) {
            return 0;
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return patchInstanceIdPrintf(plan);
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            return patchInstanceIdOverflow(plan);
        }
        return patchInstanceIdFree(plan);
    }

    private static long patchInstanceIdFree(PatchPlan plan) {
        long z = 0xF001_0000_0000_0000L;
        z ^= PatchPlan.stableKindCode(plan.kind);
        z ^= PatchPlan.stableStoreModeCode(plan.mode) << 8;
        z ^= plan.hookElfVaddr;
        z ^= plan.resumeElfVaddr << 1;
        z ^= plan.freeElfVaddr << 2;
        z ^= plan.globalBaseAddress;
        z ^= ((long) plan.scale) << 48;
        z ^= ((long) plan.rbpDisp) << 32;
        z ^= plan.storeSymbolElfVaddr;
        z ^= plan.globalPtrElfVaddr;
        z ^= plan.baseSymbolElfVaddr;
        z ^= hashRegister(plan.idxLiveRegister);
        z ^= hashRegister(plan.storeBaseRegister) << 1;
        return mix64(z);
    }

    private static long patchInstanceIdPrintf(PatchPlan plan) {
        long z = 0xF002_0000_0000_0000L;
        z ^= PatchPlan.stableKindCode(plan.kind);
        z ^= plan.hookElfVaddr;
        z ^= plan.resumeElfVaddr << 1;
        z ^= plan.printfElfVaddr << 2;
        return mix64(z);
    }

    private static long patchInstanceIdOverflow(PatchPlan plan) {
        long z = 0xF003_0000_0000_0000L;
        z ^= PatchPlan.stableKindCode(plan.kind);
        z ^= plan.hookElfVaddr;
        z ^= plan.resumeElfVaddr << 1;
        z ^= (long) plan.bufSize << 32;
        z ^= hashString(plan.bufLocation);
        z ^= (long) plan.stackDisp;
        z ^= plan.globalBufElfVaddr;
        z ^= plan.clampInsnElfVaddr;
        z ^= (long) plan.clampImmOffset << 16;
        z ^= (long) plan.clampImmSize;
        z ^= plan.getsScanfBufElfVaddr;
        return mix64(z);
    }

    private static long hashRegister(ghidra.program.model.lang.Register reg) {
        if (reg == null || reg.getName() == null) {
            return 0;
        }
        return hashString(reg.getName());
    }

    private static long hashString(String s) {
        if (s == null) {
            return 0;
        }
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 0x100000001b3L;
        }
        return h;
    }

    private static long mix64(long z) {
        z ^= (z >>> 33);
        z *= 0xff51afd7ed558ccdL;
        z ^= (z >>> 33);
        z *= 0xc4ceb9fe1a85ec53L;
        z ^= (z >>> 33);
        return z;
    }

    static final class ChainState {
        final long hookVaddr;
        final long resumeVaddr;
        final int hookLen;
        // In the new model, headVaddr is the dispatcher stub address inside the arena.
        final long headVaddr;
        // Legacy field kept for compatibility with existing debug structure; unused in new model.
        final long metaVaddr;

        boolean hookPatched;
        final Map<Long, Long> patchHashes = new HashMap<>();
        final Map<Long, Integer> patchSizes = new HashMap<>();

        ChainState(long hookVaddr, long resumeVaddr, int hookLen, long headVaddr, long metaVaddr) {
            this.hookVaddr = hookVaddr;
            this.resumeVaddr = resumeVaddr;
            this.hookLen = hookLen;
            this.headVaddr = headVaddr;
            this.metaVaddr = metaVaddr;
        }
    }

    private final Map<Long, ChainState> chains = new HashMap<>();

    ChainState ensureChain(FileChannel ch,
                           ElfBinary elf,
                           ElfBinary.Section ehFrame,
                           ProgramHeader load,
                           long hookVaddr,
                           long resumeVaddr,
                           int hookLen) throws IOException {
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }
        ChainState state = chains.get(hookVaddr);
        if (state != null) {
            if (state.resumeVaddr != resumeVaddr || state.hookLen != hookLen) {
                throw new IOException("chain state mismatch for hook");
            }
            ensureHookPatched(ch, elf, hookVaddr, hookLen, state.headVaddr, state);
            return state;
        }

        long dispInstanceId = dispatcherInstanceId(hookVaddr, resumeVaddr);
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
        EhFramePatchArena.AllocResult disp = EhFramePatchArena.append(ch, ehFrame, bounds, dispInstanceId,
                new EhFramePatchArena.PayloadBuilder() {
                    @Override
                    public int size() {
                        return DISPATCHER_SIZE;
                    }

                    @Override
                    public byte[] build(long shellVaddr) {
                        // arenaBaseVaddr is the .eh_frame virtual address.
                        return buildDispatcher(shellVaddr, ehFrame.addr, hookVaddr, resumeVaddr, true);
                    }
                });

        long dispatcherVaddr = disp.codeVa;
        ChainState created = new ChainState(hookVaddr, resumeVaddr, hookLen, dispatcherVaddr, 0);
        ensureHookPatched(ch, elf, hookVaddr, hookLen, dispatcherVaddr, created);

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[chain][dispatcher] hook=0x" + Long.toHexString(hookVaddr) +
                    " resume=0x" + Long.toHexString(resumeVaddr) +
                    " instance=0x" + Long.toHexString(dispInstanceId) +
                    " dispatcher=0x" + Long.toHexString(dispatcherVaddr) +
                    " reused=" + disp.reused);
        }

        chains.put(hookVaddr, created);
        return created;
    }

    void appendPatch(FileChannel ch,
                     ElfBinary elf,
                     ElfBinary.Section ehFrame,
                     ChainState state,
                     long instanceId,
                     long patchVaddr,
                     int patchSize) throws IOException {
        if (state == null) {
            throw new IOException("missing chain state");
        }

        // Persist membership as append-only arena entries (no mutable pointers).
        long nodeId = chainNodeInstanceId(state.hookVaddr, instanceId);
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
        EhFramePatchArena.AllocResult node = EhFramePatchArena.append(ch, ehFrame, bounds, nodeId,
                new EhFramePatchArena.PayloadBuilder() {
                    @Override
                    public int size() {
                        return ARENA_NODE_PAYLOAD_SIZE;
                    }

                    @Override
                    public byte[] build(long shellVaddr) {
                        return buildArenaNodePayload(ehFrame.addr, state.hookVaddr, patchVaddr);
                    }
                });

        if (DebugFlags.PATCH_DEBUG) {
            int nodeCount = countArenaNodesForHook(ch, ehFrame, state.hookVaddr);
            System.err.println("[chain][node] hook=0x" + Long.toHexString(state.hookVaddr) +
                    " instance=0x" + Long.toHexString(instanceId) +
                    " patchBody=0x" + Long.toHexString(patchVaddr) +
                    " nodeVaddr=0x" + Long.toHexString(node.codeVa) +
                    " reused=" + node.reused +
                    " nodeCount=" + nodeCount);
        }

        // Optional: verify patch body bytes are stable for this run.
        verifyPatchHash(ch, elf, state, patchVaddr, patchSize);
    }

    private static void verifyPatchHash(FileChannel ch,
                                        ElfBinary elf,
                                        ChainState state,
                                        long patchVaddr,
                                        int patchSize) throws IOException {
        if (!DebugFlags.PATCH_DEBUG) {
            return;
        }
        if (patchVaddr == 0 || patchSize <= 0) {
            return;
        }
        long patchOff = mapVaddrToFileOffset(elf, patchVaddr);
        byte[] bytes = readBytes(ch, patchOff, patchSize);
        long h = crc32(bytes);
        Long prev = state.patchHashes.putIfAbsent(patchVaddr, h);
        state.patchSizes.putIfAbsent(patchVaddr, patchSize);
        if (prev != null && prev != h) {
            throw new IOException("patch body bytes changed after creation");
        }
    }

    private static byte[] buildArenaNodePayload(long arenaBaseVaddr, long hookVaddr, long patchBodyVaddr) {
        ByteBuffer buf = ByteBuffer.allocate(ARENA_NODE_PAYLOAD_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(0x45444F4E); // 'NODE'
        // Version 2: store arena-relative deltas (PIE/ASLR safe).
        buf.putInt(2);
        long hookDelta = hookVaddr - arenaBaseVaddr;
        long bodyDelta = patchBodyVaddr - arenaBaseVaddr;
        buf.putLong(hookDelta);
        buf.putLong(bodyDelta);
        return buf.array();
    }

    /**
     * Best-effort preview helper for UI/debug tooling. Returns the exact dispatcher stub bytes
     * that would be emitted into the arena.
     */
    static byte[] previewDispatcherBytes(long arenaBaseVaddr, long hookVaddr, long resumeVaddr) {
        // Best-effort only: without the actual shellVaddr, RIP-relative displacements cannot be exact.
        return buildDispatcher(0, arenaBaseVaddr, hookVaddr, resumeVaddr, true);
    }

    static byte[] previewDispatcherBytes(long shellVaddr, long arenaBaseVaddr, long hookVaddr, long resumeVaddr) {
        return buildDispatcher(shellVaddr, arenaBaseVaddr, hookVaddr, resumeVaddr, true);
    }

    /** Best-effort preview helper for UI/debug tooling. */
    static byte[] previewArenaNodePayloadBytes(long hookVaddr, long patchBodyVaddr) {
        // Best-effort only: caller should prefer the overload that supplies arenaBaseVaddr.
        return buildArenaNodePayload(0, hookVaddr, patchBodyVaddr);
    }

    static byte[] previewArenaNodePayloadBytes(long arenaBaseVaddr, long hookVaddr, long patchBodyVaddr) {
        return buildArenaNodePayload(arenaBaseVaddr, hookVaddr, patchBodyVaddr);
    }

    private static int countArenaNodesForHook(FileChannel ch, ElfBinary.Section ehFrame, long hookVaddr) throws IOException {
        ByteBuffer hdr = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(hdr, ehFrame.offset) != 8) {
            throw new IOException("short read");
        }
        hdr.flip();
        byte[] magic = new byte[4];
        hdr.get(magic);
        boolean ok = magic[0] == 0x7f && magic[1] == 'P' && magic[2] == 'C' && magic[3] == 'H';
        int patchSize = Short.toUnsignedInt(hdr.getShort(6));
        if (!ok) {
            return 0;
        }
        long off = alignUp(8, 16);
        int count = 0;
        while (off + 16 <= patchSize) {
            int entrySize = readArenaEntrySize(ch, ehFrame, off);
            if (entrySize < 16) {
                throw new IOException("arena entry size invalid");
            }
            long end = off + (long) entrySize;
            if (end > patchSize) {
                throw new IOException("arena entry exceeds patch_size");
            }
            long payloadOff = off + 16;
            if (payloadOff + ARENA_NODE_PAYLOAD_SIZE <= end) {
                ByteBuffer p = ByteBuffer.allocate(ARENA_NODE_PAYLOAD_SIZE).order(ByteOrder.LITTLE_ENDIAN);
                if (ch.read(p, ehFrame.offset + payloadOff) != ARENA_NODE_PAYLOAD_SIZE) {
                    throw new IOException("short read");
                }
                p.flip();
                int m = p.getInt();
                int v = p.getInt();
                long hv = p.getLong();
                long expectedDelta = hookVaddr - ehFrame.addr;
                if (m == 0x45444F4E && v == 2 && hv == expectedDelta) {
                    count++;
                }
            }
            off = alignUp(off + entrySize, 16);
        }
        return count;
    }

    private static long alignUp(long v, int align) {
        long mask = align - 1;
        return (v + mask) & ~mask;
    }

    private static int readArenaEntrySize(FileChannel ch, ElfBinary.Section ehFrame, long entryOff) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(buf, ehFrame.offset + entryOff) != 16) {
            throw new IOException("short read");
        }
        buf.flip();
        return Short.toUnsignedInt(buf.getShort());
    }

    // Dispatcher stub: scans arena entries and calls all matching NODE records.
    private static byte[] buildDispatcher(long shellVaddr,
                                         long arenaBaseVaddr,
                                         long hookVaddr,
                                         long resumeVaddr,
                                         boolean validate) {
        ByteArray out = new ByteArray(256);

        // push rax, rcx, rdx, rbx, rsi, rdi, r11, r12
        out.put((byte) 0x50);
        out.put((byte) 0x51);
        out.put((byte) 0x52);
        out.put((byte) 0x53);
        out.put((byte) 0x56);
        out.put((byte) 0x57);
        out.put((byte) 0x41);
        out.put((byte) 0x53);
        out.put((byte) 0x41);
        out.put((byte) 0x54);

        // PIE/ASLR-safe addressing:
        // - rbx = &.eh_frame base (arena base)
        // - r11 = expected hook delta (hookVaddr - arenaBaseVaddr)
        // - r10 = resume address
        // lea rbx, [rip+disp32]
        int leaArenaOff = out.size();
        out.put((byte) 0x48);
        out.put((byte) 0x8D);
        out.put((byte) 0x1D);
        out.putIntLE(0); // placeholder

        // lea r11, [rip+disp32]
        int leaHookOff = out.size();
        out.put((byte) 0x4C);
        out.put((byte) 0x8D);
        out.put((byte) 0x1D);
        out.putIntLE(0); // placeholder

        // sub r11, rbx  (r11 = hookDelta)
        out.put((byte) 0x49);
        out.put((byte) 0x29);
        out.put((byte) 0xDB);

        // lea r10, [rip+disp32]
        int leaResumeOff = out.size();
        out.put((byte) 0x4C);
        out.put((byte) 0x8D);
        out.put((byte) 0x15);
        out.putIntLE(0); // placeholder

        // movzx ecx, word ptr [rbx+6]   patch_size
        out.put((byte) 0x0F);
        out.put((byte) 0xB7);
        out.put((byte) 0x4B);
        out.put((byte) 0x06);
        // mov esi, 16
        out.put((byte) 0xBE);
        out.putIntLE(16);

        int loopLabel = out.size();
        // cmp esi, ecx; jae done
        out.put((byte) 0x39);
        out.put((byte) 0xCE);
        int jaeDoneOff = out.size();
        out.put((byte) 0x0F);
        out.put((byte) 0x83);
        out.putIntLE(0);

        // movzx edx, word ptr [rbx+rsi]
        out.put((byte) 0x0F);
        out.put((byte) 0xB7);
        out.put((byte) 0x14);
        out.put((byte) 0x33);
        // cmp edx, 16; jb done
        out.put((byte) 0x83);
        out.put((byte) 0xFA);
        out.put((byte) 0x10);
        int jbDoneOff = out.size();
        out.put((byte) 0x0F);
        out.put((byte) 0x82);
        out.putIntLE(0);

        // IMPORTANT: Do not clobber RDI (it holds free(ptr) argument for patched call sites).
        // Use R8 as the NODE payload pointer.
        // lea r8, [rbx+rsi+16] payload
        out.put((byte) 0x4C);
        out.put((byte) 0x8D);
        out.put((byte) 0x44);
        out.put((byte) 0x33);
        out.put((byte) 0x10);

        // cmp dword [r8], 'NODE'; jne next
        out.put((byte) 0x41);
        out.put((byte) 0x81);
        out.put((byte) 0x38);
        out.putIntLE(0x45444F4E);
        int jneNextOff = out.size();
        out.put((byte) 0x0F);
        out.put((byte) 0x85);
        out.putIntLE(0);

        // cmp dword [r8+4], 2; jne next
        out.put((byte) 0x41);
        out.put((byte) 0x81);
        out.put((byte) 0x78);
        out.put((byte) 0x04);
        out.putIntLE(2);
        int jneNext2Off = out.size();
        out.put((byte) 0x0F);
        out.put((byte) 0x85);
        out.putIntLE(0);

        // mov rdx, [r8+8]; cmp rdx, r11; jne next
        out.put((byte) 0x49);
        out.put((byte) 0x8B);
        out.put((byte) 0x50);
        out.put((byte) 0x08);
        out.put((byte) 0x4C);
        out.put((byte) 0x39);
        out.put((byte) 0xDA);
        int jneNext3Off = out.size();
        out.put((byte) 0x0F);
        out.put((byte) 0x85);
        out.putIntLE(0);

        // mov rdx, [r8+16]; add rdx, rbx; call rdx
        // Using RDX for the call target avoids clobbering RAX, which is commonly used as the index
        // register for FREE_SLOT_CLEAR BY_INDEX bodies.
        out.put((byte) 0x49);
        out.put((byte) 0x8B);
        out.put((byte) 0x50);
        out.put((byte) 0x10);
        out.put((byte) 0x48);
        out.put((byte) 0x01);
        out.put((byte) 0xDA);
        out.put((byte) 0xFF);
        out.put((byte) 0xD2);

        int nextLabel = out.size();
        // rsi = alignUp(rsi + edx, 16)
        out.put((byte) 0x01);
        out.put((byte) 0xD6); // add esi, edx
        out.put((byte) 0x83);
        out.put((byte) 0xC6);
        out.put((byte) 0x0F); // add esi, 15
        out.put((byte) 0x83);
        out.put((byte) 0xE6);
        out.put((byte) 0xF0); // and esi, ~15
        int jmpLoopOff = out.size();
        out.put((byte) 0xE9);
        out.putIntLE(0);

        int doneLabel = out.size();
        // pop r12,r11,rdi,rsi,rbx,rdx,rcx,rax
        out.put((byte) 0x41);
        out.put((byte) 0x5C);
        out.put((byte) 0x41);
        out.put((byte) 0x5B);
        out.put((byte) 0x5F);
        out.put((byte) 0x5E);
        out.put((byte) 0x5B);
        out.put((byte) 0x5A);
        out.put((byte) 0x59);
        out.put((byte) 0x58);

        // jmp r10 (resume)
        out.put((byte) 0x41);
        out.put((byte) 0xFF);
        out.put((byte) 0xE2);

        patchRel32(out, jaeDoneOff + 2, jaeDoneOff + 6, doneLabel, validate);
        patchRel32(out, jbDoneOff + 2, jbDoneOff + 6, doneLabel, validate);
        patchRel32(out, jneNextOff + 2, jneNextOff + 6, nextLabel, validate);
        patchRel32(out, jneNext2Off + 2, jneNext2Off + 6, nextLabel, validate);
        patchRel32(out, jneNext3Off + 2, jneNext3Off + 6, nextLabel, validate);
        patchRel32(out, jmpLoopOff + 1, jmpLoopOff + 5, loopLabel, validate);

        if (shellVaddr != 0) {
            // lea uses RIP of next instruction after disp32.
            int leaLen = 7;

            long arenaNext = shellVaddr + (long) leaArenaOff + leaLen;
            long arenaDelta = arenaBaseVaddr - arenaNext;
            if (validate && (arenaDelta < Integer.MIN_VALUE || arenaDelta > Integer.MAX_VALUE)) {
                throw new IllegalStateException("dispatcher arena base rip disp32 out of range");
            }
            out.patchIntLE(leaArenaOff + 3, (int) arenaDelta);

            long hookNext = shellVaddr + (long) leaHookOff + leaLen;
            long hookDelta = hookVaddr - hookNext;
            if (validate && (hookDelta < Integer.MIN_VALUE || hookDelta > Integer.MAX_VALUE)) {
                throw new IllegalStateException("dispatcher hook rip disp32 out of range");
            }
            out.patchIntLE(leaHookOff + 3, (int) hookDelta);

            long resumeNext = shellVaddr + (long) leaResumeOff + leaLen;
            long resumeDelta = resumeVaddr - resumeNext;
            if (validate && (resumeDelta < Integer.MIN_VALUE || resumeDelta > Integer.MAX_VALUE)) {
                throw new IllegalStateException("dispatcher resume rip disp32 out of range");
            }
            out.patchIntLE(leaResumeOff + 3, (int) resumeDelta);
        }

        if (validate) {
            if (leaArenaOff < 0 || leaHookOff < 0 || leaResumeOff < 0) {
                throw new IllegalStateException("dispatcher lea offsets invalid");
            }
        }

        return out.toByteArray();
    }

    private static void ensureHookPatched(FileChannel ch,
                                          ElfBinary elf,
                                          long hookVaddr,
                                          int hookLen,
                                          long headVaddr,
                                          ChainState state) throws IOException {
        if (state.hookPatched) {
            if (DebugFlags.PATCH_DEBUG) {
                long hookOff = mapVaddrToFileOffset(elf, hookVaddr);
                byte[] expected = hookPatchBytes(hookVaddr, headVaddr, hookLen);
                byte[] actual = readBytes(ch, hookOff, expected.length);
                if (!bytesEqual(expected, actual)) {
                    throw new IOException("hook bytes changed after first patch");
                }
            }
            return;
        }
        long hookOff = mapVaddrToFileOffset(elf, hookVaddr);
        byte[] patch = hookPatchBytes(hookVaddr, headVaddr, hookLen);
        ch.write(ByteBuffer.wrap(patch), hookOff);
        state.hookPatched = true;
    }

    private static byte[] hookPatchBytes(long hookVaddr, long headVaddr, int hookLen) throws IOException {
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }
        byte[] jmp = jmpRel32(hookVaddr, headVaddr);
        ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
        patchBuf.put(jmp);
        for (int i = 5; i < hookLen; i++) {
            patchBuf.put((byte) 0x90);
        }
        return patchBuf.array();
    }

    static byte[] jmpRel32(long fromInsnAddr, long toAddr) throws IOException {
        long next = fromInsnAddr + 5;
        long delta = toAddr - next;
        if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
            throw new IOException("jmp rel32 out of range");
        }
        ByteBuffer buf = ByteBuffer.allocate(5).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte) 0xE9);
        buf.putInt((int) delta);
        return buf.array();
    }

    private static void patchRel32(ByteArray out, int immOff, int nextInsnOff, int targetOff, boolean validate) {
        long delta = (long) targetOff - (long) nextInsnOff;
        if (validate && (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE)) {
            throw new IllegalStateException("rel32 out of range");
        }
        out.patchIntLE(immOff, (int) delta);
    }

    private static long mapVaddrToFileOffset(ElfBinary elf, long vaddr) throws IOException {
        ProgramHeader seg = elf.findLoadSegmentContainingVaddr(vaddr);
        if (seg == null) {
            throw new IOException("missing PT_LOAD for vaddr");
        }
        return seg.mapVaddrToFileOffset(vaddr);
    }

    private static byte[] readBytes(FileChannel ch, long off, int size) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(size);
        int n = ch.read(buf, off);
        if (n != size) {
            throw new IOException("short read");
        }
        return buf.array();
    }

    private static boolean bytesEqual(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        for (int i = 0; i < a.length; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return true;
    }

    private static long crc32(byte[] bytes) {
        CRC32 crc = new CRC32();
        crc.update(bytes);
        return crc.getValue();
    }

    private static final class ByteArray {
        private byte[] buf;
        private int len;

        ByteArray(int cap) {
            this.buf = new byte[cap];
        }

        int size() {
            return len;
        }

        void put(byte b) {
            ensure(1);
            buf[len++] = b;
        }

        void putIntLE(int v) {
            ensure(4);
            buf[len++] = (byte) (v & 0xff);
            buf[len++] = (byte) ((v >>> 8) & 0xff);
            buf[len++] = (byte) ((v >>> 16) & 0xff);
            buf[len++] = (byte) ((v >>> 24) & 0xff);
        }

        void patchIntLE(int off, int v) {
            buf[off] = (byte) (v & 0xff);
            buf[off + 1] = (byte) ((v >>> 8) & 0xff);
            buf[off + 2] = (byte) ((v >>> 16) & 0xff);
            buf[off + 3] = (byte) ((v >>> 24) & 0xff);
        }

        byte[] toByteArray() {
            byte[] out = new byte[len];
            System.arraycopy(buf, 0, out, 0, len);
            return out;
        }

        private void ensure(int extra) {
            if (len + extra <= buf.length) {
                return;
            }
            byte[] n = new byte[Math.max(buf.length * 2, len + extra)];
            System.arraycopy(buf, 0, n, 0, len);
            buf = n;
        }
    }

    private PatchChainManager() {
    }
}
