package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * Builds and applies an ELF patch that rewrites printf(buf) into printf("%s", buf)
 * by redirecting the original call-site to injected code emitted in an append-only
 * executable arena at the start of .eh_frame.
 *
 * <p>Strict scope (v1):
 * - ELF64 little-endian x86-64 only
 * - printf only (printf/printf@plt)
 * - lightweight rewrite fast-path: printf(<non-const-pointer>) -> printf("%s", <orig>)
 * - arena policy: append-only arena stored at the beginning of .eh_frame (unwind info is corrupted)
 */
public final class PrintfAutoPatcher {

    static final class PatchAttempt {
        final PatchPlan plan;
        final String reason;

        PatchAttempt(PatchPlan plan, String reason) {
            this.plan = plan;
            this.reason = reason;
        }

        static PatchAttempt ok(PatchPlan plan, String reason) {
            return new PatchAttempt(plan, reason);
        }

        static PatchAttempt fail(String reason) {
            return new PatchAttempt(null, reason);
        }
    }

    static ArenaCostEstimate estimateArenaBytes(File currentElf,
                                               ElfBinary elf,
                                               ElfBinary.Section ehFrame,
                                               EhFramePatchArena.ArenaBounds bounds,
                                               PatchPlan plan) {
        if (currentElf == null || elf == null || ehFrame == null || plan == null) {
            return null;
        }
        if (plan.kind != PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return null;
        }
        int bodySize;
        try {
            bodySize = X64Shellcode.buildPrintfForceStringChained(0, plan.printfElfVaddr).length;
        } catch (Exception ex) {
            return null;
        }
        long instanceId = PatchChainManager.patchInstanceId(plan);
        return PatchChainManager.estimateChainedArenaBytes(currentElf, elf, ehFrame, bounds,
                plan.hookElfVaddr, plan.resumeElfVaddr, instanceId, bodySize);
    }

    public PatchAttemptResult buildPatchResult(Program program, File originalElf, PrintfCallLocator.PrintfCallSite site) {
        PatchAttempt attempt = buildPatchAttempt(program, originalElf, site);
        return attempt != null ? PatchAttemptResult.of(attempt.plan, attempt.reason) : PatchAttemptResult.of(null, "patch_attempt_null");
    }

    public PatchAttempt buildPatchAttempt(Program program, File originalElf, PrintfCallLocator.PrintfCallSite site) {
        Address callAddr = site != null ? site.getAddress() : null;
        if (program == null || originalElf == null || site == null || site.callOp == null) {
            return PatchAttempt.fail("missing input");
        }
        PcodeOpAST callOp = site.callOp;
        // CALL inputs: [0]=target, [1..]=args
        if (callOp.getNumInputs() < 2) {
            return PatchAttempt.fail("printf missing format argument");
        }
        Varnode fmt = callOp.getInput(1);
        if (fmt == null) {
            return PatchAttempt.fail("missing format argument");
        }
        ConstCStringCheck constStr = isProvenConstCString(program, fmt);
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][PRINTF_DETECT] call@" + fmt(callAddr));
            System.out.println("  fmtExpr=" + fmt);
            System.out.println("  fmtConstCString=" + constStr.ok + (constStr.ok ? (" addr=" + constStr.address) : (" reason=" + constStr.reason)));
        }
        if (constStr.ok) {
            return PatchAttempt.fail("format_is_constant_string");
        }
        if (fmt.isConstant() && fmt.getOffset() == 0) {
            return PatchAttempt.fail("format argument is null");
        }

        // Fast-path (NEW): rewrite printf(<non-const-pointer>) into printf("%s", <orig>)
        // without constructing/sanitizing strings and without the arena-heavy PRINTF_FORCE_STRING chain.
        if (!isLikelyPointer(program, fmt)) {
            return PatchAttempt.fail("format argument is not a pointer-typed varnode");
        }

        Address hookAddress = site.getAddress();
        if (hookAddress == null) {
            return PatchAttempt.fail("missing hook address");
        }
        Address printfTarget = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (printfTarget == null) {
            return PatchAttempt.fail("missing printf target");
        }
        Address resumeAddress = resolveResumeAddress(program, hookAddress);
        if (resumeAddress == null) {
            return PatchAttempt.fail("missing resume address");
        }
        int hookLen = resolveInstructionLength(program, hookAddress);
        if (hookLen < 5) {
            return PatchAttempt.fail("hook instruction shorter than 5 bytes");
        }

        ElfBinary elf;
        try {
            elf = ElfBinary.parse(originalElf.toPath());
        } catch (IOException ex) {
            return PatchAttempt.fail("ELF parse failed: " + ex.getMessage());
        }
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null || ehFrame.size <= 0 || ehFrame.size > Integer.MAX_VALUE) {
            return PatchAttempt.fail("missing/invalid .eh_frame");
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            return PatchAttempt.fail("missing PT_LOAD containing .eh_frame");
        }

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            return PatchAttempt.fail("addressDelta overflow");
        }
        long hookElfVaddr = hookAddress.getOffset() - addressDelta;
        long resumeElfVaddr = resumeAddress.getOffset() - addressDelta;
        long printfElfVaddr = printfTarget.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || printfElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        boolean simpleRewriteEligible = true;
        if (simpleRewriteEligible) {
            // Build a lightweight plan. The apply stage will:
            // - patch the original call-site to jmp into a tiny stub in .eh_frame
            // - stub will set (rdi="%s", rsi=<orig fmt pointer>) and call the original printf target
            // - then it jumps to resume.
            PatchPlan plan = new PatchPlan(
                    PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S,
                    hookAddress,
                    resumeAddress,
                    hookLen,
                    imageBase,
                    addressDelta,
                    hookElfVaddr,
                    resumeElfVaddr,
                    0,
                    0,
                    0,
                    null,
                    null,
                    null,
                    null,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    1,
                    null,
                    load,
                    null,
                    0,
                    0,
                    null,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0);
            // NOTE: we intentionally do not reserve/preview arena space here (analysis can fail-open).
            return PatchAttempt.ok(plan, "PRINTF_REWRITE_PERCENT_S");
        }

        // Legacy path (kept for compatibility).
        int shellSize = X64Shellcode.sizePrintfForceStringChained();

        PatchPlan tmp = new PatchPlan(
                PatchPlan.Kind.PRINTF_FORCE_STRING,
                hookAddress,
                resumeAddress,
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                resumeElfVaddr,
                0,
                0,
                shellSize,
                null,
                null,
                null,
                null,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                null,
                load,
                null,
                printfElfVaddr,
                0,
                null,
                0,
                0,
                0,
                0,
                0,
                0);

        long instanceId = PatchChainManager.patchInstanceId(tmp);
        long dispatcherInstanceId = PatchChainManager.dispatcherInstanceId(hookElfVaddr, resumeElfVaddr);
        long nodeInstanceId = PatchChainManager.chainNodeInstanceId(hookElfVaddr, instanceId);

        EhFramePatchArena.AllocResult dispPrev;
        EhFramePatchArena.AllocResult bodyPrev;
        boolean degradedPreview = false;
        long dispMinVa = 0;
        long dispMaxVa = 0;
        long bodyMinVa = 0;
        long bodyMaxVa = 0;
        try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.setDebugElfPath(originalElf.getAbsolutePath());
            EhFramePatchArena.PreviewSession ps = EhFramePatchArena.openPreviewSession(ch, ehFrame, arenaBounds);
            dispPrev = ps.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
            bodyPrev = ps.reserve(shellSize, instanceId);
            ps.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE, nodeInstanceId);
            EhFramePatchArena.clearDebugElfPath();
        } catch (IOException ex) {
            EhFramePatchArena.clearDebugElfPath();
            degradedPreview = true;
            long hardMax = arenaBounds != null ? (long) arenaBounds.hardMax : Math.min(0xffffL, ehFrame.size);
            long minPayloadVa = ehFrame.addr + alignUp(8, 16) + 16;
            dispMinVa = minPayloadVa;
            dispMaxVa = alignDown(ehFrame.addr + hardMax - (16L + (long) PatchChainManager.DISPATCHER_SIZE), 16);
            bodyMinVa = minPayloadVa;
            bodyMaxVa = alignDown(ehFrame.addr + hardMax - (16L + (long) shellSize), 16);
            if (DebugFlags.PATCH_DEBUG || Boolean.getBoolean("awdp.arena.debug")) {
                System.err.println("[arena][warn] preview failed during analysis; degrading checks. reason='" + ex.getMessage() + "'");
            }
            // Populate placeholders so later code can reuse fields for display.
            dispPrev = new EhFramePatchArena.AllocResult(0, PatchChainManager.DISPATCHER_SIZE, true, dispMinVa, -1);
            bodyPrev = new EhFramePatchArena.AllocResult(0, shellSize, true, bodyMinVa, -1);
        }

        int callOff = X64Shellcode.callSiteOffsetPrintfForceStringChained();
        if (callOff < 0) {
            return PatchAttempt.fail("call site offset invalid");
        }
        if (!degradedPreview) {
            if (!X64.fitsRel32(bodyPrev.codeVa + (long) callOff, printfElfVaddr, 5) ||
                    !X64.fitsRel32(hookElfVaddr, dispPrev.codeVa, 5)) {
                return PatchAttempt.fail("rel32 out of range");
            }
        } else {
            // Require rel32 to fit for any plausible arena placement within .eh_frame.
            boolean okBody = X64.fitsRel32(bodyMinVa + (long) callOff, printfElfVaddr, 5) &&
                    X64.fitsRel32(bodyMaxVa + (long) callOff, printfElfVaddr, 5);
            boolean okDisp = X64.fitsRel32(hookElfVaddr, dispMinVa, 5) &&
                    X64.fitsRel32(hookElfVaddr, dispMaxVa, 5);
            if (!okBody || !okDisp) {
                return PatchAttempt.fail("rel32 out of range (degraded)");
            }
        }
        try {
            X64Shellcode.computeRipDisp32ForPercentS(bodyPrev.codeVa);
        } catch (IllegalArgumentException ex) {
            return PatchAttempt.fail("literal rip disp32 out of range");
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][PRINTF_PATCH]");
            System.out.println("  call@" + fmt(callAddr));
            System.out.println("  hookElfVaddr=0x" + Long.toHexString(hookElfVaddr));
            System.out.println("  resumeElfVaddr=0x" + Long.toHexString(resumeElfVaddr));
            System.out.println("  printfElfVaddr=0x" + Long.toHexString(printfElfVaddr));
            System.out.println("  shellElfVaddr=0x" + Long.toHexString(bodyPrev.codeVa));
            System.out.println("  shellcodeSize=0x" + Integer.toHexString(shellSize));
        }

        long shellElfVaddr = bodyPrev.codeVa;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.PRINTF_FORCE_STRING,
                hookAddress,
                resumeAddress,
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                resumeElfVaddr,
                0,
                shellElfVaddr,
                shellSize,
                null,
                null,
                null,
                null,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                ehShell,
                load,
                null,
                printfElfVaddr,
                0,
                null,
                0,
                0,
                0,
                0,
                0,
                0);
        return PatchAttempt.ok(plan, degradedPreview ? "PRINTF_FORCE_STRING_ARENA_DEGRADED_TRY" : "PRINTF_FORCE_STRING");
    }

    private static long alignUp(long v, int align) {
        long mask = align - 1L;
        return (v + mask) & ~mask;
    }

    private static long alignDown(long v, int align) {
        long mask = align - 1L;
        return v & ~mask;
    }

    static ConstCStringCheck isProvenConstCString(Program program, Varnode fmtVn) {
        if (program == null || fmtVn == null) {
            return ConstCStringCheck.no("invalid_input");
        }
        Address a = resolveConstAddress(program, fmtVn, 0, new java.util.HashSet<>());
        if (a == null) {
            return ConstCStringCheck.no("non_constant_varnode");
        }
        if (!program.getMemory().contains(a)) {
            return ConstCStringCheck.no("address_not_in_memory");
        }
        ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(a);
        if (block == null || !block.isRead()) {
            return ConstCStringCheck.no("address_not_readable");
        }
        // A writable region is not a "proven constant string" for our purposes, even if it currently
        // contains printable bytes / a terminator (e.g. .bss is often all zeros at analysis time).
        if (block.isWrite()) {
            return ConstCStringCheck.no("address_is_writable");
        }
        byte[] buf = new byte[256];
        int n = 0;
        try {
            n = program.getMemory().getBytes(a, buf);
        } catch (Exception e) {
            return ConstCStringCheck.no("memory_read_failed");
        }
        if (n <= 0) {
            return ConstCStringCheck.no("memory_read_failed");
        }
        int term = -1;
        int printable = 0;
        int total = 0;
        for (int i = 0; i < n; i++) {
            int b = buf[i] & 0xff;
            if (b == 0) {
                term = i;
                break;
            }
            total++;
            if (b == 0x09 || b == 0x0a || b == 0x0d) { // \t \n \r
                printable++;
            } else if (b >= 0x20 && b <= 0x7e) {
                printable++;
            }
        }
        if (term < 0) {
            return ConstCStringCheck.no("no_terminator");
        }
        if (total == 0) {
            return ConstCStringCheck.ok(a);
        }
        double ratio = (double) printable / (double) total;
        if (ratio < 0.85) {
            return ConstCStringCheck.no("non_printable_bytes");
        }
        return ConstCStringCheck.ok(a);
    }

    private static Address resolveConstAddress(Program program, Varnode vn, int depth, java.util.Set<Varnode> seen) {
        if (program == null || vn == null || depth > 24 || !seen.add(vn)) {
            return null;
        }
        Address direct = vn.getAddress();
        if (direct != null && direct.getAddressSpace() != null && direct.getAddressSpace().isMemorySpace()) {
            return direct;
        }
        if (vn.isConstant()) {
            long off = vn.getOffset();
            Address cand = program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
            return cand;
        }
        if (vn.getDef() == null) {
            return null;
        }
        int opc = vn.getDef().getOpcode();
        switch (opc) {
            case ghidra.program.model.pcode.PcodeOp.COPY:
            case ghidra.program.model.pcode.PcodeOp.CAST:
            case ghidra.program.model.pcode.PcodeOp.INT_ZEXT:
            case ghidra.program.model.pcode.PcodeOp.INT_SEXT:
                return resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
            case ghidra.program.model.pcode.PcodeOp.INT_ADD:
            case ghidra.program.model.pcode.PcodeOp.PTRSUB: {
                Address base = resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
                Varnode add = vn.getDef().getNumInputs() > 1 ? vn.getDef().getInput(1) : null;
                if (base == null || add == null || !add.isConstant()) {
                    return null;
                }
                long next = base.getOffset() + add.getOffset();
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(next);
            }
            case ghidra.program.model.pcode.PcodeOp.PTRADD: {
                // Handle common const cases: base + idx * size
                if (vn.getDef().getNumInputs() < 3) {
                    return null;
                }
                Address base = resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
                Varnode idx = vn.getDef().getInput(1);
                Varnode size = vn.getDef().getInput(2);
                if (base == null || idx == null || size == null || !idx.isConstant() || !size.isConstant()) {
                    return null;
                }
                long next = base.getOffset() + idx.getOffset() * size.getOffset();
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(next);
            }
            default:
                return null;
        }
    }

    static final class ConstCStringCheck {
        final boolean ok;
        final Address address;
        final String reason;

        private ConstCStringCheck(boolean ok, Address address, String reason) {
            this.ok = ok;
            this.address = address;
            this.reason = reason;
        }

        static ConstCStringCheck ok(Address address) {
            return new ConstCStringCheck(true, address, null);
        }

        static ConstCStringCheck no(String reason) {
            return new ConstCStringCheck(false, null, reason);
        }
    }

    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing input");
        }
        if (plan.kind != PatchPlan.Kind.PRINTF_FORCE_STRING && plan.kind != PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            throw new IOException("wrong patch plan kind");
        }
        Path src = originalElf.toPath();
        Path dst = src.resolveSibling(originalElf.getName() + "_patch");
        Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);

        ElfBinary elf = ElfBinary.parse(dst);
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            throw new IOException("missing .eh_frame section");
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            throw new IOException("missing PT_LOAD for .eh_frame");
        }
        if (load.index != plan.loadSegment.index) {
            throw new IOException("PT_LOAD mismatch for .eh_frame");
        }

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        long hookVaddr = plan.hookElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        long printfVaddr = plan.printfElfVaddr;

        if (plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            long instanceId = percentSRewriteInstanceId(hookVaddr, resumeVaddr);
            return applyPercentSRewrite(dst, elf, ehFrame, arenaBounds, load, hookVaddr, resumeVaddr, plan.hookInstructionLength, instanceId);
        }

        long instanceId = PatchChainManager.patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Modify the PT_LOAD flags that map .eh_frame to RX (PF_R | PF_X, no PF_W).
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            PatchChainManager mgr = PatchChainManager.forPath(dst);
            PatchChainManager.ChainState chain = mgr.ensureChain(ch, elf, ehFrame, load,
                    hookVaddr, resumeVaddr, plan.hookInstructionLength);

            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return X64Shellcode.sizePrintfForceStringChained();
                        }

                        @Override
                        public byte[] build(long shellVaddr) {
                            return X64Shellcode.buildPrintfForceStringChained(shellVaddr, printfVaddr);
                        }
                    });

            mgr.appendPatch(ch, elf, ehFrame, chain, instanceId, body.codeVa, body.codeSize);
        }

        return dst.toFile();
    }

    private static File applyPercentSRewrite(Path dst,
                                             ElfBinary elf,
                                             ElfBinary.Section ehFrame,
                                             EhFramePatchArena.ArenaBounds arenaBounds,
                                             ProgramHeader load,
                                             long hookVaddr,
                                             long resumeVaddr,
                                             int hookLen,
                                             long instanceId) throws IOException {
        if (dst == null || elf == null || ehFrame == null || arenaBounds == null || load == null) {
            throw new IOException("missing input");
        }
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // Make .eh_frame mapping RX.
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            // Parse original call target from the bytes at the hook (must be CALL rel32).
            long hookOff = mapVaddrToFileOffset(elf, hookVaddr);
            byte[] callBytes = readBytes(ch, hookOff, 5);
            if ((callBytes[0] & 0xff) != 0xE8) {
                throw new IOException("unsupported hook: expected CALL rel32 at hook");
            }
            int rel = ByteBuffer.wrap(callBytes, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            long callTargetVaddr = hookVaddr + 5L + (long) rel;

            // Emit a tiny, single-entry stub that:
            //   mov rsi, rdi
            //   lea rdi, [rip+"%s"]
            //   xor eax, eax
            //   call <original printf target>
            //   jmp <resume>
            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return sizePrintfPercentSRewriteStub();
                        }

                        @Override
                        public byte[] build(long shellVaddr) {
                            try {
                                return buildPrintfPercentSRewriteStub(shellVaddr, callTargetVaddr, resumeVaddr);
                            } catch (IOException ex) {
                                throw new RuntimeException(ex);
                            }
                        }
                    });

            patchHookToJmp(ch, elf, hookVaddr, hookLen, body.codeVa);
        }

        return dst.toFile();
    }

    private static int sizePrintfPercentSRewriteStub() {
        // 3 + 7 + 2 + 5 + 5 + 4 bytes literal = 26
        return 26;
    }

    private static long percentSRewriteInstanceId(long hookVaddr, long resumeVaddr) {
        // Deterministic ID for arena de-duplication. Must not depend on PatchPlan.mode.
        long x = 0x5053524557524954L; // "PSREWRIT" marker
        x ^= hookVaddr * 0x9e3779b97f4a7c15L;
        x ^= Long.rotateLeft(resumeVaddr * 0xbf58476d1ce4e5b9L, 13);
        x ^= (x >>> 33);
        x *= 0xff51afd7ed558ccdL;
        x ^= (x >>> 33);
        x *= 0xc4ceb9fe1a85ec53L;
        x ^= (x >>> 33);
        return x;
    }

    // ---- UI/debug preview helpers (package-private) ----

    static int previewPrintfForceStringChainedSizeBytes() {
        return X64Shellcode.sizePrintfForceStringChained();
    }

    static byte[] previewPrintfForceStringChainedBytes(long shellVaddr, long printfTargetVaddr) {
        return X64Shellcode.buildPrintfForceStringChained(shellVaddr, printfTargetVaddr);
    }

    static int previewPrintfPercentSRewriteSizeBytes() {
        return sizePrintfPercentSRewriteStub();
    }

    static long previewPercentSRewriteInstanceId(long hookVaddr, long resumeVaddr) {
        return percentSRewriteInstanceId(hookVaddr, resumeVaddr);
    }

    static byte[] previewPrintfPercentSRewriteBytes(long shellVaddr, long callTargetVaddr, long resumeVaddr) throws IOException {
        return buildPrintfPercentSRewriteStub(shellVaddr, callTargetVaddr, resumeVaddr);
    }

    private static byte[] buildPrintfPercentSRewriteStub(long shellVaddr, long callTargetVaddr, long resumeVaddr) throws IOException {
        final int offLea = 3;
        final int offCall = 12;
        final int offJmp = 17;
        final int offLit = 22;

        long leaNext = shellVaddr + offLea + 7L;
        long litAddr = shellVaddr + offLit;
        long litDisp = litAddr - leaNext;
        if (litDisp < Integer.MIN_VALUE || litDisp > Integer.MAX_VALUE) {
            throw new IOException("lea rip disp32 out of range");
        }

        long callNext = shellVaddr + offCall + 5L;
        long callDisp = callTargetVaddr - callNext;
        if (callDisp < Integer.MIN_VALUE || callDisp > Integer.MAX_VALUE) {
            throw new IOException("call rel32 out of range");
        }

        long jmpNext = shellVaddr + offJmp + 5L;
        long jmpDisp = resumeVaddr - jmpNext;
        if (jmpDisp < Integer.MIN_VALUE || jmpDisp > Integer.MAX_VALUE) {
            throw new IOException("jmp rel32 out of range");
        }

        ByteBuffer buf = ByteBuffer.allocate(sizePrintfPercentSRewriteStub()).order(ByteOrder.LITTLE_ENDIAN);
        // mov rsi, rdi
        buf.put((byte) 0x48).put((byte) 0x89).put((byte) 0xFE);
        // lea rdi, [rip+disp32]
        buf.put((byte) 0x48).put((byte) 0x8D).put((byte) 0x3D);
        buf.putInt((int) litDisp);
        // xor eax, eax (SysV varargs: AL = #vector regs used)
        buf.put((byte) 0x31).put((byte) 0xC0);
        // call rel32
        buf.put((byte) 0xE8);
        buf.putInt((int) callDisp);
        // jmp rel32
        buf.put((byte) 0xE9);
        buf.putInt((int) jmpDisp);
        // "%s\0\0"
        buf.put((byte) 0x25).put((byte) 0x73).put((byte) 0x00).put((byte) 0x00);
        return buf.array();
    }

    private static void patchHookToJmp(FileChannel ch,
                                       ElfBinary elf,
                                       long hookElfVaddr,
                                       int hookLen,
                                       long targetElfVaddr) throws IOException {
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }
        long hookOff = mapVaddrToFileOffset(elf, hookElfVaddr);
        byte[] jmp = PatchChainManager.jmpRel32(hookElfVaddr, targetElfVaddr);
        ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
        patchBuf.put(jmp);
        for (int i = 5; i < hookLen; i++) {
            patchBuf.put((byte) 0x90);
        }
        patchBuf.flip();
        ch.write(patchBuf, hookOff);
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

    private static Address resolveResumeAddress(Program program, Address hook) {
        Listing listing = program.getListing();
        Instruction ins = listing != null ? listing.getInstructionAt(hook) : null;
        if (ins == null) {
            return null;
        }
        Address ft = ins.getFallThrough();
        return ft != null ? ft : ins.getNext() != null ? ins.getNext().getAddress() : null;
    }

    private static int resolveInstructionLength(Program program, Address at) {
        Listing listing = program.getListing();
        Instruction ins = listing != null ? listing.getInstructionAt(at) : null;
        if (ins == null) {
            return -1;
        }
        return ins.getLength();
    }

    private static String fmt(Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }

    private static final class X64 {
        static boolean fitsRel32(long fromInsnAddr, long toAddr, int insnLen) {
            long next = fromInsnAddr + (long) insnLen;
            long delta = toAddr - next;
            return delta >= Integer.MIN_VALUE && delta <= Integer.MAX_VALUE;
        }
    }

    private static boolean isLikelyPointer(Program program, Varnode vn) {
        if (program == null || vn == null) {
            return false;
        }
        int ptrSize = program.getDefaultPointerSize();
        if (ptrSize <= 0) {
            ptrSize = 8;
        }
        return vn.getSize() == ptrSize;
    }

    private static final class X64Shellcode {
        static int sizePrintfForceStringChained() {
            return buildPrintfForceStringChained(0, 0).length;
        }

        static int callSiteOffsetPrintfForceStringChained() {
            return indexOfOpcode(buildPrintfForceStringChained(0, 0), (byte) 0xE8);
        }

        static int computeRipDisp32ForPercentS(long shellVaddr) {
            int leaOff = leaRipOffset();
            if (leaOff < 0) {
                throw new IllegalArgumentException("cannot locate lea offset");
            }
            int leaLen = 7;
            long next = shellVaddr + (long) leaOff + (long) leaLen;
            long lit = shellVaddr + (long) literalOffset();
            long delta = lit - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            return (int) delta;
        }

        static byte[] buildPrintfForceStringChained(long shellVaddr, long printfTargetVaddr) {
            ByteArray out = new ByteArray(96);

            // Preserve minimal registers. 4 pushes keep call-site alignment (rsp%16 stays 8).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x57); // push rdi
            out.put((byte) 0x56); // push rsi
            out.put((byte) 0x41); // push r11
            out.put((byte) 0x53);

            // mov rsi, rdi  (rsi = buf)
            out.put((byte) 0x48);
            out.put((byte) 0x89);
            out.put((byte) 0xFE);

            // lea rdi, [rip+disp32] (rdi = "%s")
            int leaOff = out.size();
            out.put((byte) 0x48);
            out.put((byte) 0x8D);
            out.put((byte) 0x3D);
            out.putIntLE(0); // placeholder

            // call printf (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0);

            // pop r11, rsi, rdi, rax
            out.put((byte) 0x41);
            out.put((byte) 0x5B);
            out.put((byte) 0x5E);
            out.put((byte) 0x5F);
            out.put((byte) 0x58);

            // ret (back to dispatcher)
            out.put((byte) 0xC3);

            int litOff = out.size();
            out.put((byte) '%');
            out.put((byte) 's');
            out.put((byte) 0x00);

            if (shellVaddr != 0) {
                // Patch lea disp32.
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long litAddr = shellVaddr + (long) litOff;
                long delta = litAddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("literal out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }
            if (shellVaddr != 0 && printfTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, printfTargetVaddr);
            }
            return out.toByteArray();
        }

        private static int leaRipOffset() {
            byte[] b = buildPrintfForceStringChained(0, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if (b[i] == (byte) 0x48 && b[i + 1] == (byte) 0x8D && b[i + 2] == (byte) 0x3D) {
                    return i;
                }
            }
            return -1;
        }

        private static int literalOffset() {
            byte[] b = buildPrintfForceStringChained(0, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if (b[i] == (byte) '%' && b[i + 1] == (byte) 's' && b[i + 2] == (byte) 0x00) {
                    return i;
                }
            }
            return -1;
        }

        private static void patchRel32(ByteArray out, int immOff, long insnAddr, int insnLen, long target) {
            long next = insnAddr + insnLen;
            long delta = target - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rel32 out of range");
            }
            out.patchIntLE(immOff, (int) delta);
        }

        private static int indexOfOpcode(byte[] b, byte opcode) {
            for (int i = 0; i < b.length; i++) {
                if (b[i] == opcode) {
                    return i;
                }
            }
            return -1;
        }
    }

    private static final class ByteArray {
        private byte[] buf;
        private int size;

        ByteArray(int cap) {
            this.buf = new byte[Math.max(16, cap)];
        }

        int size() {
            return size;
        }

        void put(byte b) {
            ensure(1);
            buf[size++] = b;
        }

        void putIntLE(int v) {
            ensure(4);
            buf[size++] = (byte) (v & 0xff);
            buf[size++] = (byte) ((v >>> 8) & 0xff);
            buf[size++] = (byte) ((v >>> 16) & 0xff);
            buf[size++] = (byte) ((v >>> 24) & 0xff);
        }

        void patchIntLE(int off, int v) {
            buf[off] = (byte) (v & 0xff);
            buf[off + 1] = (byte) ((v >>> 8) & 0xff);
            buf[off + 2] = (byte) ((v >>> 16) & 0xff);
            buf[off + 3] = (byte) ((v >>> 24) & 0xff);
        }

        byte[] toByteArray() {
            byte[] out = new byte[size];
            System.arraycopy(buf, 0, out, 0, size);
            return out;
        }

        private void ensure(int add) {
            int need = size + add;
            if (need <= buf.length) {
                return;
            }
            int n = Math.max(buf.length * 2, need);
            byte[] next = new byte[n];
            System.arraycopy(buf, 0, next, 0, size);
            buf = next;
        }
    }
}
