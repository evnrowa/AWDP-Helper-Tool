package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;

/**
 * Mitigations for single-call stack/global buffer overflows (v1):
 * - read(fd, buf, nbyte) where nbyte is constant and nbyte > size(buf): clamp the immediate that feeds RDX.
 * - gets(buf): rewrite call-site to a trampoline that performs syscall read(0, buf, size(buf)).
 * - scanf("%s", buf): rewrite call-site to a trampoline that enforces a width limit (e.g. "%15s") when buf size is known
 *   (may be heuristic, producing a TRY patch); scansets still use the syscall read wrapper in v1.
 *
 * <p>Hard rule: call-sites not in .text are not enumerated by locators (skipped silently).</p>
 */
public final class StackOverflowAutoPatcher {

    private static final String BUILD_TAG = "STACK_PATCH_DEBUG_BUILD=rbp_intadd_enabled_2025_12_18";
    private static volatile boolean buildTagPrinted = false;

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

    public static final class ReadSemantics {
        public boolean bufOk;
        public String bufLocation;      // STACK / GLOBAL / null
        public Integer bufSize;         // bytes, if known
        public String bufSizeProof;     // proof string, if known
        public String bufRejectReason;  // if !bufOk

        public boolean nbyteConst;
        public Long nbyte;              // bytes, if constant
        public String nbyteProof;       // proof string, if constant
        public String nbyteRejectReason;// if !nbyteConst
    }

    public ReadSemantics analyzeReadSemantics(Program program,
                                             ReadCallLocator.CallSite site,
                                             PointerSliceAnalyzer sliceAnalyzer) {
        ReadSemantics out = new ReadSemantics();
        if (program == null || site == null || site.callOp == null || sliceAnalyzer == null) {
            out.bufOk = false;
            out.bufRejectReason = "missing input";
            out.nbyteConst = false;
            out.nbyteRejectReason = "missing input";
            return out;
        }
        // CALL inputs: [0]=callee, [1]=fd, [2]=buf, [3]=nbyte
        if (site.callOp.getNumInputs() != 4) {
            out.bufOk = false;
            out.bufRejectReason = "read arg count not supported";
            out.nbyteConst = false;
            out.nbyteRejectReason = "read arg count not supported";
            return out;
        }

        Varnode bufVn = site.callOp.getInput(2);
        Varnode nbyteVn = site.callOp.getInput(3);

        if (DebugFlags.PATCH_DEBUG) {
            maybePrintBuildTag();
            System.err.println("[read] raw_nbyte_vn=" + dumpVn(nbyteVn));
        }
        NbyteConst nbc = resolveNbyteConst(nbyteVn);
        out.nbyteConst = nbc.ok;
        out.nbyte = nbc.ok ? nbc.value : null;
        out.nbyteProof = nbc.ok ? nbc.proof : null;
        out.nbyteRejectReason = nbc.ok ? null : (nbc.reason != null ? nbc.reason : "non_constant");
        if (DebugFlags.PATCH_DEBUG && nbc.ok) {
            System.err.println("[read] nbytes constant: 0x" + Long.toHexString(nbc.value) + " (" + nbc.value + ")");
        }

        if (bufVn == null) {
            out.bufOk = false;
            out.bufRejectReason = "missing buf arg";
            return out;
        }
        if (isPointerValueFromLoad(bufVn)) {
            out.bufOk = false;
            out.bufRejectReason = isMallocLikeValue(program, bufVn) ? "ptr_buffer_size_unknown_malloc" : "buf_is_pointer_not_array";
            return out;
        }
        BufferInfo buf = resolveBuffer(program, site.function, site.highFunction, sliceAnalyzer, site.callOp, bufVn);
        if (!buf.ok) {
            out.bufOk = false;
            out.bufRejectReason = buf.reason;
            // Preserve partial buffer info for reporting (e.g. GLOBAL base with only an upper-bound size).
            out.bufLocation = buf.location;
            out.bufSize = buf.size > 0 ? buf.size : null;
            out.bufSizeProof = buf.sizeProof;
            return out;
        }
        out.bufOk = true;
        out.bufLocation = buf.location;
        out.bufSize = buf.size;
        out.bufSizeProof = buf.sizeProof;
        return out;
    }

    static boolean isLikelyByrefStackAddress(Varnode vn) {
        if (vn == null) {
            return false;
        }
        Varnode cur = vn;
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        int depth = 0;
        while (cur != null && depth++ < 16 && seen.add(cur)) {
            Address a = cur.getAddress();
            if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                return true;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            if ((opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_ADD) && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Varnode off = def.getInput(1);
                if (base != null && base.isRegister() && off != null && off.isConstant()) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    public PatchAttempt planReadClamp(Program program,
                                     File originalElf,
                                     ReadCallLocator.CallSite site,
                                     PointerSliceAnalyzer sliceAnalyzer) {
        Address callAddr = site != null ? site.getAddress() : null;
        if (program == null || originalElf == null || site == null || site.callOp == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        maybePrintBuildTag();
        // target + fd + buf + nbyte
        if (site.callOp.getNumInputs() != 4) {
            return PatchAttempt.fail("read arg count not supported");
        }
        Varnode bufVn = site.callOp.getInput(2);
        Varnode nbyteVn = site.callOp.getInput(3);
        if (bufVn == null) {
            return PatchAttempt.fail("missing buf arg");
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[read] raw_buf_vn=" + dumpVn(bufVn));
            dumpDefChain(bufVn, 0);
        }
        if (isPointerValueFromLoad(bufVn)) {
            // Pointer variable (char *buf) loaded from memory.
            if (isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[legacy-branch-hit] buf is pointer not array (pointer_value_from_load)");
                dumpDefChain(bufVn, 0);
            }
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }
        BufferInfo buf = resolveBuffer(program, site.function, site.highFunction, sliceAnalyzer, site.callOp, bufVn);
        boolean heuristicSize = false;
        if (!buf.ok) {
            if ("buf_is_pointer_not_array".equals(buf.reason) && isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            // TRY heuristic stack buffer size inference (never used to claim SAFE).
            if ("buf_size_unknown".equals(buf.reason)) {
                StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
                if (loc.getKind() == StorageLocation.Kind.STACK) {
                    NbyteConst nbc = resolveNbyteConst(nbyteVn);
                    if (nbc.ok && isLikelyByrefStackAddress(bufVn)) {
                        StackFrameUtil.FrameInfo frame = StackFrameUtil.analyze(program, site.function);
                        StackObjectHeuristicScanner.Result h = new StackObjectHeuristicScanner()
                                .infer(site.function, loc.getOffset(), nbc.value, frame, true);
                        if (h.ok && nbc.value > (long) h.inferredSizeBytes) {
                            heuristicSize = true;
                            buf = BufferInfo.ok("STACK", h.inferredSizeBytes, "heuristic_stack_scan", (int) loc.getOffset(), 0);
                            if (DebugFlags.PATCH_DEBUG) {
                                System.err.println("[heuristic] inferred stack buf size=" + h.inferredSizeBytes + " at " + loc);
                                System.err.println("[patch] generating TRY patch (buf size maybe wrong)");
                            }
                        }
                    }
                }
            }
            if (!buf.ok) {
                if (DebugFlags.PATCH_DEBUG && "buf_is_pointer_not_array".equals(buf.reason)) {
                    System.err.println("[legacy-branch-hit] buf is pointer not array (resolveBuffer)");
                    dumpDefChain(bufVn, 0);
                }
                return PatchAttempt.fail(buf.reason);
            }
        }
        if (!isAcceptableReadTarget(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }
        NbyteConst nbyteConst = resolveNbyteConst(nbyteVn);
        if (!nbyteConst.ok) {
            if (DebugFlags.PATCH_DEBUG) {
                printReadCheck(program, site.function, callAddr, buf, nbyteConst, "REJECT", "nbyte_not_constant");
            }
            return PatchAttempt.fail("nbyte_not_constant");
        }
        long nbyte = nbyteConst.value;
        if (DebugFlags.PATCH_DEBUG && "STACK".equals(buf.location)) {
            System.err.println("[read] stack object size=" + buf.size + ", nbytes=" + nbyte + " \u2192 " + (nbyte > buf.size ? "OVERFLOW" : "SAFE"));
        }
        // Hard rule: scalar size-1 reads are safe; never treat as overflow mitigation candidate.
        if (buf.size == 1 && nbyte == 1) {
            return PatchAttempt.fail("scalar_size1_safe_read");
        }
        if (nbyte <= buf.size) {
            if (DebugFlags.PATCH_DEBUG) {
                printReadCheck(program, site.function, callAddr, buf, nbyteConst, "NO_OVERFLOW", "nbyte_leq_buf_size");
            }
            return PatchAttempt.fail("nbyte_leq_buf_size");
        }
        int hookLen = resolveInstructionLength(program, callAddr);
        if (hookLen < 5) {
            return PatchAttempt.fail("hook_too_short");
        }

        ElfBinary elf;
        try {
            elf = ElfBinary.parse(originalElf.toPath());
        } catch (IOException ex) {
            return PatchAttempt.fail("ELF parse failed: " + ex.getMessage());
        }

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            return PatchAttempt.fail("addressDelta overflow");
        }
        long hookElfVaddr = callAddr.getOffset() - addressDelta;
        if (hookElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        ClampImm imm = findRdxImmDef(program, callAddr);
        if (!imm.ok) {
            return PatchAttempt.fail("nbyte_not_constant");
        }
        if ((imm.value & 0xffff_ffffL) != (nbyte & 0xffff_ffffL)) {
            return PatchAttempt.fail("nbyte_not_constant");
        }

        if (DebugFlags.PATCH_DEBUG) {
            printReadCheck(program, site.function, callAddr, buf, nbyteConst, "OVERFLOW", null);
            System.out.println("  clampInsn@" + fmt(imm.insnAddr) + " immOff=" + imm.immOff + " immSize=" + imm.immSize);
        }

        long clampElfVaddr = imm.insnAddr.getOffset() - addressDelta;
        if (clampElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }
        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.READ_CLAMP_IMM,
                callAddr,
                resolveResumeAddress(program, callAddr),
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                0,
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
                null,
                null,
                0,
                buf.size,
                buf.location,
                buf.stackDisp,
                buf.globalElfVaddr,
                clampElfVaddr,
                imm.immOff,
                imm.immSize,
                0);
        return PatchAttempt.ok(plan, heuristicSize ? "READ_CLAMP_IMM_TRY" : "READ_CLAMP_IMM");
    }

    public PatchAttempt planGetsToRead(Program program,
                                       File originalElf,
                                       GetsCallLocator.CallSite site,
                                       PointerSliceAnalyzer sliceAnalyzer) {
        return planSyscallRead(program, originalElf,
                site != null ? site.function : null,
                site != null ? site.highFunction : null,
                site != null ? site.callOp : null,
                site != null ? site.getAddress() : null, sliceAnalyzer, "gets", PatchPlan.Kind.GETS_TO_READ, true);
    }

    public PatchAttempt planScanfToRead(Program program,
                                        File originalElf,
                                        ScanfCallLocator.CallSite site,
                                        PointerSliceAnalyzer sliceAnalyzer) {
        if (program == null || site == null || site.callOp == null) {
            return PatchAttempt.fail("missing input");
        }
        // target + fmt + buf
        if (site.callOp.getNumInputs() != 3) {
            return PatchAttempt.fail("scanf arg count not supported");
        }
        Varnode fmt = site.callOp.getInput(1);
        if (fmt == null) {
            return PatchAttempt.fail("format_not_constant");
        }
        ScanfFormatParser.Analysis a = ScanfFormatParser.analyzeConstFormat(program, fmt);
        if (a.kind == ScanfFormatParser.Kind.NON_CONST) {
            return PatchAttempt.fail("format_not_constant");
        }
        if (a.kind == ScanfFormatParser.Kind.MIXED_OR_MULTIPLE) {
            return PatchAttempt.fail("format_has_multiple_or_mixed_specifiers");
        }
        if (a.kind != ScanfFormatParser.Kind.STRING_SINGLE) {
            return PatchAttempt.fail("format_not_unbounded_s");
        }
        // buf is in RSI for scanf.
        PatchAttempt attempt = planSyscallRead(program, originalElf, site.function, site.highFunction, site.callOp, site.getAddress(),
                sliceAnalyzer, "scanf", PatchPlan.Kind.SCANF_S_TO_READ, false);
        if (attempt.plan == null && "buf_is_pointer_not_array".equals(attempt.reason)) {
            // For scanf, a pointer-typed slot (char**) is explicitly rejected as pointer-to-pointer.
            Varnode bufVn = site.callOp.getInput(2);
            StorageLocation bufLoc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
            if (isPointerSlot(program, site.function, bufLoc)) {
                return PatchAttempt.fail("buf_is_pointer_to_pointer");
            }
        }
        return attempt;
    }

    public PatchAttempt planScanfWidthLimit(Program program,
                                            File originalElf,
                                            ScanfCallLocator.CallSite site,
                                            PointerSliceAnalyzer sliceAnalyzer) {
        if (program == null || originalElf == null || site == null || site.callOp == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        Address callAddr = site.getAddress();
        if (callAddr == null) {
            return PatchAttempt.fail("missing call address");
        }
        maybePrintBuildTag();
        // target + fmt + buf
        if (site.callOp.getNumInputs() != 3) {
            return PatchAttempt.fail("scanf arg count not supported");
        }
        Varnode fmt = site.callOp.getInput(1);
        if (fmt == null) {
            return PatchAttempt.fail("format_not_constant");
        }
        ScanfFormatParser.Analysis a = ScanfFormatParser.analyzeConstFormat(program, fmt);
        if (a.kind == ScanfFormatParser.Kind.NON_CONST) {
            return PatchAttempt.fail("format_not_constant");
        }
        if (a.kind == ScanfFormatParser.Kind.MIXED_OR_MULTIPLE) {
            return PatchAttempt.fail("format_has_multiple_or_mixed_specifiers");
        }
        if (a.kind != ScanfFormatParser.Kind.STRING_SINGLE || a.scansetSpec) {
            return PatchAttempt.fail("format_not_unbounded_s");
        }

        Varnode bufVn = site.callOp.getInput(2);
        if (bufVn == null) {
            return PatchAttempt.fail("missing buf arg");
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[read-like] raw_buf_vn=" + dumpVn(bufVn));
            dumpDefChain(bufVn, 0);
        }
        if (isPointerValueFromLoad(bufVn)) {
            if (isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }

        BufferInfo buf = resolveBuffer(program, site.function, site.highFunction, sliceAnalyzer, site.callOp, bufVn);
        boolean heuristicSize = false;
        if (!buf.ok) {
            // For scanf, a pointer-typed slot (char**) is explicitly rejected as pointer-to-pointer.
            if ("buf_is_pointer_not_array".equals(buf.reason)) {
                StorageLocation bufLoc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
                if (isPointerSlot(program, site.function, bufLoc)) {
                    return PatchAttempt.fail("buf_is_pointer_to_pointer");
                }
                if (isMallocLikeValue(program, bufVn)) {
                    return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
                }
            }
            // TRY heuristic stack buffer size inference (never used to claim SAFE).
            if ("buf_size_unknown".equals(buf.reason)) {
                StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
                if (loc.getKind() == StorageLocation.Kind.STACK && isLikelyByrefStackAddress(bufVn)) {
                    StackFrameUtil.FrameInfo frame = StackFrameUtil.analyze(program, site.function);
                    StackObjectHeuristicScanner.Result h = new StackObjectHeuristicScanner()
                            .infer(site.function, loc.getOffset(), 1, frame, true);
                    if (DebugFlags.PATCH_DEBUG) {
                        long maxPossible = StackFrameUtil.maxPossibleCapacityBytes(frame, loc.getOffset());
                        if (frame.hasFramePointer) {
                            long rbpOff = StackFrameUtil.normalizeStackOffToRbpOff(frame, loc.getOffset());
                            System.err.println("[stack] raw_stack_off=0x" + Long.toHexString(loc.getOffset()));
                            System.err.println("[stack] rbp_off=0x" + Long.toHexString(rbpOff) + " (normalized)");
                        }
                        System.err.println("[stack] off=STACK:" + formatSignedHex(loc.getOffset()) +
                                " -> max_possible=0x" + Long.toHexString(maxPossible) +
                                (frame.hasFramePointer ? " (rbp-relative)" : " (rsp-relative)"));
                    }
                    if (h.ok) {
                        heuristicSize = true;
                        buf = BufferInfo.ok("STACK", h.inferredSizeBytes, "heuristic_stack_scan", (int) loc.getOffset(), 0);
                        if (DebugFlags.PATCH_DEBUG) {
                            System.err.println("[heuristic] inferred stack buf size=" + h.inferredSizeBytes + " at " + loc);
                            System.err.println("[patch] generating TRY patch (buf size maybe wrong)");
                        }
                    }
                }
            }
            if (!buf.ok) {
                return PatchAttempt.fail(buf.reason);
            }
        }
        if (!isTrueArray(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }

        int hookLen = resolveInstructionLength(program, callAddr);
        if (hookLen < 5) {
            return PatchAttempt.fail("hook_too_short");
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

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            return PatchAttempt.fail("addressDelta overflow");
        }

        Address resume = resolveResumeAddress(program, callAddr);
        if (resume == null) {
            return PatchAttempt.fail("cannot resolve resume address");
        }
        Address target = site.callOp.getInput(0) != null ? site.callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return PatchAttempt.fail("cannot resolve target");
        }

        long hookElfVaddr = callAddr.getOffset() - addressDelta;
        long resumeElfVaddr = resume.getOffset() - addressDelta;
        long targetElfVaddr = target.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || targetElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        int width = Math.max(1, buf.size - 1);
        if (a.widthChars != null) {
            width = Math.min(width, Math.max(1, a.widthChars));
        }

        int shellSize;
        try {
            shellSize = X64Shellcode.sizeScanfWidthLimit(width);
        } catch (IllegalArgumentException ex) {
            return PatchAttempt.fail(ex.getMessage());
        }
        int injectOffInEh = alignUp(0, 8);
        if ((long) injectOffInEh + (long) shellSize > ehFrame.size) {
            return PatchAttempt.fail(".eh_frame too small for overwrite injection");
        }
        long shellElfVaddr = ehFrame.addr + (long) injectOffInEh;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        int callOff = X64Shellcode.callSiteOffsetScanfWidthLimit(width);
        int jmpOff = X64Shellcode.jmpSiteOffsetScanfWidthLimit(width);
        if (callOff < 0 || jmpOff < 0) {
            return PatchAttempt.fail("shellcode template missing call/jmp site");
        }
        if (!X64.fitsRel32(shellElfVaddr + callOff, targetElfVaddr, 5) ||
                !X64.fitsRel32(shellElfVaddr + jmpOff, resumeElfVaddr, 5) ||
                !X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5)) {
            return PatchAttempt.fail("rel32 out of range");
        }

        if (DebugFlags.PATCH_DEBUG && heuristicSize) {
            System.err.println("[patch] TRY patch, width=" + width);
        } else if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[patch] width=" + width);
        }

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.SCANF_WIDTH_LIMIT,
                callAddr,
                resume,
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                resumeElfVaddr,
                targetElfVaddr,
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
                target,
                0,
                buf.size,
                buf.location,
                buf.stackDisp,
                buf.globalElfVaddr,
                0,
                0,
                0,
                0);
        return PatchAttempt.ok(plan, heuristicSize ? "SCANF_WIDTH_LIMIT_TRY" : "SCANF_WIDTH_LIMIT");
    }

    private PatchAttempt planSyscallRead(Program program,
                                         File originalElf,
                                         Function function,
                                         HighFunction highFunction,
                                         PcodeOpAST callOp,
                                         Address callAddr,
                                         PointerSliceAnalyzer sliceAnalyzer,
                                         String targetName,
                                         PatchPlan.Kind kind,
                                         boolean bufInRdi) {
        if (program == null || originalElf == null || function == null || callOp == null || callAddr == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        maybePrintBuildTag();
        // target + buf
        int expectedInputs = bufInRdi ? 2 : 3;
        if (callOp.getNumInputs() != expectedInputs) {
            return PatchAttempt.fail("arg count not supported");
        }
        Varnode bufVn = callOp.getInput(bufInRdi ? 1 : 2);
        if (bufVn == null) {
            return PatchAttempt.fail("missing buf arg");
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[read-like] raw_buf_vn=" + dumpVn(bufVn));
            dumpDefChain(bufVn, 0);
        }
        if (isPointerValueFromLoad(bufVn)) {
            if (isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[legacy-branch-hit] buf is pointer not array (pointer_value_from_load)");
                dumpDefChain(bufVn, 0);
            }
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }
        BufferInfo buf = resolveBuffer(program, function, highFunction, sliceAnalyzer, callOp, bufVn);
        boolean heuristicSize = false;
        if (!buf.ok) {
            if ("buf_is_pointer_not_array".equals(buf.reason) && isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            if (DebugFlags.PATCH_DEBUG && "buf_is_pointer_not_array".equals(buf.reason)) {
                System.err.println("[legacy-branch-hit] buf is pointer not array (resolveBuffer)");
                dumpDefChain(bufVn, 0);
            }
            // For unbounded APIs (gets/scanf("%s")), allow TRY patch when we can infer a heuristic stack size.
            if ("buf_size_unknown".equals(buf.reason)) {
                StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, callOp);
                if (loc.getKind() == StorageLocation.Kind.STACK && isLikelyByrefStackAddress(bufVn)) {
                    StackFrameUtil.FrameInfo frame = StackFrameUtil.analyze(program, function);
                    StackObjectHeuristicScanner.Result h = new StackObjectHeuristicScanner()
                            .infer(function, loc.getOffset(), 1, frame, true);
                    if (h.ok) {
                        heuristicSize = true;
                        buf = BufferInfo.ok("STACK", h.inferredSizeBytes, "heuristic_stack_scan", (int) loc.getOffset(), 0);
                        if (DebugFlags.PATCH_DEBUG) {
                            System.err.println("[heuristic] inferred stack buf size=" + h.inferredSizeBytes + " at " + loc);
                            System.err.println("[patch] generating TRY patch (buf size maybe wrong)");
                        }
                    }
                }
            }
            if (!buf.ok) {
                return PatchAttempt.fail(buf.reason);
            }
        }
        if (!isTrueArray(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }

        int hookLen = resolveInstructionLength(program, callAddr);
        if (hookLen < 5) {
            return PatchAttempt.fail("hook_too_short");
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

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            return PatchAttempt.fail("addressDelta overflow");
        }
        long hookElfVaddr = callAddr.getOffset() - addressDelta;
        long resumeElfVaddr = resolveResumeAddress(program, callAddr).getOffset() - addressDelta;
        long targetElfVaddr = callOp.getInput(0).getAddress().getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || targetElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        int shellSize = X64Shellcode.sizeSyscallRead(bufInRdi);
        int injectOffInEh = alignUp(0, 8);
        if ((long) injectOffInEh + (long) shellSize > ehFrame.size) {
            return PatchAttempt.fail(".eh_frame too small for overwrite injection");
        }
        long shellElfVaddr = ehFrame.addr + (long) injectOffInEh;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        int jmpOff = X64Shellcode.jmpSiteOffsetSyscallRead(bufInRdi);
        if (jmpOff < 0 ||
                !X64.fitsRel32(shellElfVaddr + jmpOff, resumeElfVaddr, 5) ||
                !X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5)) {
            return PatchAttempt.fail("rel32 out of range");
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][OVERFLOW] call@" + fmt(callAddr) + " target=" + targetName);
            System.out.println("  bufSize=" + buf.size + " bufLocation=" + buf.location);
            System.out.println("  mode=" + kind.name());
            System.out.println("  shellSize=0x" + Integer.toHexString(shellSize));
        }

        PatchPlan plan = new PatchPlan(
                kind,
                callAddr,
                resolveResumeAddress(program, callAddr),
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
                callOp.getInput(0).getAddress(),
                0,
                buf.size,
                buf.location,
                buf.stackDisp,
                buf.globalElfVaddr,
                0,
                0,
                0,
                0);
        return PatchAttempt.ok(plan, heuristicSize ? (kind.name() + "_TRY") : kind.name());
    }

    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing input");
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM) {
            return applyReadClamp(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            return applyTrampolineScanfWidthLimit(originalElf, plan);
        }
        if (plan.kind != PatchPlan.Kind.GETS_TO_READ && plan.kind != PatchPlan.Kind.SCANF_S_TO_READ) {
            throw new IOException("wrong patch plan kind");
        }
        return applyTrampolineSyscallRead(originalElf, plan);
    }

    private File applyTrampolineScanfWidthLimit(File originalElf, PatchPlan plan) throws IOException {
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

        long hookVaddr = plan.hookElfVaddr;
        long shellVaddr = plan.shellcodeElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        long targetVaddr = plan.freeElfVaddr;
        if (targetVaddr == 0 && plan.freeTarget != null) {
            targetVaddr = plan.freeTarget.getOffset() - plan.addressDelta;
        }
        if (targetVaddr <= 0) {
            throw new IOException("cannot resolve scanf target vaddr");
        }

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        ProgramHeader shellSeg = elf.findLoadSegmentContainingVaddr(shellVaddr);
        if (shellSeg == null || shellSeg.index != load.index) {
            throw new IOException(".eh_frame injection is not within expected PT_LOAD");
        }

        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);
        long shellFileOff = shellSeg.mapVaddrToFileOffset(shellVaddr);
        int injectOffInEh = (int) (shellVaddr - ehFrame.addr);
        if (injectOffInEh < 0) {
            throw new IOException("shellcode vaddr is before .eh_frame");
        }
        long shellFileOffBySection = ehFrame.offset + (long) injectOffInEh;
        if (shellFileOffBySection != shellFileOff) {
            throw new IOException("shellcode file offset mapping mismatch for .eh_frame");
        }

        int width = Math.max(1, plan.bufSize - 1);
        byte[] shellcode = X64Shellcode.buildScanfWidthLimit(shellVaddr, targetVaddr, resumeVaddr, width);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Inject shellcode into .eh_frame (overwrite-content policy).
            ch.write(ByteBuffer.wrap(shellcode), shellFileOff);

            // (2) Modify the PT_LOAD flags that map .eh_frame to RX (PF_R|PF_X, no PF_W).
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            // (3) Overwrite the original call with a rel32 jmp to the injected shellcode.
            int hookLen = plan.hookInstructionLength;
            if (hookLen < 5) {
                throw new IOException("hook instruction too short");
            }
            byte[] jmp = X64.jmpRel32(hookVaddr, shellVaddr);
            ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
            patchBuf.put(jmp);
            for (int i = 5; i < hookLen; i++) {
                patchBuf.put((byte) 0x90);
            }
            patchBuf.flip();
            ch.write(patchBuf, hookFileOff);
        }
        return dst.toFile();
    }

    private File applyReadClamp(File originalElf, PatchPlan plan) throws IOException {
        Path src = originalElf.toPath();
        Path dst = src.resolveSibling(originalElf.getName() + "_patch");
        Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);

        ElfBinary elf = ElfBinary.parse(dst);
        ProgramHeader seg = elf.findLoadSegmentContainingVaddr(plan.clampInsnElfVaddr);
        if (seg == null) {
            throw new IOException("cannot map clamp instruction to file");
        }
        long fileOff = seg.mapVaddrToFileOffset(plan.clampInsnElfVaddr);
        if (plan.clampImmSize != 4 && plan.clampImmSize != 8) {
            throw new IOException("unsupported clampImmSize");
        }
        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            ByteBuffer imm = ByteBuffer.allocate(plan.clampImmSize).order(ByteOrder.LITTLE_ENDIAN);
            if (plan.clampImmSize == 4) {
                imm.putInt(plan.bufSize);
            } else {
                imm.putLong(plan.bufSize);
            }
            imm.flip();
            ch.write(imm, fileOff + plan.clampImmOffset);
        }
        return dst.toFile();
    }

    private File applyTrampolineSyscallRead(File originalElf, PatchPlan plan) throws IOException {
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

        long hookVaddr = plan.hookElfVaddr;
        long shellVaddr = plan.shellcodeElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        ProgramHeader shellSeg = elf.findLoadSegmentContainingVaddr(shellVaddr);
        if (shellSeg == null || shellSeg.index != load.index) {
            throw new IOException(".eh_frame injection is not within expected PT_LOAD");
        }

        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);
        long shellFileOff = shellSeg.mapVaddrToFileOffset(shellVaddr);
        int injectOffInEh = (int) (shellVaddr - ehFrame.addr);
        if (injectOffInEh < 0) {
            throw new IOException("shellcode vaddr is before .eh_frame");
        }
        long shellFileOffBySection = ehFrame.offset + (long) injectOffInEh;
        if (shellFileOffBySection != shellFileOff) {
            throw new IOException("shellcode file offset mapping mismatch for .eh_frame");
        }

        boolean bufInRdi = plan.kind == PatchPlan.Kind.GETS_TO_READ;
        byte[] shellcode = X64Shellcode.buildSyscallRead(shellVaddr, resumeVaddr, plan.bufSize, bufInRdi);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            if ((long) injectOffInEh + (long) shellcode.length > ehFrame.size) {
                throw new IOException("shellcode placement out of .eh_frame bounds");
            }
            ch.write(ByteBuffer.wrap(shellcode), shellFileOffBySection);

            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            int hookLen = plan.hookInstructionLength;
            if (hookLen < 5) {
                throw new IOException("hook instruction too short");
            }
            byte[] jmp = X64.jmpRel32(hookVaddr, shellVaddr);
            ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
            patchBuf.put(jmp);
            for (int i = 5; i < hookLen; i++) {
                patchBuf.put((byte) 0x90);
            }
            patchBuf.flip();
            ch.write(patchBuf, hookFileOff);
        }

        return dst.toFile();
    }

    @SuppressWarnings("unused")
    private static boolean containsUnboundedPercentS(String fmt) {
        // Legacy helper retained; v1 now uses checkScanfPercentSOnly for strict parsing.
        return checkScanfPercentSOnly(fmt).ok;
    }

    private static String readCString(Program program, Address addr, int max) {
        if (program == null || addr == null || max <= 0) {
            return null;
        }
        try {
            byte[] b = new byte[max];
            int n = program.getMemory().getBytes(addr, b);
            if (n <= 0) {
                return null;
            }
            int end = -1;
            for (int i = 0; i < n; i++) {
                if (b[i] == 0) {
                    end = i;
                    break;
                }
            }
            if (end < 0) {
                return null;
            }
            return new String(b, 0, end, java.nio.charset.StandardCharsets.US_ASCII);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isPointerValueFromLoad(Varnode vn) {
        if (vn == null) {
            return false;
        }
        Varnode cur = vn;
        HashSet<Varnode> seen = new HashSet<>();
        while (cur != null && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.LOAD) {
                return true;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            return false;
        }
        return false;
    }

    private static boolean hasNonZeroOffset(Varnode vn, HashSet<Varnode> seen) {
        if (vn == null || !seen.add(vn)) {
            return false;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST) {
            return hasNonZeroOffset(def.getInput(0), seen);
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) {
            if (def.getNumInputs() >= 2) {
                Varnode c = def.getInput(1);
                if (c != null && c.isConstant() && c.getOffset() != 0) {
                    return true;
                }
            }
            return hasNonZeroOffset(def.getInput(0), seen);
        }
        if (opc == PcodeOp.PTRADD) {
            // base + idx*size: treat non-zero idx as offset for our strict v1.
            if (def.getNumInputs() >= 2) {
                Varnode idx = def.getInput(1);
                if (idx != null && idx.isConstant() && idx.getOffset() != 0) {
                    return true;
                }
            }
            return hasNonZeroOffset(def.getInput(0), seen);
        }
        return false;
    }

    private static BufferInfo resolveBuffer(Program program,
                                           Function function,
                                           HighFunction highFunction,
                                           PointerSliceAnalyzer sliceAnalyzer,
                                           PcodeOpAST callOp,
                                           Varnode bufVn) {
        // We analyze memory semantics, not decompiler types:
        // treat stack pointer expressions like PTRSUB(rbp,const) as stack objects even if the decompiler
        // doesn't assign an array type.
        StackPtrExpr stackExpr = parseStackPointerExpr(program, function, bufVn);
        if (stackExpr != null) {
            BufferInfo b = resolveStackObject(program, function, highFunction, stackExpr.stackOff, stackExpr.proof, stackExpr.allowEstimate);
            if (DebugFlags.PATCH_DEBUG) {
                System.err.printf("[stack-resolve] isStack=%s off=0x%x size=%s proof=%s%n",
                        true,
                        stackExpr.stackOff,
                        (b != null && b.ok) ? ("0x" + Integer.toHexString(b.size)) : "?",
                        (b != null && b.ok) ? (stackExpr.proof + "+" + b.sizeProof) : stackExpr.proof);
            }
            return b;
        }

        StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, callOp);
        if (loc.getKind() == StorageLocation.Kind.STACK) {
            BufferInfo b = resolveStackObject(program, function, highFunction, loc.getOffset(), "slice_stack", true);
            if (DebugFlags.PATCH_DEBUG) {
                System.err.printf("[stack-resolve] isStack=%s off=0x%x size=%s proof=%s%n",
                        true,
                        loc.getOffset(),
                        (b != null && b.ok) ? ("0x" + Integer.toHexString(b.size)) : "?",
                        (b != null && b.ok) ? ("slice_stack+" + b.sizeProof) : "slice_stack");
            }
            return b;
        }
        if (loc.getKind() == StorageLocation.Kind.GLOBAL) {
            return resolveGlobalArray(program, loc);
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stack-resolve] isStack=false proof=resolveBuffer_fallback_to_non_stack");
        }
        return BufferInfo.no("buf_is_pointer_not_array");
    }

    private static boolean isPointerSlot(Program program, Function function, StorageLocation loc) {
        if (program == null || function == null || loc == null) {
            return false;
        }
        if (loc.getKind() == StorageLocation.Kind.STACK) {
            long stackOff = loc.getOffset();
            try {
                Variable[] vars = function.getStackFrame().getStackVariables();
                for (Variable v : vars) {
                    if (v != null && v.getStackOffset() == stackOff) {
                        DataType dt = v.getDataType();
                        return dt != null && dt.getName() != null && dt.getName().toLowerCase().contains("pointer");
                    }
                }
            } catch (Exception ignored) {
                return false;
            }
        } else if (loc.getKind() == StorageLocation.Kind.GLOBAL) {
            ghidra.program.model.listing.Data d = program.getListing().getDataAt(loc.getBase());
            if (d != null && d.getDataType() != null && d.getDataType().getName() != null) {
                return d.getDataType().getName().toLowerCase().contains("pointer");
            }
        }
        return false;
    }

    private static BufferInfo resolveStackObject(Program program,
                                                Function function,
                                                HighFunction highFunction,
                                                long stackOff,
                                                String proof,
                                                boolean allowEstimate) {
        if (program == null || function == null) {
            return BufferInfo.no("buf_size_unknown");
        }

        HighLocal best = resolveHighLocalAtStackOffset(highFunction, stackOff);
        if (best != null) {
            if (best.sizeBytes <= 0) {
                return BufferInfo.no("buf_size_unknown");
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[read] resolved STACK:" + formatSignedHex(stackOff) + " -> local " +
                        (best.name != null ? best.name : "unknown") + ", size=" + best.sizeBytes);
            }
            return BufferInfo.ok("STACK", best.sizeBytes, "high_local_symbol", (int) stackOff, 0);
        }
        // When HighFunction is available but no precise local symbol matches this stack address,
        // do not guess sizes for read() overflow decisions. Precision > recall.
        if (highFunction != null) {
            return BufferInfo.no("buf_size_unknown");
        }

        try {
            Variable[] vars = function.getStackFrame().getStackVariables();
            for (Variable v : vars) {
                if (v == null) {
                    continue;
                }
                DataType dt = v.getDataType();
                int varOff = v.getStackOffset();
                int sizeBytes = v.getLength() > 0 ? v.getLength() : dataTypeSize(dt);
                if (sizeBytes > 0 && stackOff >= varOff && stackOff < (long) varOff + (long) sizeBytes) {
                    if (stackOff != varOff) {
                        return BufferInfo.no("buf_has_extra_offset");
                    }
                    // If an array type exists, use it; otherwise fall back to the stack variable byte length.
                    if (dt instanceof Array) {
                        Array a = (Array) dt;
                        int len = a.getNumElements();
                        int es = a.getElementLength();
                        if (len <= 0 || es <= 0) {
                            return BufferInfo.no("buf_size_unknown");
                        }
                        return BufferInfo.ok("STACK", len * es, "decompiler_local_var", (int) stackOff, 0);
                    }
                    if (sizeBytes <= 0) {
                        return BufferInfo.no("buf_size_unknown");
                    }
                    return BufferInfo.ok("STACK", sizeBytes, "stack_var_length", (int) stackOff, 0);
                }
            }
        } catch (Exception ignored) {
            return BufferInfo.no("buf_size_unknown");
        }
        // Conservative fallback: estimate stack object size as the distance to the saved frame pointer.
        // For classic frames, locals live at negative offsets from RBP.
        if (allowEstimate && stackOff < 0) {
            int est = (int) Math.min(Integer.MAX_VALUE, Math.abs(stackOff));
            if (est > 0) {
                return BufferInfo.ok("STACK", est, "stack_frame_estimate", (int) stackOff, 0);
            }
        }
        return BufferInfo.no("buf_size_unknown");
    }

    private static HighLocal resolveHighLocalAtStackOffset(HighFunction hf, long stackOff) {
        if (hf == null) {
            return null;
        }
        try {
            LocalSymbolMap map = hf.getLocalSymbolMap();
            if (map == null) {
                return null;
            }
            HighLocal bestExactBase = null;
            java.util.Iterator<HighSymbol> it = map.getSymbols();
            while (it != null && it.hasNext()) {
                HighSymbol sym = it.next();
                if (sym == null) {
                    continue;
                }
                DataType dt = sym.getDataType();
                int len = dt != null ? dt.getLength() : -1;
                if (len <= 0) {
                    continue;
                }
                if (sym.getHighVariable() == null || sym.getHighVariable().getRepresentative() == null) {
                    continue;
                }
                Address a = sym.getHighVariable().getRepresentative().getAddress();
                if (a == null || a.getAddressSpace() == null || !a.getAddressSpace().isStackSpace()) {
                    continue;
                }
                long baseOff = a.getOffset();
                if (baseOff != stackOff) {
                    continue;
                }
                // If multiple locals share the exact base, prefer the smallest object.
                // This avoids accidentally selecting frame-level or enclosing pseudo-symbols.
                if (bestExactBase == null || len < bestExactBase.sizeBytes) {
                    bestExactBase = new HighLocal(sym.getName(), baseOff, len);
                }
            }
            return bestExactBase;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static final class HighLocal {
        final String name;
        final long stackOff;
        final int sizeBytes;

        HighLocal(String name, long stackOff, int sizeBytes) {
            this.name = name;
            this.stackOff = stackOff;
            this.sizeBytes = sizeBytes;
        }
    }

    private static StackPtrExpr parseStackPointerExpr(Program program, Function function, Varnode vn) {
        if (program == null || function == null || vn == null) {
            return null;
        }
        // Direct stack-space varnodes should be treated as stack objects.
        try {
            Address a = vn.getAddress();
            if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                return new StackPtrExpr(a.getOffset(), "vn_stack_space", true);
            }
        } catch (Exception ignored) {
            // fall through
        }
        Varnode cur = vn;
        HashSet<Varnode> seen = new HashSet<>();
        int depth = 0;
        while (cur != null && depth++ < 16 && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            if (opc == PcodeOp.PTRSUB && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Varnode off = def.getInput(1);
                if (base != null && base.isRegister() && off != null && off.isConstant()) {
                    Register r = program.getRegister(base);
                    String rn = r != null ? r.getName() : null;
                    if (r != null && isLikelyStackBaseRegName(rn)) {
                        long signedOff = signExtendConst(off);
                        long stackOff = chooseStackOffSign(function, signedOff);
                        boolean allowEstimate = isLikelyFramePointerRegName(rn);
                        if (!allowEstimate && !canResolveExactStackVar(function, stackOff)) {
                            // Conservative: for SP-based forms, only accept when we can map to a concrete stack var.
                            return null;
                        }
                        if (DebugFlags.PATCH_DEBUG) {
                            Integer len = stackVarLengthAt(function, (int) stackOff);
                            System.err.println("[stack-fastpath] op=PTRSUB baseReg=" + rn +
                                    " stackOff=" + formatSignedHex(stackOff) +
                                    " size=" + (len != null ? "0x" + Integer.toHexString(len) : "?") +
                                    " proof=ptrsub_stackbase");
                        }
                        return new StackPtrExpr(stackOff, "ptrsub_stackbase", allowEstimate);
                    }
                }
            }
            if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Varnode off = def.getInput(1);
                if (base != null && base.isRegister() && off != null && off.isConstant()) {
                    Register r = program.getRegister(base);
                    if (r != null && "RSP".equalsIgnoreCase(r.getName())) {
                        // RSP-relative locals: accept only if we can map the offset to a concrete stack variable.
                        // This avoids guessing sizes/offsets when no frame pointer is present.
                        long cand = signExtendConst(off);
                        long stackOff = chooseStackOffSign(function, cand);
                        if (canResolveExactStackVar(function, stackOff)) {
                            // Prefer direct offset first; if that doesn't resolve, try negated.
                            if (DebugFlags.PATCH_DEBUG) {
                                Integer len = stackVarLengthAt(function, (int) stackOff);
                                System.err.println("[stack-fastpath] op=INT_ADD baseReg=RSP" +
                                        " stackOff=" + formatSignedHex(stackOff) +
                                        " size=" + (len != null ? "0x" + Integer.toHexString(len) : "?") +
                                        " proof=intadd_stackbase");
                            }
                            return new StackPtrExpr(stackOff, "intadd_stackbase", false);
                        }
                        return null;
                    }
                    if (r != null && "RBP".equalsIgnoreCase(r.getName())) {
                        long signedOff = signExtendConst(off);
                        long stackOff = chooseStackOffSign(function, signedOff);
                        if (DebugFlags.PATCH_DEBUG) {
                            Integer len = stackVarLengthAt(function, (int) stackOff);
                            System.err.println("[stack-fastpath] op=INT_ADD baseReg=RBP" +
                                    " stackOff=" + formatSignedHex(stackOff) +
                                    " size=" + (len != null ? "0x" + Integer.toHexString(len) : "?") +
                                    " proof=intadd_stackbase");
                        }
                        return new StackPtrExpr(stackOff, "intadd_stackbase", true);
                    }
                }
            }
            return null;
        }
        return null;
    }

    private static final class StackPtrExpr {
        final long stackOff;
        final String proof;
        final boolean allowEstimate;

        StackPtrExpr(long stackOff, String proof, boolean allowEstimate) {
            this.stackOff = stackOff;
            this.proof = proof;
            this.allowEstimate = allowEstimate;
        }
    }

    private static boolean canResolveExactStackVar(Function function, long stackOff) {
        if (function == null) {
            return false;
        }
        try {
            Variable[] vars = function.getStackFrame().getStackVariables();
            for (Variable v : vars) {
                if (v != null && v.getStackOffset() == (int) stackOff) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        return false;
    }

    private static Integer stackVarLengthAt(Function function, int stackOff) {
        if (function == null) {
            return null;
        }
        try {
            Variable v = function.getStackFrame().getVariableContaining(stackOff);
            if (v == null) {
                return null;
            }
            if (v.getStackOffset() != stackOff) {
                return null;
            }
            int len = v.getLength();
            return len > 0 ? len : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean isLikelyStackBaseRegName(String regName) {
        if (regName == null) return false;
        String n = regName.trim().toUpperCase();
        return "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) ||
                "RSP".equals(n) || "ESP".equals(n) || "SP".equals(n) ||
                // Some SLEIGH specs use names like "spacebase" for stack base.
                n.contains("SPACEBASE") || n.contains("STACK");
    }

    private static boolean isLikelyFramePointerRegName(String regName) {
        if (regName == null) return false;
        String n = regName.trim().toUpperCase();
        return "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) || n.contains("FRAME");
    }

    private static long chooseStackOffSign(Function function, long signedOff) {
        // Ghidra stack offsets can appear either already-signed, or with inverted sign depending on spacebase semantics.
        // Prefer the offset that maps to an exact stack variable base.
        if (canResolveExactStackVar(function, signedOff)) {
            return signedOff;
        }
        long neg = -signedOff;
        if (canResolveExactStackVar(function, neg)) {
            return neg;
        }
        return signedOff;
    }

    private static String formatSignedHex(long v) {
        if (v == 0) return "+0x0";
        if (v > 0) return "+0x" + Long.toHexString(v);
        return "-0x" + Long.toHexString(-v);
    }

    private static long signExtendConst(Varnode c) {
        if (c == null) {
            return 0;
        }
        long v = c.getOffset();
        int bits = c.getSize() * 8;
        if (bits <= 0 || bits >= 64) {
            return v;
        }
        long signBit = 1L << (bits - 1);
        long mask = (1L << bits) - 1L;
        v &= mask;
        return (v ^ signBit) - signBit;
    }

    private static void maybePrintBuildTag() {
        if (!DebugFlags.PATCH_DEBUG || buildTagPrinted) {
            return;
        }
        synchronized (StackOverflowAutoPatcher.class) {
            if (buildTagPrinted) {
                return;
            }
            System.err.println("[dangling] " + BUILD_TAG);
            buildTagPrinted = true;
        }
    }

    private static String dumpVn(Varnode v) {
        if (v == null) return "null";
        Address a = v.getAddress();
        String space = (a == null || a.getAddressSpace() == null) ? "?" : a.getAddressSpace().getName();
        return String.format(
                "Varnode{space=%s off=0x%x size=%d const=%s reg=%s unique=%s addrTied=%s}",
                space,
                v.getOffset(),
                v.getSize(),
                v.isConstant(),
                v.isRegister(),
                v.isUnique(),
                v.isAddrTied()
        );
    }

    private static void dumpDefChain(Varnode v, int depth) {
        if (!DebugFlags.PATCH_DEBUG || v == null || depth > 20) return;
        System.err.printf("  [chain] d=%d %s%n", depth, dumpVn(v));
        PcodeOp def = v.getDef();
        if (def == null) {
            System.err.println("  [chain] def=null");
            return;
        }
        System.err.printf("  [chain] op=%s%n", def.getMnemonic());
        for (int i = 0; i < def.getNumInputs(); i++) {
            System.err.printf("    in%d=%s%n", i, dumpVn(def.getInput(i)));
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                dumpDefChain(def.getInput(0), depth + 1);
                break;
            case PcodeOp.PTRSUB:
            case PcodeOp.INT_ADD:
                if (def.getNumInputs() > 0) dumpDefChain(def.getInput(0), depth + 1);
                if (def.getNumInputs() > 1) dumpDefChain(def.getInput(1), depth + 1);
                break;
            default:
                break;
        }
    }

    private static BufferInfo resolveGlobalArray(Program program, StorageLocation globalLoc) {
        if (program == null || globalLoc == null || globalLoc.getBase() == null) {
            return BufferInfo.no("buf_size_unknown");
        }
        Address a = globalLoc.getBase();
        Listing listing = program.getListing();
        ghidra.program.model.listing.Data d = listing != null ? listing.getDataAt(a) : null;
        if (d == null && listing != null) {
            d = listing.getDataContaining(a);
        }
        if (d != null && d.getAddress() != null && !d.getAddress().equals(a)) {
            // Address points into a known object but not at its base.
            return BufferInfo.no("buf_has_extra_offset");
        }
        if (d != null) {
            DataType dt = d.getDataType();
            if (dt instanceof Array) {
                int size = dt.getLength();
                if (size > 0) {
                    return BufferInfo.ok("GLOBAL", size, "data_type", 0, a.getOffset());
                }
            }
        }

        // Optional: infer an upper bound using the next primary symbol address.
        Integer upper = inferGlobalUpperBoundFromNextSymbol(program, a);
        if (upper != null && upper > 0) {
            return BufferInfo.partial("GLOBAL", upper, "symbol_gap_upper_bound", "buf_size_upper_bound_only", 0, a.getOffset());
        }
        return BufferInfo.no("buf_size_unknown");
    }

    private static Integer inferGlobalUpperBoundFromNextSymbol(Program program, Address base) {
        if (program == null || base == null) {
            return null;
        }
        SymbolTable st = program.getSymbolTable();
        if (st == null) {
            return null;
        }
        try {
            SymbolIterator it = st.getPrimarySymbolIterator(base, true);
            if (it == null) {
                return null;
            }
            boolean skippedBase = false;
            while (it.hasNext()) {
                Symbol s = it.next();
                if (s == null || s.getAddress() == null) {
                    continue;
                }
                Address a = s.getAddress();
                if (!skippedBase && a.equals(base)) {
                    skippedBase = true;
                    continue;
                }
                if (a.getAddressSpace() != null && base.getAddressSpace() != null &&
                        !a.getAddressSpace().equals(base.getAddressSpace())) {
                    continue;
                }
                long delta = a.getOffset() - base.getOffset();
                if (delta > 0 && delta <= Integer.MAX_VALUE) {
                    return (int) delta;
                }
                if (delta > Integer.MAX_VALUE) {
                    return null;
                }
            }
        } catch (Throwable ignored) {
            return null;
        }
        return null;
    }

    private static boolean isTrueArray(BufferInfo buf) {
        if (buf == null || !buf.ok) {
            return false;
        }
        return buf.size >= 2 && ("STACK".equals(buf.location) || "GLOBAL".equals(buf.location));
    }

    private static boolean isAcceptableReadTarget(BufferInfo buf) {
        if (buf == null || !buf.ok) {
            return false;
        }
        // Stack overflows depend on the size of the underlying stack object (scalar/struct/array),
        // not on whether it has an explicit array type in the database.
        if ("STACK".equals(buf.location)) {
            // STACK reads: accept proven symbol sizes, or a clearly-marked heuristic size for TRY patches.
            return buf.size > 0 && ("high_local_symbol".equals(buf.sizeProof) || "heuristic_stack_scan".equals(buf.sizeProof));
        }
        // Keep v1 conservatism for globals: only proven arrays are treated as buffers.
        return isTrueArray(buf);
    }

    private static int dataTypeSize(DataType dt) {
        if (dt == null) {
            return -1;
        }
        try {
            return dt.getLength();
        } catch (Exception ignored) {
            return -1;
        }
    }

    private static boolean isMallocLikeValue(Program program, Varnode vn) {
        if (program == null || vn == null) {
            return false;
        }
        HashSet<Varnode> seen = new HashSet<>();
        Varnode cur = vn;
        while (cur != null && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) {
                if (def.getNumInputs() > 0 && def.getInput(0) != null) {
                    Address a = def.getInput(0).getAddress();
                    if (a == null) {
                        return false;
                    }
                    Function callee = program.getFunctionManager().getFunctionAt(a);
                    String n = callee != null ? callee.getName() : null;
                    if (n == null) {
                        return false;
                    }
                    String lower = n.toLowerCase();
                    return lower.contains("malloc") ||
                            lower.contains("realloc") ||
                            lower.contains("calloc") ||
                            lower.contains("operator_new") ||
                            lower.contains("_zn");
                }
                return false;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            return false;
        }
        return false;
    }

    private static ScanfFormatCheck checkScanfPercentSOnly(String fmt) {
        if (fmt == null) {
            return ScanfFormatCheck.no("format_not_unbounded_s");
        }
        int specCount = 0;
        for (int i = 0; i < fmt.length(); i++) {
            char c = fmt.charAt(i);
            if (c != '%') {
                continue;
            }
            if (i + 1 < fmt.length() && fmt.charAt(i + 1) == '%') {
                // Any other '%' is not allowed in v1.
                return ScanfFormatCheck.no("format_has_multiple_or_mixed_specifiers");
            }
            specCount++;
            if (specCount > 1) {
                return ScanfFormatCheck.no("format_has_multiple_or_mixed_specifiers");
            }
            int j = i + 1;
            // Reject any width digits (bounded).
            if (j < fmt.length() && Character.isDigit(fmt.charAt(j))) {
                return ScanfFormatCheck.no("format_not_unbounded_s");
            }
            if (j >= fmt.length() || fmt.charAt(j) != 's') {
                return ScanfFormatCheck.no("format_has_multiple_or_mixed_specifiers");
            }
        }
        if (specCount != 1) {
            return ScanfFormatCheck.no("format_not_unbounded_s");
        }
        return ScanfFormatCheck.ok();
    }

    private static final class ScanfFormatCheck {
        final boolean ok;
        final String reason;

        private ScanfFormatCheck(boolean ok, String reason) {
            this.ok = ok;
            this.reason = reason;
        }

        static ScanfFormatCheck ok() {
            return new ScanfFormatCheck(true, null);
        }

        static ScanfFormatCheck no(String reason) {
            return new ScanfFormatCheck(false, reason);
        }
    }

    private static final class BufferInfo {
        final boolean ok;
        final String reason;
        final String location;
        final int size;
        final String sizeProof;
        final int stackDisp;
        final long globalElfVaddr;

        private BufferInfo(boolean ok, String reason, String location, int size, String sizeProof, int stackDisp, long globalElfVaddr) {
            this.ok = ok;
            this.reason = reason;
            this.location = location;
            this.size = size;
            this.sizeProof = sizeProof;
            this.stackDisp = stackDisp;
            this.globalElfVaddr = globalElfVaddr;
        }

        static BufferInfo ok(String location, int size, String sizeProof, int stackDisp, long globalElfVaddr) {
            return new BufferInfo(true, null, location, size, sizeProof, stackDisp, globalElfVaddr);
        }

        static BufferInfo partial(String location, int size, String sizeProof, String reason, int stackDisp, long globalElfVaddr) {
            return new BufferInfo(false, reason, location, size, sizeProof, stackDisp, globalElfVaddr);
        }

        static BufferInfo no(String reason) {
            return new BufferInfo(false, reason, null, 0, null, 0, 0);
        }
    }

    private static final class NbyteConst {
        final boolean ok;
        final long value;
        final String proof;
        final String reason;

        private NbyteConst(boolean ok, long value, String proof, String reason) {
            this.ok = ok;
            this.value = value;
            this.proof = proof;
            this.reason = reason;
        }

        static NbyteConst ok(long value, String proof) {
            return new NbyteConst(true, value, proof, null);
        }

        static NbyteConst no(String reason) {
            return new NbyteConst(false, 0, null, reason);
        }
    }

    private static NbyteConst resolveNbyteConst(Varnode vn) {
        if (vn == null) {
            return NbyteConst.no("missing");
        }
        Varnode cur = vn;
        HashSet<Varnode> seen = new HashSet<>();
        int depth = 0;
        while (cur != null && depth++ < 24 && seen.add(cur)) {
            if (cur.isConstant()) {
                int sz = cur.getSize();
                long mask = sz >= 8 ? -1L : ((1L << (8 * sz)) - 1);
                long v = cur.getOffset() & mask;
                if (v <= 0 || v > Integer.MAX_VALUE) {
                    return NbyteConst.no("out_of_range");
                }
                return NbyteConst.ok(v, "pcode_constant");
            }
            if (cur.getDef() == null) {
                break;
            }
            int opc = cur.getDef().getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = cur.getDef().getInput(0);
                continue;
            }
            if (opc == PcodeOp.SUBPIECE) {
                // SUBPIECE(x, 0) commonly models register size narrowing; follow the value input.
                cur = cur.getDef().getInput(0);
                continue;
            }
            break;
        }
        return NbyteConst.no("non_constant");
    }

    private static void printReadCheck(Program program,
                                       Function function,
                                       Address callAddr,
                                       BufferInfo buf,
                                       NbyteConst nbyte,
                                       String decision,
                                       String reason) {
        if (!DebugFlags.PATCH_DEBUG) {
            return;
        }
        String fn = function != null ? function.getName() : "unknown";
        System.out.println("[dangling][READ_CHECK] call@" + fmt(callAddr) + " function=" + fn);
        if (buf != null && buf.ok) {
            String kind = "STACK".equals(buf.location) ? "STACK_ARRAY" : "GLOBAL".equals(buf.location) ? "GLOBAL_ARRAY" : "UNKNOWN";
            System.out.println("  bufKind=" + kind + " bufSize=0x" + Integer.toHexString(buf.size) + " sizeProof=" + (buf.sizeProof != null ? buf.sizeProof : "unknown"));
        } else {
            System.out.println("  bufKind=UNKNOWN");
        }
        if (nbyte != null && nbyte.ok) {
            System.out.println("  nbyte=0x" + Long.toHexString(nbyte.value) + " nbyteProof=" + nbyte.proof);
        } else {
            System.out.println("  nbyte=<non-constant>" + (nbyte != null && nbyte.reason != null ? (" reason=" + nbyte.reason) : ""));
        }
        System.out.println("  decision=" + decision + (reason != null ? (" reason=" + reason) : ""));
    }

    private static final class ClampImm {
        final boolean ok;
        final Address insnAddr;
        final int value;
        final int immOff;
        final int immSize;

        ClampImm(boolean ok, Address insnAddr, int value, int immOff, int immSize) {
            this.ok = ok;
            this.insnAddr = insnAddr;
            this.value = value;
            this.immOff = immOff;
            this.immSize = immSize;
        }
    }

    private static ClampImm findRdxImmDef(Program program, Address callAddr) {
        Listing listing = program.getListing();
        Instruction call = listing != null ? listing.getInstructionAt(callAddr) : null;
        if (call == null) {
            return new ClampImm(false, null, 0, 0, 0);
        }
        Instruction cur = call.getPrevious();
        int steps = 0;
        while (cur != null && steps++ < 60) {
            if (cur.getFlowType() != null && (cur.getFlowType().isJump() || cur.getFlowType().isTerminal() || cur.getFlowType().isCall())) {
                break;
            }
            Register dst = getDestReg64(program, cur);
            if (dst != null && "RDX".equalsIgnoreCase(dst.getName())) {
                byte[] bytes;
                try {
                    bytes = cur.getBytes();
                } catch (ghidra.program.model.mem.MemoryAccessException ex) {
                    break;
                }
                if (bytes == null) {
                    break;
                }
                // mov edx, imm32 => BA imm32
                if (bytes.length == 5 && (bytes[0] & 0xff) == 0xBA) {
                    int imm = le32(bytes, 1);
                    return new ClampImm(true, cur.getAddress(), imm, 1, 4);
                }
                // mov rdx, imm32 => 48 C7 C2 imm32
                if (bytes.length == 7 && (bytes[0] & 0xff) == 0x48 && (bytes[1] & 0xff) == 0xC7 && (bytes[2] & 0xff) == 0xC2) {
                    int imm = le32(bytes, 3);
                    return new ClampImm(true, cur.getAddress(), imm, 3, 4);
                }
            }
            cur = cur.getPrevious();
        }
        return new ClampImm(false, null, 0, 0, 0);
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8) | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static Register getDestReg64(Program program, Instruction ins) {
        if (program == null || ins == null || ins.getNumOperands() < 1) {
            return null;
        }
        int t = ins.getOperandType(0);
        if ((t & ghidra.program.model.lang.OperandType.REGISTER) == 0) {
            return null;
        }
        Object[] objs = ins.getOpObjects(0);
        if (objs == null) {
            return null;
        }
        for (Object o : objs) {
            if (o instanceof Register) {
                Register r = ((Register) o).getBaseRegister() != null ? ((Register) o).getBaseRegister() : (Register) o;
                return program.getRegister(r.getName());
            }
        }
        return null;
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

    private static int alignUp(int v, int align) {
        if (align <= 1) {
            return v;
        }
        int mask = align - 1;
        return (v + mask) & ~mask;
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

        static byte[] jmpRel32(long fromInsnAddr, long toAddr) throws IOException {
            if (!fitsRel32(fromInsnAddr, toAddr, 5)) {
                throw new IOException("jmp rel32 out of range");
            }
            long next = fromInsnAddr + 5;
            int rel = (int) (toAddr - next);
            return new byte[]{
                    (byte) 0xE9,
                    (byte) (rel & 0xff),
                    (byte) ((rel >>> 8) & 0xff),
                    (byte) ((rel >>> 16) & 0xff),
                    (byte) ((rel >>> 24) & 0xff)
            };
        }
    }

    private static final class X64Shellcode {
        static int sizeSyscallRead(boolean bufInRdi) {
            return buildSyscallRead(0, 0, 0, bufInRdi).length;
        }

        static int callSiteOffsetSyscallRead(boolean bufInRdi) {
            // no call; keep for interface symmetry
            return 0;
        }

        static int jmpSiteOffsetSyscallRead(boolean bufInRdi) {
            return indexOfOpcode(buildSyscallRead(0, 0, 0, bufInRdi), (byte) 0xE9);
        }

        static byte[] buildSyscallRead(long shellVaddr, long resumeVaddr, int bufSize, boolean bufInRdi) {
            ByteArray out = new ByteArray(96);

            // Save caller-saved + syscall-clobbered regs. Keep alignment (6 pushes => rsp%16 unchanged).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x57); // push rdi
            out.put((byte) 0x56); // push rsi
            out.put((byte) 0x52); // push rdx
            out.put((byte) 0x51); // push rcx
            out.put((byte) 0x41); // push r11
            out.put((byte) 0x53);

            if (bufInRdi) {
                // mov rsi, rdi
                out.put((byte) 0x48);
                out.put((byte) 0x89);
                out.put((byte) 0xFE);
            }

            // mov edi, 0
            out.put((byte) 0xBF);
            out.putIntLE(0);

            // mov edx, bufSize
            out.put((byte) 0xBA);
            out.putIntLE(bufSize);

            // xor eax, eax   (sys_read)
            out.put((byte) 0x31);
            out.put((byte) 0xC0);
            // syscall
            out.put((byte) 0x0F);
            out.put((byte) 0x05);

            // if (rax <= 0) rax=0 else rax=buf
            // test rax,rax
            out.put((byte) 0x48);
            out.put((byte) 0x85);
            out.put((byte) 0xC0);
            // jg +?
            out.put((byte) 0x7F);
            out.put((byte) 0x07);
            // xor eax,eax
            out.put((byte) 0x31);
            out.put((byte) 0xC0);
            // jmp +?
            out.put((byte) 0xEB);
            out.put((byte) 0x06);
            // mov rax, [rsp+off] (saved buf pointer)
            // Stack layout after pushes:
            //   [rsp+0x00]=r11, +0x08=rcx, +0x10=rdx, +0x18=rsi, +0x20=rdi, +0x28=rax
            int bufOff = bufInRdi ? 0x20 : 0x18;
            out.put((byte) 0x48);
            out.put((byte) 0x8B);
            out.put((byte) 0x44);
            out.put((byte) 0x24);
            out.put((byte) (bufOff & 0xff));

            // restore regs (except rax): pop r11 rcx rdx rsi rdi, drop saved rax
            out.put((byte) 0x41);
            out.put((byte) 0x5B);
            out.put((byte) 0x59);
            out.put((byte) 0x5A);
            out.put((byte) 0x5E);
            out.put((byte) 0x5F);
            out.put((byte) 0x48);
            out.put((byte) 0x83);
            out.put((byte) 0xC4);
            out.put((byte) 0x08);

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            return out.toByteArray();
        }

        static int sizeScanfWidthLimit(int widthChars) {
            return buildScanfWidthLimit(0, 0, 0, widthChars).length;
        }

        static int callSiteOffsetScanfWidthLimit(int widthChars) {
            return indexOfOpcode(buildScanfWidthLimit(0, 0, 0, widthChars), (byte) 0xE8);
        }

        static int jmpSiteOffsetScanfWidthLimit(int widthChars) {
            return indexOfOpcode(buildScanfWidthLimit(0, 0, 0, widthChars), (byte) 0xE9);
        }

        static byte[] buildScanfWidthLimit(long shellVaddr,
                                           long scanfTargetVaddr,
                                           long resumeVaddr,
                                           int widthChars) {
            if (widthChars <= 0 || widthChars > 9999) {
                throw new IllegalArgumentException("unsupported scanf width");
            }
            String fmt = "%" + widthChars + "s";
            byte[] lit = (fmt + "\0").getBytes(java.nio.charset.StandardCharsets.US_ASCII);

            ByteArray out = new ByteArray(128);

            // Preserve caller-saved regs we touch. Keep alignment (4 pushes => rsp%16 unchanged).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x57); // push rdi
            out.put((byte) 0x56); // push rsi
            out.put((byte) 0x41);
            out.put((byte) 0x53); // push r11

            // lea rdi, [rip+disp32]  (rdi = "%<width>s")
            int leaOff = out.size();
            out.put((byte) 0x48);
            out.put((byte) 0x8D);
            out.put((byte) 0x3D);
            out.putIntLE(0); // disp32 placeholder

            // call scanf_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // rel32 placeholder

            // restore regs
            out.put((byte) 0x41);
            out.put((byte) 0x5B); // pop r11
            out.put((byte) 0x5E); // pop rsi
            out.put((byte) 0x5F); // pop rdi
            out.put((byte) 0x58); // pop rax

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0); // rel32 placeholder

            int litOff = out.size();
            for (byte b : lit) {
                out.put(b);
            }

            if (shellVaddr != 0) {
                // Patch lea rip disp32 to literal.
                int leaLen = 7;
                long next = shellVaddr + leaOff + leaLen;
                long litAddr = shellVaddr + litOff;
                long delta = litAddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }
            if (shellVaddr != 0 && scanfTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, scanfTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            return out.toByteArray();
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
