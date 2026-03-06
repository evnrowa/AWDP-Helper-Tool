package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.TypeDef;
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
    private static final boolean PATCH_IR_ENABLE = Boolean.getBoolean("awdp.patchir.enable");

    static int previewChainedBodySizeBytes(PatchPlan plan) {
        if (plan == null) {
            return 0;
        }

        switch (plan.kind) {
            case MEMCPY_CLAMP_LEN:
                return X64Shellcode.sizeMemcpyClampLen();
            case STRCPY_CLAMP_REPMOVSB:
                return X64Shellcode.sizeStrcpyClampRepMovsb();
            case SCANF_WIDTH_LIMIT: {
                int width = Math.max(1, plan.bufSize - 1);
                return X64Shellcode.sizeScanfWidthLimit(width);
            }
            case GETS_TO_READ:
                return X64Shellcode.sizeSyscallRead(true);
            case SCANF_S_TO_READ:
                return X64Shellcode.sizeSyscallRead(false);
            default:
                return 0;
        }
    }

    static byte[] previewChainedBodyBytes(PatchPlan plan, long shellVaddr, long targetVaddr) throws IOException {
        if (plan == null) {
            return new byte[0];
        }

        switch (plan.kind) {
            case MEMCPY_CLAMP_LEN:
                return X64Shellcode.buildMemcpyClampLen(shellVaddr, targetVaddr, plan.resumeElfVaddr, plan.bufSize);
            case STRCPY_CLAMP_REPMOVSB:
                return X64Shellcode.buildStrcpyClampRepMovsb(shellVaddr, targetVaddr, plan.resumeElfVaddr, plan.bufSize);
            case SCANF_WIDTH_LIMIT: {
                int width = Math.max(1, plan.bufSize - 1);
                return X64Shellcode.buildScanfWidthLimit(shellVaddr, targetVaddr, plan.resumeElfVaddr, width);
            }
            case GETS_TO_READ:
                return X64Shellcode.buildSyscallRead(shellVaddr, plan.resumeElfVaddr, plan.bufSize, true);
            case SCANF_S_TO_READ:
                return X64Shellcode.buildSyscallRead(shellVaddr, plan.resumeElfVaddr, plan.bufSize, false);
            default:
                return new byte[0];
        }
    }

    /**
     * Plans a trampoline patch that replaces strcpy(dst, src) with a safe bounded copy:
     * - clears DF (cld) before REP string ops
     * - early returns when dst_size==0
     * - computes src length via repne scasb (no external strlen)
     * - copies min(strlen(src), dst_size-1) bytes and NUL-terminates
     * - returns original dst in RAX
     */
    public PatchAttempt planStrcpyClampRepMovsb(Program program,
                                               File originalElf,
                                               Function function,
                                               HighFunction highFunction,
                                               PcodeOpAST callOp,
                                               Address callAddr,
                                               PointerSliceAnalyzer sliceAnalyzer) {
        if (program == null || originalElf == null || function == null || highFunction == null || callOp == null || callAddr == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        maybePrintBuildTag();

        // CALL inputs: [0]=callee, [1]=dst, [2]=src
        if (callOp.getNumInputs() < 3) {
            return PatchAttempt.fail("strcpy arg count not supported");
        }
        Varnode dstVn = callOp.getInput(1);
        if (dstVn == null) {
            return PatchAttempt.fail("missing dst arg");
        }
        if (isPointerValueFromLoad(dstVn)) {
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }

        BufferInfo buf = resolveBuffer(program, function, highFunction, sliceAnalyzer, callOp, dstVn);
        if (!buf.ok) {
            return PatchAttempt.fail(buf.reason);
        }
        if (!isTrueArray(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }
        if (buf.size <= 0) {
            return PatchAttempt.fail("buf_size_unknown");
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
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return PatchAttempt.fail("cannot resolve target");
        }

        long hookElfVaddr = callAddr.getOffset() - addressDelta;
        long resumeElfVaddr = resume.getOffset() - addressDelta;
        long targetElfVaddr = target.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || targetElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        int shellSize;
        try {
            shellSize = X64Shellcode.sizeStrcpyClampRepMovsb();
        } catch (IllegalArgumentException ex) {
            return PatchAttempt.fail(ex.getMessage());
        }

        int injectOffInEh = alignUp(0, 8);
        if ((long) injectOffInEh + (long) shellSize > ehFrame.size) {
            return PatchAttempt.fail(".eh_frame too small for overwrite injection");
        }
        long shellElfVaddr = ehFrame.addr + (long) injectOffInEh;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        int jmpOff = X64Shellcode.jmpSiteOffsetStrcpyClampRepMovsb();
        if (jmpOff < 0) {
            return PatchAttempt.fail("shellcode template missing jmp site");
        }
        if (!X64.fitsRel32(shellElfVaddr + jmpOff, resumeElfVaddr, 5) ||
                !X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5)) {
            return PatchAttempt.fail("rel32 out of range");
        }

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB,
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
        return PatchAttempt.ok(plan, "STRCPY_CLAMP_REPMOVSB");
    }

    public PatchAttemptResult planStrcpyClampRepMovsbResult(Program program,
                                                            File originalElf,
                                                            Function function,
                                                            HighFunction highFunction,
                                                            PcodeOpAST callOp,
                                                            Address callAddr,
                                                            PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planStrcpyClampRepMovsb(program, originalElf, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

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

    private static PatchAttemptResult asResult(PatchAttempt attempt) {
        return attempt != null ? PatchAttemptResult.of(attempt.plan, attempt.reason) : PatchAttemptResult.of(null, "patch_attempt_null");
    }

    public static final class ReadSemantics {
        public boolean bufOk;
        public String bufLocation;      // STACK / GLOBAL / null
        public Integer bufSize;         // bytes, if known
        public Integer bufObjectSize;   // full object size, if known
        public Integer bufRemaining;    // remaining bytes from writeStart, if known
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
        StackLayout layout = null;
        if (site.highFunction != null) {
            if (DebugFlags.PATCH_DEBUG) {
                int hfId = System.identityHashCode(site.highFunction);
                System.err.println("[stacklayout] read_hf_id=" + hfId + " function=" + site.function.getName());
            }
            java.util.Set<Long> observedBases = collectObservedStackBases(site.highFunction, program, site.function);
            layout = StackLayout.fromHighFunction(program, site.function, site.highFunction)
                    .withObservedStackBases(observedBases);
        } else if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stacklayout] build skipped: highFunction=null");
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
            if ("buf_size_unknown".equals(buf.reason) && layout != null) {
                StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
                if (loc.getKind() == StorageLocation.Kind.STACK) {
                    long start = loc.getStackOffSigned();
                    StackObject local = layout.resolveLocalByStart(start);
                    if (local != null && local.sizeBytes > 0) {
                        long remaining = local.endOffsetExclusive() - start;
                        String hexSize = "0x" + Integer.toHexString(local.sizeBytes);
                        String hexRemain = remaining > 0 ? ("0x" + Long.toHexString(remaining)) : "0x0";
                        if (DebugFlags.PATCH_DEBUG) {
                            System.err.println("[stacklayout] remaining=0x" + Long.toHexString(Math.max(0, remaining)) +
                                    " nbytes=" + (nbc.ok ? ("0x" + Long.toHexString(nbc.value)) : "?") +
                                    " overflow=" + (nbc.ok && nbc.value > remaining));
                        }
                        out.bufOk = true;
                        out.bufLocation = "STACK";
                        out.bufSize = (int) Math.max(0, remaining);
                        out.bufObjectSize = local.sizeBytes;
                        out.bufRemaining = (int) Math.max(0, remaining);
                        out.bufSizeProof = (local.inferred ? "fallback_interval" : "resolved_local") +
                                ":" + local.name + " obj=" + hexSize + " remain=" + hexRemain +
                                " start=" + formatSignedHex(start);
                        out.bufRejectReason = null;
                        return out;
                    }
                }
            }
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
        out.bufObjectSize = buf.objectSize > 0 ? buf.objectSize : null;
        out.bufRemaining = buf.remaining > 0 ? buf.remaining : null;
        out.bufSizeProof = buf.sizeProof;
        return out;
    }

    private static java.util.Set<Long> collectObservedStackBases(HighFunction hf, Program program, Function function) {
        java.util.Set<Long> bases = new java.util.HashSet<>();
        if (hf == null) {
            return bases;
        }
        java.util.Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            int n = op.getNumInputs();
            for (int i = 0; i < n; i++) {
                Varnode vn = op.getInput(i);
                Long off = stackOffsetFromVarnode(program, function, vn);
                if (off != null) {
                    bases.add(off);
                }
            }
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stacklayout] observed_bases: " + formatSignedOffsetSet(bases));
        }
        return bases;
    }

    private static Long stackOffsetFromVarnode(Program program, Function function, Varnode vn) {
        if (program == null || function == null || vn == null) {
            return null;
        }
        Address a = vn.getAddress();
        if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
            return a.getOffset();
        }
        PcodeOp def = vn.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_ADD && opc != PcodeOp.INT_SUB) {
            return null;
        }
        Varnode base = def.getInput(0);
        Varnode off = def.getInput(1);
        if (base == null || off == null || !base.isRegister() || !off.isConstant()) {
            return null;
        }
        Register r = program.getRegister(base);
        if (r == null || !isLikelyStackBaseRegName(r.getName())) {
            return null;
        }
        long signedOff = signExtendConst(off);
        return opc == PcodeOp.INT_SUB ? -signedOff : signedOff;
    }

    private static String formatSignedOffsetSet(java.util.Set<Long> bases) {
        if (bases == null || bases.isEmpty()) {
            return "[]";
        }
        java.util.ArrayList<Long> list = new java.util.ArrayList<>(bases);
        java.util.Collections.sort(list);
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(formatSignedHex(list.get(i)));
        }
        sb.append("]");
        return sb.toString();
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
        if (!buf.ok) {
            if ("buf_is_pointer_not_array".equals(buf.reason) && isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            if (DebugFlags.PATCH_DEBUG && "buf_is_pointer_not_array".equals(buf.reason)) {
                System.err.println("[legacy-branch-hit] buf is pointer not array (resolveBuffer)");
                dumpDefChain(bufVn, 0);
            }
            // If buffer size is unknown, try StackLayout start-based resolution using the same HighFunction.
            if ("buf_size_unknown".equals(buf.reason) && site.highFunction != null) {
                StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, site.callOp);
                if (loc.getKind() == StorageLocation.Kind.STACK) {
                    StackLayout layout = StackLayout.fromHighFunction(program, site.function, site.highFunction)
                            .withObservedStackBases(collectObservedStackBases(site.highFunction, program, site.function));
                    long start = loc.getStackOffSigned();
                    StackObject local = layout.resolveLocalByStart(start);
                    if (local != null && local.sizeBytes > 0) {
                        long remaining = local.endOffsetExclusive() - start;
                        String hexSize = "0x" + Integer.toHexString(local.sizeBytes);
                        String hexRemain = remaining > 0 ? ("0x" + Long.toHexString(remaining)) : "0x0";
                        buf = BufferInfo.ok("STACK",
                            local.sizeBytes,
                            local.sizeBytes,
                            (int) Math.max(0, remaining),
                                (local.inferred ? "fallback_interval" : "resolved_local") +
                                        ":" + local.name + " obj=" + hexSize + " remain=" + hexRemain +
                                        " start=" + formatSignedHex(start),
                                (int) start, 0);
                    }
                }
            }
            if (!buf.ok) {
                return PatchAttempt.fail(buf.reason);
            }
        }
        if (!isAcceptableReadTarget(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }
        NbyteConst nbyteConst = resolveNbyteConst(nbyteVn);
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[patch] gate mode=READ_CLAMP_IMM bufSizeKnown=" + (buf.size > 0) +
                    " bufSize=0x" + Integer.toHexString(Math.max(0, buf.size)) +
                    " remaining=0x" + Integer.toHexString(Math.max(0, buf.remaining)) +
                    " nbytes=" + (nbyteConst.ok ? ("0x" + Long.toHexString(nbyteConst.value)) : "?") +
                    " nbytesProof=" + (nbyteConst.ok ? nbyteConst.proof : "unknown") +
                    " dst=" + (buf.location != null ? buf.location : "unknown"));
        }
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
        return PatchAttempt.ok(plan, "READ_CLAMP_IMM");
    }

    public PatchAttemptResult planReadClampResult(Program program,
                                                  File originalElf,
                                                  ReadCallLocator.CallSite site,
                                                  PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planReadClamp(program, originalElf, site, sliceAnalyzer));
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

    public PatchAttemptResult planGetsToReadResult(Program program,
                                                   File originalElf,
                                                   GetsCallLocator.CallSite site,
                                                   PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planGetsToRead(program, originalElf, site, sliceAnalyzer));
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

    public PatchAttemptResult planScanfToReadResult(Program program,
                                                    File originalElf,
                                                    ScanfCallLocator.CallSite site,
                                                    PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planScanfToRead(program, originalElf, site, sliceAnalyzer));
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
            if (!buf.ok) {
                return PatchAttempt.fail(buf.reason);
            }
        }

        // For "%s", treat the destination as a C-string buffer. If the decompiler has merged
        // multiple locals into a composite at this exact base, prefer the leading 1-byte array
        // component at offset 0 (e.g. char buf[0x40]) when present.
        if (buf.ok && "STACK".equals(buf.location) && site.highFunction != null) {
            Integer refined = refineScanfStringStackBufferSize(program, site.function, site.highFunction, buf.stackDisp);
            if (refined != null && refined > 0 && refined != buf.size) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[scanf] refine stack bufSize " + buf.size + " -> " + refined +
                            " at " + formatSignedHex(buf.stackDisp));
                }
                buf = BufferInfo.ok("STACK", refined, refined, refined,
                        (buf.sizeProof != null ? (buf.sizeProof + "+leading_byte_array") : "leading_byte_array"),
                        buf.stackDisp, buf.globalElfVaddr);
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

        if (DebugFlags.PATCH_DEBUG) {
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
        return PatchAttempt.ok(plan, "SCANF_WIDTH_LIMIT");
    }

    public PatchAttemptResult planScanfWidthLimitResult(Program program,
                                                        File originalElf,
                                                        ScanfCallLocator.CallSite site,
                                                        PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planScanfWidthLimit(program, originalElf, site, sliceAnalyzer));
    }

    /**
     * Plans a trampoline patch that clamps memcpy-like length (RDX) to the destination buffer size.
     *
     * <p>Hard rules:
     * <ul>
     *   <li>Destination buffer size must be deterministically known (no guesses/fallback sizes).</li>
     *   <li>Only true arrays are patchable (reject pointer buffers).</li>
     * </ul>
     */
    public PatchAttempt planMemcpyClampLen(Program program,
                                           File originalElf,
                                           Function function,
                                           HighFunction highFunction,
                                           PcodeOpAST callOp,
                                           Address callAddr,
                                           PointerSliceAnalyzer sliceAnalyzer) {
        if (program == null || originalElf == null || function == null || highFunction == null || callOp == null || callAddr == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        maybePrintBuildTag();
        // CALL inputs: [0]=callee, [1]=dst, [2]=src, [3]=len
        if (callOp.getNumInputs() < 4) {
            return PatchAttempt.fail("memcpy arg count not supported");
        }

        Varnode dstVn = callOp.getInput(1);
        if (dstVn == null) {
            return PatchAttempt.fail("missing dst arg");
        }

        // Reject pointer buffers (e.g. char *dst loaded from memory).
        if (isPointerValueFromLoad(dstVn)) {
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }

        BufferInfo buf = resolveBuffer(program, function, highFunction, sliceAnalyzer, callOp, dstVn);
        if (!buf.ok) {
            return PatchAttempt.fail(buf.reason);
        }
        if (!isTrueArray(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }
        if (buf.size <= 0) {
            return PatchAttempt.fail("buf_size_unknown");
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
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return PatchAttempt.fail("cannot resolve target");
        }

        long hookElfVaddr = callAddr.getOffset() - addressDelta;
        long resumeElfVaddr = resume.getOffset() - addressDelta;
        long targetElfVaddr = target.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || targetElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        int shellSize;
        try {
            shellSize = X64Shellcode.sizeMemcpyClampLen();
        } catch (IllegalArgumentException ex) {
            return PatchAttempt.fail(ex.getMessage());
        }
        int injectOffInEh = alignUp(0, 8);
        if ((long) injectOffInEh + (long) shellSize > ehFrame.size) {
            return PatchAttempt.fail(".eh_frame too small for overwrite injection");
        }
        long shellElfVaddr = ehFrame.addr + (long) injectOffInEh;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        int callOff = X64Shellcode.callSiteOffsetMemcpyClampLen();
        int jmpOff = X64Shellcode.jmpSiteOffsetMemcpyClampLen();
        if (callOff < 0 || jmpOff < 0) {
            return PatchAttempt.fail("shellcode template missing call/jmp site");
        }
        if (!X64.fitsRel32(shellElfVaddr + callOff, targetElfVaddr, 5) ||
                !X64.fitsRel32(shellElfVaddr + jmpOff, resumeElfVaddr, 5) ||
                !X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5)) {
            return PatchAttempt.fail("rel32 out of range");
        }

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.MEMCPY_CLAMP_LEN,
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
        return PatchAttempt.ok(plan, "MEMCPY_CLAMP_LEN");
    }

    public PatchAttemptResult planMemcpyClampLenResult(Program program,
                                                       File originalElf,
                                                       Function function,
                                                       HighFunction highFunction,
                                                       PcodeOpAST callOp,
                                                       Address callAddr,
                                                       PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planMemcpyClampLen(program, originalElf, function, highFunction, callOp, callAddr, sliceAnalyzer));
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
        if (!buf.ok) {
            if ("buf_is_pointer_not_array".equals(buf.reason) && isMallocLikeValue(program, bufVn)) {
                return PatchAttempt.fail("ptr_buffer_size_unknown_malloc");
            }
            if (DebugFlags.PATCH_DEBUG && "buf_is_pointer_not_array".equals(buf.reason)) {
                System.err.println("[legacy-branch-hit] buf is pointer not array (resolveBuffer)");
                dumpDefChain(bufVn, 0);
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
        return PatchAttempt.ok(plan, kind.name());
    }

    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing input");
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM || plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_IMM) {
            return applyReadClamp(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            return applyTrampolineScanfWidthLimit(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN) {
            return applyTrampolineMemcpyClampLen(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            return applyTrampolineStrcpyClampRepMovsb(originalElf, plan);
        }
        if (plan.kind != PatchPlan.Kind.GETS_TO_READ && plan.kind != PatchPlan.Kind.SCANF_S_TO_READ) {
            throw new IOException("wrong patch plan kind");
        }
        return applyTrampolineSyscallRead(originalElf, plan);
    }

    private File applyTrampolineStrcpyClampRepMovsb(File originalElf, PatchPlan plan) throws IOException {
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
        long targetVaddr = plan.freeElfVaddr;
        if (targetVaddr == 0 && plan.freeTarget != null) {
            targetVaddr = plan.freeTarget.getOffset() - plan.addressDelta;
        }
        if (targetVaddr <= 0) {
            throw new IOException("cannot resolve strcpy target vaddr");
        }

        final long targetVaddrFinal = targetVaddr;
        final long resumeVaddrFinal = resumeVaddr;

        int hookLen = plan.hookInstructionLength;
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);

        long instanceId = PatchChainManager.patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Ensure the PT_LOAD flags that map .eh_frame include RX (PF_R|PF_X, no PF_W).
            int desiredFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            if (desiredFlags != load.flags) {
                ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
                flagsBuf.putInt(desiredFlags).flip();
                ch.write(flagsBuf, load.flagsFieldFileOffset());
            }

            // (2) Append patch body as a single arena entry.
            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return X64Shellcode.sizeStrcpyClampRepMovsb();
                        }

                        @Override
                        public byte[] build(long shellVaddr) throws IOException {
                            return X64Shellcode.buildStrcpyClampRepMovsb(shellVaddr, targetVaddrFinal, resumeVaddrFinal, plan.bufSize);
                        }
                    });

            // (3) Overwrite the original call with a rel32 jmp to the injected stub.
            byte[] jmp = X64.jmpRel32(hookVaddr, body.codeVa);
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

    /**
     * Plans an in-place patch that rewrites the immediate length fed into RDX for memcpy-like calls.
     *
     * <p>Hard rules:
     * <ul>
     *   <li>Destination buffer size must be deterministically known (no guesses/fallback sizes).</li>
     *   <li>Length must be a constant that is materialized as an immediate into RDX.</li>
     *   <li>No trampolines and no control-flow changes.</li>
     * </ul>
     */
    public PatchAttempt planMemcpyClampImm(Program program,
                                          File originalElf,
                                          Function function,
                                          HighFunction highFunction,
                                          PcodeOpAST callOp,
                                          Address callAddr,
                                          PointerSliceAnalyzer sliceAnalyzer) {
        if (program == null || originalElf == null || function == null || highFunction == null || callOp == null || callAddr == null || sliceAnalyzer == null) {
            return PatchAttempt.fail("missing input");
        }
        maybePrintBuildTag();
        // CALL inputs: [0]=callee, [1]=dst, [2]=src, [3]=len
        if (callOp.getNumInputs() < 4) {
            return PatchAttempt.fail("memcpy arg count not supported");
        }

        Varnode dstVn = callOp.getInput(1);
        Varnode lenVn = callOp.getInput(3);
        if (dstVn == null) {
            return PatchAttempt.fail("missing dst arg");
        }
        if (lenVn == null) {
            return PatchAttempt.fail("len_not_constant");
        }

        // Reject pointer buffers.
        if (isPointerValueFromLoad(dstVn)) {
            return PatchAttempt.fail("buf_is_pointer_not_array");
        }

        BufferInfo buf = resolveBuffer(program, function, highFunction, sliceAnalyzer, callOp, dstVn);
        if (!buf.ok) {
            return PatchAttempt.fail(buf.reason);
        }
        if (!isTrueArray(buf)) {
            return PatchAttempt.fail("buf_is_not_true_array");
        }
        if (buf.size <= 0) {
            return PatchAttempt.fail("buf_size_unknown");
        }

        Long constLen = LenUserControlAnalyzer.tryEvalConstForMemcpyLen(lenVn);
        if (constLen == null) {
            return PatchAttempt.fail("len_not_constant");
        }
        if (constLen < 0) {
            // Unsigned wrap => huge; we cannot safely rewrite to a meaningful value without proving the original immediate.
            return PatchAttempt.fail("len_not_constant");
        }
        if (constLen <= buf.size) {
            return PatchAttempt.fail("len_leq_buf_size");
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
            return PatchAttempt.fail("len_not_constant");
        }
        if ((imm.value & 0xffff_ffffL) != (constLen & 0xffff_ffffL)) {
            return PatchAttempt.fail("len_not_constant");
        }

        long clampElfVaddr = imm.insnAddr.getOffset() - addressDelta;
        if (clampElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        Address resume = resolveResumeAddress(program, callAddr);
        long resumeElfVaddr = resume.getOffset() - addressDelta;
        if (resumeElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        PatchPlan plan = new PatchPlan(
            PatchPlan.Kind.MEMCPY_CLAMP_IMM,
            callAddr,
            resume,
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
            PatchPlan.StoreClearMode.BY_INDEX,
            null,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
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
        return PatchAttempt.ok(plan, "MEMCPY_CLAMP_IMM");
    }

    public PatchAttemptResult planMemcpyClampImmResult(Program program,
                                                       File originalElf,
                                                       Function function,
                                                       HighFunction highFunction,
                                                       PcodeOpAST callOp,
                                                       Address callAddr,
                                                       PointerSliceAnalyzer sliceAnalyzer) {
        return asResult(planMemcpyClampImm(program, originalElf, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    private File applyTrampolineMemcpyClampLen(File originalElf, PatchPlan plan) throws IOException {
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
        long targetVaddr = plan.freeElfVaddr;
        if (targetVaddr == 0 && plan.freeTarget != null) {
            targetVaddr = plan.freeTarget.getOffset() - plan.addressDelta;
        }
        if (targetVaddr <= 0) {
            throw new IOException("cannot resolve memcpy target vaddr");
        }

        final long targetVaddrFinal = targetVaddr;
        final long resumeVaddrFinal = resumeVaddr;

        int hookLen = plan.hookInstructionLength;
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);

        long instanceId = PatchChainManager.patchInstanceId(plan);

        final org.awdp.helper.patchir.PatchBackend irBackend;
        final org.awdp.helper.patchir.ArchTraits irTraits;
        if (PATCH_IR_ENABLE) {
            org.awdp.helper.patchir.PatchRouter.RouteResult route = new org.awdp.helper.patchir.PatchRouter().route(null, elf);
            if (!route.isOk()) {
                throw new IOException("patch-ir route failed: " + route.reason);
            }
            irBackend = route.backend;
            irTraits = route.traits;
        } else {
            irBackend = null;
            irTraits = null;
        }

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Ensure the PT_LOAD flags that map .eh_frame include RX (PF_R|PF_X, no PF_W).
            int desiredFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            if (desiredFlags != load.flags) {
                ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
                flagsBuf.putInt(desiredFlags).flip();
                ch.write(flagsBuf, load.flagsFieldFileOffset());
            }

            // (2) Append patch body as a single arena entry (minimal: no dispatcher/node chain).
            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            if (PATCH_IR_ENABLE) {
                                org.awdp.helper.patchir.PatchIrProgram ir = org.awdp.helper.patchir.PatchIrBuilder
                                        .buildMemcpyClampLen(plan, targetVaddrFinal, resumeVaddrFinal);
                                return irBackend.estimateSize(ir, irTraits);
                            }
                            return X64Shellcode.sizeMemcpyClampLen();
                        }

                        @Override
                        public byte[] build(long shellVaddr) throws IOException {
                            if (PATCH_IR_ENABLE) {
                                org.awdp.helper.patchir.PatchIrProgram ir = org.awdp.helper.patchir.PatchIrBuilder
                                        .buildMemcpyClampLen(plan, targetVaddrFinal, resumeVaddrFinal);
                                return irBackend.emit(ir, irTraits, shellVaddr).body;
                            }
                            return X64Shellcode.buildMemcpyClampLen(shellVaddr, targetVaddrFinal, resumeVaddrFinal, plan.bufSize);
                        }
                    });

            // (3) Overwrite the original call with a rel32 jmp to the injected stub.
            byte[] jmp = X64.jmpRel32(hookVaddr, body.codeVa);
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

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        long hookVaddr = plan.hookElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        long targetVaddr = plan.freeElfVaddr;
        if (targetVaddr == 0 && plan.freeTarget != null) {
            targetVaddr = plan.freeTarget.getOffset() - plan.addressDelta;
        }
        if (targetVaddr <= 0) {
            throw new IOException("cannot resolve scanf target vaddr");
        }

        final long targetVaddrFinal = targetVaddr;
        final long resumeVaddrFinal = resumeVaddr;

        int hookLen = plan.hookInstructionLength;
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);

        final int widthFinal = Math.max(1, plan.bufSize - 1);
        long instanceId = PatchChainManager.patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Ensure the PT_LOAD flags that map .eh_frame include RX (PF_R|PF_X, no PF_W).
            int desiredFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            if (desiredFlags != load.flags) {
                ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
                flagsBuf.putInt(desiredFlags).flip();
                ch.write(flagsBuf, load.flagsFieldFileOffset());
            }

            // (2) Append patch body as a single arena entry (minimal: no dispatcher/node chain).
            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return X64Shellcode.sizeScanfWidthLimit(widthFinal);
                        }

                        @Override
                        public byte[] build(long shellVaddr) throws IOException {
                            return X64Shellcode.buildScanfWidthLimit(shellVaddr, targetVaddrFinal, resumeVaddrFinal, widthFinal);
                        }
                    });

            // (3) Overwrite the original call with a rel32 jmp to the injected stub.
            byte[] jmp = X64.jmpRel32(hookVaddr, body.codeVa);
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

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        long hookVaddr = plan.hookElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;

        int hookLen = plan.hookInstructionLength;
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);

        boolean bufInRdi = plan.kind == PatchPlan.Kind.GETS_TO_READ;
        long instanceId = PatchChainManager.patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // (1) Ensure the PT_LOAD flags that map .eh_frame include RX (PF_R|PF_X, no PF_W).
            int desiredFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            if (desiredFlags != load.flags) {
                ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
                flagsBuf.putInt(desiredFlags).flip();
                ch.write(flagsBuf, load.flagsFieldFileOffset());
            }

            // (2) Append patch body as a single arena entry (minimal: no dispatcher/node chain).
            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return X64Shellcode.sizeSyscallRead(bufInRdi);
                        }

                        @Override
                        public byte[] build(long shellVaddr) throws IOException {
                            return X64Shellcode.buildSyscallRead(shellVaddr, resumeVaddr, plan.bufSize, bufInRdi);
                        }
                    });

            // (3) Overwrite the original call with a rel32 jmp to the injected stub.
            byte[] jmp = X64.jmpRel32(hookVaddr, body.codeVa);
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

    @SuppressWarnings("unused")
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

    @SuppressWarnings("unused")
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
                System.err.printf("[stack-resolve/v2] isStack=%s off=%s size=%s proof=%s%n",
                        true,
                        formatSignedHex(stackExpr.stackOff),
                        (b != null && b.ok) ? ("0x" + Integer.toHexString(b.size)) : "?",
                        (b != null && b.ok) ? (stackExpr.proof + "+" + b.sizeProof) : stackExpr.proof);
            }
            return b;
        }

        StorageLocation loc = sliceAnalyzer.resolveStorage(bufVn, callOp);
        if (loc.getKind() == StorageLocation.Kind.STACK) {
            long stackOff = loc.getStackOffSigned();
            BufferInfo b = resolveStackObject(program, function, highFunction, stackOff, "slice_stack", true);
            if (DebugFlags.PATCH_DEBUG) {
                System.err.printf("[stack-resolve/v2] isStack=%s off=%s size=%s proof=%s%n",
                        true,
                        formatSignedHex(stackOff),
                        (b != null && b.ok) ? ("0x" + Integer.toHexString(b.size)) : "?",
                        (b != null && b.ok) ? ("slice_stack+" + b.sizeProof) : "slice_stack");
            }
            return b;
        }
        if (loc.getKind() == StorageLocation.Kind.GLOBAL) {
            return resolveGlobalArray(program, loc);
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stack-resolve/v2] isStack=false proof=resolveBuffer_fallback_to_non_stack");
        }
        return BufferInfo.no("buf_is_pointer_not_array");
    }

    private static boolean isPointerSlot(Program program, Function function, StorageLocation loc) {
        if (program == null || function == null || loc == null) {
            return false;
        }
        if (loc.getKind() == StorageLocation.Kind.STACK) {
            long stackOff = loc.getStackOffSigned();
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

        // Hard requirement: stack write sinks must resolve the destination via the existing
        // stack object analyzer (StackLayout). Do not use scalar pseudo-locals.
        if (highFunction != null) {
            StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
            StackObject best = null;
            if (layout != null && !layout.isEmpty()) {
                for (StackObject obj : layout.getObjects()) {
                    if (obj == null || obj.inferred || obj.sizeBytes <= 0) {
                        continue;
                    }
                    if (obj.stackOffset != stackOff) {
                        continue;
                    }
                    if (best == null) {
                        best = obj;
                        continue;
                    }
                    // Prefer array-typed locals, then prefer the most specific exact-base object.
                    boolean objIsArray = obj.dataType instanceof Array;
                    boolean bestIsArray = best.dataType instanceof Array;
                    if (objIsArray && !bestIsArray) {
                        best = obj;
                        continue;
                    }
                    if (objIsArray == bestIsArray && obj.sizeBytes < best.sizeBytes) {
                        best = obj;
                    }
                }
            }
            if (best != null) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[read] resolved STACK:" + formatSignedHex(stackOff) + " -> local " +
                            (best.name != null ? best.name : "unknown") + ", size=" + best.sizeBytes);
                }
                return BufferInfo.ok("STACK", best.sizeBytes, best.sizeBytes, best.sizeBytes,
                        "stacklayout_local", (int) stackOff, 0);
            }
            // When HighFunction is available but no precise local symbol matches this stack address,
            // do not guess sizes for overflow decisions. Precision > recall.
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
                        return BufferInfo.ok("STACK", len * es, len * es, len * es,
                                "decompiler_local_var", (int) stackOff, 0);
                    }
                    if (sizeBytes <= 0) {
                        return BufferInfo.no("buf_size_unknown");
                    }
                    return BufferInfo.ok("STACK", sizeBytes, sizeBytes, sizeBytes,
                            "stack_var_length", (int) stackOff, 0);
                }
            }
        } catch (Exception ignored) {
            return BufferInfo.no("buf_size_unknown");
        }
        return BufferInfo.no("buf_size_unknown");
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
                            System.err.println("[stack-fastpath] op=PTRSUB baseReg=" + rn +
                                    " stackOff=" + formatSignedHex(stackOff) +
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
                                System.err.println("[stack-fastpath] op=INT_ADD baseReg=RSP" +
                                        " stackOff=" + formatSignedHex(stackOff) +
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
                            System.err.println("[stack-fastpath] op=INT_ADD baseReg=RBP" +
                                    " stackOff=" + formatSignedHex(stackOff) +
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

    @SuppressWarnings("unused")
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
                    return BufferInfo.ok("GLOBAL", size, size, size, "data_type", 0, a.getOffset());
                }
            }
        }

        // Optional: infer an upper bound using the next primary symbol address.
        Integer upper = inferGlobalUpperBoundFromNextSymbol(program, a);
        if (upper != null && upper > 0) {
            return BufferInfo.partial("GLOBAL", upper, upper, upper,
                    "symbol_gap_upper_bound", "buf_size_upper_bound_only", 0, a.getOffset());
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
            // STACK reads: accept only sizes derived from stack locals, not heuristics.
            return buf.size > 0 && buf.sizeProof != null;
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

    private static Integer refineScanfStringStackBufferSize(Program program,
                                                           Function function,
                                                           HighFunction highFunction,
                                                           int stackOff) {
        if (program == null || function == null || highFunction == null) {
            return null;
        }
        StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
        if (layout == null || layout.isEmpty()) {
            return null;
        }
        Integer bestLead = null;
        int bestLeadContainerSize = -1;
        for (StackObject obj : layout.getObjects()) {
            if (obj == null || obj.inferred || obj.sizeBytes <= 0) {
                continue;
            }
            if (obj.stackOffset != stackOff) {
                continue;
            }
            Integer lead = tryExtractLeadingByteArraySize(obj.dataType);
            if (DebugFlags.PATCH_DEBUG) {
                String dtName;
                try {
                    dtName = obj.dataType != null ? obj.dataType.getName() : "<null>";
                } catch (Exception ignored) {
                    dtName = "<error>";
                }
                String dtCls = obj.dataType != null ? obj.dataType.getClass().getSimpleName() : "null";
                int dtLen = dataTypeSize(obj.dataType);
                System.err.println("[scanf-refine] candidate off=" + formatSignedHex(obj.stackOffset) +
                        " size=0x" + Integer.toHexString(obj.sizeBytes) +
                        " storage=" + (obj.storage != null ? obj.storage : "null") +
                        " dt=" + dtCls + ":" + dtName + " len=" + dtLen +
                        " leadByteArray=" + (lead != null ? ("0x" + Integer.toHexString(lead)) : "<none>"));
            }
            if (lead == null || lead < 2) {
                continue;
            }
            if (lead > obj.sizeBytes) {
                continue;
            }
            // Prefer the largest leading byte-array size we can prove at this exact base.
            if (bestLead == null || lead > bestLead || (lead.equals(bestLead) && obj.sizeBytes > bestLeadContainerSize)) {
                bestLead = lead;
                bestLeadContainerSize = obj.sizeBytes;
            }
        }
        return bestLead;
    }

    private static Integer tryExtractLeadingByteArraySize(DataType dt) {
        DataType base = unwrapTypeDef(dt);
        if (base == null) {
            return null;
        }
        if (base instanceof Array) {
            Array a = (Array) base;
            int es = a.getElementLength();
            int n = a.getNumElements();
            if (es == 1 && n > 0) {
                return n;
            }
            return null;
        }
        if (base instanceof Composite) {
            Composite c = (Composite) base;
            Integer best = null;
            int ncomp;
            try {
                ncomp = c.getNumComponents();
            } catch (Exception ignored) {
                ncomp = 0;
            }
            for (int i = 0; i < ncomp; i++) {
                DataTypeComponent comp;
                try {
                    comp = c.getComponent(i);
                } catch (Exception ignored) {
                    continue;
                }
                if (comp == null || comp.getOffset() != 0) {
                    continue;
                }
                DataType cd = unwrapTypeDef(comp.getDataType());
                if (cd instanceof Array) {
                    Array a = (Array) cd;
                    int es = a.getElementLength();
                    int n = a.getNumElements();
                    if (es == 1 && n > 0) {
                        if (best == null || n > best) {
                            best = n;
                        }
                    }
                }
            }
            return best;
        }
        return null;
    }

    private static DataType unwrapTypeDef(DataType dt) {
        DataType cur = dt;
        int depth = 0;
        while (cur instanceof TypeDef && depth++ < 8) {
            try {
                DataType next = ((TypeDef) cur).getDataType();
                if (next == null || next == cur) {
                    break;
                }
                cur = next;
            } catch (Exception ignored) {
                break;
            }
        }
        return cur;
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
        @SuppressWarnings("unused")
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
        final int objectSize;
        final int remaining;
        final String sizeProof;
        final int stackDisp;
        final long globalElfVaddr;

        private BufferInfo(boolean ok,
                           String reason,
                           String location,
                           int size,
                           int objectSize,
                           int remaining,
                           String sizeProof,
                           int stackDisp,
                           long globalElfVaddr) {
            this.ok = ok;
            this.reason = reason;
            this.location = location;
            this.size = size;
            this.objectSize = objectSize;
            this.remaining = remaining;
            this.sizeProof = sizeProof;
            this.stackDisp = stackDisp;
            this.globalElfVaddr = globalElfVaddr;
        }

        static BufferInfo ok(String location,
                             int size,
                             int objectSize,
                             int remaining,
                             String sizeProof,
                             int stackDisp,
                             long globalElfVaddr) {
            return new BufferInfo(true, null, location, size, objectSize, remaining, sizeProof, stackDisp, globalElfVaddr);
        }

        static BufferInfo partial(String location,
                                  int size,
                                  int objectSize,
                                  int remaining,
                                  String sizeProof,
                                  String reason,
                                  int stackDisp,
                                  long globalElfVaddr) {
            return new BufferInfo(false, reason, location, size, objectSize, remaining, sizeProof, stackDisp, globalElfVaddr);
        }

        static BufferInfo no(String reason) {
            return new BufferInfo(false, reason, null, 0, 0, 0, null, 0, 0);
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

    public static final class X64Shellcode {
        static int sizeSyscallRead(boolean bufInRdi) {
            return buildSyscallRead(0, 0, 0, bufInRdi).length;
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

        public static int sizeMemcpyClampLen() {
            return buildMemcpyClampLen(0, 0, 0, 0).length;
        }

        static int callSiteOffsetMemcpyClampLen() {
            return indexOfOpcode(buildMemcpyClampLen(0, 0, 0, 0), (byte) 0xE8);
        }

        static int jmpSiteOffsetMemcpyClampLen() {
            return indexOfOpcode(buildMemcpyClampLen(0, 0, 0, 0), (byte) 0xE9);
        }

        static int sizeStrcpyClampRepMovsb() {
            return buildStrcpyClampRepMovsb(0, 0, 0, 0).length;
        }

        static int jmpSiteOffsetStrcpyClampRepMovsb() {
            return indexOfOpcode(buildStrcpyClampRepMovsb(0, 0, 0, 0), (byte) 0xE9);
        }

        static byte[] buildStrcpyClampRepMovsb(long shellVaddr,
                               long strcpyTargetVaddr,
                               long resumeVaddr,
                               int dstSize) {
            if (dstSize < 0) {
                throw new IllegalArgumentException("unsupported dst size");
            }

            // Template uses dstSize==0 for sizing/offset discovery.
            ByteArray out = new ByteArray(160);

            // Save caller-saved regs we touch. Keep alignment (6 pushes => rsp%16 unchanged).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x51); // push rcx
            out.put((byte) 0x52); // push rdx
            out.put((byte) 0x56); // push rsi
            out.put((byte) 0x57); // push rdi
            out.put((byte) 0x41);
            out.put((byte) 0x50); // push r8

            // r8 = original dst (saved)
            out.put((byte) 0x49);
            out.put((byte) 0x89);
            out.put((byte) 0xF8); // mov r8, rdi

            // if (dstSize==0) { rax=orig dst; restore; jmp resume }
            if (dstSize == 0) {
                // No runtime execution expected with dstSize==0 (planner will reject), but keep semantics correct.
            }
            // mov eax, dstSize
            out.put((byte) 0xB8);
            out.putIntLE(dstSize);
            // test eax,eax
            out.put((byte) 0x85);
            out.put((byte) 0xC0);
            // je early
            out.put((byte) 0x0F);
            out.put((byte) 0x84);
            int jeDispOff = out.size();
            out.putIntLE(0);

            // cld (DF=0) before any REP string ops.
            out.put((byte) 0xFC);

            // Compute strlen(src) using repne scasb:
            //   rcx = -1; al=0; rdi = src; repne scasb; rdx = (~rcx)-1
            out.put((byte) 0x48);
            out.put((byte) 0xC7);
            out.put((byte) 0xC1);
            out.putIntLE(0xFFFF_FFFF); // mov rcx, -1 (sign-extended)
            out.put((byte) 0x30);
            out.put((byte) 0xC0); // xor al, al
            out.put((byte) 0x48);
            out.put((byte) 0x89);
            out.put((byte) 0xF7); // mov rdi, rsi
            out.put((byte) 0xF2);
            out.put((byte) 0xAE); // repne scasb
            out.put((byte) 0x48);
            out.put((byte) 0xF7);
            out.put((byte) 0xD1); // not rcx
            out.put((byte) 0x48);
            out.put((byte) 0xFF);
            out.put((byte) 0xC9); // dec rcx
            out.put((byte) 0x48);
            out.put((byte) 0x89);
            out.put((byte) 0xCA); // mov rdx, rcx   (rdx = src_len)

            // clampLen = min(src_len, dstSize-1)
            int maxCopy = Math.max(0, dstSize - 1);
            // mov eax, maxCopy
            out.put((byte) 0xB8);
            out.putIntLE(maxCopy);
            // cmp rdx, rax
            out.put((byte) 0x48);
            out.put((byte) 0x39);
            out.put((byte) 0xC2);
            // cmova rdx, rax
            out.put((byte) 0x48);
            out.put((byte) 0x0F);
            out.put((byte) 0x47);
            out.put((byte) 0xD0);

            // Inline bounded copy: rep movsb from src->dst for rdx bytes, then write NUL.
            // restore dst/src regs for copy: rdi=orig dst, rsi=src
            out.put((byte) 0x4C);
            out.put((byte) 0x89);
            out.put((byte) 0xC7); // mov rdi, r8
            // rsi already holds src

            // mov rcx, rdx
            out.put((byte) 0x48);
            out.put((byte) 0x89);
            out.put((byte) 0xD1);
            // rep movsb
            out.put((byte) 0xF3);
            out.put((byte) 0xA4);
            // mov byte ptr [rdi], 0
            out.put((byte) 0xC6);
            out.put((byte) 0x07);
            out.put((byte) 0x00);

            // rax = original dst
            out.put((byte) 0x4C);
            out.put((byte) 0x89);
            out.put((byte) 0xC0); // mov rax, r8

            // restore regs
            out.put((byte) 0x41);
            out.put((byte) 0x58); // pop r8
            out.put((byte) 0x5F); // pop rdi
            out.put((byte) 0x5E); // pop rsi
            out.put((byte) 0x5A); // pop rdx
            out.put((byte) 0x59); // pop rcx
            out.put((byte) 0x48);
            out.put((byte) 0x83);
            out.put((byte) 0xC4);
            out.put((byte) 0x08); // drop saved rax (keep our rax)

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            // early-return label target: set rax=orig dst, restore, jmp resume
            int earlyOff = out.size();
            // mov rax, r8
            out.put((byte) 0x4C);
            out.put((byte) 0x89);
            out.put((byte) 0xC0);
            // restore regs
            out.put((byte) 0x41);
            out.put((byte) 0x58);
            out.put((byte) 0x5F);
            out.put((byte) 0x5E);
            out.put((byte) 0x5A);
            out.put((byte) 0x59);
            out.put((byte) 0x48);
            out.put((byte) 0x83);
            out.put((byte) 0xC4);
            out.put((byte) 0x08);
            int jmpOff2 = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            // Patch early JE disp32
            int jeFrom = jeDispOff;
            int jeNext = jeFrom + 4;
            int rel = earlyOff - jeNext;
            out.patchIntLE(jeFrom, rel);

            // NOTE: strcpyTargetVaddr is intentionally unused: this trampoline fully replaces strcpy.
            // Keep the parameter for compatibility with existing preview/planning plumbing.
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
                patchRel32(out, jmpOff2 + 1, shellVaddr + jmpOff2, 5, resumeVaddr);
            }

            // Construction-time safety: enforce cld is present.
            byte[] bytes = out.toByteArray();
            boolean hasCld = false;
            for (byte b : bytes) {
                if ((b & 0xFF) == 0xFC) {
                    hasCld = true;
                    break;
                }
            }
            if (!hasCld) {
                throw new IllegalStateException("internal: strcpy stub missing CLD (0xFC)");
            }
            return bytes;
        }

        public static byte[] buildMemcpyClampLen(long shellVaddr,
                                          long memcpyTargetVaddr,
                                          long resumeVaddr,
                                          int clampSize) {
            // clampSize==0 is used only for template sizing/offset discovery.
            // Runtime patches always supply a positive buffer size.
            if (clampSize < 0) {
                throw new IllegalArgumentException("unsupported clamp size");
            }

            ByteArray out = new ByteArray(64);

            // Preserve caller-saved regs we touch. Keep alignment (2 pushes => rsp%16 unchanged).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x51); // push rcx

            // mov eax, clampSize
            out.put((byte) 0xB8);
            out.putIntLE(clampSize);

            // cmp rdx, rax
            out.put((byte) 0x48);
            out.put((byte) 0x39);
            out.put((byte) 0xC2);

            // cmova rdx, rax  (if rdx > rax, rdx = rax)  => rdx = min(rdx, rax)
            out.put((byte) 0x48);
            out.put((byte) 0x0F);
            out.put((byte) 0x47);
            out.put((byte) 0xD0);

            // call memcpy_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0);

            // restore regs
            out.put((byte) 0x59); // pop rcx
            out.put((byte) 0x58); // pop rax

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            if (shellVaddr != 0 && memcpyTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, memcpyTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            return out.toByteArray();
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
