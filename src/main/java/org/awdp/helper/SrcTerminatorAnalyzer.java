package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.analysis.CallSite;
import org.awdp.helper.types.LenGuardSemantics;

import java.util.Iterator;

/**
 * Source-terminator semantics for strcpy-like analysis.
 *
 * <p>Output models firstNul(src) as:
 * - == N
 * - <= N
 * - unknown
 */
public final class SrcTerminatorAnalyzer {

    public enum BoundKind {
        EQUAL,
        UPPER,
        UNKNOWN
    }

    public enum SourceKind {
        LITERAL,
        READ_MEMSET,
        READ_DIRECT,
        FGETS,
        SCANF_WIDTH,
        WRAPPER,
        UNKNOWN
    }

    public record TerminatorFact(BoundKind boundKind,
                                 Long boundValue,
                                 EvidenceQuality.Confidence quality,
                                 SourceKind sourceKind,
                                 String evidence) {
        public static TerminatorFact unknown(String evidence) {
            return new TerminatorFact(BoundKind.UNKNOWN, null, EvidenceQuality.Confidence.UNRESOLVED,
                    SourceKind.UNKNOWN, evidence);
        }
    }

    private record MemsetZeroFact(long size, long callOffset) {
    }

    private final Program program;
    private final PointerSliceAnalyzer sliceAnalyzer;
    private final InputWrapperResolver wrapperResolver;
    private final ParamUserControlUtil paramUserControlUtil;

    public SrcTerminatorAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.wrapperResolver = program != null ? new InputWrapperResolver(program) : null;
        this.paramUserControlUtil = program != null ? new ParamUserControlUtil(program, this.wrapperResolver) : null;
    }

    public TerminatorFact analyze(CallSite site, Varnode srcVn) {
        if (program == null || site == null || srcVn == null) {
            return TerminatorFact.unknown("invalid_input");
        }
        TerminatorFact lit = analyzeLiteral(srcVn);
        if (lit != null) {
            return lit;
        }

        HighFunction hf = site.highFunction();
        Address callAddr = site.callAddress();
        if (hf == null || callAddr == null || site.callOp() == null) {
            return TerminatorFact.unknown("missing_call_context");
        }
        StorageLocation srcLoc = sliceAnalyzer != null ? sliceAnalyzer.resolveStorage(srcVn, site.callOp()) : null;
        if (srcLoc == null || srcLoc.getKind() == StorageLocation.Kind.UNKNOWN) {
            return TerminatorFact.unknown("src_storage_unknown");
        }

        long callOff = callAddr.getOffset();
        MemsetZeroFact lastMemset = null;
        TerminatorFact best = TerminatorFact.unknown("no_src_terminator_evidence");

        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getSeqnum() == null || op.getSeqnum().getTarget() == null) {
                continue;
            }
            long off = op.getSeqnum().getTarget().getOffset();
            if (off >= callOff) {
                continue;
            }
            if (op.getOpcode() == PcodeOp.STORE || op.getOutput() != null) {
                TerminatorFact st = tryAnalyzeExplicitNullWrite(op, srcLoc);
                if (st != null) {
                    best = pickBetter(best, st);
                }
                if (op.getOpcode() != PcodeOp.CALL) {
                    continue;
                }
            }
            if (op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = resolveCallName(op);
            if (callee == null) {
                continue;
            }
            String n = normalize(callee);

            if (isMemset(n)) {
                MemsetZeroFact mf = tryMatchMemsetZero(op, srcLoc, off);
                if (mf != null) {
                    lastMemset = mf;
                }
                continue;
            }

            TerminatorFact candidate = analyzeInputCall(site.caller(), op, n, srcLoc, lastMemset);
            if (candidate == null) {
                continue;
            }
            best = pickBetter(best, candidate);
        }
        return best;
    }

    private TerminatorFact tryAnalyzeExplicitNullWrite(PcodeOpAST op, StorageLocation srcLoc) {
        if (op == null || srcLoc == null) {
            return null;
        }
        if (op.getOpcode() == PcodeOp.STORE && op.getNumInputs() >= 3) {
            Varnode val = op.getInput(2);
            Long z = tryEvalConst(val);
            if (z == null || z != 0L) {
                return null;
            }
            Varnode addr = op.getInput(1);
            Long idx = extractConstOffsetFromBase(addr, op, srcLoc);
            if (idx == null || idx < 0) {
                return null;
            }
            return new TerminatorFact(BoundKind.EQUAL, idx,
                    EvidenceQuality.Confidence.STRONG,
                    SourceKind.WRAPPER,
                    "explicit_null_store_at_" + idx);
        }
        Varnode out = op.getOutput();
        if (out == null) {
            return null;
        }
        if (op.getNumInputs() < 1) {
            return null;
        }
        Long z = tryEvalConst(op.getInput(0));
        if (z == null || z != 0L) {
            return null;
        }
        StorageLocation outLoc = resolveStorageAt(out, op);
        Long idx = relativeOffset(srcLoc, outLoc);
        if (idx == null || idx < 0) {
            return null;
        }
        return new TerminatorFact(BoundKind.EQUAL, idx,
                EvidenceQuality.Confidence.STRONG,
                SourceKind.WRAPPER,
                "explicit_null_write_at_" + idx);
    }

    private TerminatorFact analyzeLiteral(Varnode srcVn) {
        Address a = tryResolveAddress(program, srcVn, 10);
        if (a == null || program.getMemory() == null || !program.getMemory().contains(a)) {
            return null;
        }
        for (int i = 0; i < 4096; i++) {
            Address cur;
            try {
                cur = a.add(i);
            } catch (Throwable t) {
                return null;
            }
            if (!program.getMemory().contains(cur)) {
                return null;
            }
            byte b;
            try {
                b = program.getMemory().getByte(cur);
            } catch (Throwable t) {
                return null;
            }
            if (b == 0) {
                return new TerminatorFact(BoundKind.EQUAL, (long) i,
                        EvidenceQuality.Confidence.STRONG, SourceKind.LITERAL, "literal_first_nul==" + i);
            }
        }
        return null;
    }

    private TerminatorFact analyzeInputCall(Function caller,
                                            PcodeOpAST op,
                                            String calleeNorm,
                                            StorageLocation srcLoc,
                                            MemsetZeroFact lastMemset) {
        if (isReadLike(calleeNorm)) {
            TerminatorFact tf = tryAnalyzeReadLike(op, srcLoc, lastMemset);
            if (tf != null) {
                return tf;
            }
        }
        if (isFgets(calleeNorm)) {
            TerminatorFact tf = tryAnalyzeFgets(op, srcLoc);
            if (tf != null) {
                return tf;
            }
        }
        if (isScanf(calleeNorm)) {
            TerminatorFact tf = tryAnalyzeScanf(op, calleeNorm, srcLoc);
            if (tf != null) {
                return tf;
            }
        }
        return tryAnalyzeWrapper(caller, op, srcLoc);
    }

    private TerminatorFact tryAnalyzeReadLike(PcodeOpAST op, StorageLocation srcLoc, MemsetZeroFact lastMemset) {
        if (op == null || srcLoc == null || op.getNumInputs() <= 3) {
            return null;
        }
        Varnode bufArg = op.getInput(2);
        Varnode lenArg = op.getInput(3);
        if (!sameStorage(srcLoc, resolveStorageAt(bufArg, op))) {
            return null;
        }
        Long len = tryEvalConst(lenArg);
        if (len == null || len <= 0) {
            return TerminatorFact.unknown("read_len_unknown");
        }
        if (lastMemset != null && lastMemset.size > len) {
            return new TerminatorFact(BoundKind.EQUAL, len,
                    EvidenceQuality.Confidence.WEAK, SourceKind.READ_MEMSET,
                    "read_len_eq_with_prior_memset_tail_zero");
        }
        return new TerminatorFact(BoundKind.UNKNOWN, null,
                EvidenceQuality.Confidence.WEAK, SourceKind.READ_DIRECT,
                "read_len_const_no_terminator_proof");
    }

    private TerminatorFact tryAnalyzeFgets(PcodeOpAST op, StorageLocation srcLoc) {
        if (op == null || srcLoc == null || op.getNumInputs() <= 2) {
            return null;
        }
        Varnode bufArg = op.getInput(1);
        Varnode nArg = op.getInput(2);
        if (!sameStorage(srcLoc, resolveStorageAt(bufArg, op))) {
            return null;
        }
        Long n = tryEvalConst(nArg);
        if (n == null || n <= 0) {
            return TerminatorFact.unknown("fgets_n_unknown");
        }
        long firstNulMax = Math.max(0L, n - 1L);
        return new TerminatorFact(BoundKind.UPPER, firstNulMax,
                EvidenceQuality.Confidence.STRONG, SourceKind.FGETS,
                "fgets_first_nul_le_" + firstNulMax);
    }

    private TerminatorFact tryAnalyzeScanf(PcodeOpAST op, String calleeNorm, StorageLocation srcLoc) {
        if (op == null || srcLoc == null) {
            return null;
        }
        // For this stage, keep strict support for scanf(fmt, dst) only.
        if (!calleeNorm.startsWith("scanf") || op.getNumInputs() <= 2) {
            return null;
        }
        Varnode fmt = op.getInput(1);
        Varnode dst = op.getInput(2);
        if (!sameStorage(srcLoc, resolveStorageAt(dst, op))) {
            return null;
        }
        ScanfFormatParser.Analysis a = ScanfFormatParser.analyzeConstFormat(program, fmt);
        if (a == null || a.kind != ScanfFormatParser.Kind.STRING_SINGLE || a.widthChars == null || a.widthChars <= 0) {
            return TerminatorFact.unknown("scanf_width_unknown");
        }
        long width = a.widthChars.longValue();
        // Worst-case user input can make firstNul land exactly at width.
        return new TerminatorFact(BoundKind.EQUAL, width,
                EvidenceQuality.Confidence.STRONG, SourceKind.SCANF_WIDTH,
                "scanf_width_eq_first_nul_" + width);
    }

    private TerminatorFact tryAnalyzeWrapper(Function caller, PcodeOpAST op, StorageLocation srcLoc) {
        if (program == null || wrapperResolver == null || op == null || srcLoc == null || op.getNumInputs() < 2) {
            return null;
        }
        Function target = resolveTarget(op);
        if (target == null || target == caller) {
            return null;
        }
        InputWrapperResolver.WrapperInfo wi = wrapperResolver.resolve(target);
        if (wi == null || wi.bufParamIndex == null) {
            return null;
        }
        int bufArgIdx = wi.bufParamIndex + 1;
        if (op.getNumInputs() <= bufArgIdx) {
            return null;
        }
        Varnode bufArg = op.getInput(bufArgIdx);
        if (!sameStorage(srcLoc, resolveStorageAt(bufArg, op))) {
            return null;
        }
        Long len = null;
        if (wi.lenParamIndex != null) {
            int lenArgIdx = wi.lenParamIndex + 1;
            if (op.getNumInputs() > lenArgIdx) {
                len = tryEvalConst(op.getInput(lenArgIdx));
            }
        }
        boolean userControlled = wi.lenParamIndex != null
                && paramUserControlUtil != null
                && paramUserControlUtil.isUserControlled(target, wi.lenParamIndex);

        if (len != null && len >= 0) {
            TerminatorFact mapped = InputWrapperResolver.terminatorFactFromWrapper(wi, len);
            if (mapped != null) {
                String ev = mapped.evidence() + (userControlled ? "_len_user_controlled" : "");
                return new TerminatorFact(mapped.boundKind(), mapped.boundValue(), mapped.quality(), mapped.sourceKind(), ev);
            }
            if (wi.lenGuardSemantics == LenGuardSemantics.EXCLUDES_ZERO) {
                return new TerminatorFact(BoundKind.UNKNOWN, null,
                        EvidenceQuality.Confidence.WEAK, SourceKind.WRAPPER,
                        "wrapper_len_guard_excludes_zero" + (userControlled ? "_len_user_controlled" : ""));
            }
        }
        return TerminatorFact.unknown("wrapper_no_terminator_bound");
    }

    private MemsetZeroFact tryMatchMemsetZero(PcodeOpAST op, StorageLocation srcLoc, long off) {
        if (op == null || srcLoc == null || op.getNumInputs() <= 3) {
            return null;
        }
        Varnode dst = op.getInput(1);
        Varnode val = op.getInput(2);
        Varnode size = op.getInput(3);
        Long v = tryEvalConst(val);
        Long s = tryEvalConst(size);
        if (v == null || v != 0 || s == null || s <= 0) {
            return null;
        }
        if (!sameStorage(srcLoc, resolveStorageAt(dst, op))) {
            return null;
        }
        return new MemsetZeroFact(s, off);
    }

    private StorageLocation resolveStorageAt(Varnode v, PcodeOpAST op) {
        if (sliceAnalyzer == null || v == null) {
            return null;
        }
        return sliceAnalyzer.resolveStorage(v, op);
    }

    private Long extractConstOffsetFromBase(Varnode addr, PcodeOpAST at, StorageLocation baseLoc) {
        if (addr == null || at == null || baseLoc == null) {
            return null;
        }
        StorageLocation abs = resolveStorageAt(addr, at);
        Long relAbs = relativeOffset(baseLoc, abs);
        if (relAbs != null) {
            return relAbs;
        }
        Varnode cur = addr;
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long ca = tryEvalConst(a);
            Long cb = tryEvalConst(b);
            if (ca != null && sameStorage(baseLoc, resolveStorageAt(b, at))) {
                return ca;
            }
            if (cb != null && sameStorage(baseLoc, resolveStorageAt(a, at))) {
                return cb;
            }
        }
        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = def.getInput(0);
            Varnode idx = def.getInput(1);
            Varnode scale = def.getInput(2);
            Long s = tryEvalConst(scale);
            Long i = tryEvalConst(idx);
            if (s != null && i != null && s == 1L && sameStorage(baseLoc, resolveStorageAt(base, at))) {
                return i;
            }
        }
        return null;
    }

    private Long relativeOffset(StorageLocation base, StorageLocation point) {
        if (base == null || point == null || base.getKind() != point.getKind()) {
            return null;
        }
        if (base.getKind() == StorageLocation.Kind.STACK) {
            long rel = point.getStackOffSigned() - base.getStackOffSigned();
            return rel >= 0 ? rel : null;
        }
        if (base.getKind() == StorageLocation.Kind.GLOBAL
                || base.getKind() == StorageLocation.Kind.GLOBAL_ARRAY
                || base.getKind() == StorageLocation.Kind.GLOBAL_PTR
                || base.getKind() == StorageLocation.Kind.FIELD) {
            Address bb = base.getBase();
            Address pb = point.getBase();
            if (bb == null || pb == null || !bb.equals(pb)) {
                return null;
            }
            long rel = point.getOffset() - base.getOffset();
            return rel >= 0 ? rel : null;
        }
        return null;
    }

    private static TerminatorFact pickBetter(TerminatorFact a, TerminatorFact b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        int sa = score(a);
        int sb = score(b);
        if (sb > sa) {
            return b;
        }
        if (sb < sa) {
            return a;
        }
        Long av = a.boundValue();
        Long bv = b.boundValue();
        if (av == null) {
            return b;
        }
        if (bv == null) {
            return a;
        }
        return bv > av ? b : a;
    }

    private static int score(TerminatorFact f) {
        if (f == null) {
            return -1;
        }
        int s = switch (f.boundKind()) {
            case EQUAL -> 300;
            case UPPER -> 200;
            case UNKNOWN -> 100;
        };
        s += switch (f.quality() != null ? f.quality() : EvidenceQuality.Confidence.UNRESOLVED) {
            case STRONG -> 30;
            case WEAK -> 20;
            case UNRESOLVED -> 10;
        };
        return s;
    }

    private boolean sameStorage(StorageLocation a, StorageLocation b) {
        if (a == null || b == null) {
            return false;
        }
        if (a.getKind() != b.getKind()) {
            return false;
        }
        if (a.getKind() == StorageLocation.Kind.STACK) {
            return a.getStackOffSigned() == b.getStackOffSigned();
        }
        if (a.getKind() == StorageLocation.Kind.GLOBAL ||
                a.getKind() == StorageLocation.Kind.GLOBAL_ARRAY ||
                a.getKind() == StorageLocation.Kind.GLOBAL_PTR ||
                a.getKind() == StorageLocation.Kind.FIELD) {
            Address ab = a.getBase();
            Address bb = b.getBase();
            if (ab == null || bb == null || !ab.equals(bb)) {
                return false;
            }
            return a.getOffset() == b.getOffset();
        }
        return a.equals(b);
    }

    private String resolveCallName(PcodeOpAST callOp) {
        String raw = CallsiteClassifier.resolveRawCalleeName(program, callOp);
        if (raw == null) {
            return null;
        }
        return raw.toLowerCase();
    }

    private Function resolveTarget(PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Varnode t = callOp.getInput(0);
        Address a = t != null ? t.getAddress() : null;
        if (a == null) {
            return null;
        }
        return program.getFunctionManager().getFunctionAt(a);
    }

    private static boolean isReadLike(String n) {
        return n.startsWith("read") || n.startsWith("recv") || n.startsWith("fread");
    }

    private static boolean isFgets(String n) {
        return n.equals("fgets") || n.startsWith("fgets@");
    }

    private static boolean isScanf(String n) {
        return n.equals("scanf") || n.startsWith("scanf@");
    }

    private static boolean isMemset(String n) {
        return n.equals("memset") || n.startsWith("memset@");
    }

    private static String normalize(String n) {
        if (n == null) {
            return "";
        }
        String s = n.toLowerCase();
        while (s.startsWith("__")) {
            s = s.substring(1);
        }
        if (s.startsWith("_")) {
            s = s.substring(1);
        }
        if (s.startsWith("isoc99_")) {
            s = s.substring("isoc99_".length());
        }
        if (s.startsWith("isoc23_")) {
            s = s.substring("isoc23_".length());
        }
        int at = s.indexOf('@');
        if (at > 0) {
            s = s.substring(0, at);
        }
        return s;
    }

    private static Long tryEvalConst(Varnode vn) {
        if (vn == null) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 10) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT
                    || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                if (cur != null && cur.isConstant()) {
                    return cur.getOffset();
                }
                continue;
            }
            return null;
        }
        return null;
    }

    private static Address tryResolveAddress(Program program, Varnode vn, int budget) {
        if (program == null || vn == null || budget <= 0) {
            return null;
        }
        if (vn.isAddress()) {
            return vn.getAddress();
        }
        if (vn.isConstant()) {
            try {
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(vn.getOffset());
            } catch (Throwable t) {
                return null;
            }
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return tryResolveAddress(program, def.getInput(def.getNumInputs() - 1), budget - 1);
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
            Address a0 = tryResolveAddress(program, def.getInput(0), budget - 1);
            Long c1 = tryEvalConst(def.getInput(1));
            if (a0 != null && c1 != null) {
                try {
                    return a0.add(c1);
                } catch (Throwable t) {
                    return null;
                }
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Address a0 = tryResolveAddress(program, def.getInput(0), budget - 1);
            Long c1 = tryEvalConst(def.getInput(1));
            if (a0 != null && c1 != null) {
                try {
                    return a0.add(-c1);
                } catch (Throwable t) {
                    return null;
                }
            }
        }
        return null;
    }
}
