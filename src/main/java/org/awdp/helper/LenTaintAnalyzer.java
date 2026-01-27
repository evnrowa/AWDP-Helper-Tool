package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Backward def-use + lightweight taint for memcpy.len (3rd argument).
 *
 * Constraints:
 * - intra-procedural only, plus limited caller->callee propagation (depth<=2)
 * - no summaries, no fixpoint
 * - step limit + visited set
 */
public class LenTaintAnalyzer {

    private static final int DEFAULT_MAX_STEPS = Integer.parseInt(System.getProperty("awdp.taint.maxSteps", "80"));
    private static final int MAX_CALL_DEPTH = Integer.parseInt(System.getProperty("awdp.taint.maxDepth", "2"));

    public static final class TaintAssessment {
        public final MemcpySafetyAnalyzer.TaintResult taint;
        public final String evidence;
        public final String lenExpr;
        public final Long constLen;
        public final Long minLen;

        TaintAssessment(MemcpySafetyAnalyzer.TaintResult taint, String evidence, String lenExpr, Long constLen, Long minLen) {
            this.taint = taint;
            this.evidence = evidence;
            this.lenExpr = lenExpr;
            this.constLen = constLen;
            this.minLen = minLen;
        }
    }

    private final Program program;
    private final PointerSliceAnalyzer sliceAnalyzer;
    private final DecompInterface decomp;
    private final Map<Address, HighFunction> decompCache = new HashMap<>();

    public LenTaintAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        if (program != null) {
            decomp.openProgram(program);
        }
    }

    public TaintAssessment analyzeLen(Function function,
                                     HighFunction highFunction,
                                     PcodeOpAST contextCallOp,
                                     Varnode lenVn,
                                     int depth) {
        if (program == null || function == null || highFunction == null || lenVn == null || sliceAnalyzer == null) {
            return new TaintAssessment(MemcpySafetyAnalyzer.TaintResult.UNKNOWN, "missing input", "unknown", null, null);
        }

        FunctionTaintContext ctx = new FunctionTaintContext(program, function, highFunction, sliceAnalyzer);
        ctx.buildMemoryTaintFromInputCalls();

        String expr = VarnodeExpr.format(lenVn, 18);
        Range r = RangeEval.eval(lenVn, DEFAULT_MAX_STEPS);
        Long constLen = (r != null && r.isConstant()) ? r.min : null;
        Long minLen = (r != null) ? r.min : null;

        VisitLimiter limiter = new VisitLimiter(DEFAULT_MAX_STEPS);
        TaintPath p = taintVarnode(function, highFunction, ctx, lenVn, depth, limiter);

        return new TaintAssessment(p.result, p.evidence(), expr, constLen, minLen);
    }

    private TaintPath taintVarnode(Function function,
                                  HighFunction highFunction,
                                  FunctionTaintContext ctx,
                                  Varnode start,
                                  int depth,
                                  VisitLimiter limiter) {
        if (start == null) {
            return TaintPath.unknown("null");
        }
        if (start.isConstant()) {
            return TaintPath.no("const");
        }
        String fnKey = function.getEntryPoint() != null ? function.getEntryPoint().toString() : function.getName();
        String visitKey = fnKey + ":" + depth + ":" + System.identityHashCode(start);
        if (!limiter.visit(visitKey)) {
            return TaintPath.unknown("step_limit");
        }

        // Direct source: return value taint (n = read(...)).
        PcodeOp def = start.getDef();
        if (def != null && def.getOpcode() == PcodeOp.CALL) {
            String callee = (def instanceof PcodeOpAST) ? CallNameResolver.resolve(program, (PcodeOpAST) def) : null;
            if (callee != null && isInputSource(callee)) {
                return TaintPath.yes("RET_FROM_" + callee);
            }
        }

        // Memory source: LOAD from memory that was previously written by an input source.
        if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            Varnode addrVn = def.getInput(1);
            StorageLocation loc = sliceAnalyzer.identifyLocationFromAddress(addrVn, def);
            if (ctx.isTaintedMemoryLocation(loc)) {
                return TaintPath.yes("LOAD_FROM_INPUT_MEM");
            }
        }

        // Limited inter-procedural: parameter comes from caller argument.
        if (def == null && depth < MAX_CALL_DEPTH && isLikelyParam(function, start)) {
            Integer paramIndex = resolveParamIndex(function, start);
            if (paramIndex != null) {
                TaintPath best = TaintPath.no("param_no_source");
                List<CallSiteRef> callers = findDirectCallers(function);
                for (CallSiteRef cs : callers) {
                    HighFunction callerHf = decompileCached(cs.caller);
                    if (callerHf == null) {
                        best = best.merge(TaintPath.unknown("caller_decompile_fail"));
                        continue;
                    }
                    PcodeOpAST callerCall = findCallOpAt(callerHf, cs.callSite);
                    if (callerCall == null) {
                        best = best.merge(TaintPath.unknown("caller_callop_missing"));
                        continue;
                    }
                    int argIdx = paramIndex + 1;
                    if (callerCall.getNumInputs() <= argIdx) {
                        best = best.merge(TaintPath.unknown("caller_arg_missing"));
                        continue;
                    }
                    Varnode arg = callerCall.getInput(argIdx);
                    FunctionTaintContext callerCtx = new FunctionTaintContext(program, cs.caller, callerHf, sliceAnalyzer);
                    callerCtx.buildMemoryTaintFromInputCalls();
                    TaintPath sub = taintVarnode(cs.caller, callerHf, callerCtx, arg, depth + 1, limiter);
                    sub = sub.prepend("PARAM_FROM_CALLER");
                    best = best.merge(sub);
                    if (best.result == MemcpySafetyAnalyzer.TaintResult.YES) {
                        return best;
                    }
                }
                return best;
            }
        }

        if (def == null) {
            return TaintPath.unknown("no_def");
        }

        int opc = def.getOpcode();
        switch (opc) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return taintVarnode(function, highFunction, ctx, def.getInput(def.getNumInputs() - 1), depth, limiter)
                        .prepend(opName(opc));
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.INT_AND:
            case PcodeOp.INT_LEFT:
            case PcodeOp.MULTIEQUAL: {
                TaintPath best = TaintPath.no(opName(opc));
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Varnode in = def.getInput(i);
                    TaintPath sub = taintVarnode(function, highFunction, ctx, in, depth, limiter);
                    best = best.merge(sub);
                    if (best.result == MemcpySafetyAnalyzer.TaintResult.YES) {
                        break;
                    }
                }
                return best.prepend(opName(opc));
            }
            case PcodeOp.LOAD: {
                // We handled tainted-memory LOAD above; otherwise treat as unknown.
                return TaintPath.unknown("load_unknown");
            }
            default:
                return TaintPath.unknown(opName(opc));
        }
    }

    private HighFunction decompileCached(Function f) {
        if (f == null) {
            return null;
        }
        Address entry = f.getEntryPoint();
        if (entry != null && decompCache.containsKey(entry)) {
            return decompCache.get(entry);
        }
        try {
            DecompileResults res = decomp.decompileFunction(f, 60, ghidra.util.task.TaskMonitor.DUMMY);
            HighFunction hf = res.getHighFunction();
            if (entry != null) {
                decompCache.put(entry, hf);
            }
            return hf;
        } catch (Exception ex) {
            if (entry != null) {
                decompCache.put(entry, null);
            }
            return null;
        }
    }

    private static PcodeOpAST findCallOpAt(HighFunction hf, Address callSite) {
        if (hf == null || callSite == null) {
            return null;
        }
        java.util.Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (callSite.equals(at)) {
                return op;
            }
        }
        return null;
    }

    private static final class CallSiteRef {
        final Function caller;
        final Address callSite;

        CallSiteRef(Function caller, Address callSite) {
            this.caller = caller;
            this.callSite = callSite;
        }
    }

    private List<CallSiteRef> findDirectCallers(Function callee) {
        List<CallSiteRef> out = new ArrayList<>();
        if (program == null || callee == null || callee.getEntryPoint() == null) {
            return out;
        }
        ReferenceIterator it = program.getReferenceManager().getReferencesTo(callee.getEntryPoint());
        while (it != null && it.hasNext()) {
            Reference r = it.next();
            if (r == null) {
                continue;
            }
            RefType t = r.getReferenceType();
            if (t == null || !t.isCall()) {
                continue;
            }
            Address from = r.getFromAddress();
            Function caller = program.getFunctionManager().getFunctionContaining(from);
            if (caller == null) {
                continue;
            }
            if (!CallLocatorUtils.isInTextSection(program, from)) {
                continue;
            }
            out.add(new CallSiteRef(caller, from));
        }
        return out;
    }

    private static boolean isInputSource(String calleeLower) {
        return InputSourceUtil.isInputSourceCallName(calleeLower);
    }

    private static boolean isLikelyParam(Function f, Varnode vn) {
        if (f == null || vn == null) {
            return false;
        }
        try {
            if (vn.isInput()) {
                return true;
            }
        } catch (Throwable ignored) {
            // Older API variants may not expose isInput().
        }
        // Fallback heuristic: no def + register that matches a formal param.
        if (vn.getDef() != null || !vn.isRegister()) {
            return false;
        }
        return resolveParamIndex(f, vn) != null;
    }

    private static Integer resolveParamIndex(Function f, Varnode vn) {
        if (f == null || vn == null) {
            return null;
        }
        Parameter[] params;
        try {
            params = f.getParameters();
        } catch (Exception ex) {
            return null;
        }
        if (params == null || params.length == 0) {
            return null;
        }
        // Register-params only (engineerable, stable). Stack-params could be added later.
        if (!vn.isRegister()) {
            return null;
        }
        String vnReg = null;
        try {
            vnReg = f.getProgram() != null ? f.getProgram().getRegister(vn).getName() : null;
        } catch (Exception ignored) {
        }
        if (vnReg == null) {
            return null;
        }
        for (int i = 0; i < params.length; i++) {
            Parameter p = params[i];
            if (p == null || p.getVariableStorage() == null) {
                continue;
            }
            try {
                if (p.getVariableStorage().isRegisterStorage()) {
                    String pr = p.getVariableStorage().getRegister().getName();
                    if (vnReg.equals(pr)) {
                        return i;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private static String opName(int opc) {
        try {
            return PcodeOp.getMnemonic(opc);
        } catch (Exception ex) {
            return "OP_" + opc;
        }
    }

    private static final class VisitLimiter {
        private final int max;
        private int steps;
        private final Set<String> visited = new HashSet<>();

        VisitLimiter(int max) {
            this.max = Math.max(1, max);
        }

        boolean visit(String key) {
            if (steps++ > max) {
                return false;
            }
            return visited.add(key);
        }
    }

    private static final class TaintPath {
        final MemcpySafetyAnalyzer.TaintResult result;
        final Deque<String> chain;

        private TaintPath(MemcpySafetyAnalyzer.TaintResult result, Deque<String> chain) {
            this.result = result;
            this.chain = chain;
        }

        static TaintPath yes(String why) {
            Deque<String> c = new ArrayDeque<>();
            c.addLast(why);
            return new TaintPath(MemcpySafetyAnalyzer.TaintResult.YES, c);
        }

        static TaintPath no(String why) {
            Deque<String> c = new ArrayDeque<>();
            c.addLast(why);
            return new TaintPath(MemcpySafetyAnalyzer.TaintResult.NO, c);
        }

        static TaintPath unknown(String why) {
            Deque<String> c = new ArrayDeque<>();
            c.addLast(why);
            return new TaintPath(MemcpySafetyAnalyzer.TaintResult.UNKNOWN, c);
        }

        TaintPath prepend(String step) {
            if (step != null && !step.isBlank()) {
                chain.addFirst(step);
            }
            return this;
        }

        String evidence() {
            if (chain == null || chain.isEmpty()) {
                return null;
            }
            return String.join(" -> ", chain);
        }

        TaintPath merge(TaintPath other) {
            if (other == null) {
                return this;
            }
            if (this.result == MemcpySafetyAnalyzer.TaintResult.YES || other.result == MemcpySafetyAnalyzer.TaintResult.YES) {
                return this.result == MemcpySafetyAnalyzer.TaintResult.YES ? this : other;
            }
            if (this.result == MemcpySafetyAnalyzer.TaintResult.UNKNOWN || other.result == MemcpySafetyAnalyzer.TaintResult.UNKNOWN) {
                return this.result == MemcpySafetyAnalyzer.TaintResult.UNKNOWN ? this : other;
            }
            return this; // both NO
        }
    }

    private static final class FunctionTaintContext {
        private final Program program;
        private final Function function;
        private final HighFunction highFunction;
        private final PointerSliceAnalyzer sliceAnalyzer;
        private final Set<Long> taintedStackObjectStarts = new HashSet<>();

        FunctionTaintContext(Program program, Function function, HighFunction highFunction, PointerSliceAnalyzer sliceAnalyzer) {
            this.program = program;
            this.function = function;
            this.highFunction = highFunction;
            this.sliceAnalyzer = sliceAnalyzer;
        }

        void buildMemoryTaintFromInputCalls() {
            if (highFunction == null) {
                return;
            }
            StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
            java.util.Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
            while (it != null && it.hasNext()) {
                PcodeOpAST op = it.next();
                if (op == null || op.getOpcode() != PcodeOp.CALL) {
                    continue;
                }
                String callee = CallNameResolver.resolve(program, op);
                if (callee == null || !isInputSource(callee)) {
                    continue;
                }
                List<Integer> bufArgs = inputBufferArgIndices(op, callee);
                for (Integer idx : bufArgs) {
                    if (idx == null || op.getNumInputs() <= idx) {
                        continue;
                    }
                    Varnode buf = op.getInput(idx);
                    StorageLocation loc = sliceAnalyzer.resolveStorage(buf, op);
                    if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
                        long off = loc.getStackOffSigned();
                        StackObject local = layout.resolveLocalByStart(off);
                        if (local != null) {
                            taintedStackObjectStarts.add(local.stackOffset);
                        }
                    }
                }
            }
        }

        boolean isTaintedMemoryLocation(StorageLocation loc) {
            if (loc == null || loc.getKind() != StorageLocation.Kind.STACK) {
                return false;
            }
            long off = loc.getStackOffSigned();
            StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
            StackObject local = layout.resolveLocalByStart(off);
            return local != null && taintedStackObjectStarts.contains(local.stackOffset);
        }

        private static List<Integer> inputBufferArgIndices(PcodeOpAST callOp, String calleeLower) {
            return InputSourceUtil.inputBufferArgIndices(callOp, calleeLower);
        }
    }

    private static final class CallNameResolver {
        static String resolve(Program program, PcodeOpAST callOp) {
            if (program == null || callOp == null || callOp.getNumInputs() < 1) {
                return null;
            }
            Varnode t = callOp.getInput(0);
            Address a = t != null ? t.getAddress() : null;
            if (a == null) {
                return null;
            }
            Function callee = program.getFunctionManager().getFunctionAt(a);
            if (callee == null || callee.getName() == null) {
                return null;
            }
            return callee.getName().toLowerCase();
        }
    }

    private static final class VarnodeExpr {
        static String format(Varnode vn, int maxNodes) {
            if (vn == null) {
                return "null";
            }
            StringBuilder sb = new StringBuilder();
            Set<Varnode> seen = new HashSet<>();
            formatInto(vn, sb, seen, maxNodes);
            return sb.toString();
        }

        private static void formatInto(Varnode vn, StringBuilder sb, Set<Varnode> seen, int remaining) {
            if (vn == null) {
                sb.append("null");
                return;
            }
            if (remaining <= 0) {
                sb.append("...");
                return;
            }
            if (vn.isConstant()) {
                sb.append("0x").append(Long.toHexString(vn.getOffset()));
                return;
            }
            if (!seen.add(vn)) {
                sb.append(vn.toString());
                return;
            }
            PcodeOp def = vn.getDef();
            if (def == null) {
                sb.append(vn.toString());
                return;
            }
            String op = opName(def.getOpcode());
            sb.append(op).append("(");
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                formatInto(def.getInput(i), sb, seen, remaining - 1);
            }
            sb.append(")");
        }
    }

    private static final class Range {
        final Long min;
        final Long max;

        Range(Long min, Long max) {
            this.min = min;
            this.max = max;
        }

        boolean isConstant() {
            return min != null && max != null && min.longValue() == max.longValue();
        }

        static Range unknown() {
            return new Range(null, null);
        }
    }

    private static final class RangeEval {
        static Range eval(Varnode vn, int maxSteps) {
            VisitLimiter limiter = new VisitLimiter(maxSteps);
            return eval0(vn, limiter);
        }

        private static Range eval0(Varnode vn, VisitLimiter limiter) {
            if (vn == null) {
                return Range.unknown();
            }
            String key = "R:" + System.identityHashCode(vn);
            if (!limiter.visit(key)) {
                return Range.unknown();
            }
            if (vn.isConstant()) {
                long v = vn.getOffset();
                return new Range(v, v);
            }
            PcodeOp def = vn.getDef();
            if (def == null) {
                return Range.unknown();
            }
            int opc = def.getOpcode();
            switch (opc) {
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_ZEXT:
                case PcodeOp.INT_SEXT:
                case PcodeOp.SUBPIECE:
                    return eval0(def.getInput(def.getNumInputs() - 1), limiter);
                case PcodeOp.MULTIEQUAL: {
                    Long min = null;
                    Long max = null;
                    for (int i = 0; i < def.getNumInputs(); i++) {
                        Range r = eval0(def.getInput(i), limiter);
                        if (r.min == null || r.max == null) {
                            return Range.unknown();
                        }
                        min = min == null ? r.min : Math.min(min, r.min);
                        max = max == null ? r.max : Math.max(max, r.max);
                    }
                    return new Range(min, max);
                }
                case PcodeOp.INT_ADD:
                case PcodeOp.INT_SUB: {
                    if (def.getNumInputs() < 2) {
                        return Range.unknown();
                    }
                    Range a = eval0(def.getInput(0), limiter);
                    Range b = eval0(def.getInput(1), limiter);
                    if (a.min == null || a.max == null || b.min == null || b.max == null) {
                        return Range.unknown();
                    }
                    if (opc == PcodeOp.INT_ADD) {
                        return new Range(a.min + b.min, a.max + b.max);
                    }
                    return new Range(a.min - b.max, a.max - b.min);
                }
                case PcodeOp.INT_LEFT: {
                    if (def.getNumInputs() < 2) {
                        return Range.unknown();
                    }
                    Range a = eval0(def.getInput(0), limiter);
                    Range b = eval0(def.getInput(1), limiter);
                    if (a.min == null || a.max == null || b.isConstant() == false) {
                        return Range.unknown();
                    }
                    int sh = (int) (long) b.min;
                    if (sh < 0 || sh > 63) {
                        return Range.unknown();
                    }
                    return new Range(a.min << sh, a.max << sh);
                }
                case PcodeOp.INT_AND: {
                    if (def.getNumInputs() < 2) {
                        return Range.unknown();
                    }
                    Range a = eval0(def.getInput(0), limiter);
                    Range b = eval0(def.getInput(1), limiter);
                    if (!b.isConstant() || a.min == null || a.max == null) {
                        return Range.unknown();
                    }
                    long mask = b.min;
                    if (isAllOnesMask(mask)) {
                        long max = Math.min(a.max, mask);
                        return new Range(0L, max);
                    }
                    return Range.unknown();
                }
                default:
                    return Range.unknown();
            }
        }

        private static boolean isAllOnesMask(long v) {
            // v == 2^k - 1
            return v > 0 && ((v + 1) & v) == 0;
        }
    }
}
