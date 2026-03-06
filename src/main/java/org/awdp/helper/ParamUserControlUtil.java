package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Utility: caller-chain based param user-control check.
 *
 * <p>Given callee param index p, follow direct callers and map p -> caller arg.
 * If any path traces back to input-source value, mark user-controlled.
 */
final class ParamUserControlUtil {

    private static final int DEFAULT_MAX_CALL_DEPTH = 3;
    private static final int DEFAULT_MAX_CALLERS_PER_FN = 32;
    private static final int DEFAULT_MAX_LOCAL_TRACE_DEPTH = 6;

    private final Program program;
    private final InputWrapperResolver wrapperResolver;
    private final int maxCallDepth;
    private final int maxCallersPerFn;
    private final int maxLocalTraceDepth;
    private final Map<ParamKey, Boolean> memo = new HashMap<>();
    private final Map<Address, HighFunction> decompCache = new HashMap<>();
    private DecompInterface decomp;

    /**
     * Convenience helper for one-shot checks.
     */
    static boolean paramUserControl(Program program,
                                    InputWrapperResolver wrapperResolver,
                                    Function callee,
                                    Integer paramIndex) {
        if (program == null || callee == null || paramIndex == null || paramIndex < 0) {
            return false;
        }
        ParamUserControlUtil util = new ParamUserControlUtil(program, wrapperResolver);
        try {
            return util.isUserControlled(callee, paramIndex);
        } finally {
            util.close();
        }
    }

    ParamUserControlUtil(Program program, InputWrapperResolver wrapperResolver) {
        this(program, wrapperResolver, DEFAULT_MAX_CALL_DEPTH, DEFAULT_MAX_CALLERS_PER_FN, DEFAULT_MAX_LOCAL_TRACE_DEPTH);
    }

    ParamUserControlUtil(Program program,
                         InputWrapperResolver wrapperResolver,
                         int maxCallDepth,
                         int maxCallersPerFn,
                         int maxLocalTraceDepth) {
        this.program = program;
        this.wrapperResolver = wrapperResolver;
        this.maxCallDepth = Math.max(0, maxCallDepth);
        this.maxCallersPerFn = Math.max(1, maxCallersPerFn);
        this.maxLocalTraceDepth = Math.max(1, maxLocalTraceDepth);
    }

    boolean isUserControlled(Function callee, Integer paramIndex) {
        if (program == null || callee == null || paramIndex == null || paramIndex < 0) {
            return false;
        }
        return isUserControlledRec(callee, paramIndex, 0, new HashSet<>());
    }

    void close() {
        if (decomp != null) {
            decomp.dispose();
            decomp = null;
        }
        decompCache.clear();
        memo.clear();
    }

    private boolean isUserControlledRec(Function callee,
                                        int paramIndex,
                                        int depth,
                                        Set<ParamKey> inStack) {
        if (callee == null || depth > maxCallDepth) {
            return false;
        }
        ParamKey key = ParamKey.of(callee, paramIndex);
        if (key == null) {
            return false;
        }
        Boolean cached = memo.get(key);
        if (cached != null) {
            return cached;
        }
        if (!inStack.add(key)) {
            return false;
        }

        boolean hit = false;
        List<CallSite> callers = getCallers(callee);
        if (!callers.isEmpty()) {
            if (callers.size() > maxCallersPerFn) {
                callers = callers.subList(0, maxCallersPerFn);
            }
            for (CallSite cs : callers) {
                HighFunction callerHf = decompileCached(cs.caller);
                if (callerHf == null) {
                    continue;
                }
                PcodeOpAST callOp = findCallOpAt(callerHf, cs.callSite);
                if (callOp == null) {
                    continue;
                }
                Varnode arg = mapParamToCallerArg(callOp, paramIndex);
                if (arg == null) {
                    continue;
                }
                if (traceToInput(arg, maxLocalTraceDepth, new HashSet<>())) {
                    hit = true;
                    break;
                }
                Integer callerParam = reduceToParamIndex(callerHf, arg);
                if (callerParam != null && isUserControlledRec(cs.caller, callerParam, depth + 1, inStack)) {
                    hit = true;
                    break;
                }
            }
        }

        memo.put(key, hit);
        inStack.remove(key);
        return hit;
    }

    private boolean traceToInput(Varnode v, int depth, Set<Varnode> seen) {
        if (v == null || depth < 0 || !seen.add(v)) {
            return false;
        }
        if (v.isConstant()) {
            return false;
        }
        PcodeOp def = v.getDef();
        if (def == null) {
            return false;
        }
        if (def.getOpcode() == PcodeOp.CALL && def instanceof PcodeOpAST callOp) {
            String callee = resolveCallName(callOp);
            if (InputSourceUtil.isInputSourceCallName(callee)) {
                return true;
            }
            if (wrapperResolver != null) {
                Function target = resolveCallTarget(callOp);
                if (target != null && wrapperResolver.isInputWrapperCandidate(target) && target.getParameterCount() == 0) {
                    return true;
                }
            }
        }
        int opc = def.getOpcode();
        switch (opc) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.SUBPIECE:
                return traceToInput(def.getInput(0), depth - 1, seen);
            case PcodeOp.MULTIEQUAL:
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.INT_AND:
            case PcodeOp.INT_LEFT:
            case PcodeOp.INT_MULT:
                for (int i = 0; i < def.getNumInputs(); i++) {
                    if (traceToInput(def.getInput(i), depth - 1, seen)) {
                        return true;
                    }
                }
                return false;
            default:
                return false;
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
        if (decomp == null) {
            decomp = FunctionUtils.newDecompInterface(program);
        }
        HighFunction hf = FunctionUtils.getHighFunction(decomp, f, TaskMonitor.DUMMY);
        if (entry != null) {
            decompCache.put(entry, hf);
        }
        return hf;
    }

    private List<CallSite> getCallers(Function callee) {
        List<CallSite> out = new ArrayList<>();
        if (program == null || callee == null || callee.getEntryPoint() == null) {
            return out;
        }
        ReferenceIterator it = program.getReferenceManager().getReferencesTo(callee.getEntryPoint());
        while (it != null && it.hasNext()) {
            Reference r = it.next();
            if (r == null || !isCallLike(r.getReferenceType())) {
                continue;
            }
            Address from = r.getFromAddress();
            if (from == null) {
                continue;
            }
            Function caller = program.getFunctionManager().getFunctionContaining(from);
            if (caller == null) {
                continue;
            }
            out.add(new CallSite(caller, from));
        }
        return out;
    }

    private static boolean isCallLike(RefType rt) {
        return rt != null && (rt.isCall() || rt == RefType.COMPUTED_CALL || rt == RefType.CONDITIONAL_CALL);
    }

    private static PcodeOpAST findCallOpAt(HighFunction hf, Address callsite) {
        if (hf == null || callsite == null) {
            return null;
        }
        var it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getSeqnum() == null || op.getSeqnum().getTarget() == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.CALL && opc != PcodeOp.CALLIND) {
                continue;
            }
            if (callsite.equals(op.getSeqnum().getTarget())) {
                return op;
            }
        }
        return null;
    }

    private static Varnode mapParamToCallerArg(PcodeOpAST callerCall, int paramIndex) {
        if (callerCall == null || paramIndex < 0) {
            return null;
        }
        int idx = paramIndex + 1;
        if (callerCall.getNumInputs() <= idx) {
            return null;
        }
        return callerCall.getInput(idx);
    }

    private static Integer reduceToParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return null;
        }
        Set<Varnode> seen = new HashSet<>();
        ArrayDeque<Varnode> q = new ArrayDeque<>();
        q.add(v);
        Integer slot = null;
        int budget = 40;
        while (!q.isEmpty() && budget-- > 0) {
            Varnode cur = q.pollFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            HighVariable hv = cur.getHigh();
            if (hv instanceof HighParam p) {
                Integer s = p.getSlot();
                if (s == null || s < 0) {
                    continue;
                }
                if (slot == null) {
                    slot = s;
                } else if (!Objects.equals(slot, s)) {
                    return null;
                }
                continue;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.MULTIEQUAL) {
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Varnode in = def.getInput(i);
                    if (in != null) {
                        q.addLast(in);
                    }
                }
            }
        }
        return slot;
    }

    private String resolveCallName(PcodeOpAST callOp) {
        Function callee = resolveCallTarget(callOp);
        if (callee == null || callee.getName() == null) {
            return null;
        }
        return callee.getName().toLowerCase();
    }

    private Function resolveCallTarget(PcodeOpAST callOp) {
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

    private record ParamKey(long fnEntry, int paramIndex) {
        static ParamKey of(Function fn, int paramIndex) {
            if (fn == null || fn.getEntryPoint() == null || paramIndex < 0) {
                return null;
            }
            return new ParamKey(fn.getEntryPoint().getOffset(), paramIndex);
        }
    }

    private record CallSite(Function caller, Address callSite) {
    }
}
