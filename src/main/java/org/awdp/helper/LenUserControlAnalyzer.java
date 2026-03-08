package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.PriorityQueue;
import java.util.Set;

/**
 * Goal-driven backward interprocedural analyzer to prove memcpy.len is user-controlled with HIGH confidence,
 * and (when possible) derive a max length bound.
 *
 * Design constraints:
 * - No forward whole-program taint.
 * - No CFG-level dataflow.
 * - No symbolic execution.
 * - Only backward slicing from a sink's len varnode.
 */
public final class LenUserControlAnalyzer implements AutoCloseable {

    private static final boolean LEN_DEBUG = Boolean.getBoolean("awdp.len.debug");

    private final Program program;
    private final DecompInterface decomp;
    private final Map<Address, HighFunction> decompCache = new HashMap<>();
    private final Map<Address, StackLayout> stackLayoutCache = new HashMap<>();
    private final SummaryCache summaryCache;
    private final Budgets budgets;

    public LenUserControlAnalyzer(Program program) {
        this(program, new Budgets());
    }

    public LenUserControlAnalyzer(Program program, Budgets budgets) {
        this.program = program;
        this.budgets = budgets != null ? budgets : new Budgets();
        this.decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        if (program != null) {
            decomp.openProgram(program);
        }
        this.summaryCache = new SummaryCache(this);
    }

    /**
     * Task 0 entry point: analyze memcpy-like len argument.
     */
    public LenAnalysisResult analyzeMemcpyLen(HighFunction hf,
                                              PcodeOp callOp,
                                              Varnode lenVn,
                                              DstInfo dstInfo) {
        return analyzeMemcpyLen(hf, callOp, lenVn, dstInfo, null);
    }

    public LenAnalysisResult analyzeMemcpyLen(HighFunction hf,
                                              PcodeOp callOp,
                                              Varnode lenVn,
                                              DstInfo dstInfo,
                                              InputBufFactIndex factIndex) {
        EvidenceChain ev = new EvidenceChain();
        Function f = hf != null ? hf.getFunction() : null;
        Address callAddr = (callOp != null && callOp.getSeqnum() != null) ? callOp.getSeqnum().getTarget() : null;
        ev.add(EvidenceKind.SINK, safeFuncName(f), callAddr, "SINK memcpy_like.len");
        dbg("[LEN][ENTER] func=" + safeFuncName(f) + " len_vn=" + vnBrief(lenVn));

        if (program == null || hf == null || f == null || lenVn == null) {
            ev.add(EvidenceKind.STOP, safeFuncName(f), callAddr, "missing_input");
            dbg("[LEN][STOP] missing_input func=" + safeFuncName(f));
            return LenAnalysisResult.unknown("unknown", ev);
        }
        String lenExpr = VarnodeExpr.format(lenVn, 24);

        // Fast-path: constant length (including COPY/CAST/etc) is not user-controlled; but yields a bound.
        Long constLen = tryEvalConstForMemcpyLen(lenVn);
        if (constLen != null && constLen > 0) {
            ev.add(EvidenceKind.DERIVATION, safeFuncName(f), callAddr, "CONST_LEN=" + constLen);
            dbg("[LEN][DERIVE] CONST_LEN=" + constLen + " func=" + safeFuncName(f));
            return LenAnalysisResult.no(lenExpr, constLen, ev);
        }

        // Hard requirement: pointer-derived values are not valid size domains.
        // Do not attempt loop guards / pointer arithmetic bounds.
        if (isPointerDerivedLen(lenVn)) {
            ev.add(EvidenceKind.DERIVATION, safeFuncName(f), callAddr, "LEN_PTR_DERIVED_INVALID_SIZE_DOMAIN");
            dbg("[LEN][STOP] pointer_derived_len func=" + safeFuncName(f));
            return LenAnalysisResult.no(lenExpr, null, ev);
        }

        LenAnalysisResult direct = tryProveViaDirectDef(hf, callOp, lenVn, dstInfo, factIndex, ev.fork());
        if (direct.userControlled == MemcpySafetyAnalyzer.TaintResult.YES ||
                direct.userControlled == MemcpySafetyAnalyzer.TaintResult.NO) {
            return applyLoopGuardBoundAtSink(hf, (PcodeOpAST) callOp, lenVn, direct);
        }

        // Worklist-driven backward slice.
        LenAnalysisResult sliced = sliceInterprocedural(hf, (PcodeOpAST) callOp, lenVn, dstInfo, factIndex, ev);
        return applyLoopGuardBoundAtSink(hf, (PcodeOpAST) callOp, lenVn, sliced);
    }

    private LenAnalysisResult applyLoopGuardBoundAtSink(HighFunction hf,
                                                       PcodeOpAST callOp,
                                                       Varnode lenVn,
                                                       LenAnalysisResult r) {
        if (hf == null || r == null) {
            return r;
        }
        if (r.userControlled != MemcpySafetyAnalyzer.TaintResult.YES) {
            return r;
        }
        Long loopBound = inferLoopGuardBoundForTarget(hf, lenVn);
        if (loopBound == null) {
            return r;
        }
        Function f = hf.getFunction();
        dbg("[LEN][LOOP_GUARD_BOUND] maxLen<=" + loopBound + " func=" + safeFuncName(f));
        if (r.evidence != null) {
            r.evidence.add(EvidenceKind.BOUND, safeFuncName(f), addrOf(callOp), "LOOP_GUARD maxLen<=" + loopBound);
        }
        Long finalBound = combineBounds(r.maxLenBound, loopBound);
        dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(f));
        if (finalBound == r.maxLenBound) {
            return r;
        }
        return LenAnalysisResult.yes(r.lenExpr, finalBound, r.evidence);
    }

    private Long inferLoopGuardBoundForTarget(HighFunction hf, Varnode target) {
        if (hf == null || target == null) {
            return null;
        }
        Object targetKey = counterKey(unwrapCounterVar(target));
        if (targetKey == null) {
            return null;
        }

        boolean sawInc = false;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            if (op.getOpcode() != PcodeOp.INT_ADD && op.getOpcode() != PcodeOp.INT_SUB) {
                continue;
            }
            Varnode a = unwrapCounterVar(op.getInput(0));
            Varnode b = unwrapCounterVar(op.getInput(1));
            Varnode cst = (a != null && a.isConstant()) ? a : (b != null && b.isConstant() ? b : null);
            Varnode var = (cst == a) ? b : a;
            if (cst == null || var == null || cst.getOffset() != 1) {
                continue;
            }
            Object vkey = counterKey(var);
            Object okey = op.getOutput() != null ? counterKey(unwrapCounterVar(op.getOutput())) : null;
            if (targetKey.equals(vkey) || (okey != null && targetKey.equals(okey))) {
                sawInc = true;
                break;
            }
        }
        if (!sawInc) {
            return null;
        }

        Long bound = null;
        Iterator<PcodeOpAST> it2 = hf.getPcodeOps();
        while (it2 != null && it2.hasNext()) {
            PcodeOpAST op = it2.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            int opc = op.getOpcode();
            if (!isCompareOp(opc)) {
                continue;
            }
            GuardBoundCandidate cand = extractUpperBoundCandidateFromCompare(opc, op.getInput(0), op.getInput(1));
            if (cand == null || cand.var == null || cand.upperBound == null) {
                continue;
            }
            Object vkey = counterKey(cand.var);
            if (!targetKey.equals(vkey)) {
                continue;
            }
            long k = cand.upperBound;
            if (k <= 0 || k >= Integer.MAX_VALUE) {
                continue;
            }
            bound = bound == null ? k : Math.min(bound, k);
        }
        return bound;
    }

    private LenAnalysisResult tryProveViaDirectDef(HighFunction hf,
                                                   PcodeOp callOp,
                                                   Varnode lenVn,
                                                   DstInfo dstInfo,
                                                   InputBufFactIndex factIndex,
                                                   EvidenceChain ev) {
        Function f = hf.getFunction();

        PcodeOp def = lenVn.getDef();
        if (def != null && def.getOpcode() == PcodeOp.CALL) {
            String callee = resolveCallName((PcodeOpAST) def);
            if (InputSourceUtil.isInputSourceCallName(callee)) {
                Long nbyteBound = tryDeriveInputBoundFromCall((PcodeOpAST) def, callee, ev, hf);
                ev.add(EvidenceKind.SOURCE, safeFuncName(f), addrOf(def), "RET_FROM_" + callee);
                return LenAnalysisResult.yes(VarnodeExpr.format(lenVn, 16), nbyteBound, ev);
            }
            Function calleeFn = resolveCallTarget((PcodeOpAST) def);
            FunctionSummary sum = summaryCache.getOrBuild(calleeFn);
            if (sum != null && sum.returnsInputSource) {
                String name = calleeFn != null ? safeFuncName(calleeFn) : "<wrapper>";
                ev.add(EvidenceKind.SOURCE, safeFuncName(f), addrOf(def), "RET_FROM_INT_WRAPPER:" + name);
                return LenAnalysisResult.yes(VarnodeExpr.format(lenVn, 16), null, ev);
            }
        }

        Optional<DelimScanProof> proof = detectDelimScan(hf, lenVn);
        if (proof.isPresent()) {
            DelimScanProof p = proof.get();
            ev.add(EvidenceKind.DERIVATION, safeFuncName(f), addrOf(lenVn.getDef()), p.detail());

            // Attempt bounds: loop guard within the same proof.
            Long bound = p.maxLenBound;
            if (bound != null) {
                dbg("[LEN][LOOP_GUARD_BOUND] maxLen<=" + bound + " func=" + safeFuncName(f));
                ev.add(EvidenceKind.BOUND, safeFuncName(f), addrOf(lenVn.getDef()), "LOOP_GUARD maxLen<=" + bound);
            }

            boolean factHit = false;
            if (factIndex != null) {
                Optional<InputBufFact> fact = tryFactHitFromDelimProof(factIndex, hf, p, ev, addrOf(lenVn.getDef()));
                if (fact.isPresent()) {
                    dbg("[LEN][FACT_HIT] " + formatFactDetail(fact.get()) + " func=" + safeFuncName(f));
                    bound = combineBounds(bound, fact.get().maxLenBound);
                    factHit = true;
                }
            }
            // Attempt read/recv bound for the buffer param (skip when FACT_HIT already succeeded).
            if (!factHit && p.bufParamIndex != null) {
                Optional<Long> readBound = findReadBoundForBufferParam(hf.getFunction(), hf, p.bufParamIndex, 0, ev);
                if (readBound.isPresent()) {
                    dbg("[LEN][READ_BOUND] maxLen<=" + readBound.get() + " func=" + safeFuncName(f));
                    bound = combineBounds(bound, readBound.get());
                }
            }
            dbg("[LEN][FINAL_BOUND] maxLen=" + (bound != null ? bound : "unknown") + " func=" + safeFuncName(f));
            return LenAnalysisResult.yes(VarnodeExpr.format(lenVn, 24), bound, ev);
        }

        if (factIndex != null && def != null && (def.getOpcode() == PcodeOp.PTRSUB || def.getOpcode() == PcodeOp.INT_SUB)) {
            Optional<InputBufFact> fact = tryFactHitFromPtrSub(factIndex, hf, def);
            if (fact.isPresent()) {
                addFactHitEvidence(ev, f, addrOf(def), fact.get());
                addFactBoundEvidence(ev, f, addrOf(def), fact.get());
                return LenAnalysisResult.yes(VarnodeExpr.format(lenVn, 24), fact.get().maxLenBound, ev);
            }
            dbg("[LEN][FACT_MISS] ptrsub func=" + safeFuncName(f));
        }
        return LenAnalysisResult.unknown(VarnodeExpr.format(lenVn, 24), ev);
    }

    private LenAnalysisResult sliceInterprocedural(HighFunction startHf,
                                                   PcodeOpAST sinkCall,
                                                   Varnode startV,
                                                   DstInfo dstInfo,
                                                   InputBufFactIndex factIndex,
                                                   EvidenceChain rootEv) {
        Function startFn = startHf.getFunction();
        String startExpr = VarnodeExpr.format(startV, 24);

        PriorityQueue<SliceState> pq = new PriorityQueue<>(Comparator.comparingInt(SliceState::score).thenComparingInt(s -> s.serial));
        Set<String> visited = new HashSet<>();
        Set<Address> visitedFns = new HashSet<>();
        int steps = 0;
        int serial = 0;

        pq.add(new SliceState(startFn, startHf, sinkCall, startV, 0, null, rootEv.fork(), serial++));

        while (!pq.isEmpty()) {
            if (steps++ > budgets.maxSteps) {
                rootEv.add(EvidenceKind.STOP, safeFuncName(startFn), addrOf(sinkCall), "budget.maxSteps");
                return LenAnalysisResult.unknown(startExpr, rootEv);
            }
            SliceState st = pq.poll();
            if (st == null || st.func == null || st.hf == null || st.v == null) {
                continue;
            }

            if (st.func.getEntryPoint() != null) {
                visitedFns.add(st.func.getEntryPoint());
                if (visitedFns.size() > budgets.maxVisitedFns) {
                    st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(st.atOp), "budget.maxVisitedFns");
                    return LenAnalysisResult.unknown(startExpr, st.ev);
                }
            }

            String vkey = visitKey(st);
            if (!visited.add(vkey)) {
                continue;
            }

            // Try fast pattern at this state.
            Optional<DelimScanProof> dsp = detectDelimScan(st.hf, st.v);
            if (dsp.isPresent()) {
                DelimScanProof p = dsp.get();
                st.ev.add(EvidenceKind.DERIVATION, safeFuncName(st.func), addrOf(st.v.getDef()), p.detail());
                Long bound = p.maxLenBound;
                if (bound != null) {
                    dbg("[LEN][LOOP_GUARD_BOUND] maxLen<=" + bound + " func=" + safeFuncName(st.func));
                    st.ev.add(EvidenceKind.BOUND, safeFuncName(st.func), addrOf(st.v.getDef()), "LOOP_GUARD maxLen<=" + bound);
                }
                boolean factHit = false;
                if (factIndex != null) {
                    Optional<InputBufFact> fact = tryFactHitFromDelimProof(factIndex, st.hf, p, st.ev, addrOf(st.v.getDef()));
                    if (fact.isPresent()) {
                        dbg("[LEN][FACT_HIT] " + formatFactDetail(fact.get()) + " func=" + safeFuncName(st.func));
                        bound = combineBounds(bound, fact.get().maxLenBound);
                        factHit = true;
                    }
                }
                if (!factHit && p.bufParamIndex != null) {
                    Optional<Long> readBound = findReadBoundForBufferParam(st.func, st.hf, p.bufParamIndex, st.depth, st.ev);
                    if (readBound.isPresent()) {
                        dbg("[LEN][READ_BOUND] maxLen<=" + readBound.get() + " func=" + safeFuncName(st.func));
                        bound = combineBounds(bound, readBound.get());
                    }
                }
                bound = combineBounds(bound, st.loopGuardBoundHint);
                dbg("[LEN][FINAL_BOUND] maxLen=" + (bound != null ? bound : "unknown") + " func=" + safeFuncName(st.func));
                return LenAnalysisResult.yes(startExpr, bound, st.ev);
            }

            if (factIndex != null) {
                Optional<InputBufFact> directFact = tryFactHit(factIndex, st.hf, st.v);
                if (directFact.isPresent()) {
                    addFactHitEvidence(st.ev, st.func, addrOf(st.atOp), directFact.get());
                    addFactBoundEvidence(st.ev, st.func, addrOf(st.atOp), directFact.get());
                    Long finalBound = combineBounds(directFact.get().maxLenBound, st.loopGuardBoundHint);
                    dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(st.func));
                    return LenAnalysisResult.yes(startExpr, finalBound, st.ev);
                }
            }

            if (st.v.isConstant()) {
                long c = st.v.getOffset();
                st.ev.add(EvidenceKind.DERIVATION, safeFuncName(st.func), addrOf(st.atOp), "CONST_LEN=" + c);
                return LenAnalysisResult.no(startExpr, c, st.ev);
            }

            PcodeOp def = st.v.getDef();
            if (def == null) {
                if (isParameterVarnode(st.hf, st.v)) {
                    Integer pIdx = getParamIndex(st.hf, st.v);
                    if (pIdx == null) {
                        st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(st.atOp), "param_index_unknown");
                        dbg("[LEN][PARAM] param_index_unknown vn=" + vnBrief(st.v) + " func=" + safeFuncName(st.func));
                        continue;
                    }
                    dbg("[LEN][PARAM] register=" + vnBrief(st.v) + " recognized as param#" + pIdx + " func=" + safeFuncName(st.func));
                    if (st.depth >= budgets.maxCallDepth) {
                        st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(st.atOp), "budget.maxCallDepth");
                        dbg("[LEN][XPROC_FAIL] maxCallDepth func=" + safeFuncName(st.func));
                        continue;
                    }
                    List<CallSite> callers = getCallers(st.func);
                    if (callers.size() > budgets.maxCallersPerFn) {
                        st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(st.atOp), "budget.maxCallersPerFn=" + budgets.maxCallersPerFn);
                        dbg("[LEN][XPROC_FAIL] maxCallersPerFn func=" + safeFuncName(st.func));
                        continue;
                    }
                    if (callers.isEmpty()) {
                        dbg("[LEN][XPROC_FAIL] no_callers func=" + safeFuncName(st.func));
                    }

                    FunctionSummary sum = summaryCache.getOrBuild(st.func);
                    boolean passthrough = sum != null && sum.isWrapper;

                    for (CallSite cs : callers) {
                        if (cs == null || cs.caller == null || cs.callSite == null) {
                            continue;
                        }
                        HighFunction callerHf = decompileCached(cs.caller);
                        if (callerHf == null) {
                            EvidenceChain ev = st.ev.fork();
                            ev.add(EvidenceKind.STOP, safeFuncName(cs.caller), cs.callSite, "caller_decompile_fail");
                            dbg("[LEN][XPROC_FAIL] caller_decompile_fail func=" + safeFuncName(cs.caller));
                            pq.add(new SliceState(cs.caller, null, null, null, st.depth + 1, st.loopGuardBoundHint, ev, serial++));
                            continue;
                        }
                        PcodeOpAST callerCall = findCallOpAt(callerHf, cs.callSite);
                        if (callerCall == null) {
                            EvidenceChain ev = st.ev.fork();
                            ev.add(EvidenceKind.STOP, safeFuncName(cs.caller), cs.callSite, "caller_callop_missing");
                            dbg("[LEN][XPROC_FAIL] caller_callop_missing func=" + safeFuncName(cs.caller));
                            continue;
                        }
                        Varnode arg = mapParamToCallerArg(callerCall, pIdx);
                        if (arg == null) {
                            EvidenceChain ev = st.ev.fork();
                            ev.add(EvidenceKind.STOP, safeFuncName(cs.caller), cs.callSite, "caller_arg_missing");
                            dbg("[LEN][XPROC_FAIL] caller_arg_missing func=" + safeFuncName(cs.caller));
                            continue;
                        }

                        EvidenceChain ev = st.ev.fork();
                        String detail = (passthrough ? "PARAM_PASSTHROUGH(wrapper)" : "PARAM_FROM_CALLER") + " p" + pIdx + "<-arg" + pIdx;
                        ev.add(EvidenceKind.PROP, safeFuncName(cs.caller), cs.callSite, detail);
                        dbg("[LEN][XPROC] backtrace to caller " + safeFuncName(cs.caller) + " arg=" + vnBrief(arg));

                        Long hint = st.loopGuardBoundHint;
                        Long callerLoopBound = inferLoopGuardBoundForTarget(callerHf, arg);
                        if (callerLoopBound != null) {
                            hint = combineBounds(hint, callerLoopBound);
                            dbg("[LEN][LOOP_GUARD_BOUND] maxLen<=" + callerLoopBound + " func=" + safeFuncName(cs.caller));
                            ev.add(EvidenceKind.BOUND, safeFuncName(cs.caller), cs.callSite, "LOOP_GUARD maxLen<=" + callerLoopBound);
                        }
                        pq.add(new SliceState(cs.caller, callerHf, callerCall, arg, st.depth + 1, hint, ev, serial++));
                    }
                    continue;
                }
                st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(st.atOp), "no_def_non_param");
                dbg("[LEN][STOP] no_def_non_param vn=" + vnBrief(st.v) + " func=" + safeFuncName(st.func));
                continue;
            }

            if (factIndex != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addrVn = def.getInput(1);
                Optional<InputBufFact> fact = tryFactHit(factIndex, st.hf, addrVn);
                if (fact.isPresent()) {
                    addFactHitEvidence(st.ev, st.func, addrOf(def), fact.get());
                    addFactBoundEvidence(st.ev, st.func, addrOf(def), fact.get());
                    Long finalBound = combineBounds(fact.get().maxLenBound, st.loopGuardBoundHint);
                    dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(st.func));
                    return LenAnalysisResult.yes(startExpr, finalBound, st.ev);
                }
                dbg("[LEN][FACT_MISS] load_addr=" + vnBrief(addrVn) + " func=" + safeFuncName(st.func));
            }

            if (factIndex != null && (def.getOpcode() == PcodeOp.PTRSUB || def.getOpcode() == PcodeOp.INT_SUB)) {
                dbg("[LEN][DERIVE] len candidate " + opName(def.getOpcode()) + " " + vnBrief(def.getOutput()));
                Optional<InputBufFact> fact = tryFactHitFromPtrSub(factIndex, st.hf, def);
                if (fact.isPresent()) {
                    addFactHitEvidence(st.ev, st.func, addrOf(def), fact.get());
                    addFactBoundEvidence(st.ev, st.func, addrOf(def), fact.get());
                    Long finalBound = combineBounds(fact.get().maxLenBound, st.loopGuardBoundHint);
                    dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(st.func));
                    return LenAnalysisResult.yes(startExpr, finalBound, st.ev);
                }
                dbg("[LEN][FACT_MISS] ptrsub func=" + safeFuncName(st.func));
            }

            int opc = def.getOpcode();
            if (opc == PcodeOp.CALL) {
                String callee = resolveCallName((PcodeOpAST) def);
                if (InputSourceUtil.isInputSourceCallName(callee)) {
                    st.ev.add(EvidenceKind.SOURCE, safeFuncName(st.func), addrOf(def), "RET_FROM_" + callee);
                    Long bound = tryDeriveInputBoundFromCall((PcodeOpAST) def, callee, st.ev, st.hf);
                    if (bound == null) {
                        dbg("[LEN][BOUND_MISS] input_call_without_bound func=" + safeFuncName(st.func));
                    }
                    Long finalBound = combineBounds(bound, st.loopGuardBoundHint);
                    dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(st.func));
                    return LenAnalysisResult.yes(startExpr, finalBound, st.ev);
                }
                Function calleeFn = resolveCallTarget((PcodeOpAST) def);
                FunctionSummary sum = summaryCache.getOrBuild(calleeFn);
                if (sum != null && sum.returnsInputSource) {
                    String name = calleeFn != null ? safeFuncName(calleeFn) : "<wrapper>";
                    st.ev.add(EvidenceKind.SOURCE, safeFuncName(st.func), addrOf(def), "RET_FROM_INT_WRAPPER:" + name);
                    Long finalBound = combineBounds(null, st.loopGuardBoundHint);
                    dbg("[LEN][FINAL_BOUND] maxLen=" + (finalBound != null ? finalBound : "unknown") + " func=" + safeFuncName(st.func));
                    return LenAnalysisResult.yes(startExpr, finalBound, st.ev);
                }
                st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(def), "call_unknown:" + (callee != null ? callee : "<indirect>"));
                continue;
            }

            if (!isAllowedOpcode(opc)) {
                st.ev.add(EvidenceKind.STOP, safeFuncName(st.func), addrOf(def), "unsupported_op:" + opName(opc));
                continue;
            }

            // Expand allowed ops.
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null) {
                    continue;
                }
                EvidenceChain ev = st.ev.fork();
                ev.add(EvidenceKind.DERIVATION, safeFuncName(st.func), addrOf(def), opName(opc) + "[" + i + "]");
                pq.add(new SliceState(st.func, st.hf, st.atOp, in, st.depth, st.loopGuardBoundHint, ev, serial++));
            }
        }

        rootEv.add(EvidenceKind.STOP, safeFuncName(startFn), addrOf(sinkCall), "worklist_exhausted");
        return LenAnalysisResult.unknown(startExpr, rootEv);
    }

    private static String visitKey(SliceState st) {
        String fn = st.func != null && st.func.getEntryPoint() != null ? st.func.getEntryPoint().toString() : "<nofn>";
        int vId = st.v != null ? System.identityHashCode(st.v) : 0;
        int d = Math.min(st.depth, 8);
        long b = st.loopGuardBoundHint != null ? st.loopGuardBoundHint : 0L;
        return fn + ":" + d + ":" + vId + ":" + b;
    }

    static final class SliceState {
        final Function func;
        final HighFunction hf;
        final PcodeOpAST atOp;
        final Varnode v;
        final int depth;
        final Long loopGuardBoundHint;
        final EvidenceChain ev;
        final int serial;

        SliceState(Function func, HighFunction hf, PcodeOpAST atOp, Varnode v, int depth, Long loopGuardBoundHint, EvidenceChain ev, int serial) {
            this.func = func;
            this.hf = hf;
            this.atOp = atOp;
            this.v = v;
            this.depth = depth;
            this.loopGuardBoundHint = loopGuardBoundHint;
            this.ev = ev;
            this.serial = serial;
        }

        int score() {
            if (v == null) {
                return 100;
            }
            PcodeOp def = v.getDef();
            if (def != null) {
                int opc = def.getOpcode();
                if (opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_SUB) {
                    return 0;
                }
                if (opc == PcodeOp.CALL) {
                    return 5;
                }
            } else {
                // parameter-ish
                if (hf != null && isParameterVarnode(hf, v)) {
                    return 10;
                }
            }
            return 50;
        }
    }

    static final class CallSite {
        final Function caller;
        final Address callSite;

        CallSite(Function caller, Address callSite) {
            this.caller = caller;
            this.callSite = callSite;
        }
    }

    private List<CallSite> getCallers(Function callee) {
        List<CallSite> out = new ArrayList<>();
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
            out.add(new CallSite(caller, from));
        }
        return out;
    }

    private static PcodeOpAST findCallOpAt(HighFunction hf, Address callSite) {
        if (hf == null || callSite == null) {
            return null;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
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

    private static Varnode mapParamToCallerArg(PcodeOpAST callerCall, int paramIndex) {
        if (callerCall == null) {
            return null;
        }
        int idx = paramIndex + 1;
        if (callerCall.getNumInputs() <= idx) {
            return null;
        }
        return callerCall.getInput(idx);
    }

    /**
     * Task 3: recognize parameters and map to index.
     */
    static boolean isParameterVarnode(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return false;
        }
        if (v.getDef() != null) {
            return false;
        }
        if (hf.getFunction() == null || hf.getFunction().getProgram() == null) {
            return false;
        }
        return getParamIndex(hf, v) != null;
    }

    static Integer getParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || hf.getFunction() == null || v == null) {
            return null;
        }
        Function f = hf.getFunction();
        Program program = f.getProgram();
        Address vAddr = v.getAddress();
        if (vAddr == null) {
            return null;
        }
        ghidra.program.model.lang.Register vnReg = null;
        try {
            if (program != null) {
                vnReg = program.getRegister(v);
                if (vnReg == null) {
                    vnReg = program.getRegister(vAddr, v.getSize());
                }
            }
        } catch (Exception ignored) {
        }
        Parameter[] params;
        try {
            params = f.getParameters();
        } catch (Exception ex) {
            return null;
        }
        if (params == null) {
            return null;
        }
        for (int i = 0; i < params.length; i++) {
            Parameter p = params[i];
            if (p == null || p.getVariableStorage() == null) {
                continue;
            }
            try {
                if (storageMatches(v, p.getVariableStorage(), vnReg, vAddr)) {
                    return i;
                }
            } catch (Exception ignored) {
            }
        }
        LocalSymbolMap map = hf.getLocalSymbolMap();
        if (map == null) {
            return null;
        }
        Iterator<HighSymbol> it = map.getSymbols();
        while (it != null && it.hasNext()) {
            HighSymbol sym = it.next();
            if (sym == null || !sym.isParameter()) {
                continue;
            }
            VariableStorage storage = sym.getStorage();
            if (storage == null) {
                continue;
            }
            if (storageMatches(v, storage, vnReg, vAddr)) {
                return sym.getCategoryIndex();
            }
        }
        return null;
    }

    private static boolean storageMatches(Varnode v,
                                          VariableStorage storage,
                                          ghidra.program.model.lang.Register vnReg,
                                          Address vAddr) {
        if (v == null || storage == null || vAddr == null) {
            return false;
        }
        try {
            if (storage.isRegisterStorage()) {
                ghidra.program.model.lang.Register pr = storage.getRegister();
                if (vnReg != null && pr != null) {
                    if (pr.equals(vnReg) || pr.getName().equalsIgnoreCase(vnReg.getName())) {
                        return true;
                    }
                }
            }
            Varnode[] storVn = storage.getVarnodes();
            if (storVn != null) {
                for (Varnode sv : storVn) {
                    if (sv == null || sv.getAddress() == null) {
                        continue;
                    }
                    if (sv.getAddress().equals(vAddr) &&
                            (sv.getSize() == v.getSize() || sv.getSize() > v.getSize())) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    Integer reduceToParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return null;
        }
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 16) {
            if (isParameterVarnode(hf, cur)) {
                return getParamIndex(hf, cur);
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            return null;
        }
        return null;
    }

    /**
     * Task 6: delimiter-scan -> length detector.
     */
    Optional<DelimScanProof> detectDelimScan(HighFunction hf, Varnode lenVn) {
        if (hf == null || lenVn == null) {
            return Optional.empty();
        }
        PcodeOp def = lenVn.getDef();
        if (def == null) {
            return Optional.empty();
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_SUB) {
            return Optional.empty();
        }
        if (def.getNumInputs() < 2) {
            return Optional.empty();
        }

        // Identify bufParam vs cursor input.
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        Integer pa = reducePointerBaseToParamIndex(hf, a);
        Integer pb = reducePointerBaseToParamIndex(hf, b);
        Integer bufParam = null;
        Varnode cursor = null;
        Varnode bufBase = null;
        NeighborhoodScan scan;
        if (pa != null && pb == null) {
            bufParam = pa;
            bufBase = a;
            cursor = b;
            scan = neighborhoodScanFrom(def, hf, bufParam, cursor);
        } else if (pb != null && pa == null) {
            bufParam = pb;
            bufBase = b;
            cursor = a;
            scan = neighborhoodScanFrom(def, hf, bufParam, cursor);
        } else if (pa != null && pb != null && !pa.equals(pb)) {
            NeighborhoodScan scanA = neighborhoodScanFrom(def, hf, pa, b);
            NeighborhoodScan scanB = neighborhoodScanFrom(def, hf, pb, a);
            boolean aProof = scanA.isProof();
            boolean bProof = scanB.isProof();
            if (aProof && !bProof) {
                bufParam = pa;
                bufBase = a;
                cursor = b;
                scan = scanA;
            } else if (bProof && !aProof) {
                bufParam = pb;
                bufBase = b;
                cursor = a;
                scan = scanB;
            } else if (aProof && bProof) {
                boolean aHasGuard = scanA.loopGuardBound != null;
                boolean bHasGuard = scanB.loopGuardBound != null;
                if (aHasGuard && !bHasGuard) {
                    bufParam = pa;
                    bufBase = a;
                    cursor = b;
                    scan = scanA;
                } else if (bHasGuard && !aHasGuard) {
                    bufParam = pb;
                    bufBase = b;
                    cursor = a;
                    scan = scanB;
                } else {
                    bufParam = pa;
                    bufBase = a;
                    cursor = b;
                    scan = scanA;
                }
            } else {
                return Optional.empty();
            }
        } else {
            // Ambiguous or same param.
            return Optional.empty();
        }

        if (!scan.isProof()) {
            return Optional.empty();
        }

        DelimScanProof proof = new DelimScanProof(bufParam, scan.delimBytes, scan.loopGuardBound, bufBase, cursor,
                scan.loadSlotKey,
                "DELIM_SCAN param#" + bufParam + " bytes=" + scan.delimBytesSummary() + " len=" + opName(opc) + "(cursor,buf)");
        return Optional.of(proof);
    }

    static final class DelimScanProof {
        final Integer bufParamIndex;
        final List<Integer> delimBytes;
        final Long maxLenBound;
        final Varnode bufBase;
        final Varnode cursor;
        final StackSlotKey loadSlotKey;
        final String detail;

        DelimScanProof(Integer bufParamIndex,
                       List<Integer> delimBytes,
                       Long maxLenBound,
                       Varnode bufBase,
                       Varnode cursor,
                       StackSlotKey loadSlotKey,
                       String detail) {
            this.bufParamIndex = bufParamIndex;
            this.delimBytes = delimBytes;
            this.maxLenBound = maxLenBound;
            this.bufBase = bufBase;
            this.cursor = cursor;
            this.loadSlotKey = loadSlotKey;
            this.detail = detail;
        }

        String detail() {
            return detail;
        }
    }

    private static final class NeighborhoodScan {
        boolean sawLoad;
        boolean sawCmpConst;
        boolean sawCbranch;
        boolean sawInc;
        Long loopGuardBound;
        final ArrayList<Integer> delimBytes = new ArrayList<>();
        StackSlotKey loadSlotKey;

        boolean isProof() {
            return sawLoad && sawCmpConst && sawCbranch && sawInc;
        }

        String delimBytesSummary() {
            if (delimBytes.isEmpty()) {
                return "unknown";
            }
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < delimBytes.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append("0x").append(Integer.toHexString(delimBytes.get(i) & 0xff));
            }
            sb.append("]");
            return sb.toString();
        }
    }

    private NeighborhoodScan neighborhoodScanFrom(PcodeOp lenDef,
                                                  HighFunction hf,
                                                  int bufParamIdx,
                                                  Varnode cursor) {
        NeighborhoodScan out = new NeighborhoodScan();
        if (lenDef == null || hf == null) {
            return out;
        }
        // Walk backwards through defs from lenDef inputs.
        Deque<Varnode> q = new ArrayDeque<>();
        Set<Varnode> seen = new HashSet<>();
        if (cursor != null) {
            q.add(cursor);
        }
        q.add(lenDef.getInput(0));
        q.add(lenDef.getInput(1));

        int budget = 60;
        while (!q.isEmpty() && budget-- > 0) {
            Varnode v = q.pollFirst();
            if (v == null || !seen.add(v)) {
                continue;
            }
            PcodeOp def = v.getDef();
            if (def == null) {
                continue;
            }
            int opc = def.getOpcode();

            if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addr = def.getInput(1);
                if (addr != null) {
                    Integer p = reducePointerBaseToParamIndex(hf, addr);
                    if (p != null && p == bufParamIdx) {
                        out.sawLoad = true;
                    }
                    if (out.loadSlotKey == null) {
                        Optional<StackSlotKey> slotKey = reducePointerBaseToStackSlot(hf, addr);
                        if (slotKey.isPresent()) {
                            out.loadSlotKey = slotKey.get();
                        }
                    }
                }
            }

            if ((opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) && def.getNumInputs() >= 2) {
                Varnode x = def.getInput(0);
                Varnode y = def.getInput(1);
                if ((x != null && x.isConstant()) || (y != null && y.isConstant())) {
                    out.sawCmpConst = true;
                    Varnode c = (x != null && x.isConstant()) ? x : y;
                    if (c != null) {
                        int b = (int) (c.getOffset() & 0xff);
                        if (!out.delimBytes.contains(b)) {
                            out.delimBytes.add(b);
                        }
                    }
                }
            }

            if (opc == PcodeOp.CBRANCH) {
                out.sawCbranch = true;
            }

            if ((opc == PcodeOp.PTRADD || opc == PcodeOp.INT_ADD) && def.getNumInputs() >= 2) {
                // Neighborhood heuristic for cursor increment: any +1 on a non-constant value.
                Varnode x = def.getInput(0);
                Varnode y = def.getInput(1);
                if ((x != null && !x.isConstant() && y != null && y.isConstant() && y.getOffset() == 1) ||
                        (y != null && !y.isConstant() && x != null && x.isConstant() && x.getOffset() == 1)) {
                    out.sawInc = true;
                }
            }

            // Expand neighborhood following defs.
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in != null && !in.isConstant()) {
                    q.addLast(in);
                }
            }
        }

        // If the local def-only walk did not find the delimiter-scan pattern, fall back to a
        // lightweight whole-function scan (delimiter-scan is mostly visible via *uses* of the
        // cursor/address, not only via defs).
        if (!out.isProof()) {
            NeighborhoodScan global = scanFunctionForDelimiterScan(hf, bufParamIdx, cursor);
            if (global != null) {
                out.sawLoad |= global.sawLoad;
                out.sawCmpConst |= global.sawCmpConst;
                out.sawCbranch |= global.sawCbranch;
                out.sawInc |= global.sawInc;
                if (out.loadSlotKey == null) {
                    out.loadSlotKey = global.loadSlotKey;
                }
                for (Integer b : global.delimBytes) {
                    if (b != null && !out.delimBytes.contains(b)) {
                        out.delimBytes.add(b);
                    }
                }
            }
        }

        if (out.sawLoad && out.sawCmpConst && out.sawCbranch && out.sawInc) {
            Long inferred = inferLoopGuardFromCounterCompare(hf);
            if (inferred != null) {
                out.loopGuardBound = out.loopGuardBound == null ? inferred : Math.min(out.loopGuardBound, inferred);
            }
        }
        return out;
    }

    private NeighborhoodScan scanFunctionForDelimiterScan(HighFunction hf, int bufParamIdx, Varnode cursor) {
        NeighborhoodScan out = new NeighborhoodScan();
        if (hf == null) {
            return out;
        }

        Object cursorKey = cursor != null ? counterKey(unwrapCounterVar(cursor)) : null;

        int budget = 2500;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext() && budget-- > 0) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();

            if (opc == PcodeOp.LOAD && op.getNumInputs() >= 2) {
                Varnode addr = op.getInput(1);
                if (addr != null) {
                    Integer p = reducePointerBaseToParamIndex(hf, addr);
                    if (p != null && p == bufParamIdx) {
                        out.sawLoad = true;
                    }
                    if (out.loadSlotKey == null) {
                        Optional<StackSlotKey> slotKey = reducePointerBaseToStackSlot(hf, addr);
                        slotKey.ifPresent(stackSlotKey -> out.loadSlotKey = stackSlotKey);
                    }
                }
            }

            if ((opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) && op.getNumInputs() >= 2) {
                Varnode x = op.getInput(0);
                Varnode y = op.getInput(1);
                Varnode c = (x != null && x.isConstant()) ? x : (y != null && y.isConstant() ? y : null);
                Varnode other = (c == x) ? y : x;
                if (c != null && other != null) {
                    // Prefer compares that are directly/indirectly based on a LOAD.
                    if (isVarnodeDerivedFromLoadOfBuf(hf, other, bufParamIdx)) {
                        out.sawCmpConst = true;
                        int b = (int) (c.getOffset() & 0xff);
                        if (!out.delimBytes.contains(b)) {
                            out.delimBytes.add(b);
                        }
                    }
                }
            }

            if (opc == PcodeOp.CBRANCH) {
                out.sawCbranch = true;
            }

            if ((opc == PcodeOp.PTRADD || opc == PcodeOp.INT_ADD) && op.getNumInputs() >= 2) {
                Varnode x = op.getInput(0);
                Varnode y = op.getInput(1);
                Varnode cst = (x != null && x.isConstant()) ? x : (y != null && y.isConstant() ? y : null);
                Varnode var = (cst == x) ? y : x;
                if (cst != null && var != null && cst.getOffset() == 1) {
                    // Cursor increment or loop index increment.
                    if (cursorKey == null) {
                        out.sawInc = true;
                    } else {
                        Object vkey = counterKey(unwrapCounterVar(var));
                        Object okey = op.getOutput() != null ? counterKey(unwrapCounterVar(op.getOutput())) : null;
                        if (cursorKey.equals(vkey) || cursorKey.equals(okey)) {
                            out.sawInc = true;
                        }
                    }
                }
            }
        }
        return out;
    }

    private boolean isVarnodeDerivedFromLoadOfBuf(HighFunction hf, Varnode v, int bufParamIdx) {
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 8) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addr = def.getInput(1);
                Integer p = addr != null ? reducePointerBaseToParamIndex(hf, addr) : null;
                return p != null && p == bufParamIdx;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            return false;
        }
        return false;
    }

    private Long inferLoopGuardFromCounterCompare(HighFunction hf) {
        if (hf == null) {
            return null;
        }
        Set<Object> counters = new HashSet<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.INT_ADD && opc != PcodeOp.INT_SUB) {
                continue;
            }
            Varnode x = unwrapCounterVar(op.getInput(0));
            Varnode y = unwrapCounterVar(op.getInput(1));
            Varnode var = null;
            Varnode cst = null;
            if (x != null && x.isConstant()) {
                cst = x;
                var = y;
            } else if (y != null && y.isConstant()) {
                cst = y;
                var = x;
            }
            if (var == null || cst == null) {
                continue;
            }
            if (cst.getOffset() != 1) {
                continue;
            }
            counters.add(counterKey(var));
            if (op.getOutput() != null) {
                counters.add(counterKey(unwrapCounterVar(op.getOutput())));
            }
        }
        if (counters.isEmpty()) {
            return null;
        }
        Long bound = null;
        Iterator<PcodeOpAST> it2 = hf.getPcodeOps();
        while (it2 != null && it2.hasNext()) {
            PcodeOpAST op = it2.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            int opc = op.getOpcode();
            if (!isCompareOp(opc)) {
                continue;
            }
            GuardBoundCandidate cand = extractUpperBoundCandidateFromCompare(opc, op.getInput(0), op.getInput(1));
            if (cand == null || cand.var == null || cand.upperBound == null) {
                continue;
            }
            Object key = counterKey(cand.var);
            if (!counters.contains(key)) {
                continue;
            }
            long k = cand.upperBound;
            if (k <= 0 || k >= Integer.MAX_VALUE) {
                continue;
            }
            bound = bound == null ? k : Math.min(bound, k);
        }
        return bound;
    }

    private boolean isCompareOp(int opc) {
        return opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_LESS ||
                opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private enum CompareKind {
        LT, LE, GT, GE
    }

    private CompareKind kindOfCompare(int opc) {
        if (opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_LESS) {
            return CompareKind.LT;
        }
        if (opc == PcodeOp.INT_SLESSEQUAL || opc == PcodeOp.INT_LESSEQUAL) {
            return CompareKind.LE;
        }
        return null;
    }

    private CompareKind invertKindForSwap(CompareKind k) {
        if (k == null) {
            return null;
        }
        return switch (k) {
            case LT -> CompareKind.GT;
            case LE -> CompareKind.GE;
            case GT -> CompareKind.LT;
            case GE -> CompareKind.LE;
        };
    }

    private GuardBoundCandidate extractUpperBoundCandidateFromCompare(int opc, Varnode x, Varnode y) {
        Varnode ax = unwrapCounterVar(x);
        Varnode ay = unwrapCounterVar(y);
        boolean leftConst = ax != null && ax.isConstant();
        boolean rightConst = ay != null && ay.isConstant();
        if (!leftConst && !rightConst) {
            return null;
        }
        Varnode cst = rightConst ? ay : ax;
        Varnode var = rightConst ? ax : ay;
        if (cst == null || var == null) {
            return null;
        }
        long c = signExtendConst(cst);
        if (c <= 0) {
            return null;
        }
        CompareKind kind = kindOfCompare(opc);
        if (kind == null) {
            return null;
        }
        // Normalize to (var ? cst) by inverting when the constant is on the left.
        if (leftConst && !rightConst) {
            kind = invertKindForSwap(kind);
        }

        Long ub = upperBoundFromKindAndConst(kind, c);
        return ub != null ? new GuardBoundCandidate(var, ub) : null;
    }

    /**
     * Convert a loop guard compare into an upper bound for the *allowed* path.
     *
     * We assume common exit-guard patterns:
     * - if (var > C)  exit;  => allowed var <= C  => ub = C
     * - if (var >= C) exit;  => allowed var <= C-1 => ub = C-1
     * - if (var < C)  continue; => allowed var <= C-1 => ub = C-1
     * - if (var <= C) continue; => allowed var <= C => ub = C
     */
    private Long upperBoundFromKindAndConst(CompareKind kind, long c) {
        if (kind == null) {
            return null;
        }
        if (kind == CompareKind.LT || kind == CompareKind.GE) {
            long ub = c - 1;
            return ub > 0 ? ub : null;
        }
        if (kind == CompareKind.LE || kind == CompareKind.GT) {
            return c;
        }
        return null;
    }

    private Varnode unwrapCounterVar(Varnode v) {
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 8) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            return cur;
        }
        return cur;
    }

    private Object counterKey(Varnode v) {
        if (v == null) {
            return null;
        }
        HighVariable hv = v.getHigh();
        return hv != null ? hv : v;
    }

    private static final class GuardBoundCandidate {
        final Varnode var;
        final Long upperBound;

        GuardBoundCandidate(Varnode var, Long upperBound) {
            this.var = var;
            this.upperBound = upperBound;
        }
    }

    private Integer reducePointerBaseToParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return null;
        }
        // Accept bufParam-derived addressing like PTRADD(buf,off) / PTRSUB(buf,off).
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 16) {
            Integer p = reduceToParamIndex(hf, cur);
            if (p != null) {
                return p;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) {
                cur = def.getInput(0);
                continue;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            return null;
        }
        return null;
    }

    // FACT-HIT is sound because the stack slot already has a read/recv input fact.
    // This avoids deep interprocedural chasing; limitation: stack-resolvable locals only.
    private Optional<StackSlotKey> reducePointerBaseToStackSlot(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return Optional.empty();
        }
        Function f = hf.getFunction();
        if (f == null) {
            return Optional.empty();
        }
        StackLayout layout = stackLayoutFor(f, hf);
        if (layout == null || layout.isEmpty()) {
            return Optional.empty();
        }
        Varnode cur = v;
        long offsetAdjust = 0;
        int steps = 0;
        while (cur != null && steps++ < 24) {
            Address addr = cur.getAddress();
            if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isStackSpace()) {
                long stackOff = addr.getOffset() + offsetAdjust;
                StackObject obj = layout.resolveLocalByStart(stackOff);
                if (obj == null) {
                    return Optional.empty();
                }
                return Optional.of(StackSlotKey.from(f, obj.stackOffset, obj.sizeBytes));
            }
            if (cur.isRegister()) {
                String regName = resolveRegisterName(cur, f);
                if (isStackBaseRegisterName(regName)) {
                    StackObject obj = layout.resolveLocalByStart(offsetAdjust);
                    if (obj == null) {
                        return Optional.empty();
                    }
                    return Optional.of(StackSlotKey.from(f, obj.stackOffset, obj.sizeBytes));
                }
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return Optional.empty();
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRADD) && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Long off = opc == PcodeOp.PTRADD ? constOffsetFromPtrAdd(def) : constOffsetFromAdd(def);
                if (off != null && base != null) {
                    offsetAdjust += off;
                    cur = base;
                    continue;
                }
            }
            if (opc == PcodeOp.PTRSUB && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Varnode offVn = def.getInput(1);
                if (offVn != null && offVn.isConstant() && base != null) {
                    // PTRSUB encodes base + offset in pcode (offset may be negative).
                    offsetAdjust += signExtendConst(offVn);
                    cur = base;
                    continue;
                }
            }
            if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
                Varnode base = def.getInput(0);
                Varnode offVn = def.getInput(1);
                if (offVn != null && offVn.isConstant() && base != null) {
                    offsetAdjust -= signExtendConst(offVn);
                    cur = base;
                    continue;
                }
            }
            return Optional.empty();
        }
        return Optional.empty();
    }

    private StackLayout stackLayoutFor(Function f, HighFunction hf) {
        if (f == null) {
            return null;
        }
        Address entry = f.getEntryPoint();
        if (entry != null && stackLayoutCache.containsKey(entry)) {
            return stackLayoutCache.get(entry);
        }
        StackLayout layout = StackLayout.fromHighFunction(program, f, hf);
        if (entry != null) {
            stackLayoutCache.put(entry, layout);
        }
        return layout;
    }

    private static Long constOffsetFromAdd(PcodeOp def) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        if (a != null && a.isConstant() && b != null && !b.isConstant()) {
            return signExtendConst(a);
        }
        if (b != null && b.isConstant() && a != null && !a.isConstant()) {
            return signExtendConst(b);
        }
        return null;
    }

    private static Long constOffsetFromPtrAdd(PcodeOp def) {
        if (def == null) {
            return null;
        }
        int n = def.getNumInputs();
        if (n >= 3) {
            Varnode index = def.getInput(1);
            Varnode size = def.getInput(2);
            Long i = tryEvalSmallConst(index);
            Long s = tryEvalSmallConst(size);
            if (i != null && s != null) {
                return i * s;
            }
        }
        if (n >= 2) {
            return constOffsetFromAdd(def);
        }
        return null;
    }

    private Optional<InputBufFact> tryFactHit(InputBufFactIndex factIndex, HighFunction hf, Varnode v) {
        if (factIndex == null || hf == null || v == null) {
            return Optional.empty();
        }
        Function f = hf.getFunction();
        if (f == null) {
            return Optional.empty();
        }
        Optional<StackSlotKey> slotKey = reducePointerBaseToStackSlot(hf, v);
        if (slotKey.isEmpty()) {
            return Optional.empty();
        }
        Optional<InputBufFact> direct = factIndex.lookup(f, slotKey.get());
        if (direct.isPresent()) {
            return direct;
        }
        return factIndex.lookupByOffset(f, slotKey.get().getFrameOffset());
    }

    private Optional<InputBufFact> tryFactHitFromPtrSub(InputBufFactIndex factIndex, HighFunction hf, PcodeOp def) {
        if (factIndex == null || hf == null || def == null || def.getNumInputs() < 2) {
            return Optional.empty();
        }
        Optional<InputBufFact> fact = tryFactHit(factIndex, hf, def.getOutput());
        if (fact.isPresent()) {
            return fact;
        }
        Varnode cursor = def.getInput(0);
        Varnode buf = def.getInput(1);
        fact = tryFactHit(factIndex, hf, buf);
        if (fact.isPresent()) {
            return fact;
        }
        return tryFactHit(factIndex, hf, cursor);
    }

    private Optional<InputBufFact> tryFactHitFromDelimProof(InputBufFactIndex factIndex,
                                                            HighFunction hf,
                                                            DelimScanProof proof,
                                                            EvidenceChain ev,
                                                            Address at) {
        if (factIndex == null || hf == null || proof == null) {
            return Optional.empty();
        }
        Function f = hf.getFunction();
        if (f == null) {
            return Optional.empty();
        }
        Optional<InputBufFact> fact = Optional.empty();
        if (proof.loadSlotKey != null) {
            fact = factIndex.lookup(f, proof.loadSlotKey);
            if (fact.isEmpty()) {
                fact = factIndex.lookupByOffset(f, proof.loadSlotKey.getFrameOffset());
            }
        }
        if (fact.isEmpty() && proof.bufBase != null) {
            fact = tryFactHit(factIndex, hf, proof.bufBase);
        }
        if (fact.isEmpty() && proof.cursor != null) {
            fact = tryFactHit(factIndex, hf, proof.cursor);
        }
        if (fact.isPresent()) {
            addFactHitEvidence(ev, f, at, fact.get());
            addFactBoundEvidence(ev, f, at, fact.get());
        } else {
            dbg("[LEN][FACT_MISS] delim_scan func=" + safeFuncName(f));
        }
        return fact;
    }

    private void addFactHitEvidence(EvidenceChain ev, Function f, Address at, InputBufFact fact) {
        ev.add(EvidenceKind.FACT_HIT, safeFuncName(f), at, formatFactDetail(fact));
        dbg("[LEN][FACT_HIT] " + formatFactDetail(fact) + " func=" + safeFuncName(f));
    }

    private void addFactBoundEvidence(EvidenceChain ev, Function f, Address at, InputBufFact fact) {
        if (fact == null || fact.maxLenBound == null) {
            dbg("[LEN][BOUND_MISS] fact_no_bound func=" + safeFuncName(f));
            return;
        }
        String proof = fact.boundProof != null ? fact.boundProof : "input_buf_fact";
        String detail = "READ_BOUND maxLen<=" + formatHex(fact.maxLenBound) + " " + proof;
        ev.add(EvidenceKind.BOUND, safeFuncName(f), at, detail.trim());
        dbg("[LEN][READ_BOUND] maxLen<=" + fact.maxLenBound + " proof=" + proof + " func=" + safeFuncName(f));
    }

    private static Long combineBounds(Long a, Long b) {
        if (a != null && a <= 0) {
            a = null;
        }
        if (b != null && b <= 0) {
            b = null;
        }
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Math.min(a, b);
    }

    private static String formatFactDetail(InputBufFact fact) {
        if (fact == null) {
            return "INPUT_LOCALVAR_HIT slot=unknown bound=unknown from read@unknown";
        }
        String slot = fact.bufSummary != null ? fact.bufSummary
                : ("STACK:" + formatSignedHex(fact.slotKey != null ? fact.slotKey.getFrameOffset() : 0));
        String bound = fact.maxLenBound != null ? formatHex(fact.maxLenBound) : "unknown";
        String readAt = fact.readCallAddr != null ? ("0x" + Long.toHexString(fact.readCallAddr.getOffset())) : "unknown";
        return "INPUT_LOCALVAR_HIT slot=" + slot + " bound=" + bound + " from read@" + readAt;
    }

    private static String formatHex(long v) {
        return "0x" + Long.toHexString(v);
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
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

    private String resolveRegisterName(Varnode v, Function f) {
        if (v == null || f == null || program == null) {
            return null;
        }
        try {
            ghidra.program.model.lang.Register reg = program.getRegister(v);
            return reg != null ? reg.getName() : null;
        } catch (Exception ex) {
            return null;
        }
    }

    private static boolean isStackBaseRegisterName(String regName) {
        if (regName == null) {
            return false;
        }
        String n = regName.trim().toUpperCase();
        return "RSP".equals(n) || "ESP".equals(n) || "SP".equals(n) ||
                "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) ||
                n.contains("SPACEBASE") || n.contains("STACK");
    }

    private static void dbg(String msg) {
        if (LEN_DEBUG) {
            System.err.println(msg);
        }
    }

    private static String vnBrief(Varnode vn) {
        if (vn == null) {
            return "null";
        }
        try {
            if (vn.isRegister()) {
                return "register(" + vn.toString() + ")";
            }
            if (vn.isConstant()) {
                return "const(0x" + Long.toHexString(vn.getOffset()) + ")";
            }
        } catch (Exception ignored) {
        }
        return vn.toString();
    }

    /**
     * Task 7: input source + bounds extraction for read/recv style.
     */
    private Optional<Long> findReadBoundForBufferParam(Function func,
                                                       HighFunction hf,
                                                       int bufParamIdx,
                                                       int depth,
                                                       EvidenceChain ev) {
        if (func == null || hf == null) {
            return Optional.empty();
        }
        // First try local: scan for input calls where arg buffer reduces to bufParamIdx.
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = resolveCallName(op);
            if (!InputSourceUtil.isInputSourceCallName(callee)) {
                continue;
            }
            Integer bufArgIdx = InputSourceUtil.inputBufferArgIndex(callee);
            Integer nbyteArgIdx = InputSourceUtil.inputSizeArgIndex(callee);
            if (bufArgIdx == null || nbyteArgIdx == null) {
                continue;
            }
            if (op.getNumInputs() <= bufArgIdx || op.getNumInputs() <= nbyteArgIdx) {
                continue;
            }
            Varnode bufArg = op.getInput(bufArgIdx);
            Integer p = reduceToParamIndex(hf, bufArg);
            if (p == null || p != bufParamIdx) {
                continue;
            }
            Varnode nbyte = op.getInput(nbyteArgIdx);
            Long n = tryEvalSmallConst(nbyte);
            if (n != null) {
                ev.add(EvidenceKind.BOUND, safeFuncName(func), addrOf(op), callee + ": maxLen<=" + n);
                return Optional.of(n);
            }
        }

        // Interprocedural: follow buf param through wrappers only.
        if (depth >= budgets.maxCallDepth) {
            ev.add(EvidenceKind.STOP, safeFuncName(func), func.getEntryPoint(), "budget.maxCallDepth(buf)" );
            return Optional.empty();
        }
        List<CallSite> callers = getCallers(func);
        if (callers.size() > budgets.maxCallersPerFn) {
            ev.add(EvidenceKind.STOP, safeFuncName(func), func.getEntryPoint(), "budget.maxCallersPerFn(buf)" );
            return Optional.empty();
        }
        for (CallSite cs : callers) {
            HighFunction callerHf = decompileCached(cs.caller);
            if (callerHf == null) {
                continue;
            }
            PcodeOpAST callerCall = findCallOpAt(callerHf, cs.callSite);
            if (callerCall == null) {
                continue;
            }
            Varnode arg = mapParamToCallerArg(callerCall, bufParamIdx);
            if (arg == null) {
                continue;
            }
            // Only continue if the caller arg itself reduces to a caller parameter.
            Integer callerParam = reduceToParamIndex(callerHf, arg);
            if (callerParam == null) {
                continue;
            }
            EvidenceChain fork = ev.fork();
            fork.add(EvidenceKind.PROP, safeFuncName(cs.caller), cs.callSite, "BUF_PARAM_FROM_CALLER p" + bufParamIdx + "<-p" + callerParam);
            Optional<Long> r = findReadBoundForBufferParam(cs.caller, callerHf, callerParam, depth + 1, fork);
            if (r.isPresent()) {
                return r;
            }
        }
        return Optional.empty();
    }

    private Long tryDeriveInputBoundFromCall(PcodeOpAST call, String callee, EvidenceChain ev, HighFunction hf) {
        if (call == null || callee == null) {
            return null;
        }
        Integer nbyteIdx = InputSourceUtil.inputSizeArgIndex(callee);
        if (nbyteIdx == null || call.getNumInputs() <= nbyteIdx) {
            return null;
        }
        Varnode nbyte = call.getInput(nbyteIdx);
        Long n = tryEvalSmallConst(nbyte);
        if (n != null) {
            ev.add(EvidenceKind.BOUND, safeFuncName(hf != null ? hf.getFunction() : null), addrOf(call), callee + ": maxLen<=" + n);
        }
        return n;
    }

    HighFunction decompileCached(Function f) {
        if (f == null) {
            return null;
        }
        Address entry = f.getEntryPoint();
        if (entry != null && decompCache.containsKey(entry)) {
            return decompCache.get(entry);
        }
        try {
            DecompileResults res = decomp.decompileFunction(f, 60, TaskMonitor.DUMMY);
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

    @Override
    public void close() {
        decompCache.clear();
        stackLayoutCache.clear();
        if (decomp != null) {
            try {
                decomp.dispose();
            } catch (Throwable ignored) {
                // Best-effort cleanup.
            }
        }
    }

    String resolveCallName(PcodeOpAST callOp) {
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

    private static Long tryEvalSmallConst(Varnode vn) {
        if (vn == null) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return tryEvalSmallConst(def.getInput(def.getNumInputs() - 1));
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
            Long a = tryEvalSmallConst(def.getInput(0));
            Long b = tryEvalSmallConst(def.getInput(1));
            if (a != null && b != null) {
                return opc == PcodeOp.INT_ADD ? (a + b) : (a - b);
            }
        }
        return null;
    }

    /**
     * Best-effort constant evaluator for memcpy.len (size_t), including common cast/copy wrappers.
     * Returns null when not a small constant.
     */
    static Long tryEvalConstForMemcpyLen(Varnode vn) {
        return tryEvalSmallConst(vn);
    }

    private static boolean isPointerDerivedLen(Varnode vn) {
        if (vn == null) {
            return false;
        }
        Varnode cur = vn;
        int steps = 0;
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        while (cur != null && steps++ < 24 && seen.add(cur)) {
            try {
                Address a = cur.getAddress();
                if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                    return true;
                }
            } catch (Exception ignored) {
                // continue
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.PTRSUB || opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB) {
                return true;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
                // If either input is pointer-derived, treat the result as pointer-derived.
                if (isPointerDerivedLen(def.getInput(0)) || isPointerDerivedLen(def.getInput(1))) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    private static boolean isAllowedOpcode(int opc) {
        return opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.SUBPIECE || opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB ||
                opc == PcodeOp.PTRSUB || opc == PcodeOp.PTRADD || opc == PcodeOp.MULTIEQUAL;
    }

    private static String safeFuncName(Function f) {
        if (f == null) {
            return "unknown";
        }
        return f.getName() != null ? f.getName() : "unknown";
    }

    private static Address addrOf(PcodeOp op) {
        if (op == null || op.getSeqnum() == null) {
            return null;
        }
        return op.getSeqnum().getTarget();
    }

    private static String opName(int opc) {
        try {
            return PcodeOp.getMnemonic(opc);
        } catch (Exception ex) {
            return "OP_" + opc;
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
}
