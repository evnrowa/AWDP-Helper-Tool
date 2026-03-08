package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.ResultModel;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Safety checks for explicit calls to memcpy/memmove/strncpy.
 *
 * This class only detects and reports; it performs no patching.
 */
public class MemcpySafetyAnalyzer implements AutoCloseable {

    private static final boolean LEN_DEBUG = Boolean.getBoolean("awdp.len.debug");
    private static final int LEN_PARAM_BACKTRACE_DEPTH = Integer.getInteger("awdp.len.paramDepth", 4);

    public enum OverflowResult { NO_OVERFLOW, CONFIRMED_OVERFLOW, CONFIRMED_RISK, POTENTIAL_OVERFLOW, UNKNOWN }

    public enum TaintResult { YES, NO, UNKNOWN }

    public static final class Assessment {
        public final OverflowResult overflowResult;
        public final TaintResult lenUserControlled;
        public final String lenExpr;
        public final String evidence;

        public Assessment(OverflowResult overflowResult, TaintResult lenUserControlled, String lenExpr, String evidence) {
            this.overflowResult = overflowResult;
            this.lenUserControlled = lenUserControlled;
            this.lenExpr = lenExpr;
            this.evidence = evidence;
        }
    }

    private final Program program;
    private final PointerSliceAnalyzer sliceAnalyzer;
    private final MemoryRegionResolver regionResolver;
    private final DecompInterface decomp;
    private final Map<Address, HighFunction> decompCache = new HashMap<>();

    public MemcpySafetyAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.regionResolver = new MemoryRegionResolver.StackLocalRegionResolver(program, sliceAnalyzer);
        this.decomp = createDecompiler(program);
    }

    public MemcpySafetyAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer, MemoryRegionResolver regionResolver) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.regionResolver = regionResolver;
        this.decomp = createDecompiler(program);
    }

    private static DecompInterface createDecompiler(Program program) {
        try {
            if (program == null) {
                return null;
            }
            DecompInterface d = new DecompInterface();
            d.openProgram(program);
            d.toggleSyntaxTree(true);
            return d;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
        * Returns null only when dst cannot be resolved at all.
        *
        * If dst is resolved but not a deterministic bounded stack array, we still return a MemcpyCheck with
        * overflowResult=UNKNOWN (no finding / no patch), but we may still populate lenUserControlled evidence.
     */
    public ResultModel.MemcpyCheck analyze(Function function,
                                          ghidra.program.model.pcode.HighFunction highFunction,
                                          PcodeOpAST callOp,
                                          String callee,
                                          InputBufFactIndex factIndex,
                                          DisplayFormatter formatter) {
        if (program == null || function == null || highFunction == null || callOp == null || sliceAnalyzer == null) {
            return null;
        }
        // CALL inputs: [0]=callee, [1]=dst, [2]=src, [3]=len
        if (callOp.getNumInputs() < 4) {
            return null;
        }

        Varnode dstVn = callOp.getInput(1);
        Varnode lenVn = callOp.getInput(3);

        if (regionResolver == null) {
            return null;
        }
        MemoryRegionResolver.ResolvedRegion dst = regionResolver.resolveDst(function, highFunction, callOp, dstVn);
        if (dst == null) {
            return null;
        }

        // Spec requirement: only treat as a bounded destination when it's a true, deterministic stack array.
        // For non-array locals (e.g. memcpy(&n, buf, 8)), do NOT emit overflow findings/patches.
        boolean boundedDst = isArrayStackObject(function, highFunction, dst.objectStart);

        long remaining = boundedDst ? dst.remainingBytesFromWriteStart() : -1;
        int dstObjectSize = boundedDst ? Math.max(0, dst.objectSize) : 0;

        String lenExpr = (lenVn != null) ? lenVn.toString() : "unknown";

        // Semantics (bounded destinations only):
        // - NO_OVERFLOW when a constant or derived bound proves len <= dst_remaining
        // - CONFIRMED_RISK when a constant proves len > dst_remaining, OR when len_user_controlled==YES and
        //   a derived maxLen bound exists and maxLen > dst_remaining
        // - otherwise UNKNOWN
        OverflowResult overflow = OverflowResult.UNKNOWN;
        boolean hardConfirmed = false;

        // Hard rule (spec): pointer-derived length is not a valid size domain.
        // Example: memcpy(dst, src, buf3) where buf3 decays to pointer then is cast to size_t.
        // Do NOT attempt bounds inference; treat as confirmed overflow risk when dst object size is known.
        if (boundedDst && dstObjectSize > 0 && isPointerDerivedSizeT(lenVn)) {
            overflow = OverflowResult.CONFIRMED_RISK;
            hardConfirmed = true;
        }

        // Constant len fast-path.
        // IMPORTANT: memcpy.len is size_t; negative Java longs represent large unsigned values on 64-bit.
        // Constant len fast-path (COPY/CAST/etc supported).
        Long constLen = LenUserControlAnalyzer.tryEvalConstForMemcpyLen(lenVn);
        if (boundedDst && constLen != null && remaining >= 0) {
            if (constLen < 0) {
                // Unsigned wrap (e.g., 0xfffffffffffffff0) => definitely huge.
                overflow = OverflowResult.CONFIRMED_OVERFLOW;
                hardConfirmed = true;
            } else if (dstObjectSize > 0 && constLen > dstObjectSize) {
                // Hard rule (spec): if len is constant and dst object size is known and len > dstObjectSize,
                // classify as CONFIRMED_OVERFLOW (trigger before any taint/bound inference).
                overflow = OverflowResult.CONFIRMED_OVERFLOW;
                hardConfirmed = true;
            } else if (constLen <= remaining) {
                overflow = OverflowResult.NO_OVERFLOW;
            } else {
                // Constant, known-too-large length to a known-bounded destination.
                overflow = OverflowResult.CONFIRMED_OVERFLOW;
                hardConfirmed = true;
            }
        }

        // Forward-only user-controlled length detection.
        //
        // Contract (this task):
        // - This is a semantics/report enhancement only.
        // - When len_user_controlled==YES and dst_size is known (>0), we upgrade overflow_result
        //   from UNKNOWN -> POTENTIAL_OVERFLOW.
        //
        // IMPORTANT: POTENTIAL_OVERFLOW
        // - != CONFIRMED_OVERFLOW
        // - != Finding
        // - != Patchable
        // It only means: len is derived from user input and dst_size is known, so there is
        // potential overflow risk, but we cannot prove an out-of-bounds write at this stage.
        TaintResult uc = TaintResult.UNKNOWN;
        String ucEvidence = null;
        java.util.List<EvidenceStep> evidenceSteps = null;
        if (constLen != null && constLen > 0) {
            uc = TaintResult.NO;
        } else {
            ForwardLenTaintContext ctx = buildForwardLenTaintContext(function, highFunction, factIndex);
            StorageLocation lenLoc = sliceAnalyzer.resolveStorage(lenVn, callOp);
            if (lenLoc != null && lenLoc.getKind() == StorageLocation.Kind.STACK) {
                long off = lenLoc.getStackOffSigned();
                if (ctx.isTainted(function, factIndex, off)) {
                    uc = TaintResult.YES;
                    ucEvidence = "len_from_tainted_stack_local";
                }
            }

            // Def-use backtrace (bounded): follow the p-code def chain of the len expression.
            // Budget guards (fail-closed): depth<=4, nodes<=200, visited to prevent cycles.
            if (uc != TaintResult.YES) {
                DefUseLenTraceResult tr = traceLenUserControlledDefUse(function, callOp, lenVn, factIndex, formatter);
                if (tr != null) {
                    if (tr.userControlled == TaintResult.YES) {
                        uc = TaintResult.YES;
                        ucEvidence = "len_defuse_hit_input_write";
                    }
                    if (tr.steps != null && !tr.steps.isEmpty()) {
                        evidenceSteps = tr.steps;
                    }
                }
            }

            // Local (intra-function) expression expansion: follow the def-use graph of the len expression
            // to see whether it depends on any tainted stack locals.
            // This stays within a single function and uses a strict node budget; it is not a general
            // backward slice across multiple functions.
            // Legacy intra-function expansion (unbounded); kept for back-compat but lower priority than the
            // bounded def-use trace required by this task.
            if (uc != TaintResult.YES && evidenceSteps == null) {
                ExprTaintHit hit = exprUsesTaintedStack(function, callOp, lenVn, ctx, factIndex);
                if (hit != null && hit.hit) {
                    uc = TaintResult.YES;
                    ucEvidence = "len_expr_uses_tainted_stack";
                    String fnName = formatter != null ? formatter.formatFunctionName(function) : function.getName();
                    Address callAddr = callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
                    evidenceSteps = new ArrayList<>();
                    evidenceSteps.add(EvidenceStep.of(EvidenceKind.FACT_HIT, fnName, callAddr,
                            "len_expr_tainted" + (hit.detail != null ? (":" + hit.detail) : "")));
                }
            }

            // Wrapper-only (bounded) backprop: if this memcpy sink is inside a simple wrapper function,
            // bind the wrapper's formal len parameter to each call-site's actual argument expression.
            // This is NOT general backward slicing; it's only arg binding across a single wrapper boundary.
            if (uc != TaintResult.YES) {
                WrapperLenUcHit hit = tryResolveWrapperLenUserControlled(function, highFunction, callOp, lenVn, factIndex, formatter);
                if (hit != null && hit.uc == TaintResult.YES) {
                    uc = TaintResult.YES;
                    ucEvidence = hit.evidence;
                    evidenceSteps = hit.steps;
                }
            }
        }

        // Semantics/report upgrade (this task): when len is user-controlled and dst_size is known, this is
        // a POTENTIAL overflow risk unless we have a separate hard proof.
        if (!hardConfirmed
                && overflow == OverflowResult.UNKNOWN
                && uc == TaintResult.YES
                && dstObjectSize > 0) {
            overflow = OverflowResult.POTENTIAL_OVERFLOW;
        }

        ResultModel.MemcpyCheck out = new ResultModel.MemcpyCheck();
        Address callAddr = callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
        String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
        out.function = formatter != null ? formatter.formatFunctionName(function) : function.getName();
        out.callAddress = ca;
        out.section = AnalysisRunner.resolveSectionName(program, callAddr);
        out.callee = callee;
        out.dstStackVar = dst.objectName;
        out.dstStackVarSize = dst.objectSize;
        out.dstStackStart = dst.objectStart;
        out.dstWriteStart = dst.writeStart;
        out.lenExpr = lenExpr;
        Long maxLen = (constLen != null && constLen > 0) ? constLen : null;
        if (LEN_DEBUG) {
            System.err.println("[LEN][FORWARD] lenUserControlled=" + uc + " evidence=" + (ucEvidence != null ? ucEvidence : "none"));
            if (maxLen != null) {
                System.err.println("[LEN][BOUND] maxLen=" + maxLen + " dstRemaining=" + remaining);
            } else {
                System.err.println("[LEN][BOUND_MISS] maxLen=unknown dstRemaining=" + remaining);
            }
            if (overflow == OverflowResult.CONFIRMED_RISK) {
                System.err.println("[LEN][DECISION] CONFIRMED_RISK");
            }
        }

        out.overflowResult = (boundedDst ? overflow.name() : OverflowResult.UNKNOWN.name());
        out.lenUserControlled = (uc != null ? uc.name() : TaintResult.UNKNOWN.name());
        out.evidence = ucEvidence;
        out.evidenceSteps = evidenceSteps;
        out.maxLen = maxLen;
        return out;
    }

    private static final class DefUseLenTraceResult {
        final TaintResult userControlled;
        final java.util.List<EvidenceStep> steps;

        private DefUseLenTraceResult(TaintResult userControlled, java.util.List<EvidenceStep> steps) {
            this.userControlled = userControlled != null ? userControlled : TaintResult.UNKNOWN;
            this.steps = steps;
        }
    }

    private static final class DefUseNodeKey {
        final long fnEntry;
        final String addr;
        final int size;
        final boolean unique;

        private DefUseNodeKey(long fnEntry, Varnode vn) {
            this.fnEntry = fnEntry;
            Address a = vn != null ? vn.getAddress() : null;
            this.addr = a != null ? (a.toString()) : "null";
            this.size = vn != null ? vn.getSize() : -1;
            this.unique = vn != null && vn.isUnique();
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof DefUseNodeKey k)) {
                return false;
            }
            return fnEntry == k.fnEntry && size == k.size && unique == k.unique && java.util.Objects.equals(addr, k.addr);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(fnEntry, addr, size, unique);
        }
    }

    private DefUseLenTraceResult traceLenUserControlledDefUse(Function function,
                                                              PcodeOpAST sinkCall,
                                                              Varnode lenExpr,
                                                              InputBufFactIndex factIndex,
                                                              DisplayFormatter formatter) {
        final int MAX_DEPTH = 4;
        final int MAX_NODES_VISITED = 200;

        if (function == null || sinkCall == null || lenExpr == null || factIndex == null) {
            return null;
        }

        Address sinkAt = sinkCall.getSeqnum() != null ? sinkCall.getSeqnum().getTarget() : null;
        String fnName = formatter != null ? formatter.formatFunctionName(function) : function.getName();
        long fnEntry = function.getEntryPoint() != null ? function.getEntryPoint().getOffset() : -1L;

        record Node(Varnode vn, int depth, String trace) {}

        java.util.ArrayDeque<Node> q = new java.util.ArrayDeque<>();
        java.util.HashSet<DefUseNodeKey> visited = new java.util.HashSet<>();
        q.add(new Node(lenExpr, 0, "len"));

        int nodes = 0;
        while (!q.isEmpty()) {
            Node cur = q.removeFirst();
            if (cur == null || cur.vn == null) {
                continue;
            }

            if (++nodes > MAX_NODES_VISITED) {
                java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
                steps.add(EvidenceStep.of(EvidenceKind.STOP, fnName, sinkAt,
                        "UNRESOLVED_DEFUSE_BUDGET_EXCEEDED(depth=" + MAX_DEPTH + ",nodes=" + nodes + ")"));
                return new DefUseLenTraceResult(TaintResult.UNKNOWN, steps);
            }

            if (cur.depth > MAX_DEPTH) {
                // Defensive: we never enqueue beyond MAX_DEPTH, but keep a fail-closed reason if it happens.
                java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
                steps.add(EvidenceStep.of(EvidenceKind.STOP, fnName, sinkAt,
                        "UNRESOLVED_DEFUSE_LIMIT(depth=" + MAX_DEPTH + ")"));
                return new DefUseLenTraceResult(TaintResult.UNKNOWN, steps);
            }

            DefUseNodeKey key = new DefUseNodeKey(fnEntry, cur.vn);
            if (!visited.add(key)) {
                continue;
            }

            // Hit condition: within <=4 hops, len traces to a stack/local slot that is written by a user input API.
            try {
                if (sliceAnalyzer != null) {
                    StorageLocation loc = sliceAnalyzer.resolveStorage(cur.vn, sinkCall);
                    if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
                        long off = loc.getStackOffSigned();
                        java.util.Optional<InputBufFact> factOpt = factIndex.lookupByOffset(function, off);
                        if (factOpt.isPresent()) {
                            InputBufFact fact = factOpt.get();
                            String api = fact != null && fact.apiName != null ? fact.apiName : "unknown";
                            if (isUserInputApi(api)) {
                                Address inputCall = fact != null ? fact.readCallAddr : null;
                                String inputAt = inputCall != null ? ("0x" + Long.toHexString(inputCall.getOffset())) : "unknown";
                                java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
                                steps.add(EvidenceStep.of(EvidenceKind.SOURCE, fnName, inputCall,
                                        "HIT_INPUT_WRITE(api=" + api + ", call=" + inputAt + ")"));
                                steps.add(EvidenceStep.of(EvidenceKind.DERIVATION, fnName, sinkAt,
                                        "LEN_TRACE(depth=" + cur.depth + "): " + cur.trace));
                                return new DefUseLenTraceResult(TaintResult.YES, steps);
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
                // Best-effort; def-use remains conservative.
            }

            if (cur.depth == MAX_DEPTH) {
                continue;
            }

            PcodeOp def0 = cur.vn.getDef();
            if (!(def0 instanceof PcodeOpAST def)) {
                continue;
            }

            int op = def.getOpcode();
            if (op == PcodeOp.CALL) {
                // Inter-procedural (bounded): if len is defined by a call return value,
                // try to resolve whether the callee returns a stack slot written by a user-input API.
                Function callee = null;
                try {
                    if (program != null && def.getNumInputs() > 0) {
                        Varnode tgt = def.getInput(0);
                        Address calleeAddr = tgt != null ? tgt.getAddress() : null;
                        if (calleeAddr != null) {
                            callee = program.getFunctionManager().getFunctionAt(calleeAddr);
                        }
                    }
                } catch (Throwable ignored) {
                    callee = null;
                }

                if (callee != null) {
                    DefUseLenTraceResult calleeRet = tryResolveCalleeReturnUserControlled(callee, factIndex, formatter);
                    if (calleeRet != null && calleeRet.userControlled == TaintResult.YES) {
                        java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
                        steps.addAll(calleeRet.steps);

                        String calleeName = formatter != null ? formatter.formatFunctionName(callee) : callee.getName();
                        steps.add(EvidenceStep.of(EvidenceKind.DERIVATION, fnName, sinkAt,
                                "LEN_TRACE(depth=" + (cur.depth + 1) + "): " + cur.trace + " <- CALL_RET(" + calleeName + ")"));
                        return new DefUseLenTraceResult(TaintResult.YES, steps);
                    }
                }

                // If we can't prove the return is user-controlled, we don't expand into arguments here.
                // Keeping conservative: other op kinds below may still trace through local computations.
            }
            if (op == PcodeOp.COPY || op == PcodeOp.CAST || op == PcodeOp.INT_ZEXT || op == PcodeOp.INT_SEXT || op == PcodeOp.SUBPIECE) {
                Varnode in = def.getNumInputs() > 0 ? def.getInput(0) : null;
                if (in != null) {
                    q.add(new Node(in, cur.depth + 1, cur.trace + " <- " + PcodeOp.getMnemonic(op)));
                }
                continue;
            }
            if (op == PcodeOp.MULTIEQUAL) {
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Varnode in = def.getInput(i);
                    if (in != null) {
                        q.add(new Node(in, cur.depth + 1, cur.trace + " <- PHI"));
                    }
                }
                continue;
            }
            if (op == PcodeOp.INT_ADD || op == PcodeOp.INT_SUB) {
                Varnode a = def.getNumInputs() > 0 ? def.getInput(0) : null;
                Varnode b = def.getNumInputs() > 1 ? def.getInput(1) : null;
                if (a != null && b != null) {
                    Varnode var = null;
                    Varnode cst = null;
                    if (a.isConstant() && !b.isConstant()) {
                        cst = a;
                        var = b;
                    } else if (b.isConstant() && !a.isConstant()) {
                        cst = b;
                        var = a;
                    }
                    if (var != null && cst != null) {
                        long k = cst.getOffset();
                        String tag = (op == PcodeOp.INT_ADD ? "+" : "-") + "0x" + Long.toHexString(k);
                        q.add(new Node(var, cur.depth + 1, cur.trace + " <- (" + tag + ")"));
                    }
                }
            }
        }

        java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
        steps.add(EvidenceStep.of(EvidenceKind.STOP, fnName, sinkAt, "NO_INPUT_SOURCE_MATCH(depth<=4)"));
        return new DefUseLenTraceResult(TaintResult.UNKNOWN, steps);
    }

    private DefUseLenTraceResult tryResolveCalleeReturnUserControlled(Function callee,
                                                                      InputBufFactIndex factIndex,
                                                                      DisplayFormatter formatter) {
        try {
            if (callee == null || decomp == null || program == null || sliceAnalyzer == null || factIndex == null) {
                return null;
            }
            if (callee.getEntryPoint() == null) {
                return null;
            }

            String calleeName = formatter != null ? formatter.formatFunctionName(callee) : callee.getName();
            HighFunction hf = decompileCached(callee);
            if (hf == null) {
                return null;
            }

            java.util.Iterator<PcodeOpAST> it = hf.getPcodeOps();
            int inspected = 0;
            while (it.hasNext() && inspected++ < 256) {
                PcodeOpAST op = it.next();
                if (op == null || op.getOpcode() != PcodeOp.RETURN) {
                    continue;
                }
                // RETURN inputs: [0]=space, [1]=return value (if any)
                Varnode ret = op.getNumInputs() > 1 ? op.getInput(1) : null;
                if (ret == null) {
                    continue;
                }
                StorageLocation loc = sliceAnalyzer.resolveStorage(ret, op);
                if (loc == null || loc.getKind() != StorageLocation.Kind.STACK) {
                    continue;
                }

                long off = loc.getStackOffSigned();
                java.util.Optional<InputBufFact> factOpt = factIndex.lookupByOffset(callee, off);
                if (factOpt.isEmpty()) {
                    continue;
                }
                InputBufFact fact = factOpt.get();
                String api = fact != null && fact.apiName != null ? fact.apiName : "unknown";
                if (!isUserInputApi(api)) {
                    continue;
                }

                Address inputCall = fact != null ? fact.readCallAddr : null;
                String inputAt = inputCall != null ? ("0x" + Long.toHexString(inputCall.getOffset())) : "unknown";

                java.util.List<EvidenceStep> steps = new java.util.ArrayList<>();
                steps.add(EvidenceStep.of(EvidenceKind.SOURCE, calleeName, inputCall,
                        "HIT_INPUT_WRITE(api=" + api + ", call=" + inputAt + ")"));
                steps.add(EvidenceStep.of(EvidenceKind.DERIVATION, calleeName,
                        op.getSeqnum() != null ? op.getSeqnum().getTarget() : null,
                        "RETURN_FROM_STACK(off=" + formatSignedHex(off) + ")"));
                return new DefUseLenTraceResult(TaintResult.YES, steps);
            }
        } catch (Throwable ignored) {
            // Best-effort.
        }
        return null;
    }

    private static boolean isUserInputApi(String name) {
        if (name == null) {
            return false;
        }
        String n = name.trim().toLowerCase();
        return n.equals("read") || n.startsWith("read@") || n.equals("read@plt")
                || n.equals("gets") || n.startsWith("gets@") || n.equals("gets@plt")
                || n.equals("scanf") || n.startsWith("scanf@") || n.equals("scanf@plt")
                || n.equals("__isoc99_scanf") || n.startsWith("__isoc99_scanf@") || n.equals("__isoc99_scanf@plt")
                || n.equals("___isoc99_scanf") || n.startsWith("___isoc99_scanf@") || n.equals("___isoc99_scanf@plt");
    }

    private static final class WrapperLenUcHit {
        final TaintResult uc;
        final String evidence;
        final java.util.List<EvidenceStep> steps;

        private WrapperLenUcHit(TaintResult uc, String evidence, java.util.List<EvidenceStep> steps) {
            this.uc = uc;
            this.evidence = evidence;
            this.steps = steps;
        }
    }

    private WrapperLenUcHit tryResolveWrapperLenUserControlled(Function wrapperFn,
                                                               HighFunction wrapperHf,
                                                               PcodeOpAST sinkCall,
                                                               Varnode lenExpr,
                                                               InputBufFactIndex factIndex,
                                                               DisplayFormatter formatter) {
        try {
            if (program == null || wrapperFn == null || wrapperFn.getEntryPoint() == null || decomp == null || wrapperHf == null || sinkCall == null || lenExpr == null) {
                return null;
            }

            Address sinkAt = sinkCall.getSeqnum() != null ? sinkCall.getSeqnum().getTarget() : null;
            if (LEN_DEBUG) {
                String wName = formatter != null ? formatter.formatFunctionName(wrapperFn) : wrapperFn.getName();
                System.err.println("[LEN][WRAP] sink_in_wrapper=" + wName + " sink_call@" + (sinkAt != null ? sinkAt : "unknown") + " lenVn=" + lenExpr);
            }

            // Determine which wrapper parameter the len expression is derived from.
            // If we can't reduce it to a parameter index, we can't do wrapper-boundary binding.
            Integer paramIdx = reduceToParamIndex(wrapperHf, lenExpr);
            if (paramIdx == null || paramIdx < 0) {
                if (LEN_DEBUG) {
                    System.err.println("[LEN][WRAP] reduce_to_param_idx=MISS");
                }
                return null;
            }

            if (LEN_DEBUG) {
                System.err.println("[LEN][WRAP] reduce_to_param_idx=HIT paramIdx=" + paramIdx);
            }

            ReferenceIterator refs = program.getReferenceManager().getReferencesTo(wrapperFn.getEntryPoint());
            if (refs == null) {
                return null;
            }

            int inspected = 0;
            while (refs.hasNext() && inspected++ < 32) {
                Reference ref = refs.next();
                if (ref == null || ref.getFromAddress() == null || ref.getReferenceType() == null || !ref.getReferenceType().isCall()) {
                    continue;
                }
                Address callFrom = ref.getFromAddress();
                Function callerFn = program.getFunctionManager().getFunctionContaining(callFrom);
                if (callerFn == null) {
                    continue;
                }
                HighFunction callerHf = decompileCached(callerFn);
                if (callerHf == null) {
                    continue;
                }
                PcodeOpAST callOp = findCallOpAt(callerHf, callFrom);
                if (callOp == null || callOp.getNumInputs() < 3) {
                    continue;
                }
                // CALL inputs: [0]=callee, [1]=arg0, [2]=arg1, ...
                int argInputIndex = 1 + paramIdx;
                if (callOp.getNumInputs() <= argInputIndex) {
                    continue;
                }
                Varnode actualLen = callOp.getInput(argInputIndex);
                if (actualLen == null) {
                    continue;
                }

                if (LEN_DEBUG) {
                    String callerName = formatter != null ? formatter.formatFunctionName(callerFn) : callerFn.getName();
                    System.err.println("[LEN][WRAP] caller=" + callerName + " call@" + callFrom + " actualLenVn=" + actualLen);
                    for (int i = 1; i < callOp.getNumInputs(); i++) {
                        System.err.println("[LEN][WRAP]   arg" + (i - 1) + "=" + callOp.getInput(i));
                    }
                }

                ForwardLenTaintContext callerCtx = buildForwardLenTaintContext(callerFn, callerHf, factIndex);
                ExprTaintTrace tr = traceExprTaint(callerFn, callOp, actualLen, callerCtx, factIndex);
                if (tr != null && tr.hit) {
                    ArrayList<EvidenceStep> steps = new ArrayList<>();
                    String callerName = formatter != null ? formatter.formatFunctionName(callerFn) : callerFn.getName();
                    steps.add(EvidenceStep.of(EvidenceKind.SOURCE, callerName, callFrom,
                            "wrapper_len_arg_tainted:param" + paramIdx + (tr.detail != null ? (":" + tr.detail) : "")));
                    return new WrapperLenUcHit(TaintResult.YES, "len_from_wrapper_call_arg", steps);
                }

                // If the len expression doesn't directly touch a tainted stack slot, it may still be
                // user-controlled via dependency on another tainted wrapper argument (e.g., len = i - buf).
                // This stays within a single wrapper boundary: we only correlate with the same call's args.
                if (tr != null && tr.seen != null) {
                    for (int otherParam = 0; otherParam < callOp.getNumInputs() - 1; otherParam++) {
                        if (otherParam == paramIdx) {
                            continue;
                        }
                        int otherInputIdx = 1 + otherParam;
                        if (callOp.getNumInputs() <= otherInputIdx) {
                            continue;
                        }
                        Varnode otherArg = callOp.getInput(otherInputIdx);
                        if (otherArg == null) {
                            continue;
                        }
                        if (!tr.seen.contains(otherArg)) {
                            continue;
                        }
                        ExprTaintHit otherHit = exprUsesTaintedStack(callerFn, callOp, otherArg, callerCtx, factIndex);
                        if (otherHit != null && otherHit.hit) {
                            ArrayList<EvidenceStep> steps = new ArrayList<>();
                            String callerName = formatter != null ? formatter.formatFunctionName(callerFn) : callerFn.getName();
                            steps.add(EvidenceStep.of(EvidenceKind.SOURCE, callerName, callFrom,
                                    "wrapper_len_depends_on_tainted_arg:param" + otherParam + (otherHit.detail != null ? (":" + otherHit.detail) : "")));
                            return new WrapperLenUcHit(TaintResult.YES, "len_depends_on_tainted_wrapper_arg", steps);
                        }

                        // Bounded parameter backtrace: if the other arg is a parameter of callerFn (live-in register),
                        // bind it to callers' actual arguments (up to a small fixed depth) to see if it ultimately
                        // originates from a tainted stack input buffer.
                        Integer callerParamIdx = reduceToParamIndex(callerHf, otherArg);
                        if (callerParamIdx != null && callerParamIdx >= 0 && LEN_PARAM_BACKTRACE_DEPTH > 0) {
                            ParamBacktraceHit bt = backtraceParamToTaintedStack(callerFn, callerParamIdx, LEN_PARAM_BACKTRACE_DEPTH, factIndex, formatter);
                            if (bt != null && bt.hit) {
                                ArrayList<EvidenceStep> steps = new ArrayList<>();
                                String callerName = formatter != null ? formatter.formatFunctionName(callerFn) : callerFn.getName();
                                steps.add(EvidenceStep.of(EvidenceKind.SOURCE, callerName, callFrom,
                                        "wrapper_len_depends_on_param_backtrace:param" + otherParam + "->p" + callerParamIdx + ":" + bt.detail));
                                return new WrapperLenUcHit(TaintResult.YES, "len_depends_on_wrapper_arg_param_backtrace", steps);
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // Best-effort only.
        }
        return null;
    }

    private static final class ParamBacktraceHit {
        final boolean hit;
        final String detail;

        private ParamBacktraceHit(boolean hit, String detail) {
            this.hit = hit;
            this.detail = detail;
        }
    }

    private ParamBacktraceHit backtraceParamToTaintedStack(Function calleeFn,
                                                           int paramIdx,
                                                           int depthRemaining,
                                                           InputBufFactIndex factIndex,
                                                           DisplayFormatter formatter) {
        try {
            if (program == null || calleeFn == null || calleeFn.getEntryPoint() == null) {
                return null;
            }
            if (depthRemaining <= 0) {
                return null;
            }
            String calleeName = formatter != null ? formatter.formatFunctionName(calleeFn) : calleeFn.getName();
            if (LEN_DEBUG) {
                System.err.println("[LEN][WRAP]   param_backtrace callee=" + calleeName + " paramIdx=" + paramIdx + " depth=" + depthRemaining);
            }

            ReferenceIterator refs = program.getReferenceManager().getReferencesTo(calleeFn.getEntryPoint());
            if (refs == null) {
                return null;
            }
            int inspected = 0;
            while (refs.hasNext() && inspected++ < 32) {
                Reference ref = refs.next();
                if (ref == null || ref.getFromAddress() == null || ref.getReferenceType() == null || !ref.getReferenceType().isCall()) {
                    continue;
                }
                Address callFrom = ref.getFromAddress();
                Function outerFn = program.getFunctionManager().getFunctionContaining(callFrom);
                if (outerFn == null) {
                    continue;
                }
                HighFunction outerHf = decompileCached(outerFn);
                if (outerHf == null) {
                    continue;
                }
                PcodeOpAST callOp = findCallOpAt(outerHf, callFrom);
                if (callOp == null) {
                    continue;
                }
                int argInputIndex = 1 + paramIdx;
                if (callOp.getNumInputs() <= argInputIndex) {
                    continue;
                }
                Varnode actualArg = callOp.getInput(argInputIndex);
                if (actualArg == null) {
                    continue;
                }

                String outerName = formatter != null ? formatter.formatFunctionName(outerFn) : outerFn.getName();
                if (LEN_DEBUG) {
                    System.err.println("[LEN][WRAP]     outer_caller=" + outerName + " call@" + callFrom + " actualArg=" + actualArg);
                }

                ForwardLenTaintContext outerCtx = buildForwardLenTaintContext(outerFn, outerHf, factIndex);
                ExprTaintHit hit = exprUsesTaintedStack(outerFn, callOp, actualArg, outerCtx, factIndex);
                if (hit != null && hit.hit) {
                    return new ParamBacktraceHit(true, "hit@" + outerName + ":" + callFrom + ":" + (hit.detail != null ? hit.detail : "unknown"));
                }

                Integer outerParamIdx = reduceToParamIndex(outerHf, actualArg);
                if (outerParamIdx != null && outerParamIdx >= 0) {
                    ParamBacktraceHit deeper = backtraceParamToTaintedStack(outerFn, outerParamIdx, depthRemaining - 1, factIndex, formatter);
                    if (deeper != null && deeper.hit) {
                        return new ParamBacktraceHit(true, "via@" + outerName + ":" + callFrom + " -> " + deeper.detail);
                    }
                }
            }
        } catch (Throwable ignored) {
            // Best-effort only.
        }
        return null;
    }

    /**
     * Reduce a varnode to a wrapper parameter index by peeling simple casts/copies.
     * This stays within the wrapper function; it does not inspect other functions.
     */
    private static Integer reduceToParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return null;
        }
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 16) {
            Integer idx = LenUserControlAnalyzer.getParamIndex(hf, cur);
            if (idx != null) {
                return idx;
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

    private HighFunction decompileCached(Function f) {
        if (f == null || f.getEntryPoint() == null || decomp == null) {
            return null;
        }
        Address key = f.getEntryPoint();
        HighFunction cached = decompCache.get(key);
        if (cached != null) {
            return cached;
        }
        try {
            DecompileResults res = decomp.decompileFunction(f, 60, ghidra.util.task.TaskMonitor.DUMMY);
            HighFunction hf = res != null ? res.getHighFunction() : null;
            if (hf != null) {
                decompCache.put(key, hf);
            }
            return hf;
        } catch (Throwable t) {
            return null;
        }
    }

    @Override
    public void close() {
        decompCache.clear();
        if (decomp != null) {
            try {
                decomp.dispose();
            } catch (Throwable ignored) {
                // Best-effort cleanup.
            }
        }
    }

    private static PcodeOpAST findCallOpAt(HighFunction hf, Address callAt) {
        if (hf == null || callAt == null) {
            return null;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (callAt.equals(at)) {
                return op;
            }
        }
        return null;
    }

    private static final class ExprTaintHit {
        final boolean hit;
        final String detail;

        private ExprTaintHit(boolean hit, String detail) {
            this.hit = hit;
            this.detail = detail;
        }
    }

    private static final class ExprTaintTrace {
        final boolean hit;
        final String detail;
        final Set<Varnode> seen;

        private ExprTaintTrace(boolean hit, String detail, Set<Varnode> seen) {
            this.hit = hit;
            this.detail = detail;
            this.seen = seen != null ? seen : new HashSet<>();
        }
    }

    private ExprTaintHit exprUsesTaintedStack(Function callerFn,
                                              PcodeOpAST atCall,
                                              Varnode expr,
                                              ForwardLenTaintContext ctx,
                                              InputBufFactIndex factIndex) {
        ExprTaintTrace tr = traceExprTaint(callerFn, atCall, expr, ctx, factIndex);
        if (tr == null) {
            return null;
        }
        return new ExprTaintHit(tr.hit, tr.detail);
    }

    private ExprTaintTrace traceExprTaint(Function callerFn,
                                          PcodeOpAST atCall,
                                          Varnode expr,
                                          ForwardLenTaintContext ctx,
                                          InputBufFactIndex factIndex) {
        if (callerFn == null || atCall == null || expr == null || ctx == null) {
            return null;
        }
        Deque<Varnode> work = new ArrayDeque<>();
        Set<Varnode> seen = new HashSet<>();
        work.add(expr);
        int steps = 0;
        int dbg = 0;
        while (!work.isEmpty() && steps++ < 64) {
            Varnode vn = work.removeFirst();
            if (vn == null || !seen.add(vn)) {
                continue;
            }

            if (LEN_DEBUG && dbg++ < 12) {
                System.err.println("[LEN][EXPR] visit vn=" + vn);
                PcodeOpAST def0 = (PcodeOpAST) vn.getDef();
                if (def0 != null) {
                    System.err.println("[LEN][EXPR]   def=" + def0);
                }
            }

            Address a = vn.getAddress();
            if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                long off = a.getOffset();
                boolean tainted = ctx.isTainted(callerFn, factIndex, off);
                if (LEN_DEBUG && dbg < 16) {
                    System.err.println("[LEN][EXPR]   stack_addr=" + formatSignedHex(off) + " tainted=" + tainted);
                }
                if (tainted) {
                    return new ExprTaintTrace(true, "stack_off=" + formatSignedHex(off), seen);
                }
            }

            // Also consider resolved storage for register-based pointer expressions. This is important for
            // patterns like (i - buf) where i/buf are pointers into a tainted stack input buffer.
            try {
                if (sliceAnalyzer != null) {
                    StorageLocation loc = sliceAnalyzer.resolveStorage(vn, atCall);
                    if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
                        long off = loc.getStackOffSigned();
                        boolean tainted = ctx.isTainted(callerFn, factIndex, off);
                        if (LEN_DEBUG && dbg < 16) {
                            System.err.println("[LEN][EXPR]   resolved_stack=" + formatSignedHex(off) + " tainted=" + tainted);
                        }
                        if (tainted) {
                            return new ExprTaintTrace(true, "stack_loc=" + formatSignedHex(off), seen);
                        }
                    }
                }
            } catch (Throwable ignored) {
                // Best-effort only.
            }

            PcodeOpAST def = (PcodeOpAST) vn.getDef();
            if (def == null) {
                continue;
            }
            int n = def.getNumInputs();
            for (int i = 0; i < n; i++) {
                Varnode in = def.getInput(i);
                if (in != null) {
                    work.add(in);
                }
            }
        }
        return new ExprTaintTrace(false, null, seen);
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "+0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }

    private boolean isArrayStackObject(Function function, HighFunction highFunction, long objectStartOff) {
        try {
            if (program == null || function == null || highFunction == null) {
                return false;
            }
            StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
            StackObject local = layout != null ? layout.resolveLocalByStart(objectStartOff) : null;
            if (local == null || local.sizeBytes <= 0 || local.inferred) {
                return false;
            }
            DataType dt = unwrapTypeDef(local.dataType);
            return dt instanceof Array;
        } catch (Throwable ignored) {
            return false;
        }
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

    private final class ForwardLenTaintContext {
        private final Set<Long> taintedStackOffsets;

        private ForwardLenTaintContext(Set<Long> taintedStackOffsets) {
            this.taintedStackOffsets = taintedStackOffsets != null ? taintedStackOffsets : new HashSet<>();
        }

        boolean isTainted(Function f, InputBufFactIndex factIndex, long stackOff) {
            if (taintedStackOffsets.contains(stackOff)) {
                return true;
            }
            if (factIndex == null || f == null) {
                return false;
            }
            Optional<InputBufFact> hit = factIndex.lookupByOffset(f, stackOff);
            return hit.isPresent();
        }
    }

    private ForwardLenTaintContext buildForwardLenTaintContext(Function function,
                                                               HighFunction highFunction,
                                                               InputBufFactIndex factIndex) {
        Set<Long> tainted = new HashSet<>();
        if (program == null || function == null || highFunction == null || sliceAnalyzer == null) {
            return new ForwardLenTaintContext(tainted);
        }
        Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL || op.getNumInputs() < 1) {
                continue;
            }
            String rawName = resolveCalleeNameLower(op);
            if (rawName == null) {
                continue;
            }

            // Seed taint from scanf-family input into stack arrays.
            // This is forward-only: we do not slice backward from sinks.
            // NOTE: ScanCallLocator/AnalysisRunner already handles patch planning; this seed is only used to
            // recognize that stack locals written by input APIs are user-controlled.
            if (isScanfFamilyName(rawName) && op.getNumInputs() > 2) {
                Varnode bufVn = op.getInput(2);
                StorageLocation bufLoc = bufVn != null ? sliceAnalyzer.resolveStorage(bufVn, op) : null;
                if (bufLoc != null && bufLoc.getKind() == StorageLocation.Kind.STACK) {
                    long off = bufLoc.getStackOffSigned();
                    if (isArrayStackObject(function, highFunction, off)) {
                        tainted.add(off);
                    }
                }
                continue;
            }

            if (op.getNumInputs() < 4) {
                continue;
            }
            String callName = normalizeMemcpyFamilyName(rawName);
            if (callName == null) {
                continue;
            }

            Varnode dstVn = op.getInput(1);
            Varnode srcVn = op.getInput(2);
            if (dstVn == null || srcVn == null) {
                continue;
            }
            StorageLocation srcLoc = sliceAnalyzer.resolveStorage(srcVn, op);
            StorageLocation dstLoc = sliceAnalyzer.resolveStorage(dstVn, op);
            if (srcLoc == null || dstLoc == null) {
                continue;
            }
            if (srcLoc.getKind() != StorageLocation.Kind.STACK || dstLoc.getKind() != StorageLocation.Kind.STACK) {
                continue;
            }
            long srcOff = srcLoc.getStackOffSigned();
            long dstOff = dstLoc.getStackOffSigned();
            boolean srcTainted = tainted.contains(srcOff) || (factIndex != null && factIndex.lookupByOffset(function, srcOff).isPresent());
            if (!srcTainted) {
                continue;
            }
            tainted.add(dstOff);
        }
        return new ForwardLenTaintContext(tainted);
    }

    private String resolveCalleeNameLower(PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Varnode calleeVn = callOp.getInput(0);
        Address target = calleeVn != null ? calleeVn.getAddress() : null;
        if (target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null || callee.getName() == null) {
            return null;
        }
        return callee.getName().toLowerCase();
    }

    private static boolean isScanfFamilyName(String n) {
        if (n == null) {
            return false;
        }
        // Only seed for scanf-like APIs with the signature: scanf(fmt, &buf)
        // (Do NOT include fscanf/sscanf here; their argument ordering differs.)
        boolean scanf = n.equals("scanf") || n.equals("_scanf") || n.startsWith("scanf@") || n.startsWith("_scanf@") ||
            n.equals("scanf@plt") || n.equals("_scanf@plt") || n.endsWith(".scanf@plt") || n.endsWith("._scanf@plt");
        boolean isoc = n.equals("__isoc99_scanf") || n.equals("___isoc99_scanf") || n.startsWith("__isoc99_scanf@") || n.startsWith("___isoc99_scanf@") ||
            n.equals("__isoc99_scanf@plt") || n.equals("___isoc99_scanf@plt") || n.endsWith(".__isoc99_scanf@plt") || n.endsWith(".___isoc99_scanf@plt");
        return scanf || isoc;
    }

    private static String normalizeMemcpyFamilyName(String n) {
        if (n == null) {
            return null;
        }
        if (n.equals("memcpy") || n.equals("_memcpy") || n.startsWith("memcpy@") || n.startsWith("_memcpy@") || n.equals("memcpy@plt") || n.equals("_memcpy@plt")) {
            return "memcpy";
        }
        if (n.equals("memmove") || n.equals("_memmove") || n.startsWith("memmove@") || n.startsWith("_memmove@") || n.equals("memmove@plt") || n.equals("_memmove@plt")) {
            return "memmove";
        }
        if (n.equals("strncpy") || n.equals("_strncpy") || n.startsWith("strncpy@") || n.startsWith("_strncpy@") || n.equals("strncpy@plt") || n.equals("_strncpy@plt")) {
            return "strncpy";
        }
        return null;
    }

    // (resolveDirectCallName was replaced by normalizeMemcpyFamilyName + resolveCalleeNameLower)

    private static boolean isPointerDerivedSizeT(Varnode v) {
        if (v == null) {
            return false;
        }
        Varnode cur = v;
        int steps = 0;
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        while (cur != null && steps++ < 20 && seen.add(cur)) {
            // Direct stack-space address used as a value is pointer-derived.
            Address a = cur.getAddress();
            if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                return true;
            }
            PcodeOpAST def = (PcodeOpAST) cur.getDef();
            if (def == null) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.PTRSUB || opc == PcodeOp.PTRADD) {
                return true;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            // Heuristic: integer add/sub that originates from pointer ops often ends up here after casts.
            if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
                Varnode in0 = def.getInput(0);
                Varnode in1 = def.getInput(1);
                if (in0 != null && isPointerDerivedSizeT(in0)) return true;
                if (in1 != null && isPointerDerivedSizeT(in1)) return true;
            }
            return false;
        }
        return false;
    }
}
