package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.analysis.heap.HeapContractSupport;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;

import java.util.*;

/**
 * HeapRegistryGuardAnalyzer: extracts GuardFacts (analysis-only) from per-function P-Code.
 *
 * <p>Constraints:
 * - No symbolic execution
 * - No path-sensitive reasoning
 * - No interprocedural proving
 */
public final class HeapRegistryGuardAnalyzer {

    private final Program program;
    private final List<HeapRegistry> registries;
    private final ControlFlowAnalyzer cfg;

    public HeapRegistryGuardAnalyzer(Program program, List<HeapRegistry> registries) {
        this.program = program;
        this.registries = registries != null ? List.copyOf(registries) : List.of();
        this.cfg = program != null ? new ControlFlowAnalyzer(program) : null;
    }

    public List<GuardFacts> analyzeAll(List<FunctionRoleFacts> functionRoleFacts) {
        if (program == null || registries.isEmpty() || functionRoleFacts == null || functionRoleFacts.isEmpty()) {
            return List.of();
        }

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            List<GuardFacts> out = new ArrayList<>();

            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits.isEmpty()) {
                    continue;
                }
                Function fn = frf.fn;
                HighFunction hf = FunctionUtils.getHighFunction(decomp, fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }

                Map<HeapRegistry, Acc> byReg = new LinkedHashMap<>();
                for (FunctionRoleFacts.RoleHit h : frf.hits) {
                    if (h == null || h.registry() == null) {
                        continue;
                    }
                    Acc a = byReg.computeIfAbsent(h.registry(), r -> new Acc(fn, r));
                    a.addHit(h);
                }
                if (byReg.isEmpty()) {
                    continue;
                }

                scanPcodeForGuards(hf, byReg);
                scanBranchGuards(hf, byReg);

                for (Acc a : byReg.values()) {
                    out.add(a.build());
                }
            }

            return out;
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
    }

    private void scanPcodeForGuards(HighFunction hf, Map<HeapRegistry, Acc> byReg) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }

            seedRegistryIdxExprs(op, byReg);

            int opc = op.getOpcode();
            if (!isCompareOpcode(opc)) {
                continue;
            }

            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            if (a == null || b == null) {
                continue;
            }

            for (Acc acc : byReg.values()) {
                acc.observeCompare(program, opc, a, b);
            }
        }
    }

    private void seedRegistryIdxExprs(PcodeOpAST op, Map<HeapRegistry, Acc> byReg) {
        if (op == null || byReg == null || byReg.isEmpty()) {
            return;
        }
        Varnode addr = null;
        if (op.getOpcode() == PcodeOp.LOAD && op.getNumInputs() >= 2) {
            addr = op.getInput(1);
        } else if (op.getOpcode() == PcodeOp.STORE && op.getNumInputs() >= 2) {
            addr = op.getInput(1);
        }
        if (addr == null) {
            return;
        }
        for (Acc acc : byReg.values()) {
            Varnode parsedIdx = Acc.LoadInfo.extractIdxExpr(program, acc.fn, addr, acc.reg);
            if (parsedIdx != null) {
                acc.addDerivedIdxExpr(parsedIdx);
            }
        }
    }

    private void scanBranchGuards(HighFunction hf, Map<HeapRegistry, Acc> byReg) {
        if (cfg == null) {
            return;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            CompareInfo cmp = extractSupportedCompareFromCondition(op.getInput(1));
            if (cmp == null || cmp.compareOp == null) {
                continue;
            }
            for (Acc acc : byReg.values()) {
                acc.observeBranchCompare(cfg, op, cmp);
            }
        }
    }

    private static boolean isCompareOpcode(int opc) {
        return opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL ||
                opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL ||
                opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private static boolean isSignedRel(int opc) {
        return opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private static boolean isUnsignedRel(int opc) {
        return opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL;
    }

    private static GuardFacts.GuardStrength stronger(GuardFacts.GuardStrength a, GuardFacts.GuardStrength b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a == GuardFacts.GuardStrength.FULL || b == GuardFacts.GuardStrength.FULL) return GuardFacts.GuardStrength.FULL;
        if (a == GuardFacts.GuardStrength.PARTIAL || b == GuardFacts.GuardStrength.PARTIAL) return GuardFacts.GuardStrength.PARTIAL;
        return GuardFacts.GuardStrength.NONE;
    }

    private record CompareInfo(PcodeOpAST compareOp, Varnode x, Varnode y, boolean inverted) {
    }

    private enum EffectiveRelation {
        LT,
        LE,
        GT,
        GE
    }

    private static CompareInfo extractSupportedCompareFromCondition(Varnode cond) {
        Varnode cur = unwrapSimple(cond);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (!(def instanceof PcodeOpAST op)) {
            return null;
        }
        int opc = op.getOpcode();
        if (isSignedRel(opc) || isUnsignedRel(opc)) {
            return op.getNumInputs() >= 2 ? new CompareInfo(op, op.getInput(0), op.getInput(1), false) : null;
        }
        if (opc == PcodeOp.BOOL_NEGATE && op.getNumInputs() >= 1) {
            CompareInfo inner = extractSupportedCompareFromCondition(op.getInput(0));
            if (inner == null) {
                return null;
            }
            return new CompareInfo(inner.compareOp, inner.x, inner.y, !inner.inverted);
        }
        if ((opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) && op.getNumInputs() >= 2) {
            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            Varnode other = null;
            if (isConstZero(a) && (b == null || !b.isConstant())) {
                other = b;
            } else if (isConstZero(b) && (a == null || !a.isConstant())) {
                other = a;
            }
            if (other == null) {
                return null;
            }
            CompareInfo inner = extractSupportedCompareFromCondition(other);
            if (inner == null) {
                return null;
            }
            boolean inverted = inner.inverted;
            if (opc == PcodeOp.INT_EQUAL) {
                inverted = !inverted;
            }
            return new CompareInfo(inner.compareOp, inner.x, inner.y, inverted);
        }
        return null;
    }

    private static boolean compareMustBeTrueForSink(CompareInfo cmp, PcodeOpAST cbranch, Address sinkCallsite) {
        long destOff = extractBranchDestOffset(cbranch);
        if (cmp == null || cbranch == null || sinkCallsite == null || destOff == Long.MIN_VALUE) {
            return false;
        }
        boolean sinkExecutesWhenCondTrue = destOff < sinkCallsite.getOffset();
        return cmp.inverted ^ sinkExecutesWhenCondTrue;
    }

    private static long extractBranchDestOffset(PcodeOpAST cbranch) {
        if (cbranch == null || cbranch.getOpcode() != PcodeOp.CBRANCH || cbranch.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        Varnode dest = cbranch.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static Varnode unwrapSimple(Varnode vn) {
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 12) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
                continue;
            }
            return cur;
        }
        return cur;
    }

    private static final class Acc {
        final Function fn;
        final HeapRegistry reg;
        final Long entryCapacityHint;

        final List<Varnode> idxExprs = new ArrayList<>();
        final List<Varnode> ptrExprs = new ArrayList<>();
        final List<Varnode> sizeExprs = new ArrayList<>();
        final List<Varnode> upperBoundExprs = new ArrayList<>();
        final Set<Address> sinkCallsites = new LinkedHashSet<>();

        boolean sawSignedCmp;
        boolean sawUnsignedCmp;

        boolean hasLowerBoundZero;
        Long upperBoundConst;

        GuardFacts.GuardStrength idxGuard = GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength ptrNonNull = GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength usedGuard = GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength sizeGuard = GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength nbytesGuard = GuardFacts.GuardStrength.NONE;
        boolean sizeNonZeroGuard;

        Acc(Function fn, HeapRegistry reg) {
            this.fn = fn;
            this.reg = reg;
            this.entryCapacityHint = registryCapacity(reg);
        }

        void addHit(FunctionRoleFacts.RoleHit h) {
            if (h.idxExpr() != null) {
                idxExprs.add(h.idxExpr());
            }
            if (h.callsite() != null) {
                sinkCallsites.add(h.callsite());
            }
            if (h instanceof FunctionRoleFacts.EditHit eh) {
                if (eh.dstExpr != null) {
                    ptrExprs.add(eh.dstExpr);
                }
                if (eh.lenExpr != null) {
                    sizeExprs.add(eh.lenExpr);
                }
            }
            if (h instanceof FunctionRoleFacts.ShowHit sh) {
                if (sh.srcExpr != null) {
                    ptrExprs.add(sh.srcExpr);
                }
                if (sh.lenExpr != null) {
                    sizeExprs.add(sh.lenExpr);
                }
            }
            if (h instanceof FunctionRoleFacts.DeleteHit dh) {
                if (dh.ptrExpr != null) {
                    ptrExprs.add(dh.ptrExpr);
                }
            }
            if (h instanceof FunctionRoleFacts.AllocHit ah) {
                if (ah.allocSizeExpr != null) {
                    sizeExprs.add(ah.allocSizeExpr);
                }
            }
        }

        void addDerivedIdxExpr(Varnode idxExpr) {
            if (idxExpr != null) {
                idxExprs.add(idxExpr);
            }
        }

        void observeCompare(Program program, int opc, Varnode a, Varnode b) {
            Varnode ua = VarnodeFlowUtil.unwrapTransparent(a, 2);
            Varnode ub = VarnodeFlowUtil.unwrapTransparent(b, 2);

            // 1) idx signedness based on compare opcode (relational only)
            if (isSignedRel(opc)) {
                sawSignedCmp |= relatesToAnyIdx(ua) || relatesToAnyIdx(ub);
            }
            if (isUnsignedRel(opc)) {
                sawUnsignedCmp |= relatesToAnyIdx(ua) || relatesToAnyIdx(ub);
            }

            // 2) idx bounds (constant only)
            if (isSignedRel(opc) || isUnsignedRel(opc)) {
                observeIdxBounds(opc, ua, ub);
            }

            // 3) ptr non-null guard (== 0 / != 0)
            if (opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) {
                if (isNullCompare(ua, ub, ptrExprs)) {
                    ptrNonNull = stronger(ptrNonNull, GuardFacts.GuardStrength.PARTIAL);
                }
            }

            // 4) used/size guards via direct LOAD-from-registry comparisons
            observeRegistryFieldCompare(program, opc, ua, ub);

            // 5) size / nbytes guards from explicit compares on size-like expressions
            observeSizeLikeCompare(opc, ua, ub);
        }

        void observeBranchCompare(ControlFlowAnalyzer cfg, PcodeOpAST cbranch, CompareInfo cmp) {
            if (cfg == null || cbranch == null || cmp == null || cmp.compareOp == null || sinkCallsites.isEmpty()) {
                return;
            }
            Address branchSite = cbranch.getSeqnum() != null ? cbranch.getSeqnum().getTarget() : null;
            if (branchSite == null) {
                return;
            }
            for (Address sinkCallsite : sinkCallsites) {
                if (sinkCallsite == null || branchSite.getOffset() >= sinkCallsite.getOffset()) {
                    continue;
                }
                if (!cfg.dominates(fn, branchSite, sinkCallsite)) {
                    continue;
                }
                applyEffectiveIdxGuard(cmp, compareMustBeTrueForSink(cmp, cbranch, sinkCallsite));
            }
        }

        private void observeIdxBounds(int opc, Varnode ua, Varnode ub) {
            if (isIdxConstCompare(ua, ub) || isIdxConstCompare(ub, ua)) {
                idxGuard = stronger(idxGuard, GuardFacts.GuardStrength.PARTIAL);
            }

            observeRawUpperBound(ua, ub, opc);
            observeRawUpperBound(ub, ua, opc);

        }

        private void observeRawUpperBound(Varnode exprSide, Varnode constSide, int opc) {
            if (constSide == null || !constSide.isConstant()) {
                return;
            }
            Long idxDelta = deltaToAnyIdx(exprSide);
            if (idxDelta == null) {
                return;
            }
            long adjusted = constSide.getOffset() - idxDelta;
            if (opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS) {
                adjusted -= 1L;
            }
            if (!shouldTreatAsUpperGuard(constSide, adjusted)) {
                return;
            }
            recordUpperBound(exprSide, adjusted);
        }

        private boolean shouldTreatAsUpperGuard(Varnode constSide, long adjustedUpperBound) {
            if (constSide == null || !constSide.isConstant()) {
                return false;
            }
            if (adjustedUpperBound < 0) {
                return false;
            }
            if (entryCapacityHint != null && adjustedUpperBound > entryCapacityHint + 1L) {
                return false;
            }
            return !isZeroOrMinusOneOrOneConst(constSide) || adjustedUpperBound == 0L;
        }

        private boolean isIdxConstCompare(Varnode idxSide, Varnode constSide) {
            return constSide != null && constSide.isConstant() && deltaToAnyIdx(idxSide) != null;
        }

        /**
         * Guard-only unwrapping: treat CAST/SUBPIECE as transparent.
         *
         * <p>This improves robustness against compiler patterns like `(unsigned)idx < C`,
         * where the compare may be performed on a truncated temporary.
         */
        private static Varnode unwrapForGuard(Varnode v, int maxDepth) {
            Varnode cur = v;
            for (int i = 0; i < maxDepth && cur != null; i++) {
                PcodeOp def = cur.getDef();
                if (def == null || def.getNumInputs() < 1) {
                    return cur;
                }
                int opc = def.getOpcode();
                if (opc == PcodeOp.INT_AND && def.getNumInputs() >= 2 && def.getInput(0).equals(def.getInput(1))) {
                    cur = def.getInput(0);
                    continue;
                }
                if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
                        opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
                    cur = def.getInput(0);
                    continue;
                }
                return cur;
            }
            return cur;
        }

        private boolean isExactIdxExpr(Varnode v) {
            Long delta = deltaToAnyIdx(v);
            return delta != null && delta == 0L;
        }

        private void applyEffectiveIdxGuard(CompareInfo cmp, boolean compareMustBeTrue) {
            Varnode left = unwrapSimple(cmp.x);
            Varnode right = unwrapSimple(cmp.y);
            if (left == null || right == null || left.isConstant() == right.isConstant()) {
                return;
            }
            Varnode expr = left.isConstant() ? right : left;
            Varnode constant = left.isConstant() ? left : right;
            EffectiveRelation rel = normalizeEffectiveRelation(cmp.compareOp.getOpcode(), left.isConstant(), compareMustBeTrue);
            if (rel == null || constant == null || !constant.isConstant()) {
                return;
            }

            idxGuard = stronger(idxGuard, GuardFacts.GuardStrength.PARTIAL);

            if ((rel == EffectiveRelation.LT || rel == EffectiveRelation.LE) && deltaToAnyIdx(expr) != null) {
                long adjusted = constant.getOffset() - deltaToAnyIdx(expr);
                if (rel == EffectiveRelation.LT) {
                    adjusted -= 1L;
                }
                if (shouldTreatAsUpperGuard(constant, adjusted)) {
                    recordUpperBound(expr, adjusted);
                }
            }
            if (impliesZeroBasedLowerBound(expr, rel, constant)) {
                hasLowerBoundZero = true;
            }

            if (isExactIdxExpr(expr)) {
                if ((isUnsignedRel(cmp.compareOp.getOpcode()) && (rel == EffectiveRelation.LT || rel == EffectiveRelation.LE)) ||
                        ((rel == EffectiveRelation.GT || rel == EffectiveRelation.GE) && isZeroOrMinusOneConst(constant))) {
                    hasLowerBoundZero = true;
                }
                if (rel == EffectiveRelation.GE && constant.getOffset() == 1L) {
                    hasLowerBoundZero = true;
                }
            }
        }

        private void recordUpperBound(Varnode expr, long adjusted) {
            if (expr != null) {
                upperBoundExprs.add(unwrapSimple(expr));
            }
            if (upperBoundConst == null || adjusted > upperBoundConst) {
                upperBoundConst = adjusted;
            }
        }

        private boolean impliesZeroBasedLowerBound(Varnode expr, EffectiveRelation rel, Varnode constant) {
            if (expr == null || rel == null || constant == null || !constant.isConstant()) {
                return false;
            }
            Long delta = deltaToAnyIdx(expr);
            if (delta == null || !matchesObservedUpperExpr(expr)) {
                return false;
            }
            long c = constant.getOffset();
            return switch (rel) {
                case GT, GE -> delta == 1L && (c == 0L || c == 1L);
                case LT -> delta == 1L && c == 1L;
                default -> false;
            };
        }

        private boolean matchesObservedUpperExpr(Varnode expr) {
            if (expr == null || upperBoundExprs.isEmpty()) {
                return false;
            }
            Varnode uExpr = unwrapSimple(expr);
            for (Varnode upperExpr : upperBoundExprs) {
                if (upperExpr == null) {
                    continue;
                }
                if (HeapContractSupport.relates(uExpr, upperExpr)) {
                    return true;
                }
                if (sameStorage(uExpr, upperExpr) || isAffineIdxFamily(uExpr, upperExpr)) {
                    return true;
                }
            }
            return false;
        }

        private EffectiveRelation normalizeEffectiveRelation(int compareOpc, boolean constantOnLeft, boolean compareMustBeTrue) {
            boolean strict = compareOpc == PcodeOp.INT_LESS || compareOpc == PcodeOp.INT_SLESS;
            if (constantOnLeft) {
                if (compareMustBeTrue) {
                    return strict ? EffectiveRelation.GT : EffectiveRelation.GE;
                }
                return strict ? EffectiveRelation.LE : EffectiveRelation.LT;
            }
            if (compareMustBeTrue) {
                return strict ? EffectiveRelation.LT : EffectiveRelation.LE;
            }
            return strict ? EffectiveRelation.GE : EffectiveRelation.GT;
        }

        private Long deltaToAnyIdx(Varnode v) {
            if (v == null) {
                return null;
            }
            Long delta = deltaToAnyIdx(v, false);
            if (delta != null) {
                return delta;
            }
            Varnode relaxed = unwrapForGuard(v, 4);
            return relaxed != v ? deltaToAnyIdx(relaxed, true) : null;
        }

        private Long deltaToAnyIdx(Varnode candidate, boolean relaxed) {
            if (candidate == null) {
                return null;
            }
            for (Varnode idx : idxExprs) {
                if (idx == null) {
                    continue;
                }
                Varnode base = relaxed ? unwrapForGuard(idx, 4) : VarnodeFlowUtil.unwrapTransparent(idx, 3);
                if (base == null) {
                    continue;
                }
                var hCandidate = candidate.getHigh();
                var hBase = base.getHigh();
                if (hCandidate != null && hBase != null && hCandidate.equals(hBase)) {
                    return 0L;
                }
                if (sameStorage(candidate, base) || candidate.equals(base)) {
                    return 0L;
                }
                Varnode uCandidate = VarnodeFlowUtil.unwrapTransparent(candidate, 4);
                if (uCandidate == null) {
                    uCandidate = candidate;
                }
                var huCandidate = uCandidate.getHigh();
                var huBase = base.getHigh();
                if (huCandidate != null && huBase != null && huCandidate.equals(huBase)) {
                    return 0L;
                }
                if (VarnodeFlowUtil.flowsFrom(uCandidate, base, 6) ||
                        VarnodeFlowUtil.flowsFrom(base, uCandidate, 6)) {
                    return 0L;
                }
                Long delta = HeapContractSupport.constantDelta(candidate, base);
                if (delta != null) {
                    return delta;
                }
                Long reverseDelta = HeapContractSupport.constantDelta(base, candidate);
                if (reverseDelta != null) {
                    return -reverseDelta;
                }
            }
            return null;
        }

        private void observeRegistryFieldCompare(Program program, int opc, Varnode ua, Varnode ub) {
            // If either side is a LOAD from the heap registry entry (same reg), treat as a guard.
            LoadInfo liA = LoadInfo.from(program, fn, ua, reg);
            LoadInfo liB = LoadInfo.from(program, fn, ub, reg);

            if (liA != null && (isZeroConst(ub) || (ub != null && ub.isConstant()))) {
                markFieldGuard(liA, ub);
            }
            if (liB != null && (isZeroConst(ua) || (ua != null && ua.isConstant()))) {
                markFieldGuard(liB, ua);
            }

            // Clamp-style size guard: compare length-like value with a registry field load.
            // Example: if (n > chunks[idx].size) n = chunks[idx].size;
            // Facts-only approximation: the presence of such a compare counts as FULL for sizeGuard.
            if (isSignedRel(opc) || isUnsignedRel(opc)) {
                if (liA != null && relatesToAnySize(ub)) {
                    sizeGuard = stronger(sizeGuard, GuardFacts.GuardStrength.FULL);
                }
                if (liB != null && relatesToAnySize(ua)) {
                    sizeGuard = stronger(sizeGuard, GuardFacts.GuardStrength.FULL);
                }
            }
        }

        private void markFieldGuard(LoadInfo li, Varnode otherConst) {
            if (li == null) {
                return;
            }
            if (otherConst != null && (otherConst.getOffset() == 0 || otherConst.getOffset() == 1)) {
                usedGuard = stronger(usedGuard, GuardFacts.GuardStrength.PARTIAL);
            } else {
                sizeGuard = stronger(sizeGuard, GuardFacts.GuardStrength.PARTIAL);
            }
        }

        private void observeSizeLikeCompare(int opc, Varnode ua, Varnode ub) {
            if (!isRelOrEq(opc)) {
                return;
            }
            // Any explicit compare involving size-like expressions is at least PARTIAL.
            if (relatesToAnySize(ua) || relatesToAnySize(ub)) {
                sizeGuard = stronger(sizeGuard, GuardFacts.GuardStrength.PARTIAL);
                if (isNonZeroGuardForSize(opc, ua, ub)) {
                    sizeNonZeroGuard = true;
                }
            }

            // nbytes: compare involving multiplication/shift with constant factor.
            if (isNbytesExpr(ua) || isNbytesExpr(ub)) {
                nbytesGuard = stronger(nbytesGuard, GuardFacts.GuardStrength.PARTIAL);
            }
        }

        private boolean isNonZeroGuardForSize(int opc, Varnode ua, Varnode ub) {
            if (!relatesToAnySize(ua) && !relatesToAnySize(ub)) {
                return false;
            }
            Varnode sizeSide = relatesToAnySize(ua) ? ua : ub;
            Varnode other = sizeSide == ua ? ub : ua;
            if (other == null || !other.isConstant()) {
                return false;
            }
            long c = other.getOffset();
            if (c != 0 && c != 1) {
                return false;
            }
            // size != 0
            if (opc == PcodeOp.INT_NOTEQUAL) {
                if (c != 0) {
                    return false;
                }
                return true;
            }
            // 0 < size (strict) disallows zero.
            if ((opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS) && other == ua && relatesToAnySize(ub)) {
                return true;
            }
            // size <= 0 (signed/unsigned) implies non-positive check; treat as guard evidence.
            if ((opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL) && other == ub && relatesToAnySize(ua)) {
                return true;
            }
            // 0 >= size (swapped operands) is equivalent to size <= 0.
            if ((opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL) && other == ua && relatesToAnySize(ub)) {
                return true;
            }
            if ((opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS) && c == 1 && other == ub
                    && relatesToAnySize(ua)) {
                return true;
            }
            return false;
        }

        private boolean isRelOrEq(int opc) {
            return isSignedRel(opc) || isUnsignedRel(opc) || opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL;
        }

        private boolean relatesToAnyIdx(Varnode v) {
            if (v == null) {
                return false;
            }
            Varnode uv = VarnodeFlowUtil.unwrapTransparent(v, 3);
            var hv = uv != null ? uv.getHigh() : null;
            for (Varnode idx : idxExprs) {
                if (idx == null) {
                    continue;
                }
                Varnode uidx = VarnodeFlowUtil.unwrapTransparent(idx, 3);
                var hidx = uidx != null ? uidx.getHigh() : null;
                if (hv != null && hidx != null && hv.equals(hidx)) {
                    return true;
                }
                if (sameStorage(uv, uidx) || isAffineIdxFamily(uv, uidx)) {
                    return true;
                }
                if (VarnodeFlowUtil.flowsFrom(uv, uidx, 4) || VarnodeFlowUtil.flowsFrom(uidx, uv, 4)) {
                    return true;
                }

                // Guard-only relaxation: allow matches across narrowing temporaries.
                Varnode ruv = unwrapForGuard(v, 4);
                Varnode rui = unwrapForGuard(idx, 4);
                var rhv = ruv != null ? ruv.getHigh() : null;
                var rhi = rui != null ? rui.getHigh() : null;
                if (rhv != null && rhi != null && rhv.equals(rhi)) {
                    return true;
                }
                if (sameStorage(ruv, rui) || isAffineIdxFamily(ruv, rui)) {
                    return true;
                }
                if (VarnodeFlowUtil.flowsFrom(ruv, rui, 4) || VarnodeFlowUtil.flowsFrom(rui, ruv, 4)) {
                    return true;
                }
            }
            return false;
        }

        private boolean isAffineIdxFamily(Varnode a, Varnode b) {
            if (a == null || b == null) {
                return false;
            }
            Long ab = HeapContractSupport.constantDelta(a, b);
            if (ab != null) {
                return true;
            }
            Long ba = HeapContractSupport.constantDelta(b, a);
            return ba != null;
        }

        private boolean relatesToAnySize(Varnode v) {
            if (v == null) {
                return false;
            }
            Varnode uv = VarnodeFlowUtil.unwrapTransparent(v, 3);
            var hv = uv != null ? uv.getHigh() : null;
            for (Varnode s : sizeExprs) {
                if (s == null) {
                    continue;
                }
                Varnode us = VarnodeFlowUtil.unwrapTransparent(s, 3);
                var hs = us != null ? us.getHigh() : null;
                if (hv != null && hs != null && hv.equals(hs)) {
                    return true;
                }
                if (sameStorage(uv, us)) {
                    return true;
                }
                if (VarnodeFlowUtil.flowsFrom(uv, us, 5) || VarnodeFlowUtil.flowsFrom(us, uv, 5)) {
                    return true;
                }
            }
            return false;
        }

        private boolean sameStorage(Varnode a, Varnode b) {
            if (a == null || b == null) {
                return false;
            }
            if (a.getAddress() == null || b.getAddress() == null) {
                return false;
            }
            if (a.getAddress().getAddressSpace().isRegisterSpace() || b.getAddress().getAddressSpace().isRegisterSpace()) {
                return false;
            }
            if (a.getAddress().getAddressSpace().isStackSpace() && b.getAddress().getAddressSpace().isStackSpace()) {
                return a.getAddress().getOffset() == b.getAddress().getOffset();
            }
            if (a.getSize() != b.getSize()) {
                return false;
            }
            return a.getAddress().equals(b.getAddress());
        }

        private static boolean isZeroOrMinusOneConst(Varnode v) {
            if (v == null || !v.isConstant()) {
                return false;
            }
            long off = v.getOffset();
            if (off == 0) {
                return true;
            }
            int sz = v.getSize();
            if (sz <= 0) {
                return false;
            }
            if (sz >= 8) {
                return off == -1L;
            }
            long mask = (1L << (sz * 8)) - 1L;
            return off == mask;
        }

        private static boolean isZeroOrMinusOneOrOneConst(Varnode v) {
            return isZeroOrMinusOneConst(v) || (v != null && v.isConstant() && v.getOffset() == 1L);
        }

        private boolean isNbytesExpr(Varnode v) {
            if (v == null) {
                return false;
            }
            Varnode cur = VarnodeFlowUtil.unwrapTransparent(v, 2);
            if (cur == null) {
                return false;
            }
            PcodeOp def = cur.getDef();
            if (def == null || def.getNumInputs() < 2) {
                return false;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.INT_MULT) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                return (a != null && a.isConstant() && a.getOffset() > 1) || (b != null && b.isConstant() && b.getOffset() > 1);
            }
            if (opc == PcodeOp.INT_LEFT) {
                Varnode sh = def.getInput(1);
                return sh != null && sh.isConstant() && sh.getOffset() > 0;
            }
            return false;
        }

        private static boolean isZeroConst(Varnode v) {
            return v != null && v.isConstant() && v.getOffset() == 0;
        }

        private static boolean isNullCompare(Varnode ua, Varnode ub, List<Varnode> ptrExprs) {
            if (isZeroConst(ua)) {
                return relatesToAny(ub, ptrExprs);
            }
            if (isZeroConst(ub)) {
                return relatesToAny(ua, ptrExprs);
            }
            return false;
        }

        private static boolean relatesToAny(Varnode v, List<Varnode> exprs) {
            if (v == null) {
                return false;
            }
            for (Varnode e : exprs) {
                if (e == null) {
                    continue;
                }
                if (VarnodeFlowUtil.flowsFrom(v, e, 2) || VarnodeFlowUtil.flowsFrom(e, v, 2)) {
                    return true;
                }
            }
            return false;
        }

        private static Long registryCapacity(HeapRegistry reg) {
            if (reg == null || reg.metadata == null) {
                return null;
            }
            Object raw = reg.metadata.get(HeapRegistry.META_ENTRY_CAPACITY_HINT);
            if (raw instanceof Number n) {
                long v = n.longValue();
                return v > 0 ? v : null;
            }
            return null;
        }

        GuardFacts build() {
            GuardFacts.IdxSignedness s;
            if (sawSignedCmp && sawUnsignedCmp) {
                s = GuardFacts.IdxSignedness.MIXED;
            } else if (sawSignedCmp) {
                s = GuardFacts.IdxSignedness.SIGNED;
            } else if (sawUnsignedCmp) {
                s = GuardFacts.IdxSignedness.UNSIGNED;
            } else {
                s = GuardFacts.IdxSignedness.UNKNOWN;
            }

            if (upperBoundConst != null) {
                idxGuard = stronger(idxGuard, GuardFacts.GuardStrength.PARTIAL);
            }
            if (hasLowerBoundZero && upperBoundConst != null) {
                idxGuard = stronger(idxGuard, GuardFacts.GuardStrength.FULL);
            }

            boolean anyExplicitGuard = idxGuard != GuardFacts.GuardStrength.NONE ||
                    ptrNonNull != GuardFacts.GuardStrength.NONE ||
                    usedGuard != GuardFacts.GuardStrength.NONE ||
                    sizeGuard != GuardFacts.GuardStrength.NONE ||
                    nbytesGuard != GuardFacts.GuardStrength.NONE;

            boolean contextDependent = !anyExplicitGuard;

            EvidenceQuality eq;
            if (!anyExplicitGuard) {
                eq = EvidenceQuality.weak();
            } else {
                // If idx signedness is unknown, conservatively downgrade.
                eq = (s == GuardFacts.IdxSignedness.UNKNOWN && idxGuard != GuardFacts.GuardStrength.NONE) ? EvidenceQuality.weak() : EvidenceQuality.strong();
            }

            return new GuardFacts(fn, reg, s,
                    idxGuard, upperBoundConst,
                    ptrNonNull, usedGuard,
                    sizeGuard, nbytesGuard,
                    sizeNonZeroGuard,
                    contextDependent,
                    eq);
        }

        private static final class LoadInfo {
            @SuppressWarnings("unused")
            final long offsetWithinEntry;
            final Varnode idxExpr;

            private LoadInfo(long offsetWithinEntry, Varnode idxExpr) {
                this.offsetWithinEntry = offsetWithinEntry;
                this.idxExpr = idxExpr;
            }

            static LoadInfo from(Program program, Function fn, Varnode v, HeapRegistry reg) {
                return from(program, fn, v, reg, 0);
            }

            static Varnode extractIdxExpr(Program program, Function fn, Varnode addr, HeapRegistry reg) {
                ParsedAccess pa = ParsedAccess.parse(program, fn, addr, reg);
                return pa != null ? pa.idxExpr : null;
            }

            /**
             * A local, guard-only unwrapping helper.
             *
             * <p>Unlike {@link VarnodeFlowUtil#unwrapTransparent(Varnode, int)}, this intentionally
             * unwraps narrowing {@code CAST}/{@code SUBPIECE} so that comparisons like
             * {@code n > chunks[idx].size} are still recognized as involving a registry-field LOAD
             * even if the decompiler materializes an intermediate truncate.
             */
            private static Varnode unwrapForLoad(Varnode v, int maxDepth) {
                Varnode cur = v;
                for (int i = 0; i < maxDepth && cur != null; i++) {
                    PcodeOp def = cur.getDef();
                    if (def == null || def.getNumInputs() < 1) {
                        return cur;
                    }
                    int opc = def.getOpcode();
                    if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
                            opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
                        cur = def.getInput(0);
                        continue;
                    }
                    return cur;
                }
                return cur;
            }

            private static LoadInfo from(Program program, Function fn, Varnode v, HeapRegistry reg, int depth) {
                if (program == null || v == null || reg == null) {
                    return null;
                }
                if (depth > 3) {
                    return null;
                }
                // For guard matching we want to recognize LOADs even through truncation materialized
                // by the decompiler; keep this local to guard logic to avoid weakening other analyses.
                Varnode uv = unwrapForLoad(v, 4);
                if (uv == null) {
                    return null;
                }
                PcodeOp def = uv.getDef();
                if (def == null) {
                    return null;
                }
                int opc = def.getOpcode();
                if (opc == PcodeOp.MULTIEQUAL) {
                    // PHI: accept any arm that is a registry field LOAD.
                    // This is facts-only; treat as equivalent to the LOAD for guard matching.
                    if (def.getNumInputs() > 2) {
                        return null;
                    }
                    for (int i = 0; i < def.getNumInputs(); i++) {
                        LoadInfo li = from(program, fn, def.getInput(i), reg, depth + 1);
                        if (li != null) {
                            return li;
                        }
                    }
                    return null;
                }
                if (opc != PcodeOp.LOAD || def.getNumInputs() < 2) {
                    return null;
                }
                Varnode addr = def.getInput(1);
                ParsedAccess pa = ParsedAccess.parse(program, fn, addr, reg);
                if (pa == null) {
                    return null;
                }
                return new LoadInfo(pa.offsetWithinEntry, pa.idxExpr);
            }

            private static final class ParsedAccess {
                @SuppressWarnings("unused")
                final long offsetWithinEntry;
                final Varnode idxExpr;

                private ParsedAccess(long offsetWithinEntry, Varnode idxExpr) {
                    this.offsetWithinEntry = offsetWithinEntry;
                    this.idxExpr = idxExpr;
                }

                static ParsedAccess parse(Program program, Function fn, Varnode addrVn, HeapRegistry reg) {
                    // We implement a small local parser equivalent to the role analyzer (deterministic, bounded).
                    LocalParsedAddress la = LocalParsedAddress.parse(addrVn, 12);
                    if (la == null || la.idxExpr == null || la.stride <= 0) {
                        return null;
                    }

                    if (la.stride != reg.entryStride) {
                        return null;
                    }

                    boolean baseMatches = false;
                    LocalGlobalBase gb = LocalGlobalBase.resolve(program, la.baseExpr, 12);
                    if (reg.baseKind == HeapRegistry.BaseKind.STATIC_GLOBAL && gb != null && gb.staticBase != null && gb.staticBase.equals(reg.baseAddress)) {
                        baseMatches = true;
                    }
                    if (reg.baseKind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR && gb != null && gb.dynamicPtrSymbol != null && gb.dynamicPtrSymbol.equals(reg.baseAddress)) {
                        baseMatches = true;
                    }
                    if (reg.baseKind == HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR && HeapRegistryLocalMatcher.matches(reg, fn, la.baseExpr)) {
                        baseMatches = true;
                    }
                    if (!baseMatches) {
                        return null;
                    }

                    long off = Math.floorMod(la.offset, reg.entryStride);
                    return new ParsedAccess(off, la.idxExpr);
                }

                private static final class LocalParsedAddress {
                    final Varnode baseExpr;
                    final Varnode idxExpr;
                    final long stride;
                    final long offset;

                    private LocalParsedAddress(Varnode baseExpr, Varnode idxExpr, long stride, long offset) {
                        this.baseExpr = baseExpr;
                        this.idxExpr = idxExpr;
                        this.stride = stride;
                        this.offset = offset;
                    }

                    static LocalParsedAddress parse(Varnode addr, int maxSteps) {
                        Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, maxSteps);
                        if (cur == null) {
                            return null;
                        }
                        PcodeOp def = cur.getDef();
                        if (def == null) {
                            return null;
                        }
                        int opc = def.getOpcode();

                        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
                            Varnode base = def.getInput(0);
                            Varnode idx = def.getInput(1);
                            Varnode es = def.getInput(2);
                            long stride = es != null && es.isConstant() ? es.getOffset() : -1;
                            if (stride <= 0) {
                                return null;
                            }
                            return new LocalParsedAddress(base, idx, stride, 0);
                        }

                        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
                            Varnode a = def.getInput(0);
                            Varnode b = def.getInput(1);
                            if (b != null && b.isConstant()) {
                                LocalParsedAddress inner = parse(a, maxSteps - 1);
                                if (inner != null) {
                                    return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + b.getOffset());
                                }
                            }
                            if (a != null && a.isConstant()) {
                                LocalParsedAddress inner = parse(b, maxSteps - 1);
                                if (inner != null) {
                                    return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + a.getOffset());
                                }
                            }
                            LocalScaledIndex siA = LocalScaledIndex.extract(a);
                            if (siA != null) {
                                return new LocalParsedAddress(b, siA.idx, siA.stride, 0);
                            }
                            LocalScaledIndex siB = LocalScaledIndex.extract(b);
                            if (siB != null) {
                                return new LocalParsedAddress(a, siB.idx, siB.stride, 0);
                            }
                        }

                        return null;
                    }
                }

                private static final class LocalScaledIndex {
                    final Varnode idx;
                    final long stride;

                    private LocalScaledIndex(Varnode idx, long stride) {
                        this.idx = idx;
                        this.stride = stride;
                    }

                    static LocalScaledIndex extract(Varnode vn) {
                        return extract(vn, 6);
                    }

                    private static LocalScaledIndex extract(Varnode vn, int depth) {
                        if (depth <= 0) {
                            return null;
                        }
                        Varnode cur = unwrapIndexLike(vn, 8);
                        if (cur == null) {
                            return null;
                        }
                        PcodeOp def = cur.getDef();
                        if (def == null || def.getNumInputs() < 2) {
                            return null;
                        }
                        int opc = def.getOpcode();
                        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
                            LocalScaledIndex a = extract(def.getInput(0), depth - 1);
                            LocalScaledIndex b = extract(def.getInput(1), depth - 1);
                            if (a != null && b != null && sameIndexRoot(a.idx, b.idx)) {
                                long stride = opc == PcodeOp.INT_ADD ? (a.stride + b.stride) : (a.stride - b.stride);
                                if (stride > 0) {
                                    return new LocalScaledIndex(a.idx, stride);
                                }
                            }
                        }
                        if (opc == PcodeOp.INT_MULT) {
                            Varnode a = def.getInput(0);
                            Varnode b = def.getInput(1);
                            if (a != null && a.isConstant() && b != null) {
                                return new LocalScaledIndex(b, a.getOffset());
                            }
                            if (b != null && b.isConstant() && a != null) {
                                return new LocalScaledIndex(a, b.getOffset());
                            }
                        }
                        if (opc == PcodeOp.INT_LEFT) {
                            Varnode a = def.getInput(0);
                            Varnode sh = def.getInput(1);
                            if (a != null && sh != null && sh.isConstant()) {
                                long stride = 1L << sh.getOffset();
                                return new LocalScaledIndex(a, stride);
                            }
                        }
                        return null;
                    }
                }

                private static Varnode unwrapIndexLike(Varnode vn, int maxDepth) {
                    Varnode cur = vn;
                    int depth = 0;
                    while (cur != null && depth++ < maxDepth) {
                        PcodeOp def = cur.getDef();
                        if (def == null) {
                            return cur;
                        }
                        int opcode = def.getOpcode();
                        switch (opcode) {
                            case PcodeOp.COPY:
                            case PcodeOp.CAST:
                            case PcodeOp.SUBPIECE:
                            case PcodeOp.INT_ZEXT:
                            case PcodeOp.INT_SEXT:
                                cur = def.getInput(0);
                                continue;
                            case PcodeOp.INT_ADD:
                            case PcodeOp.INT_SUB: {
                                if (def.getNumInputs() < 2) {
                                    return cur;
                                }
                                Varnode a = def.getInput(0);
                                Varnode b = def.getInput(1);
                                if (a != null && a.isConstant() && b != null) {
                                    cur = b;
                                    continue;
                                }
                                if (b != null && b.isConstant() && a != null) {
                                    cur = a;
                                    continue;
                                }
                                return cur;
                            }
                            case PcodeOp.INT_AND: {
                                if (def.getNumInputs() < 2) {
                                    return cur;
                                }
                                Varnode a = def.getInput(0);
                                Varnode b = def.getInput(1);
                                if (a != null && a.isConstant() && b != null) {
                                    cur = b;
                                    continue;
                                }
                                if (b != null && b.isConstant() && a != null) {
                                    cur = a;
                                    continue;
                                }
                                return cur;
                            }
                            default:
                                return cur;
                        }
                    }
                    return cur;
                }

                private static boolean sameIndexRoot(Varnode a, Varnode b) {
                    if (a == b) {
                        return true;
                    }
                    if (a == null || b == null) {
                        return false;
                    }
                    HighVariable ha = a.getHigh();
                    HighVariable hb = b.getHigh();
                    if (ha != null && hb != null && ha == hb) {
                        return true;
                    }
                    Address aa = a.getAddress();
                    Address bb = b.getAddress();
                    if (aa != null && bb != null && aa.getAddressSpace() != null && bb.getAddressSpace() != null) {
                        if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
                            return aa.getOffset() == bb.getOffset();
                        }
                        if (aa.getAddressSpace().isRegisterSpace() && bb.getAddressSpace().isRegisterSpace()) {
                            return aa.getOffset() == bb.getOffset();
                        }
                    }
                    return false;
                }

                private static final class LocalGlobalBase {
                    final ghidra.program.model.address.Address staticBase;
                    final ghidra.program.model.address.Address dynamicPtrSymbol;

                    private LocalGlobalBase(ghidra.program.model.address.Address staticBase, ghidra.program.model.address.Address dynamicPtrSymbol) {
                        this.staticBase = staticBase;
                        this.dynamicPtrSymbol = dynamicPtrSymbol;
                    }

                    static LocalGlobalBase resolve(Program program, Varnode base, int maxSteps) {
                        Varnode cur = VarnodeFlowUtil.unwrapTransparent(base, maxSteps);
                        if (cur == null) {
                            return null;
                        }
                        if (cur.isConstant()) {
                            ghidra.program.model.address.Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(cur.getOffset());
                            return a != null ? new LocalGlobalBase(a, null) : null;
                        }
                        ghidra.program.model.address.Address addr = cur.getAddress();
                        if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isMemorySpace() &&
                                !addr.getAddressSpace().isStackSpace() && !addr.getAddressSpace().isRegisterSpace() && !addr.getAddressSpace().isUniqueSpace()) {
                            // In many decompiler outputs, a static global array base appears as a direct RAM varnode
                            // (not a constant). Treat it as a static base; dynamic global pointers are handled via LOAD below.
                            return new LocalGlobalBase(addr, null);
                        }
                        PcodeOp def = cur.getDef();
                        if (def == null) {
                            return null;
                        }
                        int opc = def.getOpcode();
                        if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                            Varnode ptrSym = def.getInput(1);
                            LocalGlobalBase gb = resolve(program, ptrSym, maxSteps - 1);
                            if (gb != null && (gb.staticBase != null || gb.dynamicPtrSymbol != null)) {
                                ghidra.program.model.address.Address sym = gb.dynamicPtrSymbol != null ? gb.dynamicPtrSymbol : gb.staticBase;
                                return new LocalGlobalBase(null, sym);
                            }
                        }
                        if (opc == PcodeOp.MULTIEQUAL) {
                            if (def.getNumInputs() > 2) {
                                return null;
                            }
                            ghidra.program.model.address.Address s = null;
                            ghidra.program.model.address.Address d = null;
                            for (int i = 0; i < def.getNumInputs(); i++) {
                                LocalGlobalBase g = resolve(program, def.getInput(i), maxSteps - 1);
                                if (g == null) {
                                    continue;
                                }
                                if (g.staticBase != null) {
                                    s = s == null ? g.staticBase : (s.equals(g.staticBase) ? s : null);
                                }
                                if (g.dynamicPtrSymbol != null) {
                                    d = d == null ? g.dynamicPtrSymbol : (d.equals(g.dynamicPtrSymbol) ? d : null);
                                }
                            }
                            if (s != null) {
                                return new LocalGlobalBase(s, null);
                            }
                            if (d != null) {
                                return new LocalGlobalBase(null, d);
                            }
                        }
                        return null;
                    }
                }
            }
        }
    }
}
