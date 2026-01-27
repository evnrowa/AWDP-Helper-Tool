package org.awdp.helper.solver;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.awdp.helper.NullWriteKind;
import org.awdp.helper.ProofResult;
import org.awdp.helper.solver.ConstraintGraph.Relation;
import org.awdp.helper.solver.exec.ExecConfig;
import org.awdp.helper.solver.exec.ExecResult;
import org.awdp.helper.solver.exec.PcodeExecEngine;

/**
 * Heuristic FullSolver: builds a constraint graph and attempts a bounded solve.
 */
public final class HeuristicFullSolver implements FullSolver {

    private static final int MAX_AFFINE_DEPTH = 6;
    private static final int MAX_BRANCH_SCAN = 12;
    private static final int MAX_PAYLOAD_LEN = 32;
    private static final boolean EXEC_DEBUG = Boolean.getBoolean("awdp.exec.debug");

    @Override
    public SolveResult solveNullWrite(SolveRequest request) {
        if (request == null || request.highFunction == null) {
            return SolveResult.unknown("missing-request");
        }
        if (request.nullWriteKind == null || request.nullWriteKind == NullWriteKind.NONE) {
            return SolveResult.unknown("no-null-write");
        }
        if (request.nullWriteKind == NullWriteKind.AT_LEN_MINUS1) {
            return SolveResult.unknown("at-len-minus1");
        }

        ConstraintGraph graph = new ConstraintGraph();
        buildConstraints(request, graph);

        Interval interval = solveLenInterval(graph, request);
        if (interval.unsat) {
            return SolveResult.unknown("unsat-constraints");
        }

        boolean hasGuard = hasGuard(interval);
        List<Long> candidates = candidateSizes(interval, request.nullWriteKind, graph);
        if (EXEC_DEBUG) {
            System.err.println("[exec] lenInterval=" + interval.format() + " hasGuard=" + hasGuard
                    + " candidates=" + candidates);
        }
        ExecConfig execConfig = ExecConfig.defaults();
        int skippedByGuard = 0;
        for (Long candidate : candidates) {
            if (candidate == null) {
                continue;
            }
            if (hasGuard && !interval.contains(candidate)) {
                skippedByGuard++;
                continue;
            }
            for (ExecConfig cfg : List.of(execConfig, execConfig.withInputBias(1))) {
                ExecResult exec = PcodeExecEngine.run(request.highFunction, request, candidate, cfg);
                if (exec.oob) {
                    String payload = buildPayload(candidate);
                    String note = buildNote(interval, graph) + ", exec=hit";
                    List<Long> evidence = interval.evidenceAddresses();
                    if (exec.storeOpAddress != Long.MIN_VALUE) {
                        evidence = new ArrayList<>(evidence);
                        evidence.add(exec.storeOpAddress);
                    }
                    return new SolveResult(ProofResult.PROVED_OOB, candidate, payload, note, evidence);
                }
            }
        }

        long minRequired = request.nullWriteKind == NullWriteKind.AT_LEN ? 1L : 0L;
        long candidate = interval.pickValueAtLeast(minRequired);
        if (!interval.contains(candidate)) {
            return SolveResult.unknown("no-feasible-len");
        }

        String payload = buildPayload(candidate);
        String note = buildNote(interval, graph, skippedByGuard) + ", exec=miss";
        if (request.proofHint != ProofResult.PROVED_OOB) {
            return SolveResult.unknown(note);
        }
        return new SolveResult(ProofResult.PROVED_OOB, candidate, payload, note, interval.evidenceAddresses());
    }

    private static void buildConstraints(SolveRequest request, ConstraintGraph graph) {
        HighFunction hf = request.highFunction;
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op != null) {
                ops.add(op);
            }
        }
        Map<Long, Integer> addrIndex = new HashMap<>();
        for (int i = 0; i < ops.size(); i++) {
            Address at = ops.get(i).getSeqnum() != null ? ops.get(i).getSeqnum().getTarget() : null;
            if (at != null) {
                addrIndex.putIfAbsent(at.getOffset(), i);
            }
        }

        for (int i = 0; i < ops.size(); i++) {
            PcodeOpAST op = ops.get(i);
            if (op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            Varnode cond = op.getInput(1);
            CompareInfo cmp = extractCompare(cond);
            if (cmp == null) {
                continue;
            }
            Relation rel = relationFromOpcode(cmp.compare.getOpcode());
            if (rel == null) {
                continue;
            }
            if (cmp.negated) {
                rel = invertRelation(rel);
            }
            long targetOff = extractBranchTarget(op);
            BranchBias bias = classifyBranchBias(ops, addrIndex, i, targetOff, hf);
            if (bias == BranchBias.COND_TRUE_IS_ERROR) {
                rel = invertRelation(rel);
            } else if (bias == BranchBias.UNKNOWN) {
                continue;
            }

            Varnode in0 = cmp.compare.getInput(0);
            Varnode in1 = cmp.compare.getInput(1);
            AffineTerm left = affineFromVarnode(in0, request, graph, MAX_AFFINE_DEPTH);
            AffineTerm right = affineFromVarnode(in1, request, graph, MAX_AFFINE_DEPTH);
            if (left == null || right == null) {
                continue;
            }
            long sourceAddress = cmp.sourceAddress;
            graph.add(left, rel, right, sourceAddress);
        }
    }

    private static Interval solveLenInterval(ConstraintGraph graph, SolveRequest request) {
        Interval interval = new Interval();
        for (ConstraintGraph.Constraint c : graph.getConstraints()) {
            LinearConstraint lc = normalize(c);
            if (lc == null) {
                continue;
            }
            interval.apply(lc, c.sourceAddress);
            if (interval.unsat) {
                break;
            }
        }
        return interval;
    }

    private static LinearConstraint normalize(ConstraintGraph.Constraint c) {
        if (c == null || c.left == null || c.right == null) {
            return null;
        }
        AffineTerm left = c.left;
        AffineTerm right = c.right;
        if (left.var != null && right.var != null && !left.var.equals(right.var)) {
            return null;
        }
        String var = left.var != null ? left.var : right.var;
        long coeff = left.scale - right.scale;
        long offset = left.offset - right.offset;
        return new LinearConstraint(var, coeff, offset, c.rel);
    }

    private static Relation relationFromOpcode(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_LESS, PcodeOp.INT_SLESS -> Relation.LT;
            case PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL -> Relation.LE;
            case PcodeOp.INT_EQUAL -> Relation.EQ;
            case PcodeOp.INT_NOTEQUAL -> Relation.NE;
            default -> null;
        };
    }

    private static Relation invertRelation(Relation rel) {
        return switch (rel) {
            case LT -> Relation.GE;
            case LE -> Relation.GT;
            case GT -> Relation.LE;
            case GE -> Relation.LT;
            case EQ -> Relation.NE;
            case NE -> Relation.EQ;
        };
    }

    private static long extractBranchTarget(PcodeOpAST op) {
        if (op == null || op.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        Varnode dest = op.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private static BranchBias classifyBranchBias(List<PcodeOpAST> ops,
                                                 Map<Long, Integer> addrIndex,
                                                 int cbranchIndex,
                                                 long targetOff,
                                                 HighFunction hf) {
        Integer targetIdx = addrIndex.get(targetOff);
        boolean targetError = targetIdx != null && hasEarlyExit(ops, targetIdx, hf);
        boolean fallthroughError = hasEarlyExit(ops, cbranchIndex + 1, hf);
        if (targetError && !fallthroughError) {
            return BranchBias.COND_TRUE_IS_ERROR;
        }
        if (!targetError && fallthroughError) {
            return BranchBias.COND_FALSE_IS_ERROR;
        }
        return BranchBias.UNKNOWN;
    }

    private static boolean hasEarlyExit(List<PcodeOpAST> ops, int startIdx, HighFunction hf) {
        if (startIdx < 0 || startIdx >= ops.size()) {
            return false;
        }
        int end = Math.min(ops.size(), startIdx + MAX_BRANCH_SCAN);
        for (int i = startIdx; i < end; i++) {
            PcodeOpAST op = ops.get(i);
            if (op == null) {
                continue;
            }
            if (op.getOpcode() == PcodeOp.RETURN) {
                return true;
            }
            if (op.getOpcode() == PcodeOp.CALL && isExitCall(op, hf)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isExitCall(PcodeOpAST op, HighFunction hf) {
        if (op.getNumInputs() < 1) {
            return false;
        }
        Varnode target = op.getInput(0);
        if (target == null || target.getAddress() == null) {
            return false;
        }
        Function f = hf.getFunction();
        Program program = f != null ? f.getProgram() : null;
        if (program == null) {
            return false;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target.getAddress());
        if (callee == null || callee.getName() == null) {
            return false;
        }
        String name = callee.getName();
        return name.equals("exit")
                || name.equals("_exit")
                || name.equals("abort")
                || name.equals("__stack_chk_fail")
                || name.equals("__assert_fail");
    }

    private static CompareInfo extractCompare(Varnode cond) {
        boolean negated = false;
        Varnode cur = cond;
        for (int i = 0; i < 3 && cur != null; i++) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                break;
            }
            if (def.getOpcode() == PcodeOp.BOOL_NEGATE && def.getNumInputs() >= 1) {
                negated = !negated;
                cur = def.getInput(0);
                continue;
            }
            if (isCompareOp(def.getOpcode())) {
                long addr = def.getSeqnum() != null && def.getSeqnum().getTarget() != null
                        ? def.getSeqnum().getTarget().getOffset()
                        : Long.MIN_VALUE;
                return new CompareInfo(def, negated, addr);
            }
            break;
        }
        return null;
    }

    private static boolean isCompareOp(int opcode) {
        return opcode == PcodeOp.INT_LESS
                || opcode == PcodeOp.INT_SLESS
                || opcode == PcodeOp.INT_LESSEQUAL
                || opcode == PcodeOp.INT_SLESSEQUAL
                || opcode == PcodeOp.INT_EQUAL
                || opcode == PcodeOp.INT_NOTEQUAL;
    }

    private static AffineTerm affineFromVarnode(Varnode vn,
                                                SolveRequest request,
                                                ConstraintGraph graph,
                                                int depth) {
        if (vn == null || depth < 0) {
            return null;
        }
        if (vn.isConstant()) {
            return AffineTerm.constant(constSigned(vn));
        }
        if (isLenVar(vn, request)) {
            return AffineTerm.var("len");
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.LOAD && isLoadOfParamStack(def, request)) {
            return AffineTerm.var("len");
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE
                || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            return affineFromVarnode(def.getInput(def.getNumInputs() - 1), request, graph, depth - 1);
        }
        if (opc == PcodeOp.INT_2COMP && def.getNumInputs() >= 1) {
            AffineTerm base = affineFromVarnode(def.getInput(0), request, graph, depth - 1);
            return base != null ? base.scale(-1) : null;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) {
            if (def.getNumInputs() < 2) {
                return null;
            }
            AffineTerm a = affineFromVarnode(def.getInput(0), request, graph, depth - 1);
            AffineTerm b = affineFromVarnode(def.getInput(1), request, graph, depth - 1);
            if (a == null || b == null) {
                return null;
            }
            if (opc == PcodeOp.INT_ADD) {
                return combineAffine(a, b, 1);
            }
            return combineAffine(a, b, -1);
        }
        if (opc == PcodeOp.INT_MULT && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if (a.isConstant()) {
                long factor = constSigned(a);
                AffineTerm base = affineFromVarnode(b, request, graph, depth - 1);
                return base != null ? base.scale(factor) : null;
            }
            if (b.isConstant()) {
                long factor = constSigned(b);
                AffineTerm base = affineFromVarnode(a, request, graph, depth - 1);
                return base != null ? base.scale(factor) : null;
            }
            graph.addPenalty(PenaltyTerm.Kind.OTHER, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_AND) {
            graph.addPenalty(PenaltyTerm.Kind.AND, 0.6, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_DIV || opc == PcodeOp.INT_SDIV) {
            graph.addPenalty(PenaltyTerm.Kind.DIV, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_REM || opc == PcodeOp.INT_SREM) {
            graph.addPenalty(PenaltyTerm.Kind.MOD, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_RIGHT || opc == PcodeOp.INT_SRIGHT) {
            graph.addPenalty(PenaltyTerm.Kind.SHIFT_RIGHT, 0.6, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            graph.addPenalty(PenaltyTerm.Kind.PHI, 0.85, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.SUBPIECE) {
            graph.addPenalty(PenaltyTerm.Kind.SUBPIECE, 0.75, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            graph.addPenalty(PenaltyTerm.Kind.CAST, 0.9, sourceAddr(def));
            return null;
        }
        graph.addPenalty(PenaltyTerm.Kind.OTHER, 0.5, sourceAddr(def));
        return null;
    }

    private static long sourceAddr(PcodeOp def) {
        if (def instanceof PcodeOpAST ast && ast.getSeqnum() != null && ast.getSeqnum().getTarget() != null) {
            return ast.getSeqnum().getTarget().getOffset();
        }
        return Long.MIN_VALUE;
    }

    private static AffineTerm combineAffine(AffineTerm a, AffineTerm b, int sign) {
        if (a == null || b == null) {
            return null;
        }
        if (a.var != null && b.var != null && !a.var.equals(b.var)) {
            return null;
        }
        String var = a.var != null ? a.var : b.var;
        long scale = a.scale + sign * b.scale;
        long offset = a.offset + sign * b.offset;
        return AffineTerm.of(var, scale, offset);
    }

    private static boolean isLenVar(Varnode vn, SolveRequest request) {
        if (vn == null || request == null) {
            return false;
        }
        if (request.lenExpr != null) {
            if (vn.equals(request.lenExpr)) {
                return true;
            }
            HighVariable h0 = vn.getHigh();
            HighVariable h1 = request.lenExpr.getHigh();
            if (h0 != null && h1 != null && h0.equals(h1)) {
                return true;
            }
        }
        if (request.lenParamIndex >= 0 && vn.getHigh() instanceof HighParam hp) {
            return hp.getSlot() == request.lenParamIndex;
        }
        if (request.stackParamMap != null && vn.getAddress() != null && vn.getAddress().getAddressSpace().isStackSpace()) {
            Integer idx = request.stackParamMap.get(vn.getAddress().getOffset());
            return idx != null && idx == request.lenParamIndex;
        }
        return false;
    }

    private static boolean isLoadOfParamStack(PcodeOp def, SolveRequest request) {
        if (def == null || def.getNumInputs() < 2 || request.stackParamMap == null) {
            return false;
        }
        Varnode addr = def.getInput(1);
        if (addr == null || addr.getAddress() == null || !addr.getAddress().getAddressSpace().isStackSpace()) {
            return false;
        }
        Integer idx = request.stackParamMap.get(addr.getAddress().getOffset());
        return idx != null && idx == request.lenParamIndex;
    }

    private static long constSigned(Varnode vn) {
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        return bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
    }

    private static String buildPayload(long size) {
        if (size <= 0) {
            return "";
        }
        int len = (int) Math.min(size, MAX_PAYLOAD_LEN);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append('A');
        }
        if (size > MAX_PAYLOAD_LEN) {
            sb.append("...");
        }
        return sb.toString();
    }

    private static String buildNote(Interval interval, ConstraintGraph graph) {
        return buildNote(interval, graph, 0);
    }

    private static String buildNote(Interval interval, ConstraintGraph graph, int skippedByGuard) {
        StringBuilder sb = new StringBuilder();
        sb.append("len=");
        sb.append(interval.format());
        if (!graph.getPenalties().isEmpty()) {
            sb.append(", penalties=").append(graph.getPenalties().size());
        }
        if (skippedByGuard > 0) {
            sb.append(", guardSkipped=").append(skippedByGuard);
        }
        return sb.toString();
    }

    private static List<Long> candidateSizes(Interval interval, NullWriteKind kind, ConstraintGraph graph) {
        List<Long> out = new ArrayList<>();
        long min = kind == NullWriteKind.AT_LEN ? 1L : 0L;
        boolean hasGuard = hasGuard(interval);
        if (interval.lower != Long.MIN_VALUE) {
            out.add(Math.max(min, interval.lower));
            out.add(Math.max(min, interval.lower + 1));
        }
        if (interval.upper != Long.MAX_VALUE) {
            out.add(Math.max(min, interval.upper));
        }
        addConstraintCandidates(graph, out, min);
        if (!hasGuard) {
            addCommonSizeCandidates(out, min);
        }
        if (out.isEmpty()) {
            out.add(min);
            out.add(min + 1);
            out.add(4L);
            out.add(8L);
        }
        List<Long> uniq = new ArrayList<>();
        for (Long v : out) {
            if (v == null) {
                continue;
            }
            if (!uniq.contains(v) && v >= 0 && v <= 0x4000) {
                uniq.add(v);
            }
        }
        return uniq;
    }

    private static boolean hasGuard(Interval interval) {
        if (interval == null) {
            return false;
        }
        return interval.lower != Long.MIN_VALUE || interval.upper != Long.MAX_VALUE;
    }

    private static void addCommonSizeCandidates(List<Long> out, long min) {
        long[] common = {0x18L, 0x20L, 0x40L, 0x80L, 0xF8L, 0x100L, 0x200L};
        for (long v : common) {
            if (v >= min) {
                out.add(v);
            }
        }
    }

    private static void addConstraintCandidates(ConstraintGraph graph, List<Long> out, long min) {
        if (graph == null) {
            return;
        }
        for (ConstraintGraph.Constraint c : graph.getConstraints()) {
            if (c == null) {
                continue;
            }
            AffineTerm left = c.left;
            AffineTerm right = c.right;
            if (left == null || right == null) {
                continue;
            }
            if (left.var != null && right.var == null) {
                addBoundaryCandidates(left, right.offset, c.rel, out, min);
            } else if (right.var != null && left.var == null) {
                Relation inv = invertRelation(c.rel);
                addBoundaryCandidates(right, left.offset, inv, out, min);
            }
        }
    }

    private static void addBoundaryCandidates(AffineTerm lenTerm,
                                              long constant,
                                              Relation rel,
                                              List<Long> out,
                                              long min) {
        if (lenTerm == null || lenTerm.var == null || !"len".equals(lenTerm.var) || lenTerm.scale == 0) {
            return;
        }
        long scale = lenTerm.scale;
        long offset = lenTerm.offset;
        long base = constant - offset;
        long vFloor = floorDiv(base, scale);
        long vCeil = ceilDiv(base, scale);
        switch (rel) {
            case LT -> {
                out.add(Math.max(min, vFloor - 1));
                out.add(Math.max(min, vFloor));
            }
            case LE -> {
                out.add(Math.max(min, vFloor));
                out.add(Math.max(min, vFloor + 1));
            }
            case GT -> {
                out.add(Math.max(min, vCeil + 1));
                out.add(Math.max(min, vCeil));
            }
            case GE -> {
                out.add(Math.max(min, vCeil));
                out.add(Math.max(min, vCeil - 1));
            }
            case EQ, NE -> {
                out.add(Math.max(min, vFloor));
                out.add(Math.max(min, vFloor - 1));
                out.add(Math.max(min, vFloor + 1));
            }
        }
    }

    private enum BranchBias { COND_TRUE_IS_ERROR, COND_FALSE_IS_ERROR, UNKNOWN }

    private static final class CompareInfo {
        final PcodeOp compare;
        final boolean negated;
        final long sourceAddress;

        CompareInfo(PcodeOp compare, boolean negated, long sourceAddress) {
            this.compare = compare;
            this.negated = negated;
            this.sourceAddress = sourceAddress;
        }
    }

    private static final class LinearConstraint {
        final String var;
        final long coeff;
        final long offset;
        final Relation rel;

        LinearConstraint(String var, long coeff, long offset, Relation rel) {
            this.var = var;
            this.coeff = coeff;
            this.offset = offset;
            this.rel = rel;
        }
    }

    private static final class Interval {
        long lower = Long.MIN_VALUE;
        long upper = Long.MAX_VALUE;
        boolean unsat = false;
        final List<Long> lowerSources = new ArrayList<>();
        final List<Long> upperSources = new ArrayList<>();

        void apply(LinearConstraint lc, long sourceAddress) {
            if (lc == null || lc.var == null || !"len".equals(lc.var)) {
                return;
            }
            long coeff = lc.coeff;
            long offset = lc.offset;
            Relation rel = lc.rel;
            if (coeff == 0) {
                if (!relationHolds(offset, rel)) {
                    unsat = true;
                }
                return;
            }
            if (coeff < 0) {
                coeff = -coeff;
                offset = -offset;
                rel = invertRelation(rel);
            }
            switch (rel) {
                case LT -> tightenUpper(floorDiv(-offset - 1, coeff), sourceAddress);
                case LE -> tightenUpper(floorDiv(-offset, coeff), sourceAddress);
                case GT -> tightenLower(floorDiv(-offset, coeff) + 1, sourceAddress);
                case GE -> tightenLower(ceilDiv(-offset, coeff), sourceAddress);
                case EQ -> {
                    if ((-offset) % coeff != 0) {
                        unsat = true;
                        return;
                    }
                    long val = (-offset) / coeff;
                    tightenLower(val, sourceAddress);
                    tightenUpper(val, sourceAddress);
                }
                case NE -> {
                    // No interval tightening.
                }
            }
            if (lower > upper) {
                unsat = true;
            }
        }

        boolean contains(long value) {
            if (unsat) {
                return false;
            }
            if (value < lower) {
                return false;
            }
            return value <= upper;
        }

        long pickValueAtLeast(long min) {
            long candidate = min;
            if (lower != Long.MIN_VALUE && lower > candidate) {
                candidate = lower;
            }
            return candidate;
        }

        void tightenLower(long value, long sourceAddress) {
            if (value > lower) {
                lower = value;
                lowerSources.clear();
                addEvidence(lowerSources, sourceAddress);
            } else if (value == lower) {
                addEvidence(lowerSources, sourceAddress);
            }
        }

        void tightenUpper(long value, long sourceAddress) {
            if (value < upper) {
                upper = value;
                upperSources.clear();
                addEvidence(upperSources, sourceAddress);
            } else if (value == upper) {
                addEvidence(upperSources, sourceAddress);
            }
        }

        List<Long> evidenceAddresses() {
            Set<Long> uniq = new HashSet<>();
            uniq.addAll(lowerSources);
            uniq.addAll(upperSources);
            return new ArrayList<>(uniq);
        }

        String format() {
            String lo = lower == Long.MIN_VALUE ? "-inf" : Long.toString(lower);
            String hi = upper == Long.MAX_VALUE ? "+inf" : Long.toString(upper);
            return "[" + lo + "," + hi + "]";
        }
    }

    private static void addEvidence(List<Long> list, long sourceAddress) {
        if (sourceAddress == Long.MIN_VALUE) {
            return;
        }
        if (!list.contains(sourceAddress)) {
            list.add(sourceAddress);
        }
    }

    private static boolean relationHolds(long offset, Relation rel) {
        return switch (rel) {
            case LT -> offset < 0;
            case LE -> offset <= 0;
            case GT -> offset > 0;
            case GE -> offset >= 0;
            case EQ -> offset == 0;
            case NE -> offset != 0;
        };
    }

    private static long floorDiv(long a, long b) {
        return Math.floorDiv(a, b);
    }

    private static long ceilDiv(long a, long b) {
        long q = Math.floorDiv(a, b);
        if (a % b != 0) {
            q += 1;
        }
        return q;
    }
}
