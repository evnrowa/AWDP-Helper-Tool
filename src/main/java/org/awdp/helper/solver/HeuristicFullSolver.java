package org.awdp.helper.solver;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.awdp.helper.solver.ConstraintGraph.Relation;
import org.awdp.helper.solver.exec.ExecConfig;
import org.awdp.helper.solver.exec.ExecResult;
import org.awdp.helper.solver.exec.PcodeExecEngine;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.ProofResult;

/**
 * Heuristic FullSolver: builds a constraint graph and attempts a bounded solve.
 */
public final class HeuristicFullSolver implements FullSolver {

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
        ConstraintExtractor.extract(request, graph);

        IntervalSolver.Interval interval = IntervalSolver.solveLenInterval(graph);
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

    private static String buildNote(IntervalSolver.Interval interval, ConstraintGraph graph) {
        return buildNote(interval, graph, 0);
    }

    private static String buildNote(IntervalSolver.Interval interval, ConstraintGraph graph, int skippedByGuard) {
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

    private static List<Long> candidateSizes(IntervalSolver.Interval interval, NullWriteKind kind, ConstraintGraph graph) {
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

    private static boolean hasGuard(IntervalSolver.Interval interval) {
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
                Relation inv = IntervalSolver.invertRelation(c.rel);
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
        long vFloor = IntervalSolver.floorDiv(base, scale);
        long vCeil = IntervalSolver.ceilDiv(base, scale);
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

}
