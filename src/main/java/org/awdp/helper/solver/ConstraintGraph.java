package org.awdp.helper.solver;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Minimal constraint graph container for solver backends.
 *
 * <p>Phase 1: holds normalized constraints without executing a full solver.
 * This is intentionally lightweight and can be extended by FullSolver later.
 */
public final class ConstraintGraph {

    public static final class Constraint {
        public final AffineTerm left;
        public final Relation rel;
        public final AffineTerm right;
        public final long sourceAddress;

        public Constraint(AffineTerm left, Relation rel, AffineTerm right, long sourceAddress) {
            this.left = left;
            this.rel = rel;
            this.right = right;
            this.sourceAddress = sourceAddress;
        }
    }

    public enum Relation {
        LT, LE, EQ, NE, GE, GT
    }

    public static final class Penalty {
        public final PenaltyTerm.Kind kind;
        public final double weight;
        public final long sourceAddress;

        public Penalty(PenaltyTerm.Kind kind, double weight, long sourceAddress) {
            this.kind = kind != null ? kind : PenaltyTerm.Kind.OTHER;
            this.weight = weight;
            this.sourceAddress = sourceAddress;
        }
    }

    private final List<Constraint> constraints = new ArrayList<>();
    private final List<Penalty> penalties = new ArrayList<>();

    public void add(AffineTerm left, Relation rel, AffineTerm right, long sourceAddress) {
        if (left == null || rel == null || right == null) {
            return;
        }
        constraints.add(new Constraint(left, rel, right, sourceAddress));
    }

    public void addPenalty(PenaltyTerm.Kind kind, double weight, long sourceAddress) {
        penalties.add(new Penalty(kind, weight, sourceAddress));
    }

    public List<Constraint> getConstraints() {
        return Collections.unmodifiableList(constraints);
    }

    public List<Penalty> getPenalties() {
        return Collections.unmodifiableList(penalties);
    }
}
