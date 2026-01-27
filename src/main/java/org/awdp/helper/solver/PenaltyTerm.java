package org.awdp.helper.solver;

/**
 * Penalty term for non-linear or lossy operations (AND/MOD/CAST).
 */
public final class PenaltyTerm {
    public enum Kind {
        PHI,
        CAST,
        SUBPIECE,
        AND,
        MOD,
        DIV,
        SHIFT_RIGHT,
        OTHER
    }

    public final Kind kind;
    public final double weight;

    public PenaltyTerm(Kind kind, double weight) {
        this.kind = kind != null ? kind : Kind.OTHER;
        this.weight = weight;
    }
}
