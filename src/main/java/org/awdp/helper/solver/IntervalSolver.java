package org.awdp.helper.solver;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.awdp.helper.solver.ConstraintGraph.Relation;

final class IntervalSolver {

    private IntervalSolver() {
    }

    static Interval solveLenInterval(ConstraintGraph graph) {
        Interval interval = new Interval();
        if (graph == null) {
            return interval;
        }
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

    static Relation invertRelation(Relation rel) {
        return switch (rel) {
            case LT -> Relation.GE;
            case LE -> Relation.GT;
            case GT -> Relation.LE;
            case GE -> Relation.LT;
            case EQ -> Relation.NE;
            case NE -> Relation.EQ;
        };
    }

    static long floorDiv(long a, long b) {
        return Math.floorDiv(a, b);
    }

    static long ceilDiv(long a, long b) {
        long q = Math.floorDiv(a, b);
        if (a % b != 0) {
            q += 1;
        }
        return q;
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

    static final class Interval {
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
}
