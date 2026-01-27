package org.awdp.helper;

/**
 * Deterministic, defensive budgets for backward interprocedural slicing.
 */
public final class Budgets {
    public int maxCallDepth = 6;
    public int maxSteps = 2000;
    public int maxVisitedFns = 200;
    public int maxCallersPerFn = 20;
}
