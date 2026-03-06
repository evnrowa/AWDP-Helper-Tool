package org.awdp.helper.solver;

import org.awdp.helper.types.ProofResult;

/**
 * Default FullSolver that returns UNKNOWN (placeholder for future integration).
 */
public final class NoopFullSolver implements FullSolver {
    @Override
    public SolveResult solveNullWrite(SolveRequest request) {
        return new SolveResult(ProofResult.UNKNOWN, null, null, "full-solver-not-enabled", null);
    }
}
