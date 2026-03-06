package org.awdp.helper;

/**
 * Stable, package-independent patch planning result.
 */
public final class PatchAttemptResult {
    public final PatchPlan plan;
    public final String reason;

    private PatchAttemptResult(PatchPlan plan, String reason) {
        this.plan = plan;
        this.reason = reason;
    }

    public static PatchAttemptResult of(PatchPlan plan, String reason) {
        return new PatchAttemptResult(plan, reason);
    }
}
