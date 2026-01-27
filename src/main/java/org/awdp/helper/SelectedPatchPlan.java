package org.awdp.helper;

/**
 * A {@link PatchPlan} together with an immutable patch-stage {@link PatchDecision}.
 */
final class SelectedPatchPlan {

    final PatchPlan plan;
    final PatchDecision decision;
    /**
     * Apply-view plan (optional): prepared by orchestration layer to avoid executor-side plan mutation.
     *
     * <p>R1: executor must not {@code new PatchPlan}; any derived plan view must be produced outside.
     */
    final PatchPlan applyViewPlan;

    SelectedPatchPlan(PatchPlan plan, PatchDecision decision) {
        this(plan, decision, null);
    }

    SelectedPatchPlan(PatchPlan plan, PatchDecision decision, PatchPlan applyViewPlan) {
        this.plan = plan;
        this.decision = decision != null ? decision : PatchDecision.empty();
        this.applyViewPlan = applyViewPlan;
    }

    boolean isSelected() {
        return decision != null && decision.isSelected();
    }
}
