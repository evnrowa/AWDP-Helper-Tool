package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

/**
 * Compatibility facade for pipeline semantics analysis.
 *
 * @deprecated Use {@link org.awdp.helper.pipeline.SemanticsAnalysisStage}.
 */
@Deprecated(forRemoval = false)
public final class SemanticsAnalysisStage {

    private final org.awdp.helper.pipeline.SemanticsAnalysisStage delegate;

    public SemanticsAnalysisStage(PatchPlanningStage patchPlanningStage) {
        org.awdp.helper.pipeline.PatchPlanningStage planningDelegate =
                patchPlanningStage != null ? patchPlanningStage.delegate() : new org.awdp.helper.pipeline.PatchPlanningStage();
        this.delegate = new org.awdp.helper.pipeline.SemanticsAnalysisStage(planningDelegate);
    }

    public ResultModel analyze(CallsiteDiscoveryStage.DiscoveredCallsites callsites, AnalysisContext ctx) throws Exception {
        return delegate.analyze(CallsiteDiscoveryStage.toPipeline(callsites), ctx);
    }
}
