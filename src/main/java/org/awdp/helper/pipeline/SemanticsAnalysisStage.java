package org.awdp.helper.pipeline;

import org.awdp.helper.AnalysisContext;
import org.awdp.helper.ResultModel;

/**
 * Pipeline namespace adapter for semantics analysis.
 *
 * <p>The heavy implementation remains in the root package because it depends on
 * package-private analysis types.
 */
public final class SemanticsAnalysisStage {

    private final org.awdp.helper.SemanticsAnalysisStage delegate;

    public SemanticsAnalysisStage(PatchPlanningStage patchPlanningStage) {
        this.delegate = new org.awdp.helper.SemanticsAnalysisStage(
                new org.awdp.helper.PatchPlanningStage(patchPlanningStage));
    }

    public ResultModel analyze(CallsiteDiscoveryStage.DiscoveredCallsites callsites, AnalysisContext ctx) throws Exception {
        org.awdp.helper.CallsiteDiscoveryStage.DiscoveredCallsites rootCallsites =
                new org.awdp.helper.CallsiteDiscoveryStage.DiscoveredCallsites(
                        callsites.freeCalls,
                        callsites.printfCalls,
                        callsites.readCalls,
                        callsites.getsCalls,
                        callsites.scanfCalls,
                        callsites.memcpyCalls);
        return delegate.analyze(rootCallsites, ctx);
    }
}
