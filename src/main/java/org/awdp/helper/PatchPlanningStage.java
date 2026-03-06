package org.awdp.helper;

import ghidra.program.model.listing.Program;

import java.io.File;

/**
 * Compatibility facade for pipeline patch planning.
 *
 * @deprecated Use {@link org.awdp.helper.pipeline.PatchPlanningStage}.
 */
@Deprecated(forRemoval = false)
public final class PatchPlanningStage {

    private final org.awdp.helper.pipeline.PatchPlanningStage delegate;

    public PatchPlanningStage() {
        this(new org.awdp.helper.pipeline.PatchPlanningStage());
    }

    public PatchPlanningStage(org.awdp.helper.pipeline.PatchPlanningStage delegate) {
        this.delegate = delegate;
    }

    org.awdp.helper.pipeline.PatchPlanningStage delegate() {
        return delegate;
    }

    /**
     * Compatibility DTO mirroring pipeline patch planning output.
     *
     * @deprecated Use {@link org.awdp.helper.pipeline.PatchPlanningStage.PlanResult}.
     */
    @Deprecated(forRemoval = false)
    public static final class PlanResult {
        public final PatchPlan plan;
        public final String reason;

        private PlanResult(PatchPlan plan, String reason) {
            this.plan = plan;
            this.reason = reason;
        }

        public static PlanResult of(PatchPlan plan, String reason) {
            return new PlanResult(plan, reason);
        }
    }

    private static PlanResult fromPipeline(org.awdp.helper.pipeline.PatchPlanningStage.PlanResult value) {
        return value != null ? PlanResult.of(value.plan, value.reason) : null;
    }

    public PlanResult planDanglingPointer(Program program,
                                          File binary,
                                          FreeCallLocator.FreeCallSite site,
                                          StorageLocation storage) {
        return fromPipeline(delegate.planDanglingPointer(program, binary, site, storage));
    }

    public PlanResult planPrintf(Program program, File binary, PrintfCallLocator.PrintfCallSite site) {
        return fromPipeline(delegate.planPrintf(program, binary, site));
    }

    public PlanResult planReadClamp(Program program,
                                    File binary,
                                    ReadCallLocator.CallSite site,
                                    PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planReadClamp(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planGetsToRead(Program program,
                                     File binary,
                                     GetsCallLocator.CallSite site,
                                     PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planGetsToRead(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planScanfToRead(Program program,
                                      File binary,
                                      ScanfCallLocator.CallSite site,
                                      PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planScanfToRead(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planScanfWidthLimit(Program program,
                                          File binary,
                                          ScanfCallLocator.CallSite site,
                                          PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planScanfWidthLimit(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planMemcpyClampImm(Program program,
                                         File binary,
                                         ghidra.program.model.listing.Function function,
                                         ghidra.program.model.pcode.HighFunction highFunction,
                                         ghidra.program.model.pcode.PcodeOpAST callOp,
                                         ghidra.program.model.address.Address callAddr,
                                         PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planMemcpyClampImm(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public PlanResult planMemcpyClampLen(Program program,
                                         File binary,
                                         ghidra.program.model.listing.Function function,
                                         ghidra.program.model.pcode.HighFunction highFunction,
                                         ghidra.program.model.pcode.PcodeOpAST callOp,
                                         ghidra.program.model.address.Address callAddr,
                                         PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planMemcpyClampLen(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public PlanResult planStrcpyClampRepMovsb(Program program,
                                              File binary,
                                              ghidra.program.model.listing.Function function,
                                              ghidra.program.model.pcode.HighFunction highFunction,
                                              ghidra.program.model.pcode.PcodeOpAST callOp,
                                              ghidra.program.model.address.Address callAddr,
                                              PointerSliceAnalyzer sliceAnalyzer) {
        return fromPipeline(delegate.planStrcpyClampRepMovsb(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public StackOverflowAutoPatcher.ReadSemantics analyzeReadSemantics(Program program,
                                                                       ReadCallLocator.CallSite site,
                                                                       PointerSliceAnalyzer sliceAnalyzer) {
        return delegate.analyzeReadSemantics(program, site, sliceAnalyzer);
    }

    public FormatStringDetector.Assessment analyzeFormatString(Program program,
                                                               PointerSliceAnalyzer sliceAnalyzer,
                                                               PrintfCallLocator.PrintfCallSite site) {
        return delegate.analyzeFormatString(program, sliceAnalyzer, site);
    }
}
