package org.awdp.helper.pipeline;

import ghidra.program.model.listing.Program;
import org.awdp.helper.FormatStringDetector;
import org.awdp.helper.FreeCallAutoPatcher;
import org.awdp.helper.FreeCallLocator;
import org.awdp.helper.GetsCallLocator;
import org.awdp.helper.PatchAttemptResult;
import org.awdp.helper.PatchPlan;
import org.awdp.helper.PointerSliceAnalyzer;
import org.awdp.helper.PrintfAutoPatcher;
import org.awdp.helper.PrintfCallLocator;
import org.awdp.helper.ReadCallLocator;
import org.awdp.helper.ScanfCallLocator;
import org.awdp.helper.StackOverflowAutoPatcher;
import org.awdp.helper.StorageLocation;

import java.io.File;


/**
 * Stage 4: build patch candidates (PatchPlan) from analysis inputs.
 *
 * <p>This stage must not apply patches and must not change selector logic.
 */
public final class PatchPlanningStage {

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

    private final FreeCallAutoPatcher freeCallPatcher = new FreeCallAutoPatcher();
    private final PrintfAutoPatcher printfPatcher = new PrintfAutoPatcher();
    private final StackOverflowAutoPatcher overflowPatcher = new StackOverflowAutoPatcher();
    private final FormatStringDetector formatStringDetector = new FormatStringDetector();

    private static PlanResult from(PatchAttemptResult result) {
        return result != null ? PlanResult.of(result.plan, result.reason) : null;
    }

    public PlanResult planDanglingPointer(Program program,
                                          File binary,
                                          FreeCallLocator.FreeCallSite site,
                                          StorageLocation storage) {
        return from(freeCallPatcher.buildPatchResult(program, binary, site, storage));
    }

    public PlanResult planPrintf(Program program, File binary, PrintfCallLocator.PrintfCallSite site) {
        return from(printfPatcher.buildPatchResult(program, binary, site));
    }

    public PlanResult planReadClamp(Program program,
                                    File binary,
                                    ReadCallLocator.CallSite site,
                                    PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planReadClampResult(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planGetsToRead(Program program,
                                     File binary,
                                     GetsCallLocator.CallSite site,
                                     PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planGetsToReadResult(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planScanfToRead(Program program,
                                      File binary,
                                      ScanfCallLocator.CallSite site,
                                      PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planScanfToReadResult(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planScanfWidthLimit(Program program,
                                          File binary,
                                          ScanfCallLocator.CallSite site,
                                          PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planScanfWidthLimitResult(program, binary, site, sliceAnalyzer));
    }

    public PlanResult planMemcpyClampImm(Program program,
                                         File binary,
                                         ghidra.program.model.listing.Function function,
                                         ghidra.program.model.pcode.HighFunction highFunction,
                                         ghidra.program.model.pcode.PcodeOpAST callOp,
                                         ghidra.program.model.address.Address callAddr,
                                         PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planMemcpyClampImmResult(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public PlanResult planMemcpyClampLen(Program program,
                                         File binary,
                                         ghidra.program.model.listing.Function function,
                                         ghidra.program.model.pcode.HighFunction highFunction,
                                         ghidra.program.model.pcode.PcodeOpAST callOp,
                                         ghidra.program.model.address.Address callAddr,
                                         PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planMemcpyClampLenResult(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public PlanResult planStrcpyClampRepMovsb(Program program,
                                              File binary,
                                              ghidra.program.model.listing.Function function,
                                              ghidra.program.model.pcode.HighFunction highFunction,
                                              ghidra.program.model.pcode.PcodeOpAST callOp,
                                              ghidra.program.model.address.Address callAddr,
                                              PointerSliceAnalyzer sliceAnalyzer) {
        return from(overflowPatcher.planStrcpyClampRepMovsbResult(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer));
    }

    public StackOverflowAutoPatcher.ReadSemantics analyzeReadSemantics(Program program,
                                                                       ReadCallLocator.CallSite site,
                                                                       PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.analyzeReadSemantics(program, site, sliceAnalyzer);
    }

    public FormatStringDetector.Assessment analyzeFormatString(Program program,
                                                               PointerSliceAnalyzer sliceAnalyzer,
                                                               PrintfCallLocator.PrintfCallSite site) {
        return formatStringDetector.analyze(program, sliceAnalyzer, site);
    }
}
