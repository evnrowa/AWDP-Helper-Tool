package org.awdp.helper;

import ghidra.program.model.listing.Program;

import java.io.File;


/**
 * Stage 4: build patch candidates (PatchPlan) from analysis inputs.
 *
 * <p>This stage must not apply patches and must not change selector logic.
 */
public final class PatchPlanningStage {

    private final FreeCallAutoPatcher freeCallPatcher = new FreeCallAutoPatcher();
    private final PrintfAutoPatcher printfPatcher = new PrintfAutoPatcher();
    private final StackOverflowAutoPatcher overflowPatcher = new StackOverflowAutoPatcher();
    private final FormatStringDetector formatStringDetector = new FormatStringDetector();

    public FreeCallAutoPatcher.PatchAttempt planDanglingPointer(Program program,
                                                               File binary,
                                                               FreeCallLocator.FreeCallSite site,
                                                               org.awdp.helper.StorageLocation storage) {
        return freeCallPatcher.buildPatchAttempt(program, binary, site, storage);
    }

    public PrintfAutoPatcher.PatchAttempt planPrintf(Program program, File binary, PrintfCallLocator.PrintfCallSite site) {
        return printfPatcher.buildPatchAttempt(program, binary, site);
    }

    public StackOverflowAutoPatcher.PatchAttempt planReadClamp(Program program,
                                                               File binary,
                                                               org.awdp.helper.ReadCallLocator.CallSite site,
                                                               PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planReadClamp(program, binary, site, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planGetsToRead(Program program,
                                                                File binary,
                                                                GetsCallLocator.CallSite site,
                                                                PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planGetsToRead(program, binary, site, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planScanfToRead(Program program,
                                                                 File binary,
                                                                 org.awdp.helper.ScanfCallLocator.CallSite site,
                                                                 PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planScanfToRead(program, binary, site, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planScanfWidthLimit(Program program,
                                                                     File binary,
                                                                     org.awdp.helper.ScanfCallLocator.CallSite site,
                                                                     PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planScanfWidthLimit(program, binary, site, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planMemcpyClampImm(Program program,
                                                                    File binary,
                                                                    ghidra.program.model.listing.Function function,
                                                                    ghidra.program.model.pcode.HighFunction highFunction,
                                                                    ghidra.program.model.pcode.PcodeOpAST callOp,
                                                                    ghidra.program.model.address.Address callAddr,
                                                                    PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planMemcpyClampImm(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planMemcpyClampLen(Program program,
                                                                    File binary,
                                                                    ghidra.program.model.listing.Function function,
                                                                    ghidra.program.model.pcode.HighFunction highFunction,
                                                                    ghidra.program.model.pcode.PcodeOpAST callOp,
                                                                    ghidra.program.model.address.Address callAddr,
                                                                    PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planMemcpyClampLen(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.PatchAttempt planStrcpyClampRepMovsb(Program program,
                                                                         File binary,
                                                                         ghidra.program.model.listing.Function function,
                                                                         ghidra.program.model.pcode.HighFunction highFunction,
                                                                         ghidra.program.model.pcode.PcodeOpAST callOp,
                                                                         ghidra.program.model.address.Address callAddr,
                                                                         PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.planStrcpyClampRepMovsb(program, binary, function, highFunction, callOp, callAddr, sliceAnalyzer);
    }

    public StackOverflowAutoPatcher.ReadSemantics analyzeReadSemantics(Program program,
                                                                       org.awdp.helper.ReadCallLocator.CallSite site,
                                                                       PointerSliceAnalyzer sliceAnalyzer) {
        return overflowPatcher.analyzeReadSemantics(program, site, sliceAnalyzer);
    }

    public FormatStringDetector.Assessment analyzeFormatString(Program program,
                                                               PointerSliceAnalyzer sliceAnalyzer,
                                                               PrintfCallLocator.PrintfCallSite site) {
        return formatStringDetector.analyze(program, sliceAnalyzer, site);
    }
}
