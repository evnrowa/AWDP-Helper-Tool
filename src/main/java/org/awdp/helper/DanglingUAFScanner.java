package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import java.io.File;

import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.report.JsonReportWriter;
import org.awdp.helper.types.AddressStyle;

/**
 * CLI entry point. Usage:
 *   java -cp "<ghidra libs>:build/classes/java/main" org.awdp.helper.DanglingUAFScanner /path/to/binary
 */
public class DanglingUAFScanner {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: DanglingUAFScanner <path-to-elf>");
            System.exit(1);
        }
        File binary = new File(args[0]);
        if (!binary.exists()) {
            System.err.println("File not found: " + binary);
            System.exit(1);
        }

        GhidraBootstrap.initializeHeadless();
        ProgramLoader loader = new ProgramLoader(binary);
        Program program = loader.loadProgram();

        try {
            boolean pie = ElfUtil.isPieExecutable(binary);
            AddressStyle style = AddressStyle.fromSystemProperty();
            DisplayFormatter formatter = new DisplayFormatter(program, style, pie);
            ResultModel model = runAnalysis(program, formatter);
            new JsonReportWriter().write(model, System.out);
            // Make sure JSON is fully separated from Gradle/log noise.
            System.out.flush();
        } finally {
            loader.close();
        }
    }

    private static ResultModel runAnalysis(Program program, DisplayFormatter formatter) throws CancelledException {
        boolean imageRel = formatter != null && formatter.isImageRelativeDisplayEnabled();
        PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, imageRel);
        FreeCallLocator freeLocator = new FreeCallLocator(program);
        DanglingPointerAnalyzer danglingAnalyzer = new DanglingPointerAnalyzer(program, sliceAnalyzer, formatter);
        ResultModel model = new ResultModel();

        for (FreeCallLocator.FreeCallSite site : freeLocator.findFreeCalls(TaskMonitor.DUMMY)) {
            ResultModel.Finding finding = danglingAnalyzer.analyze(site, TaskMonitor.DUMMY);
            // Always record the observation so the caller can triage risk.
            if (finding != null) {
                model.addFinding(finding);
            }
        }
        return model;
    }
}
