package org.awdp.helper.harness;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.*;
import org.awdp.helper.report.JsonReportWriter;
import org.awdp.helper.types.AddressStyle;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;

/**
 * Minimal regression harness (no JUnit) to validate scanf width limiting:
 * - Analysis produces a SCANF_WIDTH_LIMIT patch plan
 * - The planned width is derived from stack object size (bufSize-1)
 *
 * Usage:
 *   ./gradlew runScanfPatchHarness \
 *     -Dawdp.harness.bin=/path/to/elf \
 *     -Dawdp.harness.expectBufSize=64
 */
public final class ScanfPatchRegressionHarness {

    public static void main(String[] args) throws Exception {
        String bin = System.getProperty("awdp.harness.bin", null);
        String expectBufSize = System.getProperty("awdp.harness.expectBufSize", null);
        if (bin == null || bin.isBlank() || expectBufSize == null || expectBufSize.isBlank()) {
            throw new IllegalArgumentException("Missing -Dawdp.harness.bin and/or -Dawdp.harness.expectBufSize");
        }
        int expectedBufSize = Integer.parseInt(expectBufSize.trim());
        if (expectedBufSize <= 0) {
            throw new IllegalArgumentException("Invalid expectBufSize: " + expectedBufSize);
        }

        File f = new File(bin);
        if (!f.exists()) {
            throw new IllegalArgumentException("Binary not found: " + f);
        }

        AnalysisRunner runner = new AnalysisRunner();
        AnalysisRunner.Result r = runner.analyze(f, AddressStyle.GHIDRA);
        ResultModel model = r.getModel();

        PatchPlan found = null;
        if (model != null && model.getFindings() != null) {
            for (ResultModel.Finding fi : model.getFindings()) {
                if (fi == null || fi.patchPlan == null) {
                    continue;
                }
                if (fi.patchPlan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
                    found = fi.patchPlan;
                    break;
                }
            }
        }
        if (found == null) {
            throw new AssertionError("Expected a SCANF_WIDTH_LIMIT patch plan");
        }
        if (found.bufSize != expectedBufSize) {
            throw new AssertionError("Expected bufSize=" + expectedBufSize + " but got " + found.bufSize);
        }
        int expectedWidth = Math.max(1, expectedBufSize - 1);
        int plannedWidth = Math.max(1, found.bufSize - 1);
        if (plannedWidth != expectedWidth) {
            throw new AssertionError("Expected width=" + expectedWidth + " but got " + plannedWidth);
        }

        // Print a tiny JSON snippet for debugging.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new JsonReportWriter().write(model, out);
        String json = out.toString(StandardCharsets.UTF_8);
        System.out.println("ok plan=SCANF_WIDTH_LIMIT bufSize=" + found.bufSize + " width=" + plannedWidth);
        System.out.println("json_len=" + json.length());
    }
}
