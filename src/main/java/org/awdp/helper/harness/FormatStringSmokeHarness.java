package org.awdp.helper.harness;

import org.awdp.helper.AnalysisRunner;
import org.awdp.helper.PatchPlan;
import org.awdp.helper.model.ResultModel;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Smoke harness for format-string detection.
 *
 * Contract:
 * - heap buffer initialized from a constant string without '%' must NOT produce FORMAT_STRING
 * - the known vulnerable sample must still produce at least one FORMAT_STRING finding
 */
public final class FormatStringSmokeHarness {

    public static void main(String[] args) throws Exception {
        File safeElf = ensureSafeSample(new File("testfile/printf_const_heap_safe.c"), new File("testfile/printf_const_heap_safe"));
        File safeSpillElf = ensureSafeSample(new File("testfile/printf_const_heap_spill_safe.c"), new File("testfile/printf_const_heap_spill_safe"));
        File vulnElf = args != null && args.length == 1 ? new File(args[0]) : new File("testfile/all_holes");
        if (!vulnElf.isFile()) {
            throw new IllegalStateException("missing ELF: " + vulnElf.getPath());
        }

        assertNoFormatFinding(safeElf);
        assertNoFormatFinding(safeSpillElf);
        assertHasFormatFinding(vulnElf);
    }

    private static void assertNoFormatFinding(File elf) throws Exception {
        AnalysisRunner.Result result = new AnalysisRunner().analyze(elf);
        ResultModel model = result != null ? result.getModel() : null;
        if (model == null || model.getFindings() == null) {
            throw new IllegalStateException("missing findings for safe sample");
        }
        List<String> bad = new ArrayList<>();
        for (ResultModel.Finding finding : model.getFindings()) {
            if (finding == null) {
                continue;
            }
            if ("FORMAT_STRING".equals(finding.type)) {
                bad.add(summarize(finding));
                continue;
            }
            if (finding.patchPlan != null && finding.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
                bad.add("PRINTF patch plan without FORMAT_STRING: " + summarize(finding));
            }
        }
        if (!bad.isEmpty()) {
            throw new IllegalStateException("safe sample unexpectedly reported format-string risk:\n" + String.join("\n", bad));
        }
    }

    private static void assertHasFormatFinding(File elf) throws Exception {
        AnalysisRunner.Result result = new AnalysisRunner().analyze(elf);
        ResultModel model = result != null ? result.getModel() : null;
        if (model == null || model.getFindings() == null) {
            throw new IllegalStateException("missing findings for vulnerable sample");
        }
        for (ResultModel.Finding finding : model.getFindings()) {
            if (finding != null && "FORMAT_STRING".equals(finding.type)) {
                return;
            }
        }
        throw new IllegalStateException("vulnerable sample lost FORMAT_STRING finding");
    }

    private static String summarize(ResultModel.Finding finding) {
        return "fn=" + finding.function +
                " risk=" + finding.risk +
                " reason=" + finding.reason +
                " mode=" + finding.matchMode;
    }

    private static File ensureSafeSample(File src, File bin) throws Exception {
        if (!src.isFile()) {
            throw new IllegalStateException("missing source sample: " + src.getPath());
        }
        if (!bin.isFile() || bin.lastModified() < src.lastModified()) {
            compileSafeSample(src, bin);
        }
        if (!bin.isFile()) {
            throw new IllegalStateException("failed to build safe sample: " + bin.getPath());
        }
        return bin;
    }

    private static void compileSafeSample(File src, File out) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                "gcc",
                "-O0",
                "-fno-stack-protector",
                "-no-pie",
                "-o",
                out.getAbsolutePath(),
                src.getAbsolutePath());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        byte[] output = p.getInputStream().readAllBytes();
        int rc = p.waitFor();
        if (rc != 0) {
            throw new IOException("gcc failed for " + src.getPath() + " rc=" + rc + "\n" + new String(output, StandardCharsets.UTF_8));
        }
    }
}
