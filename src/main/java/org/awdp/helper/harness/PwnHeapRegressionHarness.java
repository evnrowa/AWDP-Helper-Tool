package org.awdp.helper.harness;

import org.awdp.helper.AnalysisRunner;
import org.awdp.helper.model.ResultModel;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Regression harness for the external pwn sample used during heap finding tuning.
 *
 * <p>It validates the final AnalysisRunner output, not just heap-debug internals.
 */
public final class PwnHeapRegressionHarness {

    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";

    public static void main(String[] args) throws Exception {
        File elf = resolveSample(args);
        if (!elf.isFile()) {
            throw new IllegalArgumentException("Missing sample ELF: " + elf.getAbsolutePath());
        }

        AnalysisRunner.Result result = new AnalysisRunner().analyze(elf);
        List<ResultModel.HeapFinding> findings = result.getModel() != null
                ? result.getModel().getHeapFindings()
                : List.of();

        List<String> failures = new ArrayList<>();
        require(findings, "FUN_0010181b", "IDX_UPPER_BOUND_OFF_BY_ONE", failures);
        require(findings, "FUN_00102cd6", "IDX_NEGATIVE_BYPASS", failures);
        forbid(findings, "FUN_00102040", "OOB_WRITE_POSSIBLE", failures);
        forbid(findings, "FUN_001028d7", "IDX_NEGATIVE_BYPASS", failures);
        forbid(findings, "FUN_001028d7", "OOB_WRITE_POSSIBLE", failures);

        if (!failures.isEmpty()) {
            System.out.println(ANSI_RED + "FAIL" + ANSI_RESET);
            for (String failure : failures) {
                System.out.println(" - " + failure);
            }
            System.out.println("Observed heap findings:");
            for (ResultModel.HeapFinding finding : findings) {
                if (finding == null) {
                    continue;
                }
                System.out.println(" - " + finding.function + " | " + finding.type + " | " + finding.severity + " | " + finding.summary);
            }
            System.exit(1);
            return;
        }

        System.out.println(ANSI_GREEN + "PASS" + ANSI_RESET);
        for (ResultModel.HeapFinding finding : findings) {
            if (finding == null) {
                continue;
            }
            System.out.println(" - " + finding.function + " | " + finding.type + " | " + finding.severity);
        }
    }

    private static File resolveSample(String[] args) {
        if (args != null && args.length >= 1 && args[0] != null && !args[0].isBlank()) {
            return new File(args[0]);
        }
        String prop = System.getProperty("awdp.harness.pwnHeapSample");
        if (prop != null && !prop.isBlank()) {
            return new File(prop);
        }
        String env = System.getenv("AWDP_PWN_HEAP_SAMPLE");
        if (env != null && !env.isBlank()) {
            return new File(env);
        }
        throw new IllegalArgumentException(
                "Missing pwn sample path. Pass it as argv[0], -Dawdp.harness.pwnHeapSample=/path/to/pwn, " +
                        "or AWDP_PWN_HEAP_SAMPLE.");
    }

    private static void require(List<ResultModel.HeapFinding> findings,
                                String function,
                                String type,
                                List<String> failures) {
        boolean ok = findings != null && findings.stream().anyMatch(f ->
                f != null && function.equals(f.function) && type.equals(f.type));
        if (!ok) {
            failures.add("missing required finding: " + function + " / " + type);
        }
    }

    private static void forbid(List<ResultModel.HeapFinding> findings,
                               String function,
                               String type,
                               List<String> failures) {
        boolean hit = findings != null && findings.stream().anyMatch(f ->
                f != null && function.equals(f.function) && type.equals(f.type));
        if (hit) {
            failures.add("unexpected finding present: " + function + " / " + type);
        }
    }
}
