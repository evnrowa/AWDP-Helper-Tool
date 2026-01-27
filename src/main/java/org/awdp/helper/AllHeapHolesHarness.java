package org.awdp.helper;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Minimal (no JUnit) harness for validating heap findings end-to-end.
 *
 * <p>It will:
 * <ol>
 *   <li>Compile each .c sample under testfiles/heap/all_heap_holes via orb gcc to Linux ELF</li>
 *   <li>Run heap entry + analysis-only attachments (facts/closure/findings)</li>
 *   <li>Assert expected FindingType/Severity for each sample, or assert no HIGH/MED</li>
 * </ol>
 */
public final class AllHeapHolesHarness {

    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";

    private int passCount = 0;
    private int failCount = 0;

    private enum ExpectMode {
        EXPECT_TYPE_SEVERITY,
        NO_HIGH_MED
    }

    private static final class Expectation {
        final ExpectMode mode;
        final FindingType type;
        final Severity severity;

        private Expectation(ExpectMode mode, FindingType type, Severity severity) {
            this.mode = mode;
            this.type = type;
            this.severity = severity;
        }

        static Expectation expect(FindingType type, Severity severity) {
            return new Expectation(ExpectMode.EXPECT_TYPE_SEVERITY, Objects.requireNonNull(type), Objects.requireNonNull(severity));
        }

        static Expectation noHighMed() {
            return new Expectation(ExpectMode.NO_HIGH_MED, null, null);
        }

        @Override
        public String toString() {
            if (mode == ExpectMode.NO_HIGH_MED) {
                return "NO_HIGH_MED";
            }
            return "EXPECT(" + type + "," + severity + ")";
        }
    }

    public static void main(String[] args) {
        System.out.println("=== AWDP all_heap_holes Harness (compile + analyze + assert) ===\n");

        String onlyRelKey = null;
        if (args != null && args.length >= 2 && "--only".equals(args[0])) {
            onlyRelKey = args[1];
        }

        AllHeapHolesHarness h = new AllHeapHolesHarness();
        try {
            // Ensure findings dump channel is on by default for this harness.
            if (System.getProperty("awdp.debug.heap.findings") == null) {
                System.setProperty("awdp.debug.heap.findings", "true");
            }

            GhidraBootstrap.initializeHeadless();

            Path samplesRoot = Paths.get("testfiles", "heap", "all_heap_holes");
            if (!Files.isDirectory(samplesRoot)) {
                throw new IllegalStateException("Missing samples dir: " + samplesRoot.toAbsolutePath());
            }

            List<Path> samples = new ArrayList<>();
            try (var walk = Files.walk(samplesRoot)) {
                walk.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".c"))
                        .sorted()
                        .forEach(samples::add);
            }

            if (samples.isEmpty()) {
                throw new IllegalStateException("No .c samples found under: " + samplesRoot.toAbsolutePath());
            }

            Path outRoot = Paths.get("build", "tmp", "all_heap_holes_bin");
            Files.createDirectories(outRoot);

            Map<String, Expectation> expectations = buildExpectations();

            for (Path cFile : samples) {
                String relKey = samplesRoot.relativize(cFile).toString().replace('\\', '/');

                if (onlyRelKey != null && !onlyRelKey.equals(relKey)) {
                    continue;
                }
                Expectation exp = expectations.get(relKey);
                if (exp == null) {
                    h.testFail("No expectation declared for sample: " + relKey);
                    continue;
                }
                h.caseOne(samplesRoot, outRoot, cFile, relKey, exp);
            }

            if (onlyRelKey != null && h.passCount == 0 && h.failCount == 0) {
                throw new IllegalArgumentException("--only did not match any sample: " + onlyRelKey);
            }

            h.printSummary();
        } catch (Throwable t) {
            System.err.println(ANSI_RED + "FATAL: all_heap_holes harness error" + ANSI_RESET);
            t.printStackTrace();
            System.exit(2);
        }

        System.exit(h.failCount > 0 ? 1 : 0);
    }

    private static Map<String, Expectation> buildExpectations() {
        Map<String, Expectation> m = new HashMap<>();

        // descriptor/
        m.put("descriptor/idx_negative.c", Expectation.expect(FindingType.IDX_NEGATIVE_BYPASS, Severity.HIGH));
        m.put("descriptor/oob_write_no_clamp.c", Expectation.expect(FindingType.OOB_WRITE_POSSIBLE, Severity.HIGH));
        m.put("descriptor/implicit_guard_ok.c", Expectation.noHighMed());
        m.put("descriptor/size_field_mismatch.c", Expectation.expect(FindingType.SIZE_FIELD_MISMATCH, Severity.MED));
        m.put("descriptor/uaf_no_used_guard.c", Expectation.expect(FindingType.UAF_POSSIBLE, Severity.HIGH));
        m.put("descriptor/double_free.c", Expectation.expect(FindingType.DOUBLE_FREE_POSSIBLE, Severity.HIGH));

        // ptr_array/
        m.put("ptr_array/idx_negative.c", Expectation.expect(FindingType.IDX_NEGATIVE_BYPASS, Severity.HIGH));
        m.put("ptr_array/idx_truncation.c", Expectation.expect(FindingType.IDX_OVERFLOW_OR_TRUNCATION, Severity.HIGH));
        m.put("ptr_array/ptr_gate_only_ok.c", Expectation.noHighMed());
        m.put("ptr_array/ptr_gate_missing.c", Expectation.expect(FindingType.UAF_POSSIBLE, Severity.HIGH));

        return m;
    }

    private void caseOne(Path samplesRoot, Path outRoot, Path cFile, String relKey, Expectation expectation) {
        testStart("Sample: " + relKey + " => " + expectation);

        Path outElf = outRoot.resolve(relKey.replaceAll("\\.c$", ""));
        try {
            Files.createDirectories(outElf.getParent());

            compileToElf(cFile, outElf);
            assertTrue("compiled elf exists", Files.isRegularFile(outElf));

            AnalyzeResult ar = analyze(outElf.toFile());
            try {
                assertTrue("should enter heap mode (" + ar.entry.reason + ")", ar.entry.enterHeapMode);

                List<Finding> findings = ar.ctx != null && ar.ctx.getHeapFindings() != null
                        ? ar.ctx.getHeapFindings()
                        : List.of();

                if (expectation.mode == ExpectMode.NO_HIGH_MED) {
                    boolean hasHM = findings.stream().anyMatch(f -> f != null && (f.severity == Severity.HIGH || f.severity == Severity.MED));
                    if (hasHM) {
                        throw new AssertionError("expected NO_HIGH_MED but got: " + summarizeFindings(findings));
                    }
                } else {
                    boolean matched = findings.stream().anyMatch(f -> f != null && f.type == expectation.type && f.severity == expectation.severity);
                    if (!matched) {
                        throw new AssertionError("expected " + expectation.type + "/" + expectation.severity + " but got: " + summarizeFindings(findings));
                    }
                }

                testPass();
            } finally {
                ar.loader.close();
            }
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }

    private static String summarizeFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return "<none>";
        }
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (Finding f : findings) {
            if (f == null) {
                continue;
            }
            if (n++ > 0) {
                sb.append("; ");
            }
            sb.append(f.type).append('/').append(f.severity);
            if (n >= 12) {
                sb.append(" ...");
                break;
            }
        }
        return sb.toString();
    }

    private static void compileToElf(Path cFile, Path outElf) throws Exception {
        List<String> cmd = List.of(
                "orb", "gcc",
                "-O0", "-g",
                "-fno-pie", "-no-pie",
                cFile.toAbsolutePath().toString(),
                "-o", outElf.toAbsolutePath().toString()
        );

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();

        StringBuilder out = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                out.append(line).append('\n');
            }
        }

        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("compile failed (exit=" + code + ") for " + cFile + "\n" + out);
        }
    }

    private static final class AnalyzeResult {
        final ProgramLoader loader;
        final HeapProblemAnalysisEntrypoint.EntryResult entry;
        final AnalysisContext ctx;

        private AnalyzeResult(ProgramLoader loader, HeapProblemAnalysisEntrypoint.EntryResult entry, AnalysisContext ctx) {
            this.loader = loader;
            this.entry = entry;
            this.ctx = ctx;
        }
    }

    private static AnalyzeResult analyze(File elf) throws Exception {
        ProgramLoader loader = new ProgramLoader(elf);
        Program program = loader.loadProgram();

        AnalysisContext ctx = new AnalysisContext(
                program,
                elf,
                new DisplayFormatter(program, AddressStyle.GHIDRA, false),
                new AnalysisConfig(AddressStyle.GHIDRA, false, false),
                new Budgets(),
                "all-heap-holes",
                TaskMonitor.DUMMY);

        HeapProblemAnalysisEntrypoint entry = new HeapProblemAnalysisEntrypoint(program);
        HeapProblemAnalysisEntrypoint.EntryResult r = entry.analyze(ctx);
        return new AnalyzeResult(loader, r, ctx);
    }

    private void testStart(String name) {
        System.out.println("[TEST] " + name);
    }

    private void testPass() {
        passCount++;
        System.out.println(ANSI_GREEN + "  PASS" + ANSI_RESET + "\n");
    }

    private void testFail(String msg) {
        failCount++;
        System.out.println(ANSI_RED + "  FAIL" + ANSI_RESET + ": " + (msg != null ? msg : "<no message>") + "\n");
    }

    private void assertTrue(String what, boolean cond) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    private void printSummary() {
        System.out.println("=== SUMMARY ===");
        System.out.println("PASS: " + passCount);
        System.out.println("FAIL: " + failCount);
    }
}
