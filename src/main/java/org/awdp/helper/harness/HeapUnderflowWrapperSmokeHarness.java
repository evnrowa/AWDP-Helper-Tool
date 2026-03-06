package org.awdp.helper.harness;
import org.awdp.helper.model.Finding;

import org.awdp.helper.*;
import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.FindingType;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.util.List;

/**
 * Smoke harness for non-registry heap write underflow detection with wrapper guards.
 *
 * Usage:
 *   ./gradlew runHeapUnderflowWrapperSmokeHarness
 */
public final class HeapUnderflowWrapperSmokeHarness {

    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";

    private int passCount = 0;
    private int failCount = 0;

    private static final class AnalyzeResult {
        final ProgramLoader loader;
        final Program program;
        final HeapProblemAnalysisEntrypoint.EntryResult entry;
        final AnalysisContext ctx;

        private AnalyzeResult(ProgramLoader loader, Program program,
                              HeapProblemAnalysisEntrypoint.EntryResult entry,
                              AnalysisContext ctx) {
            this.loader = loader;
            this.program = program;
            this.entry = entry;
            this.ctx = ctx;
        }
    }

    public static void main(String[] args) {
        System.out.println("=== AWDP Heap Underflow Wrapper Smoke Test ===\n");

        HeapUnderflowWrapperSmokeHarness h = new HeapUnderflowWrapperSmokeHarness();
        try {
            GhidraBootstrap.initializeHeadless();

            File dir = new File("testfile/heap_underflow_smoke");
            File guarded = resolveElfPath("awdp.harness.heap.underflow.guarded", new File(dir, "underflow_guarded"));
            File noguard = resolveElfPath("awdp.harness.heap.underflow.noguard", new File(dir, "underflow_noguard"));
            File allowZero = resolveElfPath("awdp.harness.heap.underflow.allowzero", new File(dir, "underflow_allow_zero"));

            h.assertExists(guarded);
            h.assertExists(noguard);
            h.assertExists(allowZero);

            h.caseWrapperGuarded(guarded);
            h.caseWrapperAllowZero(allowZero);
            h.caseWrapperNoGuard(noguard);

            h.printSummary();
        } catch (Throwable t) {
            System.err.println(ANSI_RED + "FATAL: Smoke test setup error" + ANSI_RESET);
            t.printStackTrace();
            System.exit(2);
        }

        System.exit(h.failCount > 0 ? 1 : 0);
    }

    private static File resolveElfPath(String propKey, File defaultFile) {
        String v = System.getProperty(propKey);
        if (v == null || v.isBlank()) {
            return defaultFile;
        }
        return new File(v);
    }

    private void caseWrapperGuarded(File elf) {
        testStart("Case 1: wrapper has len<=0 guard (should NOT flag underflow)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.SIZE_UNDERFLOW_POSSIBLE)
                        .count();
                assertEquals("should have 0 underflow findings", 0L, n);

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

    private void caseWrapperNoGuard(File elf) {
        testStart("Case 3: wrapper missing len guard (should flag underflow)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.SIZE_UNDERFLOW_POSSIBLE)
                        .count();
                assertTrue("should have underflow finding", n >= 1);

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

    private void caseWrapperAllowZero(File elf) {
        testStart("Case 2: wrapper guard allows len==0 (should flag underflow)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.SIZE_UNDERFLOW_POSSIBLE)
                        .count();
                assertTrue("should have underflow finding", n >= 1);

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

    private AnalyzeResult analyze(File elf) throws Exception {
        ProgramLoader loader = new ProgramLoader(elf);
        Program program = loader.loadProgram();
        HeapProblemAnalysisEntrypoint entry = new HeapProblemAnalysisEntrypoint(program);

        AnalysisContext ctx = new AnalysisContext(
                program,
                elf,
                new DisplayFormatter(program, AddressStyle.GHIDRA, false),
                new AnalysisConfig(AddressStyle.GHIDRA, false, false),
                new Budgets(),
                "heap-underflow-smoke",
                TaskMonitor.DUMMY);

        HeapProblemAnalysisEntrypoint.EntryResult r = entry.analyze(ctx);
        return new AnalyzeResult(loader, program, r, ctx);
    }

    private void assertExists(File f) {
        if (f == null || !f.exists()) {
            throw new AssertionError("Missing ELF: " + (f == null ? "<null>" : f.getPath()));
        }
    }

    private void assertTrue(String msg, boolean value) {
        if (!value) {
            throw new AssertionError(msg);
        }
    }

    private void assertEquals(String msg, long expected, long actual) {
        if (expected != actual) {
            throw new AssertionError(msg + " (expected " + expected + ", got " + actual + ")");
        }
    }

    private void testStart(String name) {
        System.out.println("\n--- " + name + " ---");
    }

    private void testPass() {
        passCount++;
        System.out.println(ANSI_GREEN + "PASS" + ANSI_RESET);
    }

    private void testFail(String msg) {
        failCount++;
        System.out.println(ANSI_RED + "FAIL" + ANSI_RESET + " " + msg);
    }

    private void printSummary() {
        System.out.println("\n=== Smoke Test Summary ===");
        System.out.println("pass=" + passCount + " fail=" + failCount);
        if (failCount == 0) {
            System.out.println("\n" + ANSI_GREEN + "✓ All smoke tests passed!" + ANSI_RESET);
        }
    }
}
