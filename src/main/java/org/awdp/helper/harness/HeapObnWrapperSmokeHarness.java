package org.awdp.helper.harness;
import org.awdp.helper.analysis.heap.GrowableInputFact;
import org.awdp.helper.model.Finding;

import org.awdp.helper.*;
import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.util.List;

/**
 * Smoke harness for off-by-null (OBN) wrapper detection with complex control flow.
 *
 * Usage:
 *   ./gradlew runHeapObnWrapperSmokeHarness
 */
public final class HeapObnWrapperSmokeHarness {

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
        System.out.println("=== AWDP Heap OBN Wrapper Smoke Test ===\n");

        HeapObnWrapperSmokeHarness h = new HeapObnWrapperSmokeHarness();
        try {
            GhidraBootstrap.initializeHeadless();

            File dir = new File("testfile/heap_obn_smoke");
            File brk = resolveElfPath("awdp.harness.heap.obn.break", new File(dir, "obn_break"));
            File cont = resolveElfPath("awdp.harness.heap.obn.continue", new File(dir, "obn_continue"));
            File nested = resolveElfPath("awdp.harness.heap.obn.nested", new File(dir, "obn_nested"));
            File strcpy = resolveElfPath("awdp.harness.heap.obn.strcpy", new File(dir, "obn_strcpy"));
            File growable = resolveElfPath("awdp.harness.heap.obn.growable", new File(dir, "obn_growable_getc"));

            h.assertExists(brk);
            h.assertExists(cont);
            h.assertExists(nested);
            h.assertExists(strcpy);
            h.assertExists(growable);

            h.caseObn("Case 1: break in loop (should PROVE OOB)", brk);
            h.caseObn("Case 2: continue in loop (should PROVE OOB)", cont);
            h.caseObn("Case 3: nested loop/continue (should PROVE OOB)", nested);
            h.caseObnMemset("Case 4: strcpy from zeroed buffer (should tag MEMSET OBN)", strcpy);
            h.caseGrowable("Case 5: growable getc helper (should detect trailing NUL OOB)", growable);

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

    private void caseObn(String title, File elf) {
        testStart(title);
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.OOB_NULL_WRITE_POSSIBLE)
                        .count();
                assertTrue("should have OBN finding", n >= 1);

                List<NonRegistryWriteHit> hits = ar.ctx.getHeapNonRegistryWriteHits();
                long proved = hits == null ? 0 : hits.stream()
                        .filter(h -> h != null && h.nullWriteProof == ProofResult.PROVED_OOB)
                        .count();
                assertTrue("should prove OOB in wrapper", proved >= 1);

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

    private void caseObnMemset(String title, File elf) {
        testStart(title);
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.OOB_NULL_WRITE_POSSIBLE)
                        .count();
                assertTrue("should have OBN finding", n >= 1);

                List<NonRegistryWriteHit> hits = ar.ctx.getHeapNonRegistryWriteHits();
                long tagged = hits == null ? 0 : hits.stream()
                        .filter(h -> h != null && h.nullWriteSource == NullWriteSource.MEMSET_ZERO)
                        .count();
                assertTrue("should tag memset-zero source", tagged >= 1);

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

    private void caseGrowable(String title, File elf) {
        testStart(title);
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                assertTrue("should enter heap mode", r.enterHeapMode);

                List<Finding> findings = ar.ctx.getHeapFindings();
                long n = findings == null ? 0 : findings.stream()
                        .filter(f -> f != null && f.type == FindingType.OOB_NULL_WRITE_POSSIBLE)
                        .count();
                assertTrue("should have OBN finding", n >= 1);

                List<GrowableInputFact> facts = ar.ctx.getHeapGrowableInputFacts();
                long growable = facts == null ? 0 : facts.stream()
                        .filter(f -> f != null)
                        .count();
                assertTrue("should recognize growable helper fact", growable >= 1);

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
                "heap-obn-smoke",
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
