package org.awdp.helper.harness;
import org.awdp.helper.runtime.debug.DebugGate;

import org.awdp.helper.*;
import org.awdp.helper.types.AddressStyle;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.util.Iterator;

/**
 * Minimal (no JUnit) smoke harness for Step 0 + Step 1:
 * - Heap entry判定（registry + alloc-origin store 命中）
 * - HeapRegistry 识别（静态全局 / 动态全局指针 / malloc wrapper）
 *
 * Usage:
 *   ./gradlew runHeapRegistrySmokeHarness
 */
public final class HeapRegistrySmokeHarness {

    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";

    private int passCount = 0;
    private int failCount = 0;

    private static final class AnalyzeResult {
        final ProgramLoader loader;
        final Program program;
        final AnalysisContext ctx;
        final HeapProblemAnalysisEntrypoint.EntryResult entry;

        private AnalyzeResult(ProgramLoader loader, Program program, AnalysisContext ctx, HeapProblemAnalysisEntrypoint.EntryResult entry) {
            this.loader = loader;
            this.program = program;
            this.ctx = ctx;
            this.entry = entry;
        }
    }

    public static void main(String[] args) {
        System.out.println("=== AWDP HeapRegistry Smoke Test (Step0/Step1) ===\n");

        HeapRegistrySmokeHarness h = new HeapRegistrySmokeHarness();
        try {
            GhidraBootstrap.initializeHeadless();

            File dir = new File("testfile/heap_registry_smoke");
            File heapStatic = resolveElfPath("awdp.harness.heap.static", new File(dir, "heap_static"));
            File heapDynamic = resolveElfPath("awdp.harness.heap.dynamic", new File(dir, "heap_dynamic"));
            File heapStruct = resolveElfPath("awdp.harness.heap.struct", new File(dir, "heap_struct"));
            File heapWrapper = resolveElfPath("awdp.harness.heap.wrapper", new File(dir, "heap_wrapper"));

            h.assertExists(heapStatic);
            h.assertExists(heapDynamic);
            h.assertExists(heapStruct);
            h.assertExists(heapWrapper);

            h.caseStaticGlobal(heapStatic);
            h.caseDynamicGlobalPtr(heapDynamic);
            h.caseDescriptorStruct(heapStruct);
            h.caseMallocWrapper(heapWrapper);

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

    private void caseStaticGlobal(File elf) {
        testStart("Case 1: Static global heap_list[idx] = malloc(...)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                System.out.println(r);
                System.out.println(r.detection);
                if (!r.enterHeapMode) {
                    dumpStoreAddressShapes(ar.program, 25);
                }
                assertTrue("should enter heap mode", r.enterHeapMode);

                HeapRegistry reg = findFirstRegistry(r, HeapRegistry.BaseKind.STATIC_GLOBAL);
                assertNotNull("should detect STATIC_GLOBAL registry", reg);
                assertEquals("stride should be 8", 8L, reg.entryStride);
                assertEquals("entryKind should be PTR_ARRAY", HeapRegistry.EntryKind.PTR_ARRAY, reg.entryKind);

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

    private void caseDynamicGlobalPtr(File elf) {
        testStart("Case 2: Dynamic global ptr heap_list = malloc(...); heap_list[idx] = malloc(...)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                System.out.println(r);
                System.out.println(r.detection);
                if (!r.enterHeapMode) {
                    dumpStoreAddressShapes(ar.program, 25);
                }
                assertTrue("should enter heap mode", r.enterHeapMode);

                HeapRegistry reg = findFirstRegistry(r, HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR);
                assertNotNull("should detect DYNAMIC_GLOBAL_PTR registry", reg);
                assertEquals("stride should be 8", 8L, reg.entryStride);
                assertEquals("entryKind should be PTR_ARRAY", HeapRegistry.EntryKind.PTR_ARRAY, reg.entryKind);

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

    private void caseMallocWrapper(File elf) {
        testStart("Case 4: malloc wrapper (w2->w1->malloc) + guard");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                System.out.println(r);
                System.out.println(r.detection);
                if (!r.enterHeapMode) {
                    dumpStoreAddressShapes(ar.program, 25);
                }
                assertTrue("should enter heap mode", r.enterHeapMode);

                HeapRegistry reg = findFirstRegistry(r, HeapRegistry.BaseKind.STATIC_GLOBAL);
                assertNotNull("should detect STATIC_GLOBAL registry", reg);
                assertEquals("stride should be 8", 8L, reg.entryStride);

                boolean sawWrapped = r.detection.allocCandidates.stream()
                        .anyMatch(c -> c.allocResult != null &&
                                (c.allocResult.kind == LogicalAllocFunctionDetector.AllocFunctionResult.AllocKind.WRAPPED_1_LAYER ||
                                 c.allocResult.kind == LogicalAllocFunctionDetector.AllocFunctionResult.AllocKind.WRAPPED_2_LAYERS));
                assertTrue("should detect wrapped alloc origin", sawWrapped);

                boolean sawGuard = r.detection.allocCandidates.stream()
                        .anyMatch(c -> c.allocResult != null && c.allocResult.hasGuard);
                assertTrue("should record guard evidence in wrapper", sawGuard);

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

    private void caseDescriptorStruct(File elf) {
        testStart("Case 3: Static descriptor struct entry (size + ptr)");
        try {
            AnalyzeResult ar = analyze(elf);
            try {
                HeapProblemAnalysisEntrypoint.EntryResult r = ar.entry;
                System.out.println(r);
                System.out.println(r.detection);
                if (!r.enterHeapMode) {
                    dumpStoreAddressShapes(ar.program, 25);
                }

                HeapRegistry reg = findFirstRegistry(r, HeapRegistry.BaseKind.STATIC_GLOBAL);
                assertNotNull("should detect STATIC_GLOBAL registry", reg);
                assertEquals("stride should be 16", 16L, reg.entryStride);
                assertEquals("entryKind should be DESCRIPTOR_STRUCT", HeapRegistry.EntryKind.DESCRIPTOR_STRUCT, reg.entryKind);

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
                "heap-registry-smoke",
                TaskMonitor.DUMMY);

        HeapProblemAnalysisEntrypoint.EntryResult r;
        if (DebugGate.enabled("heap.facts") || DebugGate.enabled("heap.closure") || DebugGate.enabled("heap.findings")) {
            r = entry.analyze(ctx);
        } else {
            r = entry.analyze(ctx);
        }
        return new AnalyzeResult(loader, program, ctx, r);
    }

    private void dumpStoreAddressShapes(Program program, int maxStores) {
        if (program == null || maxStores <= 0) {
            return;
        }
        System.out.println("[DEBUG] Dumping STORE address shapes (up to " + maxStores + ")");

        DecompInterface decomp = null;
        int printed = 0;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            for (Function f : program.getFunctionManager().getFunctions(true)) {
                if (printed >= maxStores) {
                    break;
                }
                HighFunction hf = FunctionUtils.getHighFunction(decomp, f, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }
                Iterator<PcodeOpAST> it = hf.getPcodeOps();
                while (it.hasNext() && printed < maxStores) {
                    PcodeOpAST op = it.next();
                    if (op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                        continue;
                    }
                    Varnode addr = op.getInput(1);
                    Varnode val = op.getInput(2);

                    PcodeOp addrDef = addr != null ? addr.getDef() : null;
                    String addrDefInfo = addrDef == null ? "<null>" : ("opcode=" + addrDef.getOpcode() + " " + addrDef);
                    String addrInfo = addr == null ? "<null>" : (addr + (addr.isConstant() ? (" const=0x" + Long.toHexString(addr.getOffset())) : ""));
                    String valInfo = val == null ? "<null>" : val.toString();

                    String site = op.getSeqnum() != null && op.getSeqnum().getTarget() != null
                            ? op.getSeqnum().getTarget().toString() : "<no-site>";

                    System.out.println("  STORE@" + site + " func=" + f.getName());
                    System.out.println("    addr=" + addrInfo);
                    System.out.println("    addrDef=" + addrDefInfo);
                    System.out.println("    val=" + valInfo);
                    printed++;
                }
            }
        } catch (Exception e) {
            System.out.println("[DEBUG] dump failed: " + e.getMessage());
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
    }

    private HeapRegistry findFirstRegistry(HeapProblemAnalysisEntrypoint.EntryResult r, HeapRegistry.BaseKind kind) {
        if (r == null || r.detection == null || r.detection.registries == null) {
            return null;
        }
        for (HeapRegistry reg : r.detection.registries) {
            if (reg != null && reg.baseKind == kind) {
                return reg;
            }
        }
        return null;
    }

    private void assertExists(File f) {
        if (!f.exists()) {
            throw new IllegalStateException("Missing test binary: " + f.getPath() + " (build with orb gcc first)");
        }
    }

    private void testStart(String name) {
        System.out.println("[RUN] " + name);
    }

    private void testPass() {
        passCount++;
        System.out.println(ANSI_GREEN + "[PASS]" + ANSI_RESET + "\n");
    }

    private void testFail(String msg) {
        failCount++;
        System.out.println(ANSI_RED + "[FAIL] " + msg + ANSI_RESET + "\n");
    }

    private void printSummary() {
        System.out.println("=== Summary ===");
        System.out.println("PASS: " + passCount);
        System.out.println("FAIL: " + failCount);
    }

    private static void assertTrue(String msg, boolean cond) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void assertNotNull(String msg, Object o) {
        if (o == null) {
            throw new AssertionError(msg);
        }
    }

    private static void assertEquals(String msg, Object expect, Object actual) {
        if (expect == null && actual == null) {
            return;
        }
        if (expect != null && expect.equals(actual)) {
            return;
        }
        throw new AssertionError(msg + " (expect=" + expect + ", actual=" + actual + ")");
    }
}
