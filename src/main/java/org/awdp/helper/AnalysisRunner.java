package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.pipeline.CallsiteDiscoveryStage;
import org.awdp.helper.pipeline.PatchPlanningStage;
import org.awdp.helper.pipeline.SemanticsAnalysisStage;
import org.awdp.helper.report.JsonReportWriter;
import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.AnalysisMode;

/**
 * Thin wrapper around the existing CLI analyzer so the GUI can reuse it
 * without changing any analysis behavior.
 */
public class AnalysisRunner {

    private static final boolean DEBUG_INVARIANT = Boolean.getBoolean("awdp.debug.invariant");
    private static final boolean DEBUG_INVARIANT_DEMO_LEGACY_WRITE = Boolean.getBoolean("awdp.debug.invariant.demoLegacyWrite");

    @FunctionalInterface
    public interface ProgressListener {
        void onProgress(int percent, String message);
    }

    public static class Result {
        private final ResultModel model;
        private final AnalysisContext ctx;
        private final String json;

        public Result(ResultModel model, String json) {
            this(model, json, null);
        }

        public Result(ResultModel model, String json, AnalysisContext ctx) {
            this.model = model;
            this.json = json;
            this.ctx = ctx;
        }

        public ResultModel getModel() {
            return model;
        }

        public String getJson() {
            return json;
        }

        /**
         * Analysis-only context used by GUI for read-only inspection.
         *
         * <p>This must not be serialized or used to influence patch planning.
         */
        public @Nullable AnalysisContext getContext() {
            return ctx;
        }
    }

    /**
     * Runs the exact same analysis pipeline used by the CLI entry point.
     * Ghidra is initialized headlessly, the program is loaded, analyzed,
     * and the JSON report is generated in-memory for the GUI to display.
     */
    public Result analyze(File binary) throws Exception {
        return analyze(binary, AddressStyle.GHIDRA);
    }

    public Result analyze(File binary, AddressStyle style) throws Exception {
        return analyze(binary, style, null);
    }

    public Result analyze(File binary, AddressStyle style, @Nullable ProgressListener progressListener) throws Exception {
        ProgramLoadStage loadStage = new ProgramLoadStage();
        CallsiteDiscoveryStage discoveryStage = new CallsiteDiscoveryStage();
        PatchPlanningStage planningStage = new PatchPlanningStage();
        SemanticsAnalysisStage semanticsStage = new SemanticsAnalysisStage(planningStage);

        final AnalysisInvariantHook invariantHook = DEBUG_INVARIANT ? new AnalysisInvariantChecker(binary) : null;
        final ResultModel invariantEmptyModel = DEBUG_INVARIANT ? new ResultModel() : null;

        progress(progressListener, 5, "Initializing analysis runtime");
        if (DEBUG_INVARIANT) {
            invariantHook.beforeStage("ProgramLoadStage", invariantEmptyModel);
        }
        ResultModel loadBefore = DEBUG_INVARIANT ? ResultModelShallowCopy.of(invariantEmptyModel) : null;
        progress(progressListener, 20, "Loading program into Ghidra");
        ProgramLoadStage.LoadedProgram loaded = loadStage.load(binary, style);
        if (DEBUG_INVARIANT) {
            invariantHook.afterStage("ProgramLoadStage", loadBefore, invariantEmptyModel);
        }
        try {
            AnalysisMode mode = AnalysisMode.fromProperty(System.getProperty("awdp.analysis.mode", "light"));
            AnalysisConfig cfg = new AnalysisConfig(style, loaded.pie,
                    loaded.formatter != null && loaded.formatter.isImageRelativeDisplayEnabled(),
                    mode);
            org.awdp.helper.solver.FullSolver fullSolver =
                    mode == AnalysisMode.FULL ? new org.awdp.helper.solver.HeuristicFullSolver() : null;
            AnalysisContext ctx = new AnalysisContext(
                    loaded.program,
                    binary,
                    loaded.formatter,
                    cfg,
                    null,
                    null,
                    TaskMonitor.DUMMY,
                    fullSolver);

            progress(progressListener, 45, "Discovering callsites");
            if (DEBUG_INVARIANT) {
                invariantHook.beforeStage("CallsiteDiscoveryStage", invariantEmptyModel);
            }
            ResultModel discoveryBefore = DEBUG_INVARIANT ? ResultModelShallowCopy.of(invariantEmptyModel) : null;
            CallsiteDiscoveryStage.DiscoveredCallsites callsites =
                    discoveryStage.discover(loaded.program, TaskMonitor.DUMMY);
            if (DEBUG_INVARIANT) {
                invariantHook.afterStage("CallsiteDiscoveryStage", discoveryBefore, invariantEmptyModel);
            }

            if (DEBUG_INVARIANT) {
                invariantHook.beforeStage("SemanticsAnalysisStage", invariantEmptyModel);
            }
            progress(progressListener, 70, "Analyzing vulnerability semantics");
            ResultModel model = semanticsStage.analyze(callsites, ctx);
            ctx.attachReadChecks(model.getReadChecks());
            if (DEBUG_INVARIANT) {
                ResultModel semanticsBefore = ResultModelShallowCopy.of(model);
                ResultModel semanticsAfter = ResultModelShallowCopy.of(model);
                maybeInjectDemoLegacyWrite(semanticsBefore, semanticsAfter);
                invariantHook.afterStage("SemanticsAnalysisStage", semanticsBefore, semanticsAfter);
            }

            // Heap analysis is analysis-only and attaches extra context for GUI inspection.
            // It must not influence legacy findings or patch planning.
            try {
                progress(progressListener, 85, "Analyzing heap-specific facts");
                HeapProblemAnalysisEntrypoint entry = new HeapProblemAnalysisEntrypoint(loaded.program);
                entry.analyze(ctx);
                attachHeapFindings(model, ctx);
            } catch (Throwable t) {
                if (Boolean.getBoolean("awdp.debug.heap.entry")) {
                    System.err.println("[debug][heap.entry] failed: " + t);
                }
            }

            progress(progressListener, 95, "Generating report");
            String json = toJson(model);
            progress(progressListener, 100, "Analysis complete");
            return new Result(model, json, ctx);
        } finally {
            loaded.loader.close();
        }
    }

    private static String toJson(ResultModel model) {
        try {
            ByteArrayOutputStream jsonOut = new ByteArrayOutputStream();
            new JsonReportWriter().write(model, jsonOut);
            return jsonOut.toString(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate analysis JSON", e);
        }
    }

    private static void progress(@Nullable ProgressListener listener, int percent, String message) {
        if (listener == null) {
            return;
        }
        listener.onProgress(Math.max(0, Math.min(100, percent)), message != null ? message : "");
    }

    private static void attachHeapFindings(ResultModel model, AnalysisContext ctx) {
        if (model == null || ctx == null) {
            return;
        }
        java.util.List<org.awdp.helper.model.Finding> heapFindings = ctx.getHeapFindings();
        if (heapFindings == null || heapFindings.isEmpty()) {
            return;
        }
        for (org.awdp.helper.model.Finding heapFinding : heapFindings) {
            if (heapFinding == null) {
                continue;
            }
            ResultModel.HeapFinding projected = new ResultModel.HeapFinding();
            projected.type = heapFinding.type != null ? heapFinding.type.name() : "UNKNOWN";
            projected.severity = heapFinding.severity != null ? heapFinding.severity.name() : "UNKNOWN";
            projected.function = heapFinding.fn != null ? heapFinding.fn.getName() : "unknown";
            projected.callAddress = formatAddress(ctx, heapFinding.callsite);
            projected.summary = heapFinding.summary;
            projected.explanation = heapFinding.explanation;
            projected.confidence = heapFinding.confidence != null && heapFinding.confidence.confidence != null
                    ? heapFinding.confidence.confidence.name()
                    : "UNRESOLVED";
            if (heapFinding.registry != null) {
                projected.registryName = heapFinding.registry.baseName;
                projected.registryBase = formatAddress(ctx, heapFinding.registry.baseAddress);
                projected.registryBaseKind = heapFinding.registry.baseKind != null
                        ? heapFinding.registry.baseKind.name()
                        : "UNKNOWN";
                projected.registryEntryKind = heapFinding.registry.entryKind != null
                        ? heapFinding.registry.entryKind.name()
                        : "UNKNOWN";
                projected.registryEntryStride = heapFinding.registry.entryStride > 0
                        ? heapFinding.registry.entryStride
                        : null;
                projected.registryInitSite = heapFinding.registry.initSite != null
                        ? formatAddress(ctx, heapFinding.registry.initSite)
                        : null;
            }
            model.addHeapFinding(projected);
        }
    }

    private static String formatAddress(AnalysisContext ctx, Address address) {
        if (address == null) {
            return "unknown";
        }
        if (ctx != null && ctx.formatter != null) {
            return ctx.formatter.formatFreeAddress(address);
        }
        return "0x" + Long.toHexString(address.getOffset());
    }

    private static void maybeInjectDemoLegacyWrite(ResultModel beforeForInvariantHook, ResultModel afterForInvariantHook) {
        if (!DEBUG_INVARIANT || !DEBUG_INVARIANT_DEMO_LEGACY_WRITE) {
            return;
        }
        if (!(beforeForInvariantHook instanceof LegacyFindingSnapshot.Carrier beforeCarrier)) {
            return;
        }
        if (!(afterForInvariantHook instanceof LegacyFindingSnapshot.Carrier afterCarrier)) {
            return;
        }

        Map<Long, LegacyFindingSnapshot> beforeSnap = beforeCarrier.legacySnapshot();
        Map<Long, LegacyFindingSnapshot> afterSnap = afterCarrier.legacySnapshot();
        if (beforeSnap == null || afterSnap == null) {
            return;
        }

        // If the real model yielded zero findings, seed a synthetic snapshot entry so the
        // legacy diff path can still be demonstrated without touching the real ResultModel.
        if (beforeSnap.isEmpty() && afterSnap.isEmpty()) {
            long demoId = 0xdeadbeefL;
            LegacyFindingSnapshot baseline = new LegacyFindingSnapshot(
                    "0xdeadbeef",
                    1,
                    null,
                    null,
                    null,
                    false,
                    "demo",
                    "demo");
            beforeSnap.put(demoId, baseline);
            afterSnap.put(demoId, baseline);
        }

        // Mutate exactly one snapshot entry to demonstrate the warning path.
        Map.Entry<Long, LegacyFindingSnapshot> entry = afterSnap.entrySet().iterator().next();
        LegacyFindingSnapshot old = entry.getValue();
        if (old == null) {
            return;
        }

        Integer newBufSize = old.bufSize == null ? 1 : old.bufSize + 1;
        afterSnap.put(entry.getKey(), new LegacyFindingSnapshot(
                old.callAddress,
                newBufSize,
                old.bufObjectSize,
                old.bufRemaining,
                old.writeSize,
                old.escaped,
                old.overflowReason,
                old.bufLocation));
    }

    static String resolveSectionName(Program program, Address addr) {
        if (program == null || addr == null) {
            return "unknown";
        }
        ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(addr);
        return block != null ? block.getName() : "unknown";
    }

    static String resolveTargetName(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return "unknown";
        }
        Varnode t = callOp.getInput(0);
        Address a = t != null ? t.getAddress() : null;
        if (a == null) {
            return "unknown";
        }
        ghidra.program.model.listing.Function callee = program.getFunctionManager().getFunctionAt(a);
        return callee != null ? callee.getName() : "unknown";
    }

    // stack frame parsing moved to StackFrameUtil
}
