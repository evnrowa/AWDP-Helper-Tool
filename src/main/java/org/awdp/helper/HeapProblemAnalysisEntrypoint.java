package org.awdp.helper;
import org.awdp.helper.analysis.heap.*;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.program.model.listing.Program;


import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * HeapProblemAnalysisEntrypoint: Determines if a program enters "heap problem analysis mode".
 *
 * <p>Entry condition: Program must have BOTH:
 * <ul>
 *   <li>Condition 1: Global heap registration table (static or dynamic)</li>
 *   <li>Condition 2: Logical allocation function that writes to the registry</li>
 * </ul>
 *
 * <p>This class wraps HeapRegistryDetector and provides the boolean entry decision.
 */
public final class HeapProblemAnalysisEntrypoint {

    /**
     * Result of entry point analysis.
     */
    public static final class EntryResult {
        public final boolean enterHeapMode;
        public final String reason;
        public final HeapRegistryDetector.DetectionResult detection;

        private EntryResult(boolean enterHeapMode, String reason,
                           HeapRegistryDetector.DetectionResult detection) {
            this.enterHeapMode = enterHeapMode;
            this.reason = reason;
            this.detection = detection;
        }

        @Override
        public String toString() {
            return "EntryResult{" +
                    "enterHeapMode=" + enterHeapMode +
                    ", reason='" + reason + '\'' +
                    ", registries=" + detection.registries.size() +
                    ", allocCandidates=" + detection.allocCandidates.size() +
                    '}';
        }
    }

    private final Program program;
    private final HeapRegistryDetector detector;

    public HeapProblemAnalysisEntrypoint(Program program) {
        this.program = Objects.requireNonNull(program);
        this.detector = new HeapRegistryDetector(program);
    }

    /**
     * Determine if program enters heap analysis mode.
     *
     * @return EntryResult with decision and evidence
     */
    public EntryResult analyze() {
        return analyze(null);
    }

    /**
     * Heap entry analysis with optional AnalysisContext attachment.
     *
     * <p>Ordering is strict:
     * 1) HeapRegistryDetector
     * 2) HeapRegistryRoleAnalyzer (only when heap mode enters)
     * 3) attach to AnalysisContext (analysis-only)
     */
    public EntryResult analyze(AnalysisContext ctx) {
        HeapRegistryDetector.DetectionResult detectionResult = detector.detect();

        boolean condition1 = !detectionResult.registries.isEmpty();
        boolean condition2 = !detectionResult.allocCandidates.isEmpty();
        boolean enterHeapMode = condition1 && condition2;

        // AnalysisContext attachment is analysis-only and must not influence legacy output.
        if (ctx != null && enterHeapMode) {
            List<HeapRegistry> regs = detectionResult.registries;
            HeapRegistryRoleAnalyzer ra = new HeapRegistryRoleAnalyzer(program, regs);
            HeapRegistryRoleAnalyzer.Result rr = ra.analyzeAll();
            ctx.attachHeapCallsiteFacts(rr != null ? rr.callsiteFacts : null);
            ctx.attachHeapFunctionRoleFacts(rr != null ? rr.functionRoleFacts : null);
            ctx.attachHeapNonRegistryWriteHits(rr != null ? rr.nonRegistryWriteHits : null);
            if (DebugGate.enabled("heap.nonreg")) {
                int n = rr != null && rr.nonRegistryWriteHits != null ? rr.nonRegistryWriteHits.size() : 0;
                int f = rr != null && rr.functionRoleFacts != null ? rr.functionRoleFacts.size() : 0;
                DebugGate.logf("heap.nonreg", "nonRegistryWriteHits=%d", n);
                DebugGate.logf("heap.nonreg", "functionRoleFacts=%d", f);
            }

            List<FunctionRoleFacts> roleFacts = rr != null ? rr.functionRoleFacts : List.of();
            List<GuardFacts> guardFacts = List.of();
            List<LayoutGuess> layoutGuesses = List.of();
            List<PointeeLayoutGuess> pointeeLayoutGuesses = List.of();
            List<SemanticClosureResult> closureResults = List.of();
            List<GrowableInputFact> growableInputFacts = List.of();
            Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEv = Map.of();
            HeapContractBuilder.Result contractResult = HeapContractBuilder.Result.empty();
            Map<HeapSinkKey, List<HeapGuardContract>> sinkGuardContracts = Map.of();
            Map<HeapSinkKey, HeapProofResult> writeProofs = Map.of();
            Map<HeapSinkKey, HeapProofResult> readProofs = Map.of();

            // Step 4: GuardFacts (analysis-only)
            if (roleFacts != null && !roleFacts.isEmpty()) {
                HeapRegistryGuardAnalyzer ga = new HeapRegistryGuardAnalyzer(program, regs);
                guardFacts = ga.analyzeAll(roleFacts);
                ctx.attachHeapGuardFacts(guardFacts);

                // Step 4b: PTR_ARRAY sidecar metadata (analysis-only)
                // Infer parallel size/used tables (global arrays or global pointers to malloc/mmap regions)
                // and mark edit/show length coupling to suppress conservative false positives.
                try {
                    HeapPtrArraySidecarAnalyzer pa = new HeapPtrArraySidecarAnalyzer(program, regs);
                    pa.analyzeAndAttach(roleFacts);
                } catch (Throwable t) {
                    if (DebugGate.enabled("heap.ptrarray.meta")) {
                        DebugGate.logf("heap.ptrarray.meta", "sidecar analysis failed: %s", String.valueOf(t));
                    }
                }

                // Step 5: LayoutGuess (analysis-only, DESCRIPTOR_STRUCT only)
                HeapRegistryLayoutAnalyzer la = new HeapRegistryLayoutAnalyzer(program, regs);
                layoutGuesses = la.analyzeAll(roleFacts);
                ctx.attachHeapLayoutGuesses(layoutGuesses);

                // Step 5b: second-hop pointee layout guess for PTR_ARRAY registries (analysis-only)
                HeapPointeeLayoutAnalyzer pla = new HeapPointeeLayoutAnalyzer(program, regs);
                pointeeLayoutGuesses = pla.analyzeAll(roleFacts, rr != null ? rr.callsiteFacts : List.of());
                ctx.attachHeapPointeeLayoutGuesses(pointeeLayoutGuesses);

                // Step 6: Semantic closure + implicit guard (analysis-only, facts-only)
                HeapSemanticClosureAnalyzer sca = new HeapSemanticClosureAnalyzer();
                closureResults = sca.analyzeAll(regs, roleFacts, guardFacts, layoutGuesses);
                ctx.attachHeapClosureResults(closureResults);

                GrowableInputHelperAnalyzer gia = new GrowableInputHelperAnalyzer(program);
                growableInputFacts = gia.analyzeAll(rr != null ? rr.callsiteFacts : List.of());
                ctx.attachHeapGrowableInputFacts(growableInputFacts);

                // Optional: dangling slot evidence (analysis-only)
                try {
                    danglingSlotEv = HeapDanglingSlotEvidence.collect(program, regs, roleFacts, ctx.formatter, ctx.monitor);
                } catch (Throwable t) {
                    if (Boolean.getBoolean("awdp.debug.heap.uaf")) {
                        System.err.println("[debug][heap.uaf] dangling-slot integration failed: " + t);
                    }
                }

                if (Boolean.getBoolean("awdp.debug.heap.uaf")) {
                    if (danglingSlotEv == null || danglingSlotEv.isEmpty()) {
                        System.err.println("[debug][heap.uaf] dangling-slot evidence: (none)");
                    } else {
                        for (HeapDanglingSlotEvidence.Summary s : danglingSlotEv.values()) {
                            System.err.println("[debug][heap.uaf] " + s);
                        }
                    }
                }

                // Step 6b: sink-level contracts / guards / proof (analysis-only)
                HeapContractBuilder cb = new HeapContractBuilder(program);
                contractResult = cb.analyzeAll(roleFacts, pointeeLayoutGuesses);

                HeapSinkGuardAnalyzer sga = new HeapSinkGuardAnalyzer(program);
                sinkGuardContracts = sga.analyzeAll(contractResult, guardFacts);

                HeapWriteConstraintProver writeProver = new HeapWriteConstraintProver();
                Map<HeapSinkKey, HeapProofResult> wp = new java.util.LinkedHashMap<>();
                for (Map.Entry<HeapSinkKey, HeapWriteContract> e : contractResult.writeContracts.entrySet()) {
                    HeapSinkKey key = e.getKey();
                    wp.put(key, writeProver.prove(contractResult.objectContracts.get(key), e.getValue(), sinkGuardContracts.get(key)));
                }
                writeProofs = wp;

                HeapReadConstraintProver readProver = new HeapReadConstraintProver();
                Map<HeapSinkKey, HeapProofResult> rp = new java.util.LinkedHashMap<>();
                for (Map.Entry<HeapSinkKey, HeapReadContract> e : contractResult.readContracts.entrySet()) {
                    HeapSinkKey key = e.getKey();
                    rp.put(key, readProver.prove(contractResult.objectContracts.get(key), e.getValue(), sinkGuardContracts.get(key)));
                }
                readProofs = rp;
            }

                // Step 7: Findings (analysis-only source data, facts-only)
            HeapFindingsAnalyzer fa = new HeapFindingsAnalyzer();
            ctx.attachHeapFindings(fa.analyzeAll(regs, roleFacts, guardFacts, layoutGuesses, closureResults, danglingSlotEv,
                    rr != null ? rr.nonRegistryWriteHits : null, growableInputFacts, contractResult, sinkGuardContracts, writeProofs, readProofs));

            // Debug-only, centralized dump (stderr only). Default is OFF.
            // Order is fixed: facts -> closure -> findings.
            ctx.dumpHeapFactsIfEnabled();
            ctx.dumpHeapClosureIfEnabled();
            ctx.dumpHeapFindingsIfEnabled();
        }

        String reason;
        if (!condition1) {
            reason = "No global heap registration tables detected";
        } else if (!condition2) {
            reason = "Found " + detectionResult.registries.size() +
                    " heap registry(ies) but no matching allocation functions";
        } else {
            reason = detectionResult.evidenceNote;
        }

        return new EntryResult(enterHeapMode, reason, detectionResult);
    }

    /**
     * Convenience method: just check the boolean decision.
     */
    public boolean shouldEnterHeapMode() {
        return analyze().enterHeapMode;
    }
}
