package org.awdp.helper;
import org.awdp.helper.analysis.heap.PointeeLayoutGuess;
import org.awdp.helper.analysis.heap.GrowableInputFact;
import org.awdp.helper.model.Finding;
import org.awdp.helper.model.ResultModel;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.util.List;

/**
 * Per-run analysis context.
 *
 * <p>This is a structural boundary object only; it must not change analysis behavior.
 */
public final class AnalysisContext {

    public final Program program;
    public final File binary;
    public final DisplayFormatter formatter;
    public final AnalysisConfig config;
    public final Budgets budgets;
    public final String runId;
    public final TaskMonitor monitor;
    public final org.awdp.helper.solver.FullSolver fullSolver;

    // Heap role & callsite facts (analysis-only, not serialized)
    @SuppressWarnings("unused")
    private List<CallsiteFact> heapCallsiteFacts;

    @SuppressWarnings("unused")
    private List<FunctionRoleFacts> heapFunctionRoleFacts;
    @SuppressWarnings("unused")
    private List<NonRegistryWriteHit> heapNonRegistryWriteHits;
    @SuppressWarnings("unused")
    private List<GrowableInputFact> heapGrowableInputFacts;
    @SuppressWarnings("unused")
    private List<ResultModel.ReadCheck> readChecks;

    // Heap guard/layout facts (analysis-only, not serialized)
    @SuppressWarnings("unused")
    private List<GuardFacts> heapGuardFacts;

    @SuppressWarnings("unused")
    private List<LayoutGuess> heapLayoutGuesses;

    @SuppressWarnings("unused")
    private List<PointeeLayoutGuess> heapPointeeLayoutGuesses;

    // Heap semantic closure results (analysis-only, not serialized)
    @SuppressWarnings("unused")
    private List<SemanticClosureResult> heapClosureResults;

    // Heap findings (analysis-only source data; may be projected to dedicated report fields)
    @SuppressWarnings("unused")
    private List<Finding> heapFindings;

    public AnalysisContext(Program program,
                           File binary,
                           DisplayFormatter formatter,
                           AnalysisConfig config,
                           Budgets budgets,
                           String runId,
                           TaskMonitor monitor) {
        this(program, binary, formatter, config, budgets, runId, monitor, new org.awdp.helper.solver.NoopFullSolver());
    }

    public AnalysisContext(Program program,
                           File binary,
                           DisplayFormatter formatter,
                           AnalysisConfig config,
                           Budgets budgets,
                           String runId,
                           TaskMonitor monitor,
                           org.awdp.helper.solver.FullSolver fullSolver) {
        this.program = program;
        this.binary = binary;
        this.formatter = formatter;
        this.config = config;
        this.budgets = budgets;
        this.runId = runId;
        this.monitor = monitor;
        this.fullSolver = fullSolver != null ? fullSolver : new org.awdp.helper.solver.NoopFullSolver();
    }

    /**
     * NOTE:
     * Heap role / callsite facts are analysis-only.
     * They must NOT affect legacy detectors, reports, or smoke harness outputs.
     */
    public void attachHeapCallsiteFacts(List<CallsiteFact> facts) {
        this.heapCallsiteFacts = immutableList(facts);
    }

    /**
     * NOTE:
     * Heap role / callsite facts are analysis-only.
     * They must NOT affect legacy detectors, reports, or smoke harness outputs.
     */
    public void attachHeapFunctionRoleFacts(List<FunctionRoleFacts> facts) {
        this.heapFunctionRoleFacts = immutableList(facts);
    }

    /**
     * NOTE:
     * Non-registry heap write facts are analysis-only.
     */
    public void attachHeapNonRegistryWriteHits(List<NonRegistryWriteHit> hits) {
        this.heapNonRegistryWriteHits = immutableList(hits);
    }

    /**
     * NOTE:
     * Growable helper facts are analysis-only.
     */
    public void attachHeapGrowableInputFacts(List<GrowableInputFact> facts) {
        this.heapGrowableInputFacts = immutableList(facts);
    }

    /**
     * Legacy read-checks are attached for heap-side bound reuse only.
     */
    public void attachReadChecks(List<ResultModel.ReadCheck> checks) {
        this.readChecks = immutableList(checks);
    }

    /**
     * NOTE:
     * Heap guard facts are analysis-only.
     * They must NOT affect legacy detectors, reports, or smoke harness outputs.
     */
    public void attachHeapGuardFacts(List<GuardFacts> facts) {
        this.heapGuardFacts = immutableList(facts);
    }

    /**
     * NOTE:
     * Heap layout guesses are analysis-only.
     * They must NOT affect legacy detectors, reports, or smoke harness outputs.
     */
    public void attachHeapLayoutGuesses(List<LayoutGuess> guesses) {
        this.heapLayoutGuesses = immutableList(guesses);
    }

    /**
     * NOTE:
     * Heap second-hop layout guesses are analysis-only.
     * They must NOT affect legacy detectors, reports, or smoke harness outputs.
     */
    public void attachHeapPointeeLayoutGuesses(List<PointeeLayoutGuess> guesses) {
        this.heapPointeeLayoutGuesses = immutableList(guesses);
    }

    /**
     * NOTE:
     * Heap semantic closure results are analysis-only.
     * They must NOT affect legacy detectors, reports, or outputs.
     */
    public void attachHeapClosureResults(List<SemanticClosureResult> results) {
        this.heapClosureResults = immutableList(results);
    }

    /**
     * NOTE:
     * Heap findings are analysis-only source data.
     * They must NOT affect legacy detectors, legacy findings, or patch planning.
     */
    public void attachHeapFindings(List<Finding> findings) {
        this.heapFindings = immutableList(findings);
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is immutable and must not be mutated by callers.
     */
    public List<CallsiteFact> getHeapCallsiteFacts() {
        return heapCallsiteFacts != null ? heapCallsiteFacts : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is immutable and must not be mutated by callers.
     */
    public List<FunctionRoleFacts> getHeapFunctionRoleFacts() {
        return heapFunctionRoleFacts != null ? heapFunctionRoleFacts : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     */
    public List<NonRegistryWriteHit> getHeapNonRegistryWriteHits() {
        return heapNonRegistryWriteHits != null ? heapNonRegistryWriteHits : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     */
    public List<GrowableInputFact> getHeapGrowableInputFacts() {
        return heapGrowableInputFacts != null ? heapGrowableInputFacts : List.of();
    }

    public List<ResultModel.ReadCheck> getReadChecks() {
        return readChecks != null ? readChecks : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is immutable and must not be mutated by callers.
     */
    public List<GuardFacts> getHeapGuardFacts() {
        return heapGuardFacts != null ? heapGuardFacts : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is immutable and must not be mutated by callers.
     */
    public List<LayoutGuess> getHeapLayoutGuesses() {
        return heapLayoutGuesses != null ? heapLayoutGuesses : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     */
    public List<PointeeLayoutGuess> getHeapPointeeLayoutGuesses() {
        return heapPointeeLayoutGuesses != null ? heapPointeeLayoutGuesses : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is immutable and must not be mutated by callers.
     */
    public List<SemanticClosureResult> getHeapClosureResults() {
        return heapClosureResults != null ? heapClosureResults : List.of();
    }

    /**
     * Read-only access for GUI/inspection.
     *
     * <p>Returned list is analysis-only and must not be mutated by callers.
     *
     * @return nullable list of heap findings; may be null or empty
     */
    public @Nullable List<Finding> getHeapFindings() {
        return heapFindings;
    }

    private static <T> List<T> immutableList(List<T> values) {
        return values != null ? List.copyOf(values) : List.of();
    }

    /**
     * Debug-only structured dump for heap facts.
     *
     * <p>Must be gated (default OFF) and must only use stderr.
     * Must not print patch plans or writer output.
     */
    public void dumpHeapFactsIfEnabled() {
        final String key = "heap.facts";
        if (!DebugGate.enabled(key)) {
            return;
        }

        int callsitesN = heapCallsiteFacts != null ? heapCallsiteFacts.size() : 0;
        int fnFactsN = heapFunctionRoleFacts != null ? heapFunctionRoleFacts.size() : 0;
        int hitsN = 0;
        if (heapFunctionRoleFacts != null) {
            for (FunctionRoleFacts frf : heapFunctionRoleFacts) {
                if (frf != null && frf.hits != null) {
                    hitsN += frf.hits.size();
                }
            }
        }
        int guardsN = heapGuardFacts != null ? heapGuardFacts.size() : 0;
        int layoutsN = heapLayoutGuesses != null ? heapLayoutGuesses.size() : 0;
        int pointeeLayoutsN = heapPointeeLayoutGuesses != null ? heapPointeeLayoutGuesses.size() : 0;
        int growableN = heapGrowableInputFacts != null ? heapGrowableInputFacts.size() : 0;
        int closureN = heapClosureResults != null ? heapClosureResults.size() : 0;
        int findingsN = heapFindings != null ? heapFindings.size() : 0;
        DebugGate.logf(key,
                "summary callsites=%d functionFacts=%d hits=%d guards=%d layouts=%d pointeeLayouts=%d growable=%d closure=%d findings=%d",
                callsitesN,
                fnFactsN,
                hitsN,
                guardsN,
                layoutsN,
                pointeeLayoutsN,
                growableN,
                closureN,
                findingsN);

        if (heapCallsiteFacts != null) {
            for (CallsiteFact cf : heapCallsiteFacts) {
                if (cf == null) {
                    continue;
                }
                String fnName = cf.caller != null ? cf.caller.getName() : "?";
                long entry = (cf.caller != null && cf.caller.getEntryPoint() != null)
                        ? cf.caller.getEntryPoint().getOffset()
                        : -1;
                String cs = cf.callsite != null ? String.valueOf(cf.callsite) : "?";
                String raw = cf.rawSymbol != null ? quote(truncate(cf.rawSymbol, 80)) : "\"\"";

                DebugGate.logf(key,
                        "callsite fn=%s@%s site=%s kind=%s api=%s argc=%d raw=%s",
                        fnName,
                        fmtAddr(entry),
                        cs,
                        cf.kind,
                        cf.canonicalApi,
                        cf.args != null ? cf.args.size() : 0,
                        raw);

                if (cf.args != null && !cf.args.isEmpty()) {
                    for (int i = 0; i < cf.args.size(); i++) {
                        DebugGate.logf(key,
                                "  arg[%d]=%s",
                                i,
                                truncate(String.valueOf(cf.args.get(i)), 120));
                    }
                }
                if (cf.ret != null) {
                    DebugGate.logf(key, "  ret=%s", truncate(String.valueOf(cf.ret), 120));
                }
            }
        }

        if (heapFunctionRoleFacts != null) {
            for (FunctionRoleFacts frf : heapFunctionRoleFacts) {
                if (frf == null || frf.fn == null) {
                    continue;
                }
                String fnName = frf.fn.getName();
                long entry = frf.fn.getEntryPoint() != null ? frf.fn.getEntryPoint().getOffset() : -1;
                DebugGate.logf(key, "fn=%s@%s roles=%s hits=%d",
                        fnName,
                        fmtAddr(entry),
                        frf.roles,
                        frf.hits != null ? frf.hits.size() : 0);

                if (frf.hits == null) {
                    continue;
                }
                for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                    if (hit == null) {
                        continue;
                    }
                    String registryName = (hit.registry() != null && hit.registry().baseName != null)
                            ? hit.registry().baseName
                            : "?";
                    String idx = truncate(String.valueOf(hit.idxExpr()), 120);
                    String origin;
                    if (hit.idxOrigin() != null) {
                        if (hit.idxOrigin().fromParameter && hit.idxOrigin().fromInput) {
                            origin = "PARAM(" + hit.idxOrigin().paramIndex + ")+INPUT(" +
                                    (hit.idxOrigin().inputSource != null ? hit.idxOrigin().inputSource : "input") + ")";
                        } else if (hit.idxOrigin().fromInput) {
                            origin = "INPUT(" + (hit.idxOrigin().inputSource != null ? hit.idxOrigin().inputSource : "input") + ")";
                        } else if (hit.idxOrigin().fromParameter) {
                            origin = "PARAM(" + hit.idxOrigin().paramIndex + ")";
                        } else {
                            origin = "UNKNOWN";
                        }
                    } else {
                        origin = "UNKNOWN";
                    }
                    String transform = hit.idxTransform() != null ? String.valueOf(hit.idxTransform().kind) : "UNKNOWN";
                    boolean inLoop = hit.controlFlow() != null && hit.controlFlow().inLoop;
                    int depth = hit.controlFlow() != null ? hit.controlFlow().loopDepth : 0;
                    String evidence = hit.evidenceQuality() != null ? String.valueOf(hit.evidenceQuality()) : "UNKNOWN";

                    DebugGate.logf(key,
                            "  hit role=%s registry=@%s idx=%s origin=%s transform=%s loop=%s depth=%d evidence=%s",
                            hit.role(),
                            registryName,
                            idx,
                            origin,
                            transform,
                            inLoop,
                            depth,
                            evidence);
                }
            }
        }

        if (heapGuardFacts != null) {
            for (GuardFacts gf : heapGuardFacts) {
                if (gf == null || gf.function == null || gf.registry == null) {
                    continue;
                }
                String fnName = gf.function.getName();
                long entry = gf.function.getEntryPoint() != null ? gf.function.getEntryPoint().getOffset() : -1;
                String registryName = gf.registry.baseName != null ? gf.registry.baseName : "?";

                String idxSigned;
                if (gf.idxSignedness == GuardFacts.IdxSignedness.SIGNED) {
                    idxSigned = "true";
                } else if (gf.idxSignedness == GuardFacts.IdxSignedness.UNSIGNED) {
                    idxSigned = "false";
                } else {
                    idxSigned = "unknown";
                }

                String ub = gf.idxUpperBoundConst != null ? String.valueOf(gf.idxUpperBoundConst) : "?";
                boolean ptrGuard = gf.ptrNonNullGuard != null && gf.ptrNonNullGuard != GuardFacts.GuardStrength.NONE;
                boolean usedGuard = gf.usedGuard != null && gf.usedGuard != GuardFacts.GuardStrength.NONE;

                DebugGate.logf(key,
                        "guard fn=%s@%s registry=@%s idxGuard=%s idxSigned=%s idxUpperBound=%s ptrGuard=%s usedGuard=%s sizeGuard=%s nbytesGuard=%s isContextDependent=%s confidence=%s",
                        fnName,
                        fmtAddr(entry),
                        registryName,
                        gf.idxGuard,
                        idxSigned,
                        ub,
                        ptrGuard,
                        usedGuard,
                        gf.sizeGuard,
                        gf.nbytesGuard,
                        gf.isContextDependent,
                        gf.evidenceQuality);
            }
        }

        if (heapLayoutGuesses != null) {
            for (LayoutGuess lg : heapLayoutGuesses) {
                if (lg == null || lg.registry == null || lg.ptrOffset == null) {
                    continue;
                }
                HeapRegistry r = lg.registry;
                DebugGate.logf(key,
                        "layout registry=@%s base=%s stride=%d kind=%s",
                        r.baseName != null ? r.baseName : "?",
                        fmtAddr(r.baseAddress != null ? r.baseAddress.getOffset() : -1),
                        r.entryStride,
                        r.entryKind);

                DebugGate.logf(key,
                        "  ptrOffset absoluteOffset=%d offsetChain=%s confidence=%s",
                        lg.ptrOffset.absoluteOffset,
                        truncate(String.valueOf(lg.ptrOffset.offsetChain), 120),
                        lg.confidence);

                if (lg.sizeOffset != null) {
                    DebugGate.logf(key,
                            "  sizeOffset absoluteOffset=%d offsetChain=%s confidence=%s sizeConsistency=%s",
                            lg.sizeOffset.absoluteOffset,
                            truncate(String.valueOf(lg.sizeOffset.offsetChain), 120),
                            lg.confidence,
                            lg.sizeConsistency);
                } else {
                    DebugGate.logf(key, "  sizeConsistency=%s", lg.sizeConsistency);
                }

                if (lg.usedOffset != null) {
                    DebugGate.logf(key,
                            "  usedOffset absoluteOffset=%d offsetChain=%s confidence=%s",
                            lg.usedOffset.absoluteOffset,
                            truncate(String.valueOf(lg.usedOffset.offsetChain), 120),
                            lg.confidence);
                }
            }
        }

        if (heapGrowableInputFacts != null) {
            for (GrowableInputFact gf : heapGrowableInputFacts) {
                if (gf == null || gf.function == null) {
                    continue;
                }
                DebugGate.logf(key,
                        "growable fn=%s@%s site=%s api=%s realloc=%s returnsHeap=%s quality=%s",
                        gf.function.getName(),
                        fmtAddr(gf.function.getEntryPoint() != null ? gf.function.getEntryPoint().getOffset() : -1),
                        gf.terminatorWriteSite != null ? gf.terminatorWriteSite : "?",
                        gf.inputApi,
                        gf.hasReallocGrowth,
                        gf.returnsHeapBuffer,
                        gf.evidenceQuality);
            }
        }

        if (heapPointeeLayoutGuesses != null) {
            for (PointeeLayoutGuess lg : heapPointeeLayoutGuesses) {
                if (lg == null || lg.registry == null || lg.fields == null || lg.fields.isEmpty()) {
                    continue;
                }
                HeapRegistry r = lg.registry;
                DebugGate.logf(key,
                        "pointee-layout registry=@%s base=%s stride=%d kind=%s size=%s confidence=%s sizeConsistency=%s",
                        r.baseName != null ? r.baseName : "?",
                        fmtAddr(r.baseAddress != null ? r.baseAddress.getOffset() : -1),
                        r.entryStride,
                        r.entryKind,
                        lg.objectSize != null ? "0x" + Long.toHexString(lg.objectSize) : "?",
                        lg.confidence,
                        lg.sizeConsistency);
                for (PointeeLayoutGuess.FieldGuess fg : lg.fields) {
                    if (fg == null) {
                        continue;
                    }
                    DebugGate.logf(key,
                            "  field kind=%s absoluteOffset=%d offsetChain=%s observations=%d",
                            fg.kind,
                            fg.absoluteOffset,
                            truncate(String.valueOf(fg.offsetChain), 120),
                            fg.observations);
                }
            }
        }
    }

    /**
     * Debug-only structured dump for heap semantic closure.
     *
     * <p>Must be gated (default OFF) and must only use stderr.
     */
    public void dumpHeapClosureIfEnabled() {
        final String key = "heap.closure";
        if (!DebugGate.enabled(key)) {
            return;
        }
        if (heapClosureResults == null || heapClosureResults.isEmpty()) {
            return;
        }

        for (SemanticClosureResult r : heapClosureResults) {
            if (r == null || r.registry == null) {
                continue;
            }
            HeapRegistry reg = r.registry;
            DebugGate.logf(key,
                    "registry=@%s kind=%s stride=%d",
                    reg.baseName != null ? reg.baseName : "?",
                    reg.entryKind,
                    reg.entryStride);

            DebugGate.logf(key,
                    "  idx: consistent=%s transformSafe=%s issue=%s",
                    r.idxConsistent,
                    r.idxTransformSafe,
                    quote(truncate(r.idxIssue, 120)));

                if (reg.entryKind == HeapRegistry.EntryKind.PTR_ARRAY) {
                DebugGate.logf(key,
                    "  fields: ptrStable=%s sizeStable=N/A usedStable=N/A",
                    r.ptrFieldStable);
                } else {
                DebugGate.logf(key,
                    "  fields: ptrStable=%s sizeStable=%s usedStable=%s",
                    r.ptrFieldStable,
                    r.sizeFieldStable,
                    r.usedFieldStable);
                }

            DebugGate.logf(key,
                    "  size: consistency=%s semanticClosed=%s",
                    r.sizeConsistency,
                    r.sizeSemanticClosed);

            String conf = r.confidence != null ? String.valueOf(r.confidence.confidence) : "UNRESOLVED";
            DebugGate.logf(key,
                    "  guard: effective=%s source=%s confidence=%s",
                    r.hasEffectiveGuard,
                    r.guardSource,
                    conf);

            // For PTR_ARRAY, always print implicitKind to make branch selection explicit.
            if (reg.entryKind == HeapRegistry.EntryKind.PTR_ARRAY) {
                DebugGate.logf(key, "  implicitKind=%s", r.implicitKind);
            }

            if (r.warnings != null) {
                for (String w : r.warnings) {
                    if (w == null || w.isBlank()) {
                        continue;
                    }
                    DebugGate.logf(key, "  WARNING: %s", truncate(w, 200));
                }
            }
        }
    }

    /**
     * Debug-only structured dump for heap findings.
     *
     * <p>Must be gated (default OFF) and must only use stderr.
     */
    public void dumpHeapFindingsIfEnabled() {
        final String key = "heap.findings";
        if (!DebugGate.enabled(key)) {
            return;
        }
        if (heapFindings == null || heapFindings.isEmpty()) {
            return;
        }

        for (Finding f : heapFindings) {
            if (f == null || f.registry == null) {
                continue;
            }

            String fnName = f.fn != null ? f.fn.getName() : "?";
            long entry = (f.fn != null && f.fn.getEntryPoint() != null) ? f.fn.getEntryPoint().getOffset() : -1;
            String registryName = f.registry.baseName != null ? f.registry.baseName : "?";

            DebugGate.logf(key,
                    "fn=%s@%s type=%s sev=%s registry=@%s",
                    fnName,
                    fmtAddr(entry),
                    f.type,
                    f.severity,
                    registryName);

            String ev = extractEvidenceLine(f.explanation);
            if (ev != null && !ev.isBlank()) {
                DebugGate.logf(key, "  reason: %s", truncate(ev, 200));
            } else if (f.summary != null && !f.summary.isBlank()) {
                DebugGate.logf(key, "  reason: %s", truncate(f.summary, 200));
            }
        }
    }

    private static String extractEvidenceLine(String explanation) {
        if (explanation == null || explanation.isBlank()) {
            return null;
        }
        for (String line : explanation.split("\\R")) {
            if (line == null) {
                continue;
            }
            String trimmed = line.trim();
            if (trimmed.startsWith("Evidence:")) {
                return trimmed.substring("Evidence:".length()).trim();
            }
        }
        return null;
    }

    private static String truncate(String s, int maxChars) {
        if (s == null) {
            return "null";
        }
        if (maxChars <= 0 || s.length() <= maxChars) {
            return s;
        }
        return s.substring(0, Math.max(0, maxChars - 3)) + "...";
    }

    private static String quote(String s) {
        if (s == null) {
            return "\"\"";
        }
        // Keep it grep-friendly and single-line.
        String v = s.replace("\n", " ").replace("\r", " ");
        return "\"" + v + "\"";
    }

    private static String fmtAddr(long addr) {
        if (addr < 0) {
            return "?";
        }
        return String.format(java.util.Locale.ROOT, "0x%X", addr);
    }
}
