package org.awdp.helper;
import org.awdp.helper.analysis.heap.*;
import org.awdp.helper.evidence.EvidenceQuality;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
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
            ctx.attachHeapNonRegistryWriteHits(rr != null ? rr.nonRegistryWriteHits : null);
            if (DebugGate.enabled("heap.nonreg")) {
                int n = rr != null && rr.nonRegistryWriteHits != null ? rr.nonRegistryWriteHits.size() : 0;
                int f = rr != null && rr.functionRoleFacts != null ? rr.functionRoleFacts.size() : 0;
                DebugGate.logf("heap.nonreg", "nonRegistryWriteHits=%d", n);
                DebugGate.logf("heap.nonreg", "functionRoleFacts=%d", f);
            }

            List<FunctionRoleFacts> roleFacts = rr != null ? rr.functionRoleFacts : List.of();
            List<GuardFacts> guardFacts = List.of();
            List<GuardFacts> canonicalGuardFacts = List.of();
            List<LayoutGuess> layoutGuesses = List.of();
            List<PointeeLayoutGuess> pointeeLayoutGuesses = List.of();
            List<SemanticClosureResult> closureResults = List.of();
            List<GrowableInputFact> growableInputFacts = List.of();
            Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEv = Map.of();
                HeapContractBuilder.Result contractResult = HeapContractBuilder.Result.empty();
                Map<HeapSinkKey, List<HeapGuardContract>> sinkGuardContracts = Map.of();
                Map<HeapSinkKey, HeapProofResult> writeProofs = Map.of();
                Map<HeapSinkKey, HeapProofResult> readProofs = Map.of();
                CanonicalJoinView canonicalView = CanonicalJoinView.empty(
                        regs, roleFacts, layoutGuesses, pointeeLayoutGuesses, closureResults, danglingSlotEv);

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

                canonicalView = buildCanonicalJoinView(regs, roleFacts, layoutGuesses, pointeeLayoutGuesses, closureResults, danglingSlotEv);
                canonicalGuardFacts = mergeGuardFactsWithCanonicalAliases(guardFacts, resolveRegistryAliases(regs));
                ctx.attachHeapGuardFacts(canonicalGuardFacts);
                ctx.attachHeapFunctionRoleFacts(canonicalView.roleFacts);
                ctx.attachHeapLayoutGuesses(canonicalView.layoutGuesses);
                ctx.attachHeapPointeeLayoutGuesses(canonicalView.pointeeLayoutGuesses);
                ctx.attachHeapClosureResults(canonicalView.closureResults);

                // Step 6b: sink-level contracts / guards / proof (analysis-only)
                InputBufFactIndex factIndex = new InputBufFactIndex(program);
                factIndex.ingestReadChecks(ctx != null ? ctx.getReadChecks() : List.of());
                HeapContractBuilder cb = new HeapContractBuilder(program, factIndex);
                contractResult = cb.analyzeAll(canonicalView.roleFacts, canonicalView.pointeeLayoutGuesses);

                HeapSinkGuardAnalyzer sga = new HeapSinkGuardAnalyzer(program);
                sinkGuardContracts = sga.analyzeAll(contractResult, canonicalGuardFacts);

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
            ctx.attachHeapFindings(fa.analyzeAll(canonicalView.registries, canonicalView.roleFacts, canonicalGuardFacts, canonicalView.layoutGuesses,
                    canonicalView.closureResults, canonicalView.danglingSlotEvidence,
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

    private CanonicalJoinView buildCanonicalJoinView(List<HeapRegistry> registries,
                                                     List<FunctionRoleFacts> roleFacts,
                                                     List<LayoutGuess> layoutGuesses,
                                                     List<PointeeLayoutGuess> pointeeLayoutGuesses,
                                                     List<SemanticClosureResult> closureResults,
                                                     Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence) {
        if (registries == null || registries.isEmpty()) {
            return CanonicalJoinView.empty(List.of(), roleFacts, layoutGuesses, pointeeLayoutGuesses, closureResults, danglingSlotEvidence);
        }
        Map<HeapRegistry, HeapRegistry> aliases = resolveRegistryAliases(registries);
        boolean changed = aliases.entrySet().stream().anyMatch(e -> e.getKey() != null && !Objects.equals(e.getKey(), e.getValue()));
        if (!changed) {
            return CanonicalJoinView.empty(registries, roleFacts, layoutGuesses, pointeeLayoutGuesses, closureResults, danglingSlotEvidence);
        }
        return new CanonicalJoinView(
                canonicalizeRegistries(registries, aliases),
                mergeRoleFactsWithCanonicalAliases(roleFacts, aliases),
                mergeLayoutGuesses(layoutGuesses, aliases),
                mergePointeeGuesses(pointeeLayoutGuesses, aliases),
                mergeClosureResults(closureResults, aliases),
                canonicalizeDanglingEvidence(danglingSlotEvidence, aliases));
    }

    private Map<HeapRegistry, HeapRegistry> resolveRegistryAliases(List<HeapRegistry> registries) {
        Map<HeapRegistry, HeapRegistry> aliases = new LinkedHashMap<>();
        if (registries == null || registries.isEmpty()) {
            return aliases;
        }
        for (HeapRegistry registry : registries) {
            if (registry != null) {
                aliases.put(registry, registry);
            }
        }
        if (program == null) {
            return aliases;
        }

        PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program);
        Map<Address, HighFunction> highFunctionCache = new HashMap<>();
        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            for (HeapRegistry local : registries) {
                if (local == null || local.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
                    continue;
                }
                HeapRegistry alias = resolveRegistryAlias(local, registries, sliceAnalyzer, decomp, highFunctionCache);
                if (alias != null) {
                    aliases.put(local, alias);
                }
            }
        } catch (Exception ignored) {
            return aliases;
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
        return aliases;
    }

    private HeapRegistry resolveRegistryAlias(HeapRegistry local,
                                              List<HeapRegistry> registries,
                                              PointerSliceAnalyzer sliceAnalyzer,
                                              DecompInterface decomp,
                                              Map<Address, HighFunction> highFunctionCache) {
        Integer paramIndex = local.metadata.get(HeapRegistry.META_LOCAL_PARAM_INDEX) instanceof Integer pi ? pi : null;
        Address ownerEntry = local.metadata.get(HeapRegistry.META_LOCAL_OWNER_FN_ENTRY) instanceof Address addr ? addr : null;
        if (paramIndex == null || ownerEntry == null || program == null) {
            return local;
        }

        Function ownerFn = program.getFunctionManager().getFunctionAt(ownerEntry);
        if (ownerFn == null) {
            ownerFn = program.getFunctionManager().getFunctionContaining(ownerEntry);
        }
        if (ownerFn == null || ownerFn.getEntryPoint() == null) {
            return local;
        }

        Map<HeapRegistry, Integer> counts = new LinkedHashMap<>();
        ReferenceIterator refs = program.getReferenceManager().getReferencesTo(ownerFn.getEntryPoint());
        while (refs != null && refs.hasNext()) {
            Reference ref = refs.next();
            if (ref == null) {
                continue;
            }
            RefType type = ref.getReferenceType();
            if (type == null || !type.isCall()) {
                continue;
            }
            Address callsite = ref.getFromAddress();
            if (callsite == null) {
                continue;
            }
            Function caller = program.getFunctionManager().getFunctionContaining(callsite);
            if (caller == null || caller.getEntryPoint() == null) {
                continue;
            }
            HighFunction hf = highFunctionCache.computeIfAbsent(caller.getEntryPoint(),
                    _k -> FunctionUtils.getHighFunction(decomp, caller, TaskMonitor.DUMMY));
            PcodeOpAST callOp = findCallOpAt(hf, callsite);
            if (callOp == null) {
                continue;
            }
            int argInputIndex = 1 + paramIndex;
            if (callOp.getNumInputs() <= argInputIndex) {
                continue;
            }
            HeapRegistry actual = resolveRegistryForActualArg(callOp.getInput(argInputIndex), callOp, local, registries, sliceAnalyzer);
            if (actual != null) {
                counts.merge(actual, 1, Integer::sum);
            }
        }
        return chooseBestAlias(local, counts);
    }

    private HeapRegistry resolveRegistryForActualArg(Varnode actualArg,
                                                     PcodeOpAST callOp,
                                                     HeapRegistry local,
                                                     List<HeapRegistry> registries,
                                                     PointerSliceAnalyzer sliceAnalyzer) {
        if (actualArg == null || sliceAnalyzer == null || registries == null || registries.isEmpty()) {
            return null;
        }
        StorageLocation loc = sliceAnalyzer.resolveStorage(actualArg, callOp);
        Address constBase = extractConstantBaseAddress(actualArg, 6);
        for (HeapRegistry candidate : registries) {
            if (candidate == null || candidate == local || candidate.baseKind == HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
                continue;
            }
            if (!isAliasCompatible(local, candidate)) {
                continue;
            }
            if (matchesRegistryStorage(candidate, loc, constBase)) {
                return candidate;
            }
        }
        return null;
    }

    private static HeapRegistry chooseBestAlias(HeapRegistry local, Map<HeapRegistry, Integer> counts) {
        if (counts == null || counts.isEmpty()) {
            return local;
        }
        HeapRegistry unique = null;
        for (Map.Entry<HeapRegistry, Integer> entry : counts.entrySet()) {
            HeapRegistry candidate = entry.getKey();
            int count = entry.getValue() != null ? entry.getValue() : 0;
            if (candidate == null || count <= 0) {
                continue;
            }
            if (unique == null) {
                unique = candidate;
                continue;
            }
            if (!unique.equals(candidate)) {
                return local;
            }
        }
        return unique != null ? unique : local;
    }

    private static boolean isAliasCompatible(HeapRegistry local, HeapRegistry candidate) {
        if (local == null || candidate == null) {
            return false;
        }
        if (local.entryKind != HeapRegistry.EntryKind.UNKNOWN &&
                candidate.entryKind != HeapRegistry.EntryKind.UNKNOWN &&
                local.entryKind != candidate.entryKind) {
            return false;
        }
        return local.entryStride <= 0 || candidate.entryStride <= 0 || local.entryStride == candidate.entryStride;
    }

    private static boolean matchesRegistryStorage(HeapRegistry registry, StorageLocation loc, Address constBase) {
        if (registry == null) {
            return false;
        }
        if (registry.baseKind == HeapRegistry.BaseKind.STATIC_GLOBAL) {
            if (registry.baseAddress != null && registry.baseAddress.equals(constBase)) {
                return true;
            }
            return loc != null && registry.baseAddress != null && registry.baseAddress.equals(loc.getBase()) &&
                    (loc.getKind() == StorageLocation.Kind.GLOBAL || loc.getKind() == StorageLocation.Kind.GLOBAL_ARRAY);
        }
        if (registry.baseKind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR) {
            if (registry.baseAddress != null && registry.baseAddress.equals(constBase)) {
                return true;
            }
            return loc != null && registry.baseAddress != null && registry.baseAddress.equals(loc.getBase()) &&
                    (loc.getKind() == StorageLocation.Kind.GLOBAL || loc.getKind() == StorageLocation.Kind.GLOBAL_PTR);
        }
        return false;
    }

    private Address extractConstantBaseAddress(Varnode expr, int depth) {
        if (program == null || expr == null || depth < 0) {
            return null;
        }
        if (expr.isConstant() && expr.getOffset() != 0) {
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(expr.getOffset());
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE ->
                    extractConstantBaseAddress(def.getInput(0), depth - 1);
            case PcodeOp.PTRSUB, PcodeOp.INT_ADD, PcodeOp.PTRADD ->
                    constantBaseFromBinary(def, depth - 1);
            default -> null;
        };
    }

    private Address constantBaseFromBinary(PcodeOp def, int depth) {
        if (program == null || def == null || def.getNumInputs() < 2 || depth < 0) {
            return null;
        }
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        Address fromA = extractConstantBaseAddress(a, depth);
        Address fromB = extractConstantBaseAddress(b, depth);
        if (fromA != null && isZeroConstant(b)) {
            return fromA;
        }
        if (fromB != null && isZeroConstant(a)) {
            return fromB;
        }
        return fromA != null ? fromA : fromB;
    }

    private static boolean isZeroConstant(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static PcodeOpAST findCallOpAt(HighFunction hf, Address callsite) {
        if (hf == null || callsite == null) {
            return null;
        }
        for (PcodeOpAST op : iterable(hf)) {
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (callsite.equals(at)) {
                return op;
            }
        }
        return null;
    }

    private static Iterable<PcodeOpAST> iterable(HighFunction hf) {
        if (hf == null) {
            return Collections::emptyIterator;
        }
        return hf::getPcodeOps;
    }

    private static List<HeapRegistry> canonicalizeRegistries(List<HeapRegistry> registries,
                                                             Map<HeapRegistry, HeapRegistry> aliases) {
        if (registries == null || registries.isEmpty()) {
            return List.of();
        }
        LinkedHashSet<HeapRegistry> out = new LinkedHashSet<>();
        for (HeapRegistry registry : registries) {
            if (registry == null) {
                continue;
            }
            out.add(canonicalRegistry(registry, aliases));
        }
        return List.copyOf(out);
    }

    private static List<FunctionRoleFacts> mergeRoleFactsWithCanonicalAliases(List<FunctionRoleFacts> roleFacts,
                                                                              Map<HeapRegistry, HeapRegistry> aliases) {
        if (roleFacts == null || roleFacts.isEmpty()) {
            return List.of();
        }
        List<FunctionRoleFacts> out = new ArrayList<>();
        for (FunctionRoleFacts frf : roleFacts) {
            if (frf == null) {
                continue;
            }
            FunctionRoleFacts merged = new FunctionRoleFacts(frf.fn);
            if (frf.hits != null) {
                LinkedHashSet<String> seen = new LinkedHashSet<>();
                for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                    if (hit == null) {
                        continue;
                    }
                    HeapRegistry canonical = canonicalRegistry(hit.registry(), aliases);
                    FunctionRoleFacts.RoleHit normalized = Objects.equals(canonical, hit.registry())
                            ? hit
                            : cloneHitWithRegistry(hit, canonical);
                    String key = roleHitKey(normalized);
                    if (seen.add(key)) {
                        merged.add(normalized);
                    }
                }
            }
            if (!merged.hits.isEmpty() || !merged.roles.isEmpty()) {
                out.add(merged);
            }
        }
        return List.copyOf(out);
    }

    private static List<GuardFacts> mergeGuardFactsWithCanonicalAliases(List<GuardFacts> guardFacts,
                                                                        Map<HeapRegistry, HeapRegistry> aliases) {
        if (guardFacts == null || guardFacts.isEmpty()) {
            return List.of();
        }
        Map<GuardFactKey, GuardFacts> out = new LinkedHashMap<>();
        for (GuardFacts gf : guardFacts) {
            if (gf == null) {
                continue;
            }
            HeapRegistry canonical = canonicalRegistry(gf.registry, aliases);
            GuardFacts normalized = new GuardFacts(gf.function,
                    canonical,
                    gf.idxSignedness,
                    gf.idxGuard,
                    gf.idxUpperBoundConst,
                    gf.ptrNonNullGuard,
                    gf.usedGuard,
                    gf.sizeGuard,
                    gf.nbytesGuard,
                    gf.sizeNonZeroGuard,
                    gf.isContextDependent,
                    gf.evidenceQuality);
            GuardFactKey key = new GuardFactKey(normalized.function, normalized.registry);
            out.merge(key, normalized, HeapProblemAnalysisEntrypoint::mergeGuardFacts);
        }
        return List.copyOf(out.values());
    }

    private static String roleHitKey(FunctionRoleFacts.RoleHit hit) {
        if (hit == null) {
            return "null";
        }
        Address callsite = hit.callsite();
        return (hit.getClass().getName()) + "|" +
                String.valueOf(hit.registry()) + "|" +
                String.valueOf(callsite != null ? callsite : hit.idxExpr()) + "|" +
                String.valueOf(hit.idxExpr());
    }

    private static GuardFacts mergeGuardFacts(GuardFacts a, GuardFacts b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return new GuardFacts(
                a.function != null ? a.function : b.function,
                a.registry != null ? a.registry : b.registry,
                mergeSignedness(a.idxSignedness, b.idxSignedness),
                weakerGuard(a.idxGuard, b.idxGuard),
                maxPositiveBound(a.idxUpperBoundConst, b.idxUpperBoundConst),
                weakerGuard(a.ptrNonNullGuard, b.ptrNonNullGuard),
                weakerGuard(a.usedGuard, b.usedGuard),
                weakerGuard(a.sizeGuard, b.sizeGuard),
                weakerGuard(a.nbytesGuard, b.nbytesGuard),
                a.sizeNonZeroGuard || b.sizeNonZeroGuard,
                a.isContextDependent && b.isContextDependent,
                betterEvidence(a.evidenceQuality, b.evidenceQuality));
    }

    private static GuardFacts.IdxSignedness mergeSignedness(GuardFacts.IdxSignedness a,
                                                            GuardFacts.IdxSignedness b) {
        GuardFacts.IdxSignedness left = a != null ? a : GuardFacts.IdxSignedness.UNKNOWN;
        GuardFacts.IdxSignedness right = b != null ? b : GuardFacts.IdxSignedness.UNKNOWN;
        if (left == right) {
            return left;
        }
        if (left == GuardFacts.IdxSignedness.UNKNOWN) {
            return right;
        }
        if (right == GuardFacts.IdxSignedness.UNKNOWN) {
            return left;
        }
        return GuardFacts.IdxSignedness.MIXED;
    }

    private static GuardFacts.GuardStrength strongerGuard(GuardFacts.GuardStrength a,
                                                          GuardFacts.GuardStrength b) {
        GuardFacts.GuardStrength left = a != null ? a : GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength right = b != null ? b : GuardFacts.GuardStrength.NONE;
        return guardRank(right) > guardRank(left) ? right : left;
    }

    private static GuardFacts.GuardStrength weakerGuard(GuardFacts.GuardStrength a,
                                                        GuardFacts.GuardStrength b) {
        GuardFacts.GuardStrength left = a != null ? a : GuardFacts.GuardStrength.NONE;
        GuardFacts.GuardStrength right = b != null ? b : GuardFacts.GuardStrength.NONE;
        return guardRank(right) < guardRank(left) ? right : left;
    }

    private static int guardRank(GuardFacts.GuardStrength guard) {
        if (guard == null) {
            return 0;
        }
        return switch (guard) {
            case FULL -> 3;
            case PARTIAL -> 2;
            case NONE -> 1;
        };
    }

    private static Long minPositiveBound(Long a, Long b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Math.min(a, b);
    }

    private static Long maxPositiveBound(Long a, Long b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Math.max(a, b);
    }

    private static EvidenceQuality betterEvidence(EvidenceQuality a, EvidenceQuality b) {
        EvidenceQuality left = a != null ? a : EvidenceQuality.unresolved();
        EvidenceQuality right = b != null ? b : EvidenceQuality.unresolved();
        return evidenceRank(right) > evidenceRank(left) ? right : left;
    }

    private static int evidenceRank(EvidenceQuality q) {
        if (q == null || q.confidence == null) {
            return 0;
        }
        return switch (q.confidence) {
            case STRONG -> 3;
            case WEAK -> 2;
            case UNRESOLVED -> 1;
        };
    }

    private static FunctionRoleFacts.RoleHit cloneHitWithRegistry(FunctionRoleFacts.RoleHit hit, HeapRegistry registry) {
        if (hit instanceof FunctionRoleFacts.AllocHit ah) {
            return new FunctionRoleFacts.AllocHit(registry, ah.idxExpr, ah.idxOrigin, ah.idxTransform, ah.controlFlow,
                    ah.evidenceQuality, ah.ptrWriteOffset, ah.allocSizeExpr, ah.allocSizeUserControlled,
                    ah.allocSizeSource, ah.callsite);
        }
        if (hit instanceof FunctionRoleFacts.EditHit eh) {
            return new FunctionRoleFacts.EditHit(registry, eh.idxExpr, eh.idxOrigin, eh.idxTransform, eh.controlFlow,
                    eh.evidenceQuality, eh.dstExpr, eh.dstFieldOffset, eh.lenExpr, eh.writeApi, eh.nullWriteKind,
                    eh.nullWriteSource, eh.nullWriteProof, eh.nullWriteQuality, eh.derefLevel, eh.lenUserControlled,
                    eh.lenControlSource, eh.freshAllocInitLike, eh.allocLenRelation, eh.wrapperLenNonZeroGuarded,
                    eh.wrapperLenGuardSemantics, eh.callsite);
        }
        if (hit instanceof FunctionRoleFacts.ShowHit sh) {
            return new FunctionRoleFacts.ShowHit(registry, sh.idxExpr, sh.idxOrigin, sh.idxTransform, sh.controlFlow,
                    sh.evidenceQuality, sh.srcExpr, sh.lenExpr, sh.outputApi, sh.derefLevel, sh.callsite);
        }
        if (hit instanceof FunctionRoleFacts.DeleteHit dh) {
            return new FunctionRoleFacts.DeleteHit(registry, dh.idxExpr, dh.idxOrigin, dh.idxTransform, dh.controlFlow,
                    dh.evidenceQuality, dh.ptrExpr, dh.callsite);
        }
        return hit;
    }

    private static List<PointeeLayoutGuess> mergePointeeGuesses(List<PointeeLayoutGuess> guesses,
                                                                Map<HeapRegistry, HeapRegistry> aliases) {
        if (guesses == null || guesses.isEmpty()) {
            return List.of();
        }
        Map<HeapRegistry, PointeeLayoutGuess> merged = new LinkedHashMap<>();
        for (PointeeLayoutGuess guess : guesses) {
            if (guess == null || guess.registry == null) {
                continue;
            }
            HeapRegistry canonical = canonicalRegistry(guess.registry, aliases);
            PointeeLayoutGuess normalized = new PointeeLayoutGuess(canonical, guess.objectSize, guess.fields,
                    guess.confidence, guess.sizeConsistency);
            merged.merge(canonical, normalized, HeapProblemAnalysisEntrypoint::mergePointeeGuess);
        }
        return List.copyOf(merged.values());
    }

    private static List<LayoutGuess> mergeLayoutGuesses(List<LayoutGuess> guesses,
                                                        Map<HeapRegistry, HeapRegistry> aliases) {
        if (guesses == null || guesses.isEmpty()) {
            return List.of();
        }
        Map<HeapRegistry, LayoutGuess> merged = new LinkedHashMap<>();
        for (LayoutGuess guess : guesses) {
            if (guess == null || guess.registry == null) {
                continue;
            }
            HeapRegistry canonical = canonicalRegistry(guess.registry, aliases);
            LayoutGuess normalized = new LayoutGuess(canonical, guess.ptrOffset, guess.sizeOffset, guess.usedOffset,
                    guess.confidence, guess.sizeConsistency);
            merged.merge(canonical, normalized, HeapProblemAnalysisEntrypoint::mergeLayoutGuess);
        }
        return List.copyOf(merged.values());
    }

    private static LayoutGuess mergeLayoutGuess(LayoutGuess a, LayoutGuess b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return new LayoutGuess(
                a.registry,
                betterOffset(a.ptrOffset, b.ptrOffset),
                betterOffset(a.sizeOffset, b.sizeOffset),
                betterOffset(a.usedOffset, b.usedOffset),
                maxConfidence(a.confidence, b.confidence),
                maxSizeConsistency(a.sizeConsistency, b.sizeConsistency));
    }

    private static LayoutGuess.OffsetDescriptor betterOffset(LayoutGuess.OffsetDescriptor a,
                                                             LayoutGuess.OffsetDescriptor b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.offsetChain.size() <= b.offsetChain.size() ? a : b;
    }

    private static PointeeLayoutGuess mergePointeeGuess(PointeeLayoutGuess a, PointeeLayoutGuess b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        Map<String, PointeeLayoutGuess.FieldGuess> fields = new LinkedHashMap<>();
        addFields(fields, a.fields);
        addFields(fields, b.fields);
        Long objectSize = a.objectSize != null ? a.objectSize : b.objectSize;
        if (objectSize == null || (b.objectSize != null && b.objectSize > objectSize)) {
            objectSize = b.objectSize;
        }
        return new PointeeLayoutGuess(
                a.registry,
                objectSize,
                new ArrayList<>(fields.values()),
                maxConfidence(a.confidence, b.confidence),
                maxSizeConsistency(a.sizeConsistency, b.sizeConsistency));
    }

    private static void addFields(Map<String, PointeeLayoutGuess.FieldGuess> out,
                                  List<PointeeLayoutGuess.FieldGuess> fields) {
        if (fields == null) {
            return;
        }
        for (PointeeLayoutGuess.FieldGuess field : fields) {
            if (field == null) {
                continue;
            }
            String key = field.kind + ":" + field.absoluteOffset + ":" + field.offsetChain;
            out.merge(key, field, (left, right) -> new PointeeLayoutGuess.FieldGuess(
                    left.absoluteOffset,
                    left.offsetChain,
                    left.kind,
                    Math.max(left.observations, right.observations)));
        }
    }

    private static LayoutGuess.Confidence maxConfidence(LayoutGuess.Confidence a, LayoutGuess.Confidence b) {
        if (a == LayoutGuess.Confidence.HIGH || b == LayoutGuess.Confidence.HIGH) {
            return LayoutGuess.Confidence.HIGH;
        }
        if (a == LayoutGuess.Confidence.MEDIUM || b == LayoutGuess.Confidence.MEDIUM) {
            return LayoutGuess.Confidence.MEDIUM;
        }
        return LayoutGuess.Confidence.LOW;
    }

    private static LayoutGuess.SizeConsistency maxSizeConsistency(LayoutGuess.SizeConsistency a,
                                                                  LayoutGuess.SizeConsistency b) {
        return sizeConsistencyRank(a) >= sizeConsistencyRank(b) ? a : b;
    }

    private static int sizeConsistencyRank(LayoutGuess.SizeConsistency value) {
        if (value == null) {
            return 0;
        }
        return switch (value) {
            case STRONG_MATCH -> 4;
            case WEAK_MATCH -> 3;
            case UNKNOWN -> 2;
            case NO_MATCH -> 1;
        };
    }

    private static List<SemanticClosureResult> mergeClosureResults(List<SemanticClosureResult> results,
                                                                   Map<HeapRegistry, HeapRegistry> aliases) {
        if (results == null || results.isEmpty()) {
            return List.of();
        }
        Map<HeapRegistry, SemanticClosureResult> merged = new LinkedHashMap<>();
        for (SemanticClosureResult result : results) {
            if (result == null || result.registry == null) {
                continue;
            }
            HeapRegistry canonical = canonicalRegistry(result.registry, aliases);
            SemanticClosureResult normalized = new SemanticClosureResult(
                    canonical,
                    result.idxConsistent,
                    result.idxTransformSafe,
                    result.idxIssue,
                    result.ptrFieldStable,
                    result.sizeFieldStable,
                    result.usedFieldStable,
                    result.sizeSemanticClosed,
                    result.sizeConsistency,
                    result.hasEffectiveGuard,
                    result.guardSource,
                    result.implicitKind,
                    result.confidence,
                    result.warnings);
            merged.merge(canonical, normalized, HeapProblemAnalysisEntrypoint::mergeClosureResult);
        }
        return List.copyOf(merged.values());
    }

    private static SemanticClosureResult mergeClosureResult(SemanticClosureResult a, SemanticClosureResult b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        LinkedHashSet<String> warnings = new LinkedHashSet<>();
        warnings.addAll(a.warnings);
        warnings.addAll(b.warnings);
        return new SemanticClosureResult(
                a.registry,
                a.idxConsistent && b.idxConsistent,
                a.idxTransformSafe && b.idxTransformSafe,
                !a.idxIssue.isBlank() ? a.idxIssue : b.idxIssue,
                a.ptrFieldStable || b.ptrFieldStable,
                a.sizeFieldStable || b.sizeFieldStable,
                a.usedFieldStable || b.usedFieldStable,
                a.sizeSemanticClosed || b.sizeSemanticClosed,
                maxSizeConsistency(a.sizeConsistency, b.sizeConsistency),
                a.hasEffectiveGuard || b.hasEffectiveGuard,
                strongerGuardSource(a.guardSource, b.guardSource),
                strongerImplicitKind(a.implicitKind, b.implicitKind),
                betterEvidence(a.confidence, b.confidence),
                new ArrayList<>(warnings));
    }

    private static SemanticClosureResult.GuardSource strongerGuardSource(SemanticClosureResult.GuardSource a,
                                                                         SemanticClosureResult.GuardSource b) {
        SemanticClosureResult.GuardSource left = a != null ? a : SemanticClosureResult.GuardSource.NONE;
        SemanticClosureResult.GuardSource right = b != null ? b : SemanticClosureResult.GuardSource.NONE;
        return guardSourceRank(right) > guardSourceRank(left) ? right : left;
    }

    private static int guardSourceRank(SemanticClosureResult.GuardSource source) {
        if (source == null) {
            return 0;
        }
        return switch (source) {
            case EXPLICIT -> 4;
            case IMPLICIT -> 3;
            case CONTEXT -> 2;
            case NONE -> 1;
        };
    }

    private static SemanticClosureResult.ImplicitGuardKind strongerImplicitKind(SemanticClosureResult.ImplicitGuardKind a,
                                                                                SemanticClosureResult.ImplicitGuardKind b) {
        SemanticClosureResult.ImplicitGuardKind left = a != null ? a : SemanticClosureResult.ImplicitGuardKind.NONE;
        SemanticClosureResult.ImplicitGuardKind right = b != null ? b : SemanticClosureResult.ImplicitGuardKind.NONE;
        return implicitGuardRank(right) > implicitGuardRank(left) ? right : left;
    }

    private static int implicitGuardRank(SemanticClosureResult.ImplicitGuardKind kind) {
        if (kind == null) {
            return 0;
        }
        return switch (kind) {
            case SIZE_USED -> 3;
            case PTR_ONLY -> 2;
            case NONE -> 1;
        };
    }

    private static Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> canonicalizeDanglingEvidence(
            Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence,
            Map<HeapRegistry, HeapRegistry> aliases) {
        if (danglingSlotEvidence == null || danglingSlotEvidence.isEmpty()) {
            return Map.of();
        }
        Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> merged = new LinkedHashMap<>();
        for (Map.Entry<HeapRegistry, HeapDanglingSlotEvidence.Summary> entry : danglingSlotEvidence.entrySet()) {
            HeapDanglingSlotEvidence.Summary summary = entry.getValue();
            if (summary == null) {
                continue;
            }
            HeapRegistry canonical = canonicalRegistry(entry.getKey(), aliases);
            merged.merge(canonical,
                    new HeapDanglingSlotEvidence.Summary(canonical, summary.matchedFreeCalls, summary.danglingSlots,
                            summary.nullifiedSlots, summary.escaped, summary.example),
                    (left, right) -> new HeapDanglingSlotEvidence.Summary(
                            canonical,
                            left.matchedFreeCalls + right.matchedFreeCalls,
                            left.danglingSlots + right.danglingSlots,
                            left.nullifiedSlots + right.nullifiedSlots,
                            left.escaped + right.escaped,
                            !left.example.isEmpty() ? left.example : right.example));
        }
        return Map.copyOf(merged);
    }

    private static HeapRegistry canonicalRegistry(HeapRegistry registry, Map<HeapRegistry, HeapRegistry> aliases) {
        if (registry == null || aliases == null || aliases.isEmpty()) {
            return registry;
        }
        return aliases.getOrDefault(registry, registry);
    }

    private record GuardFactKey(Function function, HeapRegistry registry) {
    }

    private static final class CanonicalJoinView {
        final List<HeapRegistry> registries;
        final List<FunctionRoleFacts> roleFacts;
        final List<LayoutGuess> layoutGuesses;
        final List<PointeeLayoutGuess> pointeeLayoutGuesses;
        final List<SemanticClosureResult> closureResults;
        final Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence;

        CanonicalJoinView(List<HeapRegistry> registries,
                          List<FunctionRoleFacts> roleFacts,
                          List<LayoutGuess> layoutGuesses,
                          List<PointeeLayoutGuess> pointeeLayoutGuesses,
                          List<SemanticClosureResult> closureResults,
                          Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence) {
            this.registries = registries != null ? List.copyOf(registries) : List.of();
            this.roleFacts = roleFacts != null ? List.copyOf(roleFacts) : List.of();
            this.layoutGuesses = layoutGuesses != null ? List.copyOf(layoutGuesses) : List.of();
            this.pointeeLayoutGuesses = pointeeLayoutGuesses != null ? List.copyOf(pointeeLayoutGuesses) : List.of();
            this.closureResults = closureResults != null ? List.copyOf(closureResults) : List.of();
            this.danglingSlotEvidence = danglingSlotEvidence != null ? Map.copyOf(danglingSlotEvidence) : Map.of();
        }

        static CanonicalJoinView empty(List<HeapRegistry> registries,
                                       List<FunctionRoleFacts> roleFacts,
                                       List<LayoutGuess> layoutGuesses,
                                       List<PointeeLayoutGuess> pointeeLayoutGuesses,
                                       List<SemanticClosureResult> closureResults,
                                       Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence) {
            return new CanonicalJoinView(registries, roleFacts, layoutGuesses, pointeeLayoutGuesses, closureResults, danglingSlotEvidence);
        }
    }
}
