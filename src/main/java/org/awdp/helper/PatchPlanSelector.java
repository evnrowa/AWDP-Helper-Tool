package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.runtime.debug.DebugFlags;
import org.awdp.helper.model.RejectReason;

import org.awdp.helper.types.RejectCode;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;

/**
 * Pre-apply IR-level selector for patch plans.
 *
 * <p>Goals:
 * <ul>
 *   <li>Reject unstable plans that would predictably fail at apply time.</li>
 *   <li>De-duplicate plans that target the same global storage slot.</li>
 *   <li>Enforce a conservative .eh_frame arena budget to avoid arena header overflow.</li>
 * </ul>
 *
 * <p>IMPORTANT: This runs in the patch stage only; it does not change analysis logic
 * and does not persist candidate structures in the Pcode layer.
 */
final class PatchPlanSelector {

    private static final int ARENA_HEADER_SIZE = 8;
    private static final int ARENA_ENTRY_HEADER_SIZE = 16;
    private static final int ARENA_ALIGN = 16;
    private static final byte[] ARENA_MAGIC = new byte[]{0x7f, 'P', 'C', 'H'};

    static final class Options {
        /**
         * Maximum additional arena bytes to consume (best-effort).
         * If <= 0, selector derives a safe budget from the target ELF (.eh_frame size and arena u16 header).
         */
        final int arenaBudgetBytes;

        Options(int arenaBudgetBytes) {
            this.arenaBudgetBytes = arenaBudgetBytes;
        }

        static Options fromSystemProperties() {
            // Optional user override: -Dawdp.arenaBudgetBytes=12345
            int budget = 0;
            try {
                String v = System.getProperty("awdp.arenaBudgetBytes", "0");
                budget = Integer.parseInt(v.trim());
            } catch (Exception ignored) {
                budget = 0;
            }
            return new Options(budget);
        }
    }

    private static final class StorageKey {
        final long baseElfVaddr;
        final long offset;
        final int indirectionDepth;

        StorageKey(long baseElfVaddr, long offset, int indirectionDepth) {
            this.baseElfVaddr = baseElfVaddr;
            this.offset = offset;
            this.indirectionDepth = indirectionDepth;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof StorageKey)) {
                return false;
            }
            StorageKey other = (StorageKey) o;
            return baseElfVaddr == other.baseElfVaddr && offset == other.offset && indirectionDepth == other.indirectionDepth;
        }

        @Override
        public int hashCode() {
            long h = baseElfVaddr ^ (baseElfVaddr >>> 33);
            h = h * 31 + offset;
            h = h * 31 + (long) indirectionDepth;
            return (int) (h ^ (h >>> 32));
        }
    }

    /**
     * Patch-stage decision builder (mutable during selection), NOT a PatchPlan.
     */
    private static final class PatchDecisionBuilder {
        PatchPlan.SelectionStatus selectionStatus;
        String dropReason;
        String dropDetail;
        RejectReason structuredRejectReason;
        int estimatedCost;

        // P3(V2) additive: explanation assets (NOT serialized, NOT used for logic).
        final java.util.ArrayList<Evidence> decisionEvidence = new java.util.ArrayList<>();

        long storageKeyBaseElfVaddr;
        long storageKeyOffset;
        int storageKeyIndirectionDepth;

        PatchPlan[] mergedCandidates;
        int mergedFromCandidates;

        void addDecisionEvidence(Evidence e) {
            if (e == null) {
                return;
            }
            if (decisionEvidence.size() >= EvidenceLimits.MAX_EVIDENCE_PER_DECISION) {
                return; // silent drop
            }
            String key = evidenceKey(e);
            for (Evidence existing : decisionEvidence) {
                if (existing != null && evidenceKey(existing).equals(key)) {
                    return;
                }
            }
            decisionEvidence.add(e);
        }

        private static String evidenceKey(Evidence e) {
            if (e instanceof CallsiteEvidence c) {
                return "callsite|" + c.function + "|" + c.address;
            }
            if (e instanceof BudgetEvidence be) {
                return "budget|" + be.kind + "|" + be.expected + "|" + be.actual;
            }
            if (e instanceof HeuristicEvidence he) {
                return "heuristic|" + he.rule + "|" + (he.note != null ? he.note : "");
            }
            if (e instanceof DataFlowEvidence df) {
                return "dataflow|" + df.source + "|" + df.target + "|" + df.path;
            }
            if (e instanceof BoundsEvidence b) {
                return "bounds|" + b.destSize + "|" + b.maxSafeLen + "|" + b.overflow;
            }
            return e.getClass().getName();
        }

        PatchDecision freeze() {
            return new PatchDecision(selectionStatus, dropReason, dropDetail, structuredRejectReason, estimatedCost,
                    storageKeyBaseElfVaddr, storageKeyOffset, storageKeyIndirectionDepth,
                    mergedCandidates, mergedFromCandidates, decisionEvidence);
        }
    }

    private static RejectReason structuredReason(String dropReason, Map<String, Object> detail) {
        RejectCode code = mapRejectCode(dropReason);
        return new RejectReason(code, detail);
    }

    private static RejectReason structuredReason(String dropReason) {
        RejectCode code = mapRejectCode(dropReason);
        return new RejectReason(code, null);
    }

    private static RejectCode mapRejectCode(String dropReason) {
        if (dropReason == null || dropReason.isBlank()) {
            return RejectCode.UNKNOWN;
        }
        String r = dropReason.trim();
        if ("arena_budget_exceeded".equals(r)) {
            return RejectCode.ARENA_BUDGET_EXCEEDED;
        }
        if ("dedup_same_global_slot".equals(r)) {
            return RejectCode.DEDUP_SAME_GLOBAL_SLOT;
        }
        if ("merged_into_one_payload".equals(r)) {
            return RejectCode.MERGED_INTO_ONE_PAYLOAD;
        }
        if ("ARENA_CORRUPT".equals(r)) {
            return RejectCode.ARENA_CORRUPT;
        }
        return RejectCode.UNKNOWN;
    }

    /**
     * Selects patch plans for apply without mutating {@link PatchPlan}.
     *
     * <p>The returned list contains a decision for each non-null input plan.
     */
    static List<SelectedPatchPlan> select(File currentElf, List<PatchPlan> plans, Options options) throws IOException {
        if (plans == null || plans.isEmpty()) {
            return Collections.emptyList();
        }
        if (options == null) {
            options = new Options(0);
        }

        java.util.IdentityHashMap<PatchPlan, PatchDecisionBuilder> decisions = new java.util.IdentityHashMap<>();
        java.util.function.Function<PatchPlan, PatchDecisionBuilder> decisionFor = (PatchPlan p) -> {
            PatchDecisionBuilder decision = decisions.get(p);
            if (decision == null) {
                decision = new PatchDecisionBuilder();
                decisions.put(p, decision);
            }
            return decision;
        };

        ArenaBudget budget = resolveArenaBudget(currentElf, options.arenaBudgetBytes);

        ElfBinary elfForCost = null;
        ElfBinary.Section ehFrameForCost = null;
        EhFramePatchArena.ArenaBounds boundsForCost = null;
        if (currentElf != null) {
            try {
                elfForCost = ElfBinary.parse(currentElf.toPath());
                ehFrameForCost = elfForCost.findSection(".eh_frame");
                if (ehFrameForCost != null) {
                    boundsForCost = EhFramePatchArena.computeBounds(elfForCost, ehFrameForCost);
                }
            } catch (Throwable ignored) {
                elfForCost = null;
                ehFrameForCost = null;
                boundsForCost = null;
            }
        }

        java.util.IdentityHashMap<PatchPlan, ArenaCostEstimate> costBreakdown = new java.util.IdentityHashMap<>();

        // Phase 1: stability filter + compute keys/costs.
        List<PatchPlan> candidates = new ArrayList<>();
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }

            PatchDecisionBuilder decision = decisionFor.apply(p);

            ArenaCostEstimate est = estimateArenaCostBytesPrecise(currentElf, elfForCost, ehFrameForCost, boundsForCost, p);
            if (est != null) {
                decision.estimatedCost = Math.max(0, est.totalBytes);
                costBreakdown.put(p, est);
            } else {
                decision.estimatedCost = estimateArenaCostBytes(p);
            }

            StabilityDecision stab = assessStabilityForGlobalPtrPatches(p);
            if (!stab.stable) {
                decision.selectionStatus = PatchPlan.SelectionStatus.UNSTABLE;
                decision.dropReason = stab.reason;
                decision.structuredRejectReason = structuredReason(stab.reason);
                // P3(V2) evidence (additive; not used for logic).
                decision.addDecisionEvidence(new HeuristicEvidence(
                        "unstable_plan",
                        stab.reason,
                        new EvidenceOrigin("selector", p.hookElfVaddr, "stability_filter")));
                continue;
            }

            // If it's a global-slot patch, compute storage key so we can dedupe.
            StorageKey key = computeStorageKeyIfApplicable(p);
            if (key != null) {
                decision.storageKeyBaseElfVaddr = key.baseElfVaddr;
                decision.storageKeyOffset = key.offset;
                decision.storageKeyIndirectionDepth = key.indirectionDepth;
            }

            candidates.add(p);
        }

        int droppedUnstable = 0;
        for (PatchPlan p : plans) {
            PatchDecisionBuilder decision = p != null ? decisions.get(p) : null;
            if (decision != null && decision.selectionStatus == PatchPlan.SelectionStatus.UNSTABLE) {
                droppedUnstable++;
            }
        }

        // Phase 2: de-duplicate by storage slot key (GLOBAL slot only).
        Map<StorageKey, PatchPlan> bestByKey = new HashMap<>();
        for (PatchPlan p : candidates) {
            StorageKey key = computeStorageKeyIfApplicable(p);
            if (key == null) {
                // Non-global-slot patches are not deduped.
                bestByKey.put(nullKeyForIdentity(p), p);
                continue;
            }

            PatchPlan existing = bestByKey.get(key);
            if (existing == null) {
                bestByKey.put(key, p);
                continue;
            }

            // Prefer lower cost; tie-break by lower hook address (deterministic).
            int a = Math.max(0, decisionFor.apply(p).estimatedCost);
            int b = Math.max(0, decisionFor.apply(existing).estimatedCost);
            boolean takeNew = a < b || (a == b && p.hookElfVaddr < existing.hookElfVaddr);
            if (takeNew) {
                PatchDecisionBuilder decisionExisting = decisionFor.apply(existing);
                decisionExisting.selectionStatus = PatchPlan.SelectionStatus.DROPPED_DUPLICATE;
                decisionExisting.dropReason = "dedup_same_global_slot";
                decisionExisting.structuredRejectReason = structuredReason("dedup_same_global_slot", Map.of(
                        "storageKeyBaseElfVaddr", key.baseElfVaddr,
                        "storageKeyOffset", key.offset,
                        "storageKeyIndirectionDepth", key.indirectionDepth
                ));
                // P3(V2) evidence (additive; not used for logic).
                decisionExisting.addDecisionEvidence(new HeuristicEvidence(
                    "dedup_same_global_slot",
                    "keptHook=0x" + Long.toHexString(p.hookElfVaddr) + " keyBase=0x" + Long.toHexString(key.baseElfVaddr) + " off=" + key.offset + " depth=" + key.indirectionDepth,
                    new EvidenceOrigin("selector", existing.hookElfVaddr, "dedupe")));
                bestByKey.put(key, p);
            } else {
                PatchDecisionBuilder decisionNew = decisionFor.apply(p);
                decisionNew.selectionStatus = PatchPlan.SelectionStatus.DROPPED_DUPLICATE;
                decisionNew.dropReason = "dedup_same_global_slot";
                decisionNew.structuredRejectReason = structuredReason("dedup_same_global_slot", Map.of(
                        "storageKeyBaseElfVaddr", key.baseElfVaddr,
                        "storageKeyOffset", key.offset,
                        "storageKeyIndirectionDepth", key.indirectionDepth
                ));
                // P3(V2) evidence (additive; not used for logic).
                decisionNew.addDecisionEvidence(new HeuristicEvidence(
                    "dedup_same_global_slot",
                    "keptHook=0x" + Long.toHexString(existing.hookElfVaddr) + " keyBase=0x" + Long.toHexString(key.baseElfVaddr) + " off=" + key.offset + " depth=" + key.indirectionDepth,
                    new EvidenceOrigin("selector", p.hookElfVaddr, "dedupe")));
            }
        }

        int droppedDup = 0;
        for (PatchPlan p : candidates) {
            PatchDecisionBuilder decision = p != null ? decisions.get(p) : null;
            if (decision != null && decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_DUPLICATE) {
                droppedDup++;
            }
        }

        // Flatten deduped set, preserving original encounter order deterministically.
        List<PatchPlan> deduped = new ArrayList<>();
        for (PatchPlan p : candidates) {
            PatchDecisionBuilder decision = decisions.get(p);
            if (decision != null && (decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_DUPLICATE || decision.selectionStatus == PatchPlan.SelectionStatus.UNSTABLE)) {
                continue;
            }
            StorageKey key = computeStorageKeyIfApplicable(p);
            PatchPlan chosen;
            if (key == null) {
                chosen = bestByKey.get(nullKeyForIdentity(p));
            } else {
                chosen = bestByKey.get(key);
            }
            if (chosen == p && !deduped.contains(p)) {
                deduped.add(p);
            }
        }

        // Phase 2.5: merge compatible GLOBAL_PTR clear-after-free plans into a single applied patch.
        // This is a patch-stage-only optimization to reduce arena usage while keeping analysis unchanged.
        deduped = mergeGlobalPtrClearPlans(currentElf, elfForCost, ehFrameForCost, boundsForCost, deduped, costBreakdown, decisions);

        // Phase 3: arena budget trimming.
        int remaining = budget.additionalBudgetBytes;
        boolean arenaCorrupt = budget.arenaCorrupt;
        List<PatchPlan> selected = new ArrayList<>();
        int droppedBudget = 0;

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[selector][budget] usableRemaining=" + budget.budgetRemainingUsable +
                    " theoreticalRemaining=" + budget.budgetRemainingTheoretical +
                    " headerBytes=" + ARENA_HEADER_SIZE +
                    " perEntryHeaderBytes=" + ARENA_ENTRY_HEADER_SIZE +
                    (budget.looksPatched ? " looksPatched=true" : "") +
                    (budget.arenaCorrupt ? (" arenaCorrupt=true reason='" + budget.corruptReason + "'") : ""));

            for (PatchPlan p : deduped) {
                ArenaCostEstimate est = costBreakdown.get(p);
                if (est != null) {
                    if (p.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && p.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR && p.clearWidthBytes == 8) {
                        int entryHeader = ARENA_ENTRY_HEADER_SIZE;
                        int payloadBytes = Math.max(0, est.totalBytes - est.alignmentWasteBytes - entryHeader);
                        System.err.println("[selector][planCost] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                                " kind=" + p.kind +
                                " total=" + est.totalBytes +
                                " breakdown(header=0 entryHeader=" + entryHeader +
                                " dispatcher=0 body=" + payloadBytes + " node=0" +
                                " alignWaste=" + est.alignmentWasteBytes + ")" +
                                " patchSize(" + est.startPatchSize + "->" + est.endPatchSize + ")");
                    } else {
                        System.err.println("[selector][planCost] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                                " kind=" + p.kind +
                                " total=" + est.totalBytes +
                                " breakdown(disp=" + est.dispatcherBytes + (est.dispatcherReused ? ",reused" : "") +
                                " body=" + est.bodyBytes + (est.bodyReused ? ",reused" : "") +
                                " node=" + est.nodeBytes + (est.nodeReused ? ",reused" : "") +
                                ")" +
                                " alignmentWaste=" + est.alignmentWasteBytes +
                                " patchSize(" + est.startPatchSize + "->" + est.endPatchSize + ")");
                    }
                } else {
                    System.err.println("[selector][planCost] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                            " kind=" + p.kind +
                            " total=" + p.estimatedCost +
                            " breakdown=<fallback>");
                }
            }
        }
        for (PatchPlan p : deduped) {
            PatchDecisionBuilder decision = decisionFor.apply(p);
            int cost = Math.max(0, decision.estimatedCost);
            if (cost == 0) {
                decision.selectionStatus = PatchPlan.SelectionStatus.SELECTED;
                selected.add(p);
                continue;
            }
            if (cost > remaining) {
                decision.selectionStatus = PatchPlan.SelectionStatus.DROPPED_BY_BUDGET;
                decision.dropReason = arenaCorrupt ? "ARENA_CORRUPT" : "arena_budget_exceeded";
                if (arenaCorrupt) {
                    decision.structuredRejectReason = structuredReason("ARENA_CORRUPT", (budget.corruptReason != null && !budget.corruptReason.isBlank())
                            ? Map.of("corruptReason", budget.corruptReason)
                            : null);
                } else {
                    decision.structuredRejectReason = structuredReason("arena_budget_exceeded", Map.of(
                            "estimatedCost", cost,
                            "arenaRemainingUsable", remaining,
                            "budgetRemainingUsable", budget.budgetRemainingUsable
                    ));
                }
                // P3(V2) evidence (additive; not used for logic).
                decision.addDecisionEvidence(new BudgetEvidence(
                        "arena",
                        cost,
                        remaining,
                        new EvidenceOrigin("selector", p.hookElfVaddr, decision.dropReason)));
                decision.addDecisionEvidence(new HeuristicEvidence(
                        decision.dropReason,
                        "cost=" + cost + " remaining=" + remaining,
                        new EvidenceOrigin("selector", p.hookElfVaddr, "budget")));
                if (!arenaCorrupt) {
                    ArenaCostEstimate est = costBreakdown.get(p);
                    decision.dropDetail = formatArenaBudgetRejectDetail(budget, remaining, cost, est);
                } else if (budget.corruptReason != null && !budget.corruptReason.isBlank()) {
                    decision.dropDetail = "arena_corrupt_reason=\"" + budget.corruptReason + "\"";
                }
                droppedBudget++;
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[selector][drop] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                            " kind=" + p.kind +
                            " cost=" + cost +
                            " remaining=" + remaining +
                            " reason=" + decision.dropReason);
                }
                continue;
            }
            remaining -= cost;
            decision.selectionStatus = PatchPlan.SelectionStatus.SELECTED;
            selected.add(p);
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[selector][pick] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                        " kind=" + p.kind +
                        " cost=" + cost +
                        " remainingAfter=" + remaining);
            }
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[selector] input=" + plans.size() +
                    " stable=" + candidates.size() +
                    " selected=" + selected.size() +
                    " droppedUnstable=" + droppedUnstable +
                    " droppedDup=" + droppedDup +
                    " droppedBudget=" + droppedBudget +
                    " budgetRemainingTheoretical=" + budget.budgetRemainingTheoretical +
                    " budgetRemainingUsable=" + budget.budgetRemainingUsable +
                    " budgetRemainingUsableAfter=" + remaining +
                    (budget.looksPatched ? " looksPatched=true" : "") +
                    (budget.arenaCorrupt ? (" arenaCorrupt=true reason='" + budget.corruptReason + "' (forcing usable=0)") : ""));
            for (PatchPlan p : selected) {
                PatchDecisionBuilder decision = decisions.get(p);
                System.err.println("[selector][selected] kind=" + p.kind +
                        " hook=0x" + Long.toHexString(p.hookElfVaddr) +
                        " key=(0x" + Long.toHexString(decision != null ? decision.storageKeyBaseElfVaddr : 0) + "+0x" + Long.toHexString(decision != null ? decision.storageKeyOffset : 0) +
                        ",d=" + (decision != null ? decision.storageKeyIndirectionDepth : 0) + ")" +
                        " cost=" + (decision != null ? decision.estimatedCost : 0));
            }
        }

        // Emit immutable decisions for all input plans (in the original order).
        List<SelectedPatchPlan> out = new ArrayList<>();
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }
            PatchDecisionBuilder decision = decisionFor.apply(p);
            out.add(new SelectedPatchPlan(p, decision.freeze()));
        }
        return out;
    }

    private static List<PatchPlan> mergeGlobalPtrClearPlans(File currentElf,
                                                           ElfBinary elf,
                                                           ElfBinary.Section ehFrame,
                                                           EhFramePatchArena.ArenaBounds bounds,
                                                           List<PatchPlan> deduped,
                                                           java.util.IdentityHashMap<PatchPlan, ArenaCostEstimate> costBreakdown,
                                                           java.util.IdentityHashMap<PatchPlan, PatchDecisionBuilder> decisions) {
        if (deduped == null || deduped.size() < 2) {
            return deduped;
        }

        // Group by free target so merged payload can safely encode a single free() call target.
        Map<Long, List<PatchPlan>> groups = new LinkedHashMap<>();
        for (PatchPlan p : deduped) {
            if (!isMergeEligibleGlobalPtrClear(p, decisions)) {
                continue;
            }
            groups.computeIfAbsent(p.freeElfVaddr, k -> new ArrayList<>()).add(p);
        }

        boolean anyMerged = false;
        for (Map.Entry<Long, List<PatchPlan>> e : groups.entrySet()) {
            List<PatchPlan> g = e.getValue();
            if (g == null || g.size() < 2) {
                continue;
            }
            anyMerged = true;

            // Deterministic leader: lowest hook.
            PatchPlan leader = g.get(0);
            for (PatchPlan p : g) {
                if (p.hookElfVaddr < leader.hookElfVaddr) {
                    leader = p;
                }
            }

            // Capture original costs for evidence before we overwrite leader's estimate.
            int sumOld = 0;
            java.util.IdentityHashMap<PatchPlan, ArenaCostEstimate> originalEstimates = new java.util.IdentityHashMap<>();
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[selector][merge] kind=GLOBAL_NULLIFY_AFTER_FREE groupFree=0x" + Long.toHexString(e.getKey()) +
                        " candidates=" + g.size());
            }
            for (PatchPlan p : g) {
                ArenaCostEstimate est = costBreakdown.get(p);
                if (est != null) {
                    originalEstimates.put(p, est);
                }
                int total = est != null ? est.totalBytes : p.estimatedCost;
                sumOld += Math.max(0, total);
                if (DebugFlags.PATCH_DEBUG) {
                    if (est != null) {
                        int entryHeader = ARENA_ENTRY_HEADER_SIZE;
                        int payloadBytes = Math.max(0, est.totalBytes - est.alignmentWasteBytes - entryHeader);
                        System.err.println("[selector][mergeCandidateCost] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                                " slot=0x" + Long.toHexString(p.globalPtrElfVaddr) +
                                " total=" + est.totalBytes +
                                " breakdown(header=0 entryHeader=" + entryHeader +
                                " dispatcher=0 body=" + payloadBytes + " node=0" +
                                " alignWaste=" + est.alignmentWasteBytes + ")");
                    } else {
                        System.err.println("[selector][mergeCandidateCost] hook=0x" + Long.toHexString(p.hookElfVaddr) +
                                " slot=0x" + Long.toHexString(p.globalPtrElfVaddr) +
                                " total=" + p.estimatedCost + " breakdown=<fallback>");
                    }
                }
            }

            // Mark merge metadata on the leader; drop other candidates (but keep them for reporting).
            PatchPlan[] merged = g.toArray(new PatchPlan[0]);
            PatchDecisionBuilder leaderDecision = decisions.get(leader);
            if (leaderDecision == null) {
                leaderDecision = new PatchDecisionBuilder();
                decisions.put(leader, leaderDecision);
            }
            leaderDecision.mergedCandidates = merged;
            leaderDecision.mergedFromCandidates = g.size();
            // P3(V2) evidence (additive; not used for logic).
            leaderDecision.addDecisionEvidence(new HeuristicEvidence(
                    "merged_payload_leader",
                    "mergedFrom=" + g.size(),
                    new EvidenceOrigin("selector", leader.hookElfVaddr, "merge")));
            for (PatchPlan p : g) {
                if (p == leader) {
                    continue;
                }
                PatchDecisionBuilder decision = decisions.get(p);
                if (decision == null) {
                    decision = new PatchDecisionBuilder();
                    decisions.put(p, decision);
                }
                decision.selectionStatus = PatchPlan.SelectionStatus.DROPPED_DUPLICATE;
                decision.dropReason = "merged_into_one_payload";
                decision.structuredRejectReason = structuredReason("merged_into_one_payload", Map.of(
                    "leaderHookElfVaddr", leader.hookElfVaddr
                ));
                // P3(V2) evidence (additive; not used for logic).
                decision.addDecisionEvidence(new HeuristicEvidence(
                        "merged_into_one_payload",
                        "leaderHook=0x" + Long.toHexString(leader.hookElfVaddr),
                        new EvidenceOrigin("selector", p.hookElfVaddr, "merge")));
            }

            // Re-estimate leader as merged (single entry, multi-stub payload).
            PatchPlan tmpMerged = new PatchPlan(leader);
            tmpMerged.mergedCandidates = merged;
            tmpMerged.mergedFromCandidates = g.size();
            ArenaCostEstimate mergedEst = estimateArenaCostBytesPrecise(currentElf, elf, ehFrame, bounds, tmpMerged);
            if (mergedEst != null) {
                leaderDecision.estimatedCost = Math.max(0, mergedEst.totalBytes);
                costBreakdown.put(leader, mergedEst);
            }

            if (DebugFlags.PATCH_DEBUG) {
                ArenaCostEstimate est = costBreakdown.get(leader);
                int mergedTotal = est != null ? est.totalBytes : leaderDecision.estimatedCost;
                int saved = Math.max(0, sumOld - mergedTotal);

                int entryHeader = ARENA_ENTRY_HEADER_SIZE;

                int oldEntryHeaderTotal = 0;
                int oldAlignWasteTotal = 0;
                int oldPayloadTotal = 0;
                for (PatchPlan p : g) {
                    ArenaCostEstimate ce = originalEstimates.get(p);
                    if (ce == null) {
                        continue;
                    }
                    oldEntryHeaderTotal += entryHeader;
                    oldAlignWasteTotal += Math.max(0, ce.alignmentWasteBytes);
                    oldPayloadTotal += Math.max(0, ce.totalBytes - ce.alignmentWasteBytes - entryHeader);
                }

                int mergedAlignWaste = 0;
                int mergedPayload = 0;
                int mergedEntryHeaderTotal = 0;
                if (est != null) {
                    mergedEntryHeaderTotal = entryHeader;
                    mergedAlignWaste = Math.max(0, est.alignmentWasteBytes);
                    mergedPayload = Math.max(0, est.totalBytes - est.alignmentWasteBytes - entryHeader);
                }

                int savedEntryHeader = Math.max(0, oldEntryHeaderTotal - mergedEntryHeaderTotal);
                int savedAlignWaste = Math.max(0, oldAlignWasteTotal - mergedAlignWaste);
                int savedPayload = Math.max(0, oldPayloadTotal - mergedPayload);

                System.err.println("[selector][mergeResult] leaderHook=0x" + Long.toHexString(leader.hookElfVaddr) +
                        " mergedTotal=" + mergedTotal + " sumOld=" + sumOld + " savedBytes=" + saved);
                System.err.println("[selector][mergeConclusion] if_merge_into_one_entry_savedBytes=" + saved +
                        " (entryHeader=" + savedEntryHeader + ",alignWaste=" + savedAlignWaste + ",payload=" + savedPayload + ")");
            }
        }

        if (!anyMerged) {
            return deduped;
        }

        // Rebuild list: keep leader (merged) and all non-eligible plans; keep merged-away plans out of
        // the budget candidate list (they already have DROPPED_DUPLICATE status for reporting).
        List<PatchPlan> out = new ArrayList<>();
        for (PatchPlan p : deduped) {
            if (p == null) {
                continue;
            }
            PatchDecisionBuilder decision = decisions.get(p);
            if (decision != null && decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_DUPLICATE &&
                    "merged_into_one_payload".equals(decision.dropReason)) {
                continue;
            }
            out.add(p);
        }
        return out;
    }

    private static boolean isMergeEligibleGlobalPtrClear(PatchPlan p, java.util.IdentityHashMap<PatchPlan, PatchDecisionBuilder> decisions) {
        if (p == null) {
            return false;
        }
        if (p.kind != PatchPlan.Kind.FREE_SLOT_CLEAR) {
            return false;
        }
        if (p.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            return false;
        }
        if (p.clearWidthBytes != 8) {
            return false;
        }
        // Only merge non-merged leaf plans.
        PatchDecisionBuilder decision = decisions != null ? decisions.get(p) : null;
        if (decision == null) {
            return true;
        }
        return decision.mergedCandidates == null && decision.mergedFromCandidates == 0;
    }

    private static ArenaCostEstimate estimateArenaCostBytesPrecise(File currentElf,
                                                                  ElfBinary elf,
                                                                  ElfBinary.Section ehFrame,
                                                                  EhFramePatchArena.ArenaBounds bounds,
                                                                  PatchPlan p) {
        if (currentElf == null || elf == null || ehFrame == null || bounds == null || p == null) {
            return null;
        }
        // Only compute precise arena costs for arena-consuming plan kinds.
        if (p.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return PrintfAutoPatcher.estimateArenaBytes(currentElf, elf, ehFrame, bounds, p);
        }
        if (p.kind == PatchPlan.Kind.READ_CLAMP_IMM) {
            return new ArenaCostEstimate(0, 0, 0, 0, 0, true, true, true, 0, 0);
        }
        if (p.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            int bodySize = Math.max(0, p.shellcodeSizeBytes);
            return estimateSingleEntryArenaBytes(currentElf, ehFrame, bounds, bodySize);
        }

        if (p.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
            p.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
            p.kind == PatchPlan.Kind.GETS_TO_READ ||
            p.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
            p.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            int bodySize = StackOverflowAutoPatcher.previewChainedBodySizeBytes(p);
            if (bodySize <= 0) {
                return null;
            }
            return estimateSingleEntryArenaBytes(currentElf, ehFrame, bounds, bodySize);
        }

        // Default arena-using patcher: dangling pointer free() family.
        return FreeCallAutoPatcher.estimateArenaBytes(currentElf, elf, ehFrame, bounds, p);
    }

    private static ArenaCostEstimate estimateSingleEntryArenaBytes(File currentElf,
                                                                   ElfBinary.Section ehFrame,
                                                                   EhFramePatchArena.ArenaBounds bounds,
                                                                   int payloadSize) {
        if (currentElf == null || ehFrame == null || bounds == null || payloadSize <= 0) {
            return null;
        }
        try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(currentElf.toPath(), java.nio.file.StandardOpenOption.READ)) {
            EhFramePatchArena.ArenaInspection ins = EhFramePatchArena.inspect(ch, ehFrame, bounds);
            if (ins.corrupt) {
                return null;
            }
            int start = ins.headerPresent ? ins.patchSize : 8;
            int entryOff = (start + 15) & ~15;
            int alignWaste = Math.max(0, entryOff - start);
            long endL = (long) entryOff + 16L + (long) payloadSize;
            if (endL > Integer.MAX_VALUE) {
                return null;
            }
            int end = (int) endL;
            int total = end - start;
            return new ArenaCostEstimate(total, 0, total, 0, alignWaste,
                    true, false, true, start, end);
        } catch (Exception ex) {
            return null;
        }
    }

    private static StorageKey nullKeyForIdentity(PatchPlan p) {
        // For non-deduped patches, provide a unique map key per plan.
        // We use hook+resume+kind to be deterministic and avoid collisions.
        long base = p.hookElfVaddr ^ (p.resumeElfVaddr << 1) ^ (PatchPlan.stableKindCode(p.kind) << 48);
        return new StorageKey(base, 0, 0);
    }

    private static final class StabilityDecision {
        final boolean stable;
        final String reason;

        StabilityDecision(boolean stable, String reason) {
            this.stable = stable;
            this.reason = reason;
        }

        static StabilityDecision ok() {
            return new StabilityDecision(true, null);
        }

        static StabilityDecision no(String reason) {
            return new StabilityDecision(false, reason);
        }
    }

    /**
     * Stability rule (only for global pointer-table style patches):
     * - Must be FREE_SLOT_CLEAR + BY_GLOBAL_PTR.
     * - base (globalPtrElfVaddr) must be present and constant.
     * - offset must be constant (we model it as 0 here because planner already folded it).
     *
     * Other patch kinds/modes are left untouched (treated as stable here).
     */
    private static StabilityDecision assessStabilityForGlobalPtrPatches(PatchPlan p) {
        if (p == null) {
            return StabilityDecision.no("missing_plan");
        }
        if (p.kind != PatchPlan.Kind.FREE_SLOT_CLEAR) {
            return StabilityDecision.ok();
        }

        // Only apply this strict stability filter to the global-slot clear variant.
        if (p.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            return StabilityDecision.ok();
        }

        if (p.globalPtrElfVaddr <= 0) {
            return StabilityDecision.no("missing_or_invalid_global_ptr_addr");
        }
        if (p.clearWidthBytes != 8) {
            return StabilityDecision.no("unsupported_clear_width");
        }

        // Defensive: if header/callsite normalization is broken, drop early.
        if (p.hookElfVaddr <= 0 || p.resumeElfVaddr <= 0) {
            return StabilityDecision.no("invalid_hook_or_resume_vaddr");
        }

        return StabilityDecision.ok();
    }

    private static StorageKey computeStorageKeyIfApplicable(PatchPlan p) {
        if (p == null) {
            return null;
        }

        // Only de-dupe global-slot clears where we have a stable, constant slot address.
        if (p.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && p.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            long base = p.globalPtrElfVaddr;
            long off = 0;
            int depth = 0;
            return new StorageKey(base, off, depth);
        }

        return null;
    }

    private static int estimateArenaCostBytes(PatchPlan p) {
        if (p == null) {
            return 0;
        }

        // Conservative: assume dispatcher + patch body + node are all new allocations.
        // Each arena entry costs: align(ENTRY_HEADER + payload, 16).
        // Note: READ_CLAMP_IMM may not use the arena (instruction rewrite), so we return 0.
        if (p.kind == PatchPlan.Kind.READ_CLAMP_IMM) {
            return 0;
        }
        if (p.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            int body = p.shellcodeSizeBytes;
            return body > 0 ? align16(16 + body) : 0;
        }

        int body = p.shellcodeSizeBytes;
        if (body <= 0) {
            // For kinds that don't use shellcode, treat as zero arena cost.
            // (PRINTF/FREE_SLOT_CLEAR always set shellcodeSizeBytes in current implementation.)
            return 0;
        }

        int dispatcher = PatchChainManager.DISPATCHER_SIZE;
        int node = PatchChainManager.ARENA_NODE_PAYLOAD_SIZE;

        return align16(16 + dispatcher) + align16(16 + body) + align16(16 + node);
    }

    private static int align16(int n) {
        int mask = 15;
        return (n + mask) & ~mask;
    }

    private static final class ArenaBudget {
        final int additionalBudgetBytes;
        final int budgetRemainingTheoretical;
        final int budgetRemainingUsable;
        final int ehFrameSizeBytes;
        final int hardMaxUsable;
        final int hardMaxTheoretical;
        final int currentPatchSize;
        final int budgetOverrideBytes;
        final boolean looksPatched;
        final boolean arenaCorrupt;
        final String corruptReason;

        ArenaBudget(int additionalBudgetBytes,
                    int budgetRemainingTheoretical,
                    int budgetRemainingUsable,
                int ehFrameSizeBytes,
                int hardMaxUsable,
                int hardMaxTheoretical,
                int currentPatchSize,
                int budgetOverrideBytes,
                    boolean looksPatched,
                    boolean arenaCorrupt,
                    String corruptReason) {
            this.additionalBudgetBytes = additionalBudgetBytes;
            this.budgetRemainingTheoretical = budgetRemainingTheoretical;
            this.budgetRemainingUsable = budgetRemainingUsable;
            this.ehFrameSizeBytes = ehFrameSizeBytes;
            this.hardMaxUsable = hardMaxUsable;
            this.hardMaxTheoretical = hardMaxTheoretical;
            this.currentPatchSize = currentPatchSize;
            this.budgetOverrideBytes = budgetOverrideBytes;
            this.looksPatched = looksPatched;
            this.arenaCorrupt = arenaCorrupt;
            this.corruptReason = corruptReason;
        }
    }

    private static ArenaBudget resolveArenaBudget(File currentElf, int budgetOverride) throws IOException {
        if (currentElf == null) {
            // Fallback: allow nothing that would touch arena.
            int b = budgetOverride > 0 ? budgetOverride : 0;
            int cap = Math.max(0, b);
            return new ArenaBudget(cap, cap, cap,
                    0, 0, 0, 0, budgetOverride,
                    false, false, null);
        }

        // Derive safe remaining bytes from:
        // - .eh_frame size
        // - arena header is u16 (max 0xffff)
        // - current arena patch_size (from header if present)
        int remainingUsableRaw = 0;
        int remainingTheoreticalRaw = 0;
        int ehFrameSizeBytes = 0;
        int hardMaxUsable = 0;
        int hardMaxTheoretical = 0;
        int currentSize = 0;
        boolean looksPatched = false;
        boolean arenaCorrupt = false;
        String corruptReason = null;
        ElfBinary elf = ElfBinary.parse(currentElf.toPath());
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null || ehFrame.size <= 0 || ehFrame.size > Integer.MAX_VALUE) {
            remainingUsableRaw = 0;
            remainingTheoreticalRaw = 0;
        } else {
            ehFrameSizeBytes = (int) ehFrame.size;
            EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
            hardMaxUsable = bounds != null ? bounds.hardMax : (int) Math.min(0xffffL, ehFrame.size);
            hardMaxTheoretical = bounds != null ? bounds.oldHardMax : (int) Math.min(0xffffL, ehFrame.size);

            try (FileChannel ch = FileChannel.open(currentElf.toPath(), StandardOpenOption.READ)) {
                ArenaHeaderPeek peek = peekArenaHeader(ch, ehFrame);
                looksPatched = peek.magicHit;
                currentSize = readAndValidateArenaPatchSize(ch, ehFrame, hardMaxUsable);
            } catch (IOException ex) {
                // Magic hit but sanity failed -> arena is corrupt; do not allow arena-consuming patches.
                looksPatched = true;
                arenaCorrupt = true;
                corruptReason = ex.getMessage();
                remainingUsableRaw = 0;
                remainingTheoreticalRaw = 0;
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[selector][arena] corrupt: " + ex.getMessage());
                }
                int cap = 0;
                return new ArenaBudget(cap, remainingTheoreticalRaw, remainingUsableRaw,
                        ehFrameSizeBytes, hardMaxUsable, hardMaxTheoretical, currentSize, budgetOverride,
                        looksPatched, arenaCorrupt, corruptReason);
            }

            remainingUsableRaw = Math.max(0, hardMaxUsable - currentSize);
            remainingTheoreticalRaw = Math.max(0, hardMaxTheoretical - currentSize);
        }

        int remainingUsable = remainingUsableRaw;
        if (budgetOverride > 0) {
            remainingUsable = Math.min(remainingUsable, budgetOverride);
        }
        return new ArenaBudget(Math.max(0, remainingUsable),
                Math.max(0, remainingTheoreticalRaw),
                Math.max(0, remainingUsableRaw),
                ehFrameSizeBytes,
                Math.max(0, hardMaxUsable),
                Math.max(0, hardMaxTheoretical),
                Math.max(0, currentSize),
                budgetOverride,
                looksPatched,
                arenaCorrupt,
                corruptReason);
    }

    private static String formatArenaBudgetRejectDetail(ArenaBudget budget,
                                                       int selectorRemainingBefore,
                                                       int planCostBytes,
                                                       ArenaCostEstimate est) {
        if (budget == null) {
            return "reject_id=ARENA_BUDGET_INSUFFICIENT";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("reject_id=ARENA_BUDGET_INSUFFICIENT");
        sb.append("\n");
        sb.append("eh_frame_size=").append(formatBytes(budget.ehFrameSizeBytes)).append("\n");
        sb.append("arena_current_patch_size=").append(formatBytes(budget.currentPatchSize)).append("\n");
        sb.append("arena_hard_max_usable=").append(formatBytes(budget.hardMaxUsable)).append("\n");
        sb.append("arena_hard_max_theoretical=").append(formatBytes(budget.hardMaxTheoretical)).append("\n");
        sb.append("arena_remaining_usable=").append(formatBytes(budget.budgetRemainingUsable)).append("\n");
        sb.append("arena_remaining_theoretical=").append(formatBytes(budget.budgetRemainingTheoretical)).append("\n");
        if (budget.budgetOverrideBytes > 0) {
            sb.append("arena_budget_override=").append(formatBytes(budget.budgetOverrideBytes)).append("\n");
        }
        sb.append("arena_budget_remaining_after_override=").append(formatBytes(budget.additionalBudgetBytes)).append("\n");
        sb.append("selector_remaining_before=").append(formatBytes(selectorRemainingBefore)).append("\n");
        sb.append("plan_estimated_cost=").append(formatBytes(planCostBytes));

        if (est != null) {
            sb.append("\n");
            sb.append("cost_breakdown_dispatcher=").append(formatBytes(est.dispatcherBytes)).append(est.dispatcherReused ? " (reused)" : "").append("\n");
            sb.append("cost_breakdown_body=").append(formatBytes(est.bodyBytes)).append(est.bodyReused ? " (reused)" : "").append("\n");
            sb.append("cost_breakdown_node=").append(formatBytes(est.nodeBytes)).append(est.nodeReused ? " (reused)" : "").append("\n");
            sb.append("cost_breakdown_alignment_waste=").append(formatBytes(est.alignmentWasteBytes)).append("\n");
            sb.append("arena_patch_size_before=").append(formatBytes(est.startPatchSize)).append("\n");
            sb.append("arena_patch_size_after=").append(formatBytes(est.endPatchSize));
        }

        return sb.toString();
    }

    private static String formatBytes(int n) {
        int v = Math.max(0, n);
        return v + " (0x" + Integer.toHexString(v) + ")";
    }

    private static final class ArenaHeaderPeek {
        final boolean magicHit;

        ArenaHeaderPeek(boolean magicHit) {
            this.magicHit = magicHit;
        }
    }

    private static ArenaHeaderPeek peekArenaHeader(FileChannel ch, ElfBinary.Section ehFrame) {
        if (ch == null || ehFrame == null) {
            return new ArenaHeaderPeek(false);
        }
        try {
            ByteBuffer hdr = ByteBuffer.allocate(4);
            if (ch.read(hdr, ehFrame.offset) != 4) {
                return new ArenaHeaderPeek(false);
            }
            hdr.flip();
            byte b0 = hdr.get();
            byte b1 = hdr.get();
            byte b2 = hdr.get();
            byte b3 = hdr.get();
            boolean hit = b0 == ARENA_MAGIC[0] && b1 == ARENA_MAGIC[1] && b2 == ARENA_MAGIC[2] && b3 == ARENA_MAGIC[3];
            return new ArenaHeaderPeek(hit);
        } catch (IOException ignored) {
            return new ArenaHeaderPeek(false);
        }
    }

    private static int readAndValidateArenaPatchSize(FileChannel ch, ElfBinary.Section ehFrame, int hardMax) throws IOException {
        if (ch == null || ehFrame == null) {
            throw new IOException("missing arena args");
        }
        if (hardMax < ARENA_HEADER_SIZE) {
            return hardMax;
        }

        ByteBuffer hdr = ByteBuffer.allocate(ARENA_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(hdr, ehFrame.offset) != ARENA_HEADER_SIZE) {
            // Short read: treat as no arena.
            return ARENA_HEADER_SIZE;
        }
        hdr.flip();
        byte[] magic = new byte[4];
        hdr.get(magic);
        boolean ok = magic[0] == ARENA_MAGIC[0] && magic[1] == ARENA_MAGIC[1] && magic[2] == ARENA_MAGIC[2] && magic[3] == ARENA_MAGIC[3];
        int patchIdx = Short.toUnsignedInt(hdr.getShort());
        int patchSize = Short.toUnsignedInt(hdr.getShort());
        if (!ok) {
            // No arena header present.
            return ARENA_HEADER_SIZE;
        }
        if (patchIdx < 0 || patchIdx > 0xffff) {
            throw new IOException("arena header idx invalid");
        }
        if (patchSize < ARENA_HEADER_SIZE) {
            throw new IOException("arena header size invalid");
        }
        if (patchSize > hardMax) {
            throw new IOException("arena header size out of bounds");
        }

        // Validate entry bounds up to patchSize so we fail early before applyPatch.
        long off = alignUp(ARENA_HEADER_SIZE, ARENA_ALIGN);
        while (off + ARENA_ENTRY_HEADER_SIZE <= patchSize) {
            EntryHeader e = readEntryHeader(ch, ehFrame, off);
            validateEntryBounds(patchSize, hardMax, off, e);
            off = alignUp(off + e.size, ARENA_ALIGN);
        }

        return patchSize;
    }

    private static final class EntryHeader {
        final int size;

        EntryHeader(int size) {
            this.size = size;
        }
    }

    private static EntryHeader readEntryHeader(FileChannel ch, ElfBinary.Section ehFrame, long entryOff) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(ARENA_ENTRY_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(buf, ehFrame.offset + entryOff) != ARENA_ENTRY_HEADER_SIZE) {
            throw new IOException("arena short read");
        }
        buf.flip();
        int size = Short.toUnsignedInt(buf.getShort());
        // skip entry_idx(u16), instance_id(u64), reserved(u32)
        return new EntryHeader(size);
    }

    private static void validateEntryBounds(int patchSize, int hardMax, long entryOff, EntryHeader e) throws IOException {
        if ((entryOff & (ARENA_ALIGN - 1)) != 0) {
            throw new IOException("arena entry not aligned");
        }
        if (e.size < ARENA_ENTRY_HEADER_SIZE) {
            throw new IOException("arena entry size invalid");
        }
        long end = entryOff + (long) e.size;
        if (end > patchSize) {
            throw new IOException("arena entry exceeds patch_size");
        }
        if (end > hardMax) {
            throw new IOException("arena entry exceeds .eh_frame bounds");
        }
    }

    private static long alignUp(long v, int align) {
        long mask = align - 1;
        return (v + mask) & ~mask;
    }

    private PatchPlanSelector() {
    }
}
