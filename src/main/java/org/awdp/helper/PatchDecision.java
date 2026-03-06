package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.RejectReason;

/**
 * Immutable patch-stage decision for a {@link PatchPlan}.
 *
 * <p>This is intentionally separated from {@link PatchPlan} so that analysis-stage
 * candidates are not polluted by patch-stage selector/budget/merge state.
 */
final class PatchDecision {

    final PatchPlan.SelectionStatus selectionStatus;
    final String dropReason;
    final String dropDetail;
    @Nullable
    final RejectReason structuredRejectReason;
    final int estimatedCost;

    final long storageKeyBaseElfVaddr;
    final long storageKeyOffset;
    final int storageKeyIndirectionDepth;

    final PatchPlan[] mergedCandidates;
    final int mergedFromCandidates;

    // P3(V2) additive: explanation assets (NOT serialized, NOT used for logic).
    final java.util.List<Evidence> decisionEvidence;

    PatchDecision(PatchPlan.SelectionStatus selectionStatus,
                 String dropReason,
                 String dropDetail,
                 RejectReason structuredRejectReason,
                 int estimatedCost,
                 long storageKeyBaseElfVaddr,
                 long storageKeyOffset,
                 int storageKeyIndirectionDepth,
                 PatchPlan[] mergedCandidates,
                 int mergedFromCandidates,
                 java.util.List<Evidence> decisionEvidence) {
        this.selectionStatus = selectionStatus;
        this.dropReason = dropReason;
        this.dropDetail = dropDetail;
        this.structuredRejectReason = structuredRejectReason;
        this.estimatedCost = estimatedCost;
        this.storageKeyBaseElfVaddr = storageKeyBaseElfVaddr;
        this.storageKeyOffset = storageKeyOffset;
        this.storageKeyIndirectionDepth = storageKeyIndirectionDepth;
        this.mergedCandidates = mergedCandidates != null ? mergedCandidates.clone() : null;
        this.mergedFromCandidates = mergedFromCandidates;
        if (decisionEvidence == null || decisionEvidence.isEmpty()) {
            this.decisionEvidence = java.util.Collections.emptyList();
        } else {
            this.decisionEvidence = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(decisionEvidence));
        }
    }

    static PatchDecision empty() {
        return new PatchDecision(null, null, null, null, 0, 0, 0, 0, null, 0, null);
    }

    boolean isSelected() {
        return selectionStatus == PatchPlan.SelectionStatus.SELECTED;
    }

    PatchDecision withAddedDecisionEvidence(Evidence e) {
        if (e == null) {
            return this;
        }
        java.util.List<Evidence> cur = this.decisionEvidence;
        int curSize = cur != null ? cur.size() : 0;
        if (curSize >= EvidenceLimits.MAX_EVIDENCE_PER_DECISION) {
            return this;
        }
        String key = evidenceKey(e);
        if (cur != null) {
            for (Evidence existing : cur) {
                if (existing != null && evidenceKey(existing).equals(key)) {
                    return this;
                }
            }
        }
        java.util.ArrayList<Evidence> next = new java.util.ArrayList<>(curSize + 1);
        if (cur != null && !cur.isEmpty()) {
            next.addAll(cur);
        }
        next.add(e);
        return new PatchDecision(selectionStatus, dropReason, dropDetail, structuredRejectReason, estimatedCost,
                storageKeyBaseElfVaddr, storageKeyOffset, storageKeyIndirectionDepth,
                mergedCandidates, mergedFromCandidates, next);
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
}
