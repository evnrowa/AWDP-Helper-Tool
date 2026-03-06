package org.awdp.helper.ui;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.*;

import java.util.ArrayList;
import java.util.List;

/**
 * P3.5(V2): Debug-only explain builder.
 *
 * <p>Hard rule: this is the ONLY place that chooses {@link ExplainLevel}.
 */
public final class ExplainBuilder {

    public static ExplainBundle explainFinding(ResultModel.Finding finding) {
        if (finding == null) {
            return new ExplainBundle(null);
        }

        ExplainLevel level = pickFindingLevel(finding);
        String title = buildFindingTitle(finding);

        List<String> lines = new ArrayList<>();
        if (finding.type != null) {
            lines.add("type=" + finding.type);
        }
        if (finding.function != null) {
            lines.add("function=" + finding.function);
        }
        if (finding.callAddress != null) {
            lines.add("call=" + finding.callAddress);
        }
        if (finding.section != null) {
            lines.add("section=" + finding.section);
        }
        if (finding.details instanceof StackOverflowDetails sd) {
            lines.add("callKind=" + sd.callKind);
            lines.add("destSize=" + sd.destSize);
            lines.add("lengthExpr=" + sd.lengthExpr);
            lines.add("userControlled=" + sd.userControlled);
            lines.add("maxSafeLen=" + sd.maxSafeLen);
        } else if (finding.details instanceof DanglingPointerDetails dp) {
            lines.add("freeAddress=0x" + Long.toHexString(dp.freeAddress));
            lines.add("storageKind=" + dp.storageKind);
            lines.add("escaped=" + dp.escaped);
        }

        if (finding.evidence != null && !finding.evidence.isEmpty()) {
            for (Evidence e : finding.evidence) {
                if (e == null) {
                    continue;
                }
                lines.add(renderEvidenceLine(e));
            }
        }

        List<ExplainEntry> entries = new ArrayList<>();
        entries.add(new ExplainEntry(level, title, lines));
        return new ExplainBundle(entries);
    }

    public static ExplainBundle explainDecision(UiPatchFacade.DecisionView decision) {
        if (decision == null) {
            return new ExplainBundle(null);
        }

        ExplainLevel level = pickDecisionLevel(decision);
        String title = buildDecisionTitle(decision);

        List<String> lines = new ArrayList<>();
        lines.add("status=" + decision.selectionStatus);
        if (decision.dropReason != null) {
            lines.add("dropReason=" + decision.dropReason);
        }
        if (decision.dropDetail != null) {
            lines.add("dropDetail=" + decision.dropDetail);
        }
        lines.add("estimatedCost=" + decision.estimatedCost);

        if (decision.decisionEvidence != null && !decision.decisionEvidence.isEmpty()) {
            for (Evidence e : decision.decisionEvidence) {
                if (e == null) {
                    continue;
                }
                lines.add(renderEvidenceLine(e));
            }
        }

        List<ExplainEntry> entries = new ArrayList<>();
        entries.add(new ExplainEntry(level, title, lines));
        return new ExplainBundle(entries);
    }

    private static ExplainLevel pickFindingLevel(ResultModel.Finding finding) {
        boolean confirmed = "CONFIRMED".equals(finding.confidence);
        if (confirmed) {
            // Treat explicit overflow/UAF typed-details as CRITICAL.
            if (finding.details instanceof StackOverflowDetails || finding.details instanceof DanglingPointerDetails) {
                return ExplainLevel.CRITICAL;
            }
            return ExplainLevel.WARN;
        }
        return ExplainLevel.INFO;
    }

    private static ExplainLevel pickDecisionLevel(UiPatchFacade.DecisionView decision) {
        if (decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_BY_BUDGET) {
            return ExplainLevel.CRITICAL;
        }
        if (decision.dropReason != null) {
            String r = decision.dropReason;
            if ("ARENA_CORRUPT".equals(r) || "arena_budget_exceeded".equals(r)) {
                return ExplainLevel.CRITICAL;
            }
        }
        if (decision.selectionStatus == PatchPlan.SelectionStatus.UNSTABLE) {
            return ExplainLevel.WARN;
        }
        return ExplainLevel.INFO;
    }

    private static String buildFindingTitle(ResultModel.Finding finding) {
        if (finding.details instanceof StackOverflowDetails sd) {
            String kind = sd.callKind != null ? sd.callKind : "unknown";
            return "Finding: stack overflow via " + kind;
        }
        if (finding.details instanceof DanglingPointerDetails) {
            return "Finding: dangling pointer";
        }
        return "Finding";
    }

    private static String buildDecisionTitle(UiPatchFacade.DecisionView decision) {
        if (decision.selectionStatus == PatchPlan.SelectionStatus.SELECTED) {
            return "Patch selected";
        }
        if (decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_BY_BUDGET) {
            if ("ARENA_CORRUPT".equals(decision.dropReason)) {
                return "Patch dropped: arena corrupt";
            }
            return "Patch dropped: arena budget exceeded";
        }
        if (decision.selectionStatus == PatchPlan.SelectionStatus.UNSTABLE) {
            return "Patch dropped: unstable";
        }
        if (decision.selectionStatus == PatchPlan.SelectionStatus.DROPPED_DUPLICATE) {
            return "Patch dropped: duplicate";
        }
        return "Patch decision";
    }

    private static String renderEvidenceLine(Evidence e) {
        if (e instanceof CallsiteEvidence c) {
            return "evidence: callsite function=" + c.function + " address=0x" + Long.toHexString(c.address);
        }
        if (e instanceof BudgetEvidence b) {
            return "evidence: budget kind=" + b.kind + " expected=" + b.expected + " actual=" + b.actual;
        }
        if (e instanceof HeuristicEvidence h) {
            return "evidence: heuristic rule=" + h.rule + (h.note != null ? (" note=" + h.note) : "");
        }
        if (e instanceof DataFlowEvidence df) {
            return "evidence: dataflow " + df.source + " -> " + df.target + " path=" + df.path;
        }
        if (e instanceof BoundsEvidence bo) {
            return "evidence: bounds destSize=" + bo.destSize + " maxSafeLen=" + bo.maxSafeLen + " overflow=" + bo.overflow;
        }
        return "evidence: " + e.getClass().getSimpleName();
    }

    private ExplainBuilder() {
    }
}
