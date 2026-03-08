package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.patch.startup.SeccompFilterSpec;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Public bridge for UI/report layers that must not depend on patch-stage internals.
 *
 * <p>All methods are read-only wrappers around existing patch orchestrators and keep
 * analysis/patch behavior unchanged.
 */
public final class UiPatchFacade {

    public static final class SelectorStatsView {
        public final int inputPlans;
        public final int selected;
        public final int unstable;
        public final int droppedDuplicate;
        public final int droppedByBudget;

        SelectorStatsView(int inputPlans, int selected, int unstable, int droppedDuplicate, int droppedByBudget) {
            this.inputPlans = inputPlans;
            this.selected = selected;
            this.unstable = unstable;
            this.droppedDuplicate = droppedDuplicate;
            this.droppedByBudget = droppedByBudget;
        }
    }

    public static final class ApplyResult {
        public final boolean noop;
        public final File outputElf;
        public final int appliedCount;
        public final String summary;
        public final SelectorStatsView selectorStats;
        public final Map<String, Integer> dropReasons;
        public final Map<String, String> dropReasonDetails;

        ApplyResult(boolean noop,
                    File outputElf,
                    int appliedCount,
                    String summary,
                    SelectorStatsView selectorStats,
                    Map<String, Integer> dropReasons,
                    Map<String, String> dropReasonDetails) {
            this.noop = noop;
            this.outputElf = outputElf;
            this.appliedCount = appliedCount;
            this.summary = summary;
            this.selectorStats = selectorStats;
            this.dropReasons = dropReasons != null ? Map.copyOf(dropReasons) : Map.of();
            this.dropReasonDetails = dropReasonDetails != null ? Map.copyOf(dropReasonDetails) : Map.of();
        }
    }

    public static final class DecisionView {
        public final PatchPlan plan;
        public final PatchPlan.SelectionStatus selectionStatus;
        public final String dropReason;
        public final String dropDetail;
        public final int estimatedCost;
        public final List<Evidence> decisionEvidence;
        public final int mergedFromCandidates;

        DecisionView(PatchPlan plan,
                     PatchPlan.SelectionStatus selectionStatus,
                     String dropReason,
                     String dropDetail,
                     int estimatedCost,
                     List<Evidence> decisionEvidence,
                     int mergedFromCandidates) {
            this.plan = plan;
            this.selectionStatus = selectionStatus;
            this.dropReason = dropReason;
            this.dropDetail = dropDetail;
            this.estimatedCost = estimatedCost;
            this.decisionEvidence = decisionEvidence != null ? List.copyOf(decisionEvidence) : List.of();
            this.mergedFromCandidates = mergedFromCandidates;
        }
    }

    public static ApplyResult apply(File originalElf, PatchPlan plan) throws IOException {
        return map(PatchApplier.apply(originalElf, plan));
    }

    public static ApplyResult applyAll(File originalElf, List<PatchPlan> plans) throws IOException {
        return map(PatchApplier.applyAll(originalElf, plans));
    }

    public static List<DecisionView> selectForExplain(File currentElf, List<PatchPlan> plans) throws IOException {
        List<SelectedPatchPlan> selected = PatchPlanSelector.select(currentElf, plans, PatchPlanSelector.Options.fromSystemProperties());
        if (selected == null || selected.isEmpty()) {
            return List.of();
        }
        ArrayList<DecisionView> out = new ArrayList<>(selected.size());
        for (SelectedPatchPlan sp : selected) {
            if (sp == null) {
                continue;
            }
            PatchDecision d = sp.decision != null ? sp.decision : PatchDecision.empty();
            out.add(new DecisionView(
                    sp.plan,
                    d.selectionStatus,
                    d.dropReason,
                    d.dropDetail,
                    d.estimatedCost,
                    d.decisionEvidence,
                    d.mergedFromCandidates));
        }
        return out;
    }

    public static String buildRejectedPayloadReport(File elfFile, List<PatchPlan> plans) {
        return RejectedPatchPreview.buildReport(elfFile, plans);
    }

    public static String buildInjectedPayloadReport(File patchedElf, List<PatchPlan> plans) {
        return RejectedPatchPreview.buildReport(patchedElf, plans, RejectedPatchPreview.Mode.SELECTED_ONLY);
    }

    public static PatchPlan planStartupSeccomp(AnalysisContext ctx, File binary, SeccompFilterSpec spec) throws IOException {
        if (binary == null) {
            throw new IOException("missing binary");
        }
        ProgramLoader loader = new ProgramLoader(binary);
        try {
            GhidraBootstrap.initializeHeadless();
            SeccompStartupPatchPlanner.PlanResult plan =
                    new SeccompStartupPatchPlanner().buildPlan(loader.loadProgram(), binary, spec);
            if (plan == null || plan.plan == null) {
                throw new IOException(plan != null && plan.reason != null ? plan.reason : "failed to build seccomp startup patch");
            }
            return plan.plan;
        } catch (IOException ioe) {
            throw ioe;
        } catch (Exception ex) {
            throw new IOException(ex.getMessage() != null ? ex.getMessage() : "failed to build seccomp startup patch", ex);
        } finally {
            loader.close();
        }
    }

    private static ApplyResult map(PatchResult r) {
        if (r == null) {
            return new ApplyResult(false, null, 0, null, null, Map.of(), Map.of());
        }
        PatchResult.SelectorStats s = r.selectorStats;
        SelectorStatsView sv = s != null
                ? new SelectorStatsView(s.inputPlans, s.selected, s.unstable, s.droppedDuplicate, s.droppedByBudget)
                : null;
        Map<String, Integer> dropReasons = r.dropReasons != null ? new LinkedHashMap<>(r.dropReasons) : Map.of();
        Map<String, String> dropReasonDetails = r.dropReasonDetails != null ? new LinkedHashMap<>(r.dropReasonDetails) : Map.of();
        return new ApplyResult(
                r.outcome == PatchResult.Outcome.NOOP,
                r.outputElf,
                r.appliedCount,
                r.summary,
                sv,
                dropReasons,
                dropReasonDetails);
    }

    private UiPatchFacade() {
    }
}
