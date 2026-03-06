package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;

final class PatchApplier {
    private final PatchExecutor executor;

    private PatchApplier() {
        this(new EhFramePatchExecutor());
    }

    PatchApplier(PatchExecutor executor) {
        this.executor = executor != null ? executor : new EhFramePatchExecutor();
    }

    static PatchResult apply(File originalElf, PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing patch plan");
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[apply] delegate single->applyAll kind=" + plan.kind +
                    " hook=0x" + Long.toHexString(plan.hookElfVaddr) +
                    " elf=" + (originalElf != null ? originalElf.getName() : "null"));
        }
        return applyAll(originalElf, List.of(plan));
    }

    static PatchResult applyAll(File originalElf, List<PatchPlan> plans) throws IOException {
        return new PatchApplier().applyAllInternal(originalElf, plans);
    }

    private PatchResult applyAllInternal(File originalElf, List<PatchPlan> plans) throws IOException {
        if (plans == null || plans.isEmpty()) {
            throw new IOException("missing patch plans");
        }

        if (DebugFlags.PATCH_DEBUG) {
            String name = originalElf != null ? originalElf.getName() : "null";
            boolean looksPatched = name != null && name.endsWith("_patch");
            System.err.println("[applyAll] elf=" + name + " looksPatched=" + looksPatched + " input=" + plans.size());
        }

        List<SelectedPatchPlan> decided = PatchPlanSelector.select(originalElf, plans, PatchPlanSelector.Options.fromSystemProperties());

        List<SelectedPatchPlan> selected = new java.util.ArrayList<>();
        for (SelectedPatchPlan sp : decided) {
            if (sp != null && sp.isSelected()) {
                selected.add(sp);
            }
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[applyAll] selected=" + selected.size());
            for (SelectedPatchPlan sp : selected) {
                PatchPlan p = sp.plan;
                PatchDecision d = sp.decision;
                System.err.println("[applyAll][plan] kind=" + (p != null ? p.kind : "null") +
                        " hook=0x" + Long.toHexString(p != null ? p.hookElfVaddr : 0) +
                        " status=" + (d != null ? d.selectionStatus : null) +
                        (d != null && d.dropReason != null ? (" reason=" + d.dropReason) : ""));
            }
        }

        if (selected.isEmpty()) {
            // Output-stage legacy mapping for UI/JSON compatibility.
            applyLegacyDecisionMapping(plans, decided);
            PatchResult.SelectorStats stats = computeSelectorStats(plans);
            Map<String, Integer> reasons = summarizeDropReasons(plans);
            Map<String, String> reasonDetails = summarizeDropReasonDetails(plans);
            return PatchResult.noop("No applicable patches", stats, reasons, reasonDetails);
        }

        BinaryImage image = new BinaryImage(originalElf);
        ExecutionContext ctx = new ExecutionContext(null, null, Logger.getLogger(PatchApplier.class.getName()));
        List<SelectedPatchPlan> executable = new java.util.ArrayList<>(selected.size());
        for (SelectedPatchPlan sp : selected) {
            PatchPlan applyView = buildApplyViewPlan(sp);
            executable.add(new SelectedPatchPlan(sp.plan, sp.decision, applyView));
        }
        applySelected(image, executable, ctx);

        // Output-stage legacy mapping for UI/JSON compatibility.
        applyLegacyDecisionMapping(plans, decided);
        PatchResult.SelectorStats stats = computeSelectorStats(plans);

        int coveredCandidates = 0;
        for (SelectedPatchPlan sp : selected) {
            PatchDecision d = sp != null ? sp.decision : null;
            int mergedFrom = d != null ? d.mergedFromCandidates : 0;
            coveredCandidates += mergedFrom > 1 ? mergedFrom : 1;
        }
        String summary = "Patch complete";
        if (coveredCandidates > selected.size()) {
            summary = coveredCandidates + " candidates merged into " + selected.size() + " applied patch" +
                    (selected.size() == 1 ? "" : "es");
        }

        return PatchResult.success(image.file(), selected.size(), stats, summary);
    }

    private void applySelected(BinaryImage image, List<SelectedPatchPlan> selectedPlans, ExecutionContext ctx) throws IOException {
        if (image == null) {
            throw new IOException("missing image");
        }
        if (selectedPlans == null || selectedPlans.isEmpty()) {
            throw new IOException("missing selected plans");
        }
        for (SelectedPatchPlan plan : selectedPlans) {
            PatchExecutionResult r = executor.execute(image, plan, ctx);
            if (r == null || !r.success) {
                Throwable t = r != null ? r.error : null;
                if (t instanceof IOException io) {
                    throw io;
                }
                if (t instanceof RuntimeException re) {
                    throw re;
                }
                if (t instanceof Error e) {
                    throw e;
                }
                String msg = r != null ? r.message : null;
                throw new IOException(msg != null ? msg : "patch execution failed", t);
            }
        }
    }

    private static PatchPlan buildApplyViewPlan(SelectedPatchPlan sp) throws IOException {
        if (sp == null || sp.plan == null) {
            throw new IOException("missing selected plan");
        }
        PatchPlan base = sp.plan;
        PatchDecision d = sp.decision;
        PatchPlan view = new PatchPlan(base);
        // R1: execution layer must not consult selection metadata.
        view.selectionStatus = null;
        view.dropReason = null;
        view.dropDetail = null;
        if (d != null && d.mergedCandidates != null && d.mergedCandidates.length >= 2) {
            view.mergedCandidates = d.mergedCandidates;
            view.mergedFromCandidates = d.mergedFromCandidates;
        }
        return view;
    }

    private static void applyLegacyDecisionMapping(List<PatchPlan> plans, List<SelectedPatchPlan> decided) {
        if (plans == null || decided == null) {
            return;
        }
        java.util.IdentityHashMap<PatchPlan, PatchDecision> byPlan = new java.util.IdentityHashMap<>();
        for (SelectedPatchPlan sp : decided) {
            if (sp == null || sp.plan == null) {
                continue;
            }
            byPlan.put(sp.plan, sp.decision != null ? sp.decision : PatchDecision.empty());
        }
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }
            PatchDecision d = byPlan.get(p);
            if (d == null) {
                d = PatchDecision.empty();
            }
            p.selectionStatus = d.selectionStatus;
            p.dropReason = d.dropReason;
            p.dropDetail = d.dropDetail;
            p.estimatedCost = d.estimatedCost;
            p.storageKeyBaseElfVaddr = d.storageKeyBaseElfVaddr;
            p.storageKeyOffset = d.storageKeyOffset;
            p.storageKeyIndirectionDepth = d.storageKeyIndirectionDepth;
            p.mergedCandidates = d.mergedCandidates;
            p.mergedFromCandidates = d.mergedFromCandidates;
        }
    }

    private static PatchResult.SelectorStats computeSelectorStats(List<PatchPlan> plans) {
        int input = plans != null ? plans.size() : 0;
        int selected = 0;
        int unstable = 0;
        int droppedDup = 0;
        int droppedBudget = 0;
        if (plans != null) {
            for (PatchPlan p : plans) {
                if (p == null || p.selectionStatus == null) {
                    continue;
                }
                switch (p.selectionStatus) {
                    case SELECTED -> selected++;
                    case UNSTABLE -> unstable++;
                    case DROPPED_DUPLICATE -> droppedDup++;
                    case DROPPED_BY_BUDGET -> droppedBudget++;
                }
            }
        }
        return new PatchResult.SelectorStats(input, selected, unstable, droppedDup, droppedBudget);
    }

    private static Map<String, Integer> summarizeDropReasons(List<PatchPlan> plans) {
        LinkedHashMap<String, Integer> out = new LinkedHashMap<>();
        if (plans == null) {
            return out;
        }
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }
            if (p.selectionStatus == PatchPlan.SelectionStatus.SELECTED) {
                continue;
            }
            String reason = p.dropReason;
            if (reason == null || reason.isBlank()) {
                reason = p.selectionStatus != null ? p.selectionStatus.name() : "UNKNOWN";
            }
            out.put(reason, out.getOrDefault(reason, 0) + 1);
        }
        return out;
    }

    private static Map<String, String> summarizeDropReasonDetails(List<PatchPlan> plans) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        if (plans == null) {
            return out;
        }
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }
            if (p.selectionStatus == PatchPlan.SelectionStatus.SELECTED) {
                continue;
            }
            String reason = p.dropReason;
            if (reason == null || reason.isBlank()) {
                reason = p.selectionStatus != null ? p.selectionStatus.name() : "UNKNOWN";
            }
            if (out.containsKey(reason)) {
                continue;
            }
            String detail = p.dropDetail;
            if (detail == null || detail.isBlank()) {
                continue;
            }
            out.put(reason, detail);
        }
        return out;
    }

    // NOTE: binary write logic intentionally moved to PatchExecutor (R1).
}
