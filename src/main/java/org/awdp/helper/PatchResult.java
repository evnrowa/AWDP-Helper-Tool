package org.awdp.helper;

import java.io.File;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Patch-stage outcome wrapper.
 *
 * <p>IMPORTANT: "no applicable patches" is a valid, explainable NOOP outcome and must not be
 * represented as an IOException.
 */
final class PatchResult {

    enum Outcome {
        SUCCESS,
        NOOP
    }

    static final class SelectorStats {
        final int inputPlans;
        final int selected;
        final int unstable;
        final int droppedDuplicate;
        final int droppedByBudget;

        SelectorStats(int inputPlans, int selected, int unstable, int droppedDuplicate, int droppedByBudget) {
            this.inputPlans = inputPlans;
            this.selected = selected;
            this.unstable = unstable;
            this.droppedDuplicate = droppedDuplicate;
            this.droppedByBudget = droppedByBudget;
        }
    }

    final Outcome outcome;
    final File outputElf;
    final int appliedCount;

    final String summary;
    final SelectorStats selectorStats;
    /** dropReason -> count (only for non-selected plans) */
    final Map<String, Integer> dropReasons;
    /** dropReason -> detail (best-effort, representative sample) */
    final Map<String, String> dropReasonDetails;

    private PatchResult(Outcome outcome,
                        File outputElf,
                        int appliedCount,
                        String summary,
                        SelectorStats selectorStats,
                        Map<String, Integer> dropReasons,
                        Map<String, String> dropReasonDetails) {
        this.outcome = outcome;
        this.outputElf = outputElf;
        this.appliedCount = appliedCount;
        this.summary = summary;
        this.selectorStats = selectorStats;
        this.dropReasons = dropReasons != null ? Collections.unmodifiableMap(dropReasons) : Collections.emptyMap();
        this.dropReasonDetails = dropReasonDetails != null ? Collections.unmodifiableMap(dropReasonDetails) : Collections.emptyMap();
    }

    static PatchResult success(File outputElf, int appliedCount, SelectorStats stats) {
        return new PatchResult(Outcome.SUCCESS, outputElf, appliedCount, "Patch complete", stats, null, null);
    }

    static PatchResult success(File outputElf, int appliedCount, SelectorStats stats, String summary) {
        String s = (summary == null || summary.isBlank()) ? "Patch complete" : summary;
        return new PatchResult(Outcome.SUCCESS, outputElf, appliedCount, s, stats, null, null);
    }

    static PatchResult noop(String summary,
                            SelectorStats stats,
                            Map<String, Integer> dropReasons,
                            Map<String, String> dropReasonDetails) {
        return new PatchResult(Outcome.NOOP,
                null,
                0,
                summary,
                stats,
                dropReasons != null ? new LinkedHashMap<>(dropReasons) : null,
                dropReasonDetails != null ? new LinkedHashMap<>(dropReasonDetails) : null);
    }
}
