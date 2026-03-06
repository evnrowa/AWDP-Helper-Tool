package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.model.ResultModel;
import org.awdp.helper.ui.ExplainBuilder;
import org.awdp.helper.ui.ExplainBundle;
import org.awdp.helper.ui.ExplainEntry;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Small integration/debug harness that prints which register was selected as the live
 * global-array index at each patchable free() site.
 *
 * Usage:
 *   ./gradlew -q run --args='<path-to-elf>'  (CLI analyzer)
 *   ./gradlew -q run -PmainClass=org.awdp.helper.PatchDebugRunner --args='<path-to-elf>'
 *
 * Or run directly:
 *   ./gradlew -q runPatchDebug --args='<path-to-elf>'
 */
public final class PatchDebugRunner {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: PatchDebugRunner <ELF>");
            System.exit(2);
        }
        if (System.getProperty("dangling.patch.debug") == null) {
            System.setProperty("dangling.patch.debug", "true");
        }
        File binary = new File(args[0]);
        if (!binary.isFile()) {
            throw new IllegalArgumentException("Not a file: " + binary.getAbsolutePath());
        }

        GhidraBootstrap.initializeHeadless();
        boolean pie = ElfUtil.isPieExecutable(binary);

        ProgramLoader loader = new ProgramLoader(binary);
        Program program = loader.loadProgram();
        try {
            // Single AnalysisRunner run for all debug-only contracts and explain output.
            // Run BEFORE PatchApplier to keep analysis-stage invariants free of executor side effects.
            AnalysisRunner.Result analysis = new AnalysisRunner().analyze(binary);

            // P2 acceptance guard (typed-details + schemaVersion):
            // - String-only validation (no schema parsing, no new deps)
            // - Silent on success; fail-closed with context on regression.
            assertP2JsonContract(analysis != null ? analysis.getJson() : null);

            // P3(V2) acceptance guard (Evidence side-channel):
            // - Evidence is NOT serialized by default
            // - For CONFIRMED + key typed-details kinds, at least one evidence item is required.
            assertP3EvidenceContract(analysis != null ? analysis.getModel() : null);

            // Collect PatchPlans from the ResultModel so DECISION-layer (eligibility/canPatch)
            // is the single source of truth for whether a dangling pointer is patchable.
            List<PatchPlan> plans = new ArrayList<>();
            ResultModel model = analysis != null ? analysis.getModel() : null;
            if (model != null && model.getFindings() != null) {
                for (ResultModel.Finding f : model.getFindings()) {
                    if (f != null && f.patchPlan != null) {
                        plans.add(f.patchPlan);
                    }
                }
            }

            System.out.println("plans: " + plans.size());

            try {
                List<SelectedPatchPlan> decided = PatchPlanSelector.select(binary, plans, PatchPlanSelector.Options.fromSystemProperties());
                int selectedCount = 0;
                for (SelectedPatchPlan sp : decided) {
                    if (sp != null && sp.isSelected()) {
                        selectedCount++;
                    }
                }
                System.out.println("selector: input=" + plans.size() + " selected=" + selectedCount);
                for (SelectedPatchPlan sp : decided) {
                    PatchPlan p = sp.plan;
                    PatchDecision d = sp.decision;
                    System.out.println("selector: hook=0x" + Long.toHexString(p.hookElfVaddr) +
                            " kind=" + p.kind +
                            " status=" + (d != null ? d.selectionStatus : null) +
                            (d != null && d.dropReason != null ? (" reason=" + d.dropReason) : "") +
                            " cost=" + (d != null ? d.estimatedCost : 0));
                }

                // P3.5(V2) debug-only explain output + minimal contract guard.
                emitExplainAndAssertP35(
                    analysis != null ? analysis.getModel() : null,
                    decided);

                // Apply (fail-closed) using the normal PatchApplier pipeline.
                PatchResult res = PatchApplier.applyAll(binary, plans);
                System.out.println("apply: outcome=" + res.outcome +
                        " appliedCount=" + res.appliedCount +
                        (res.outputElf != null ? (" output='" + res.outputElf.getAbsolutePath() + "'") : "") +
                        " summary='" + res.summary + "'");

                // Optional self-check: apply again with the same plan objects.
                // Disabled by default because PatchApplier outputs to a fixed "*_patch" path and
                // a second run can overwrite the first output, destroying evidence for ELF diff.
                if (Boolean.getBoolean("awdp.patchdebug.applyTwice")) {
                    PatchResult res2 = PatchApplier.applyAll(binary, plans);
                    System.out.println("apply2: outcome=" + res2.outcome +
                        " appliedCount=" + res2.appliedCount +
                        (res2.outputElf != null ? (" output='" + res2.outputElf.getAbsolutePath() + "'") : "") +
                        " summary='" + res2.summary + "'");
                }
            } catch (Exception ex) {
                System.out.println("selector: failed: " + ex.getMessage());
            }
        } finally {
            loader.close();
        }
    }

    private static void assertP3EvidenceContract(ResultModel model) {
        if (model == null) {
            throw new IllegalStateException("P3 assert: model is null");
        }

        java.util.List<ResultModel.Finding> findings = model.getFindings();
        if (findings == null || findings.isEmpty()) {
            return;
        }
        for (ResultModel.Finding f : findings) {
            if (f == null) {
                continue;
            }
            if (!"CONFIRMED".equals(f.confidence)) {
                continue;
            }
            boolean targetKind = (f.details instanceof StackOverflowDetails) || (f.details instanceof DanglingPointerDetails);
            if (!targetKind) {
                continue;
            }
            int n = f.evidence != null ? f.evidence.size() : 0;
            if (n < 1) {
                throw new IllegalStateException("P3 assert failed: kind=" + (f.type != null ? f.type : "unknown") + " evidence=" + n);
            }
        }
    }

    private static void assertP2JsonContract(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalStateException("P2 assert: JSON is empty");
        }

        String compact = stripWhitespace(json);
        if (!compact.contains("\"schemaVersion\":1")) {
            throwP2Assert("missing schemaVersion=1", json);
        }

        // If this run produced specific findings (stack overflow/gets/scanf/memcpy family), details must appear.
        boolean requiresDetails = compact.contains("\"type\":\"STACK_OVERFLOW\"")
                || compact.contains("\"type\":\"BUFFER_OVERFLOW\"")
                || compact.contains("gets")
                || compact.contains("scanf")
                || compact.contains("memcpy");
        if (requiresDetails && !compact.contains("\"details\":")) {
            throwP2Assert("missing typed details for findings that require details", json);
        }
    }

    private static void emitExplainAndAssertP35(ResultModel model, List<SelectedPatchPlan> decided) {
        if (model != null) {
            java.util.List<ResultModel.Finding> findings = model.getFindings();
            if (findings != null && !findings.isEmpty()) {
                for (ResultModel.Finding f : findings) {
                    ExplainBundle b = ExplainBuilder.explainFinding(f);

                    // P3.5 minimal contract guard:
                    // if CONFIRMED and has evidence, explain must exist and level must be non-null.
                    boolean requiresExplain = "CONFIRMED".equals(f != null ? f.confidence : null)
                            && f != null
                            && f.evidence != null
                            && !f.evidence.isEmpty();
                    if (requiresExplain) {
                        int n = b != null && b.entries != null ? b.entries.size() : 0;
                        if (n < 1) {
                            throw new IllegalStateException("P3.5 assert failed: kind=" + (f.type != null ? f.type : "unknown") + " evidence=" + f.evidence.size() + " explainEntries=" + n);
                        }
                        for (ExplainEntry e : b.entries) {
                            if (e == null || e.level == null) {
                                throw new IllegalStateException("P3.5 assert failed: kind=" + (f.type != null ? f.type : "unknown") + " evidence=" + f.evidence.size() + " nullExplainLevel");
                            }
                        }
                    }

                    printExplainBundle("explain:finding", b);
                }
            }
        }

        if (decided != null && !decided.isEmpty()) {
            for (SelectedPatchPlan sp : decided) {
                if (sp == null || sp.decision == null) {
                    continue;
                }
                PatchDecision d = sp.decision;
                UiPatchFacade.DecisionView view = new UiPatchFacade.DecisionView(
                        sp.plan,
                        d.selectionStatus,
                        d.dropReason,
                        d.dropDetail,
                        d.estimatedCost,
                        d.decisionEvidence,
                        d.mergedFromCandidates);
                ExplainBundle b = ExplainBuilder.explainDecision(view);
                printExplainBundle("explain:decision", b);
            }
        }
    }

    private static void printExplainBundle(String prefix, ExplainBundle b) {
        if (b == null || b.entries == null || b.entries.isEmpty()) {
            return;
        }
        for (ExplainEntry e : b.entries) {
            if (e == null) {
                continue;
            }
            System.out.println(prefix + ": level=" + e.level + " title=" + e.title);
            if (e.lines == null || e.lines.isEmpty()) {
                continue;
            }
            for (String line : e.lines) {
                if (line == null) {
                    continue;
                }
                System.out.println(prefix + ":   " + line);
            }
        }
    }

    private static String stripWhitespace(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isWhitespace(c)) {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static void throwP2Assert(String msg, String json) {
        int n = Math.min(600, json != null ? json.length() : 0);
        String head = json != null ? json.substring(0, n) : "<null>";
        throw new IllegalStateException("P2 assert failed: " + msg + "\nJSON(head):\n" + head);
    }

    private static String fmt(ghidra.program.model.address.Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }
}
