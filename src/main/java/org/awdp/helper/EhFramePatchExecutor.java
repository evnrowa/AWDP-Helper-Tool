package org.awdp.helper;

import java.io.File;
import java.io.IOException;

/**
 * R1: execution layer for all current trampoline/.eh_frame based patches.
 *
 * <p>Hard boundary: this class must not consult selection status, drop reason, budgets, or selector logic.
 */
public final class EhFramePatchExecutor implements PatchExecutor {

    @Override
    public PatchExecutionResult execute(BinaryImage image, SelectedPatchPlan selectedPlan, ExecutionContext ctx) {
        if (image == null || selectedPlan == null) {
            return PatchExecutionResult.fail("missing input", null);
        }
        PatchPlan plan = selectedPlan.applyViewPlan != null ? selectedPlan.applyViewPlan : selectedPlan.plan;
        if (plan == null) {
            return PatchExecutionResult.fail("missing patch plan", null);
        }

        try {
            File out = applySingle(image.file(), plan);
            image.updateFile(out);
            return PatchExecutionResult.ok();
        } catch (Throwable t) {
            return PatchExecutionResult.fail("eh_frame patch failed", t);
        }
    }

    private static File applySingle(File originalElf, PatchPlan plan) throws IOException {
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING || plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            return new PrintfAutoPatcher().applyPatch(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            return new SeccompStartupAutoPatcher().applyPatch(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            return new StackOverflowAutoPatcher().applyPatch(originalElf, plan);
        }
        return new FreeCallAutoPatcher().applyPatch(originalElf, plan);
    }
}
