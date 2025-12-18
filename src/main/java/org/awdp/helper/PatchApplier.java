package org.awdp.helper;

import java.io.File;
import java.io.IOException;

final class PatchApplier {
    private PatchApplier() {
    }

    static File apply(File originalElf, PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing patch plan");
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return new PrintfAutoPatcher().applyPatch(originalElf, plan);
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            return new StackOverflowAutoPatcher().applyPatch(originalElf, plan);
        }
        return new FreeCallAutoPatcher().applyPatch(originalElf, plan);
    }
}
