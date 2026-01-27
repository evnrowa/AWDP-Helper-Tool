package org.awdp.helper.patchir;

import org.awdp.helper.PatchPlan;

import java.util.ArrayList;
import java.util.List;

public final class PatchIrBuilder {

    private PatchIrBuilder() {
    }

    public static PatchIrProgram buildMemcpyClampLen(PatchPlan plan, long targetVaddr, long resumeVaddr) {
        if (plan == null) {
            throw new IllegalArgumentException("plan is null");
        }
        int clampSize = plan.bufSize;
        List<PatchIrOp> ops = new ArrayList<>();
        ops.add(new PatchIrOp.ClampLen(PatchIrOp.ValueRef.LEN, clampSize));
        ops.add(new PatchIrOp.CallOriginal("memcpy"));
        ops.add(new PatchIrOp.JumpResume());
        return new PatchIrProgram(PatchIrProgram.Kind.MEMCPY_CLAMP_LEN, ops, clampSize, targetVaddr, resumeVaddr);
    }
}