package org.awdp.helper.patchir;

import java.util.Collections;
import java.util.List;

public final class PatchIrProgram {

    public enum Kind {
        MEMCPY_CLAMP_LEN
    }

    public final Kind kind;
    public final List<PatchIrOp> ops;

    public final int clampSize;
    public final long targetVaddr;
    public final long resumeVaddr;

    public PatchIrProgram(Kind kind,
                          List<PatchIrOp> ops,
                          int clampSize,
                          long targetVaddr,
                          long resumeVaddr) {
        this.kind = kind;
        this.ops = ops != null ? Collections.unmodifiableList(ops) : Collections.emptyList();
        this.clampSize = clampSize;
        this.targetVaddr = targetVaddr;
        this.resumeVaddr = resumeVaddr;
    }
}