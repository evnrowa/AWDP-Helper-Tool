package org.awdp.helper.evidence;

import org.awdp.helper.Nullable;

public final class BoundsEvidence implements Evidence {
    public final long destSize;
    public final long maxSafeLen;
    public final boolean overflow;
    @Nullable
    public final EvidenceOrigin origin;

    public BoundsEvidence(long destSize, long maxSafeLen, boolean overflow, EvidenceOrigin origin) {
        this.destSize = destSize;
        this.maxSafeLen = maxSafeLen;
        this.overflow = overflow;
        this.origin = origin;
    }
}
