package org.awdp.helper.evidence;

import org.awdp.helper.Nullable;

public final class CallsiteEvidence implements Evidence {
    public final String function; // callee name or context
    public final long address;    // callsite instruction address, unknown => -1
    @Nullable
    public final EvidenceOrigin origin;

    public CallsiteEvidence(String function, long address, EvidenceOrigin origin) {
        this.function = (function != null && !function.isBlank()) ? function : "unknown";
        this.address = address;
        this.origin = origin;
    }
}
