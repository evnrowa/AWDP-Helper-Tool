package org.awdp.helper.evidence;

import org.awdp.helper.Nullable;

public final class BudgetEvidence implements Evidence {
    public final String kind; // arena / evidence / unknown
    public final long expected;
    public final long actual;
    @Nullable
    public final EvidenceOrigin origin;

    public BudgetEvidence(String kind, long expected, long actual, EvidenceOrigin origin) {
        this.kind = (kind != null && !kind.isBlank()) ? kind : "unknown";
        this.expected = expected;
        this.actual = actual;
        this.origin = origin;
    }
}
