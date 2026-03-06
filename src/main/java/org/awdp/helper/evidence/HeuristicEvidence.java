package org.awdp.helper.evidence;

import org.awdp.helper.Nullable;

public final class HeuristicEvidence implements Evidence {
    public final String rule;
    public final String note;
    @Nullable
    public final EvidenceOrigin origin;

    public HeuristicEvidence(String rule, String note, EvidenceOrigin origin) {
        this.rule = (rule != null && !rule.isBlank()) ? rule : "unknown";
        this.note = note;
        this.origin = origin;
    }
}
