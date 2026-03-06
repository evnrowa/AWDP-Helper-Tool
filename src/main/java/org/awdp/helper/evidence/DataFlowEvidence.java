package org.awdp.helper.evidence;

import org.awdp.helper.Nullable;

public final class DataFlowEvidence implements Evidence {
    public final String source; // read / gets / scanf / argv / env / unknown
    public final String target; // nbytes / format / length
    public final String path;   // short propagation summary
    @Nullable
    public final EvidenceOrigin origin;

    public DataFlowEvidence(String source, String target, String path, EvidenceOrigin origin) {
        this.source = (source != null && !source.isBlank()) ? source : "unknown";
        this.target = (target != null && !target.isBlank()) ? target : "unknown";
        this.path = (path != null && !path.isBlank()) ? path : "unknown";
        this.origin = origin;
    }
}
