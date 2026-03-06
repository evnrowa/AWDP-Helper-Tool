package org.awdp.helper.evidence;

/** P3(V2): Hard caps to prevent evidence explosion. */
public final class EvidenceLimits {
    public static final int MAX_EVIDENCE_PER_FINDING = 32;
    public static final int MAX_EVIDENCE_PER_DECISION = 16;

    private EvidenceLimits() {
    }
}
