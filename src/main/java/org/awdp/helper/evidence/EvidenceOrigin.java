package org.awdp.helper.evidence;

/**
 * P3(V2): Source traceability for {@link Evidence}.
 *
 * <p>Must not bind to analysis frameworks. Only stable primitives/Strings.
 */
public final class EvidenceOrigin {
    public final String kind;   // instruction / pcode / varnode / heuristic / unknown
    public final long address;  // instruction address, unknown => -1
    public final String note;   // optional human-readable note

    public EvidenceOrigin(String kind, long address, String note) {
        this.kind = kind != null ? kind : "unknown";
        this.address = address;
        this.note = note;
    }
}
