package org.awdp.helper.evidence;

import ghidra.program.model.address.Address;

/**
 * One small machine-readable evidence step.
 */
public final class EvidenceStep {
    public final EvidenceKind kind;
    public final String func;
    public final Address addr;
    public final String detail;

    public EvidenceStep(EvidenceKind kind, String func, Address addr, String detail) {
        this.kind = kind;
        this.func = func != null ? func : "unknown";
        this.addr = addr;
        this.detail = detail != null ? detail : "";
    }

    public static EvidenceStep of(EvidenceKind kind, String func, Address addr, String detail) {
        return new EvidenceStep(kind, func, addr, detail);
    }
}
