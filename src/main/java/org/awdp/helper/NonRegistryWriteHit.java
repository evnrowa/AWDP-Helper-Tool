package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

/**
 * Facts-only hit for heap writes not tied to a registry dereference.
 *
 * <p>Used to detect local alloc -> write patterns (e.g., malloc size minus const).
 */
public final class NonRegistryWriteHit {
    public final Function function;
    public final Varnode dstExpr;
    public final Varnode lenExpr;
    public final Varnode allocSizeExpr;
    public final boolean lenUserControlled;
    public final String lenControlSource;
    public final boolean sizeUserControlled;
    public final String sizeControlSource;
    public final boolean sizeNonZeroGuard;
    public final CanonicalApi writeApi;
    public final NullWriteKind nullWriteKind;
    public final NullWriteSource nullWriteSource;
    public final ProofResult nullWriteProof;
    public final EvidenceQuality nullWriteQuality;
    public final ControlFlowContext controlFlow;
    public final EvidenceQuality evidenceQuality;
    public final Address callsite;

    NonRegistryWriteHit(Function function,
                        Varnode dstExpr,
                        Varnode lenExpr,
                        Varnode allocSizeExpr,
                        boolean lenUserControlled,
                        String lenControlSource,
                        boolean sizeUserControlled,
                        String sizeControlSource,
                        boolean sizeNonZeroGuard,
                        CanonicalApi writeApi,
                        NullWriteKind nullWriteKind,
                        NullWriteSource nullWriteSource,
                        ProofResult nullWriteProof,
                        EvidenceQuality nullWriteQuality,
                        ControlFlowContext controlFlow,
                        EvidenceQuality evidenceQuality,
                        Address callsite) {
        this.function = function;
        this.dstExpr = dstExpr;
        this.lenExpr = lenExpr;
        this.allocSizeExpr = allocSizeExpr;
        this.lenUserControlled = lenUserControlled;
        this.lenControlSource = lenControlSource;
        this.sizeUserControlled = sizeUserControlled;
        this.sizeControlSource = sizeControlSource;
        this.sizeNonZeroGuard = sizeNonZeroGuard;
        this.writeApi = writeApi;
        this.nullWriteKind = nullWriteKind != null ? nullWriteKind : NullWriteKind.NONE;
        this.nullWriteSource = nullWriteSource != null ? nullWriteSource : NullWriteSource.UNKNOWN;
        this.nullWriteProof = nullWriteProof != null ? nullWriteProof : ProofResult.UNKNOWN;
        this.nullWriteQuality = nullWriteQuality != null ? nullWriteQuality : EvidenceQuality.unresolved();
        this.controlFlow = controlFlow != null ? controlFlow : ControlFlowContext.none();
        this.evidenceQuality = evidenceQuality != null ? evidenceQuality : EvidenceQuality.unresolved();
        this.callsite = callsite;
    }

    @Override
    public String toString() {
        return "NonRegistryWriteHit{" +
                "function=" + (function != null ? function.getName() : "null") +
                ", dstExpr=" + dstExpr +
                ", lenExpr=" + lenExpr +
                ", allocSizeExpr=" + allocSizeExpr +
                ", lenUserControlled=" + lenUserControlled +
                ", sizeUserControlled=" + sizeUserControlled +
                ", sizeNonZeroGuard=" + sizeNonZeroGuard +
                ", writeApi=" + writeApi +
                ", nullWriteKind=" + nullWriteKind +
                ", controlFlow=" + controlFlow +
                ", evidenceQuality=" + evidenceQuality +
                ", callsite=" + callsite +
                '}';
    }
}
