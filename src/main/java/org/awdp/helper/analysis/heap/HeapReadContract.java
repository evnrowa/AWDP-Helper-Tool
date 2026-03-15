package org.awdp.helper.analysis.heap;

import org.awdp.helper.HeapRegistry;
import org.awdp.helper.evidence.EvidenceQuality;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;

/**
 * Concrete read/output-sink length semantics.
 */
public final class HeapReadContract {

    public final HeapSinkKey sinkKey;
    public final HeapRegistry registry;
    public final Function function;
    public final Address sinkCallsite;

    public final String api;
    public final Varnode srcExpr;
    public final Varnode lenExpr;

    public final Long readMin;
    public final Long readMax;
    public final Long effectiveReadMin;
    public final Long effectiveReadMax;
    public final EvidenceQuality.Confidence terminatorConfidence;

    public final boolean lenUserControlled;
    public final boolean lenIsConst;
    public final boolean reliable;
    public final String evidence;

    public HeapReadContract(HeapSinkKey sinkKey,
                            String api,
                            Varnode srcExpr,
                            Varnode lenExpr,
                            Long readMin,
                            Long readMax,
                            Long effectiveReadMin,
                            Long effectiveReadMax,
                            EvidenceQuality.Confidence terminatorConfidence,
                            boolean lenUserControlled,
                            boolean lenIsConst,
                            boolean reliable,
                            String evidence) {
        this.sinkKey = sinkKey;
        this.registry = sinkKey != null ? sinkKey.registry : null;
        this.function = sinkKey != null ? sinkKey.function : null;
        this.sinkCallsite = sinkKey != null ? sinkKey.sinkCallsite : null;
        this.api = api;
        this.srcExpr = srcExpr;
        this.lenExpr = lenExpr;
        this.readMin = readMin;
        this.readMax = readMax;
        this.effectiveReadMin = effectiveReadMin;
        this.effectiveReadMax = effectiveReadMax;
        this.terminatorConfidence = terminatorConfidence != null
                ? terminatorConfidence
                : EvidenceQuality.Confidence.UNRESOLVED;
        this.lenUserControlled = lenUserControlled;
        this.lenIsConst = lenIsConst;
        this.reliable = reliable;
        this.evidence = evidence;
    }
}
