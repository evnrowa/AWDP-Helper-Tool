package org.awdp.helper.analysis.heap;

import org.awdp.helper.HeapRegistry;
import org.awdp.helper.types.NullWriteKind;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;

/**
 * Concrete write-sink length semantics.
 */
public final class HeapWriteContract {

    public final HeapSinkKey sinkKey;
    public final HeapRegistry registry;
    public final Function function;
    public final Address sinkCallsite;

    public final String api;
    public final Varnode dstExpr;
    public final Varnode lenExpr;

    public final Long writeMin;
    public final Long writeMax;
    public final Long effectiveWriteMin;
    public final Long effectiveWriteMax;
    public final NullWriteKind nullWriteKind;

    public final boolean lenUserControlled;
    public final boolean lenIsConst;
    public final boolean lenFromWrapperParam;
    public final boolean lenNonZeroGuarded;
    public final boolean reliable;
    public final String evidence;

    public HeapWriteContract(HeapSinkKey sinkKey,
                             String api,
                             Varnode dstExpr,
                             Varnode lenExpr,
                             Long writeMin,
                             Long writeMax,
                             Long effectiveWriteMin,
                             Long effectiveWriteMax,
                             NullWriteKind nullWriteKind,
                             boolean lenUserControlled,
                             boolean lenIsConst,
                             boolean lenFromWrapperParam,
                             boolean lenNonZeroGuarded,
                             boolean reliable,
                             String evidence) {
        this.sinkKey = sinkKey;
        this.registry = sinkKey != null ? sinkKey.registry : null;
        this.function = sinkKey != null ? sinkKey.function : null;
        this.sinkCallsite = sinkKey != null ? sinkKey.sinkCallsite : null;
        this.api = api;
        this.dstExpr = dstExpr;
        this.lenExpr = lenExpr;
        this.writeMin = writeMin;
        this.writeMax = writeMax;
        this.effectiveWriteMin = effectiveWriteMin;
        this.effectiveWriteMax = effectiveWriteMax;
        this.nullWriteKind = nullWriteKind != null ? nullWriteKind : NullWriteKind.NONE;
        this.lenUserControlled = lenUserControlled;
        this.lenIsConst = lenIsConst;
        this.lenFromWrapperParam = lenFromWrapperParam;
        this.lenNonZeroGuarded = lenNonZeroGuarded;
        this.reliable = reliable;
        this.evidence = evidence;
    }
}
