package org.awdp.helper.analysis.heap;

import org.awdp.helper.HeapRegistry;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;

/**
 * Size semantics for the concrete object referenced by one heap sink.
 */
public final class HeapObjectContract {

    public final HeapSinkKey sinkKey;
    public final HeapRegistry registry;
    public final Function function;
    public final Address sinkCallsite;

    public final Varnode objectPtrExpr;
    public final Varnode objectSizeExpr;

    public final Long objectSizeMin;
    public final Long objectSizeMax;

    public final boolean sizeUserControlled;
    public final boolean sizeFromAlloc;
    public final boolean sizeFromDescriptorField;
    public final boolean sizeFromPointeeField;
    public final boolean sizeFromSidecar;
    public final PointeeFieldRelation pointeeFieldRelation;
    public final boolean reliable;
    public final String evidence;

    public HeapObjectContract(HeapSinkKey sinkKey,
                              Varnode objectPtrExpr,
                              Varnode objectSizeExpr,
                              Long objectSizeMin,
                              Long objectSizeMax,
                              boolean sizeUserControlled,
                              boolean sizeFromAlloc,
                              boolean sizeFromDescriptorField,
                              boolean sizeFromPointeeField,
                              boolean sizeFromSidecar,
                              PointeeFieldRelation pointeeFieldRelation,
                              boolean reliable,
                              String evidence) {
        this.sinkKey = sinkKey;
        this.registry = sinkKey != null ? sinkKey.registry : null;
        this.function = sinkKey != null ? sinkKey.function : null;
        this.sinkCallsite = sinkKey != null ? sinkKey.sinkCallsite : null;
        this.objectPtrExpr = objectPtrExpr;
        this.objectSizeExpr = objectSizeExpr;
        this.objectSizeMin = objectSizeMin;
        this.objectSizeMax = objectSizeMax;
        this.sizeUserControlled = sizeUserControlled;
        this.sizeFromAlloc = sizeFromAlloc;
        this.sizeFromDescriptorField = sizeFromDescriptorField;
        this.sizeFromPointeeField = sizeFromPointeeField;
        this.sizeFromSidecar = sizeFromSidecar;
        this.pointeeFieldRelation = pointeeFieldRelation;
        this.reliable = reliable;
        this.evidence = evidence;
    }
}
