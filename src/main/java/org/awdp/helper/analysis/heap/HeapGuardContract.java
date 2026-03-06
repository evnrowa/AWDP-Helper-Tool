package org.awdp.helper.analysis.heap;

import org.awdp.helper.GuardFacts;
import org.awdp.helper.HeapRegistry;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

/**
 * Sink-specific guard facts.
 */
public final class HeapGuardContract {

    public enum Kind {
        IDX_RANGE,
        PTR_NONNULL,
        LEN_LE_OBJECT_SIZE,
        LEN_NONZERO,
        OBJECT_SIZE_NONZERO
    }

    public final HeapSinkKey sinkKey;
    public final HeapRegistry registry;
    public final Function function;
    public final Address sinkCallsite;

    public final Kind kind;
    public final GuardFacts.GuardStrength strength;

    public final boolean dominatesSink;
    public final boolean directlyRelatesToSink;
    public final String evidence;

    public HeapGuardContract(HeapSinkKey sinkKey,
                             Kind kind,
                             GuardFacts.GuardStrength strength,
                             boolean dominatesSink,
                             boolean directlyRelatesToSink,
                             String evidence) {
        this.sinkKey = sinkKey;
        this.registry = sinkKey != null ? sinkKey.registry : null;
        this.function = sinkKey != null ? sinkKey.function : null;
        this.sinkCallsite = sinkKey != null ? sinkKey.sinkCallsite : null;
        this.kind = kind;
        this.strength = strength != null ? strength : GuardFacts.GuardStrength.NONE;
        this.dominatesSink = dominatesSink;
        this.directlyRelatesToSink = directlyRelatesToSink;
        this.evidence = evidence;
    }
}
