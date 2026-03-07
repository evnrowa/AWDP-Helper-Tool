package org.awdp.helper.analysis.heap;

import org.awdp.helper.HeapRegistry;
import org.awdp.helper.LayoutGuess;

/**
 * Sink-local relation between a pointee pointer field and a companion size field.
 */
public final class PointeeFieldRelation {

    public final HeapRegistry registry;
    public final long ptrFieldOffset;
    public final long sizeFieldOffset;
    public final LayoutGuess.Confidence confidence;
    public final String evidence;

    public PointeeFieldRelation(HeapRegistry registry,
                                long ptrFieldOffset,
                                long sizeFieldOffset,
                                LayoutGuess.Confidence confidence,
                                String evidence) {
        this.registry = registry;
        this.ptrFieldOffset = ptrFieldOffset;
        this.sizeFieldOffset = sizeFieldOffset;
        this.confidence = confidence != null ? confidence : LayoutGuess.Confidence.LOW;
        this.evidence = evidence;
    }
}
