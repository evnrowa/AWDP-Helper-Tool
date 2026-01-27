package org.awdp.helper.analysis;

import org.awdp.helper.StackSlotKey;

/**
 * Reference to a bounded destination object.
 *
 * <p>Scope: only STACK locals are supported in P1.
 */
public final class ObjectRef {
    public final StackSlotKey stackSlot;
    public final long size;

    public ObjectRef(StackSlotKey stackSlot, long size) {
        this.stackSlot = stackSlot;
        this.size = size;
    }
}
