package org.awdp.helper;

import java.util.Objects;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

/**
 * Stable key for identifying a stack-local object inside a function.
 */
public final class StackSlotKey {
    private final Address functionEntry;
    private final long frameOffset;
    private final long objectSize;

    public StackSlotKey(Address functionEntry, long frameOffset, long objectSize) {
        this.functionEntry = functionEntry;
        this.frameOffset = frameOffset;
        this.objectSize = objectSize;
    }

    public static StackSlotKey from(Function f, long frameOffset, long objectSize) {
        Address entry = f != null ? f.getEntryPoint() : null;
        return new StackSlotKey(entry, frameOffset, objectSize);
    }

    public Address getFunctionEntry() {
        return functionEntry;
    }

    public long getFrameOffset() {
        return frameOffset;
    }

    public long getObjectSize() {
        return objectSize;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof StackSlotKey)) {
            return false;
        }
        StackSlotKey that = (StackSlotKey) o;
        return frameOffset == that.frameOffset &&
                objectSize == that.objectSize &&
                Objects.equals(functionEntry, that.functionEntry);
    }

    @Override
    public int hashCode() {
        return Objects.hash(functionEntry, frameOffset, objectSize);
    }
}
