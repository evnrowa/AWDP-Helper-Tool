package org.awdp.helper.analysis.stack;

import ghidra.program.model.data.DataType;

/**
 * Facts about a stack-local object.
 */
public record StackObjectFacts(
        String name,
        long stackOffset,
        int sizeBytes,
        DataType dataType,
        boolean inferred,
        String storage
) {
    public long endOffsetExclusive() {
        return stackOffset + (long) sizeBytes;
    }

    public boolean containsOffset(long off) {
        long end = endOffsetExclusive();
        return sizeBytes > 0 && off >= stackOffset && off < end;
    }
}
