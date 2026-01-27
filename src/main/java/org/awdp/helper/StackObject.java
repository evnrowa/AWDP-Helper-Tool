package org.awdp.helper;

import ghidra.program.model.data.DataType;

final class StackObject {
    final String name;
    final long stackOffset;
    final int sizeBytes;
    final DataType dataType;
    final boolean inferred;
    final String storage;

    StackObject(String name, long stackOffset, int sizeBytes, DataType dataType) {
        this(name, stackOffset, sizeBytes, dataType, false, null);
    }

    StackObject(String name, long stackOffset, int sizeBytes, DataType dataType, boolean inferred) {
        this(name, stackOffset, sizeBytes, dataType, inferred, null);
    }

    StackObject(String name, long stackOffset, int sizeBytes, DataType dataType, boolean inferred, String storage) {
        this.name = name;
        this.stackOffset = stackOffset;
        this.sizeBytes = sizeBytes;
        this.dataType = dataType;
        this.inferred = inferred;
        this.storage = storage;
    }

    boolean containsOffset(long off) {
        long end = stackOffset + (long) sizeBytes;
        return sizeBytes > 0 && off >= stackOffset && off < end;
    }

    long endOffsetExclusive() {
        return stackOffset + (long) sizeBytes;
    }
}
