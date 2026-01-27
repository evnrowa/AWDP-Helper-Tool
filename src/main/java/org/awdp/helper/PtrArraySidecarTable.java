package org.awdp.helper;

import ghidra.program.model.address.Address;

/**
 * Analysis-only descriptor for a sidecar metadata table used by PTR_ARRAY registries.
 *
 * <p>Example: ptrTable[idx] holds chunk_addr, while sizeTable[idx] holds chunk_size.
 */
public final class PtrArraySidecarTable {

    public final HeapRegistry.BaseKind baseKind;
    public final Address baseAddress;
    public final String baseName;
    public final long stride;
    public final long entryOffset;
    public final String note;

    public PtrArraySidecarTable(HeapRegistry.BaseKind baseKind,
                               Address baseAddress,
                               String baseName,
                               long stride,
                               long entryOffset,
                               String note) {
        this.baseKind = baseKind;
        this.baseAddress = baseAddress;
        this.baseName = baseName;
        this.stride = stride;
        this.entryOffset = entryOffset;
        this.note = note;
    }

    @Override
    public String toString() {
        return "PtrArraySidecarTable{" +
                "baseKind=" + baseKind +
                ", baseAddress=" + baseAddress +
                ", baseName='" + baseName + '\'' +
                ", stride=" + stride +
                ", entryOffset=" + entryOffset +
                ", note='" + note + '\'' +
                '}';
    }
}
