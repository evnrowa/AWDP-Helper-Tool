package org.awdp.helper.analysis.format;

import ghidra.program.model.address.Address;
import org.awdp.helper.StorageLocation;

import java.util.Objects;

/**
 * Stable identity for a pointer-backed object used by format-string content tracking.
 */
public final class PointerObjectIdentity {

    public enum Kind {
        HEAP_ALLOC,
        STORAGE_SLOT,
        UNKNOWN
    }

    private static final PointerObjectIdentity UNKNOWN = new PointerObjectIdentity(Kind.UNKNOWN, null, null);

    private final Kind kind;
    private final Address allocSite;
    private final StorageLocation slot;

    private PointerObjectIdentity(Kind kind, Address allocSite, StorageLocation slot) {
        this.kind = kind != null ? kind : Kind.UNKNOWN;
        this.allocSite = allocSite;
        this.slot = slot != null ? slot : StorageLocation.unknown();
    }

    public static PointerObjectIdentity unknown() {
        return UNKNOWN;
    }

    public static PointerObjectIdentity heapAlloc(Address allocSite) {
        if (allocSite == null) {
            return unknown();
        }
        return new PointerObjectIdentity(Kind.HEAP_ALLOC, allocSite, null);
    }

    public static PointerObjectIdentity storageSlot(StorageLocation slot) {
        if (slot == null || slot.getKind() == StorageLocation.Kind.UNKNOWN) {
            return unknown();
        }
        return new PointerObjectIdentity(Kind.STORAGE_SLOT, null, slot);
    }

    public Kind getKind() {
        return kind;
    }

    public Address getAllocSite() {
        return allocSite;
    }

    public StorageLocation getSlot() {
        return slot;
    }

    public boolean isUnknown() {
        return kind == Kind.UNKNOWN;
    }

    public boolean sameObject(PointerObjectIdentity other) {
        if (other == null || this.kind != other.kind) {
            return false;
        }
        return switch (kind) {
            case HEAP_ALLOC -> Objects.equals(allocSite, other.allocSite);
            case STORAGE_SLOT -> Objects.equals(slot, other.slot);
            case UNKNOWN -> false;
        };
    }

    @Override
    public String toString() {
        return switch (kind) {
            case HEAP_ALLOC -> "HEAP_ALLOC@" + allocSite;
            case STORAGE_SLOT -> "SLOT@" + slot;
            case UNKNOWN -> "UNKNOWN";
        };
    }
}
