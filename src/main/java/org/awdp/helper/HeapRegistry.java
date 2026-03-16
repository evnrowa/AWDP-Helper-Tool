package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * HeapRegistry: Represents a discovered global heap registration table.
 *
 * <p>A HeapRegistry is either:
 * <ul>
 *   <li>A static global array/structure: base is the global symbol address</li>
 *   <li>A dynamic global pointer: base is the pointer symbol, and the malloc
 *       initialization site (initSite) records where it was allocated</li>
 * </ul>
 *
 * <p>This component supports both CTF-style structured allocation and
 * unstructured pointer arrays.
 */
public final class HeapRegistry {

    public enum BaseKind {
        /** Static global array or struct array */
        STATIC_GLOBAL,
        /** Global pointer variable, allocated via malloc at runtime */
        DYNAMIC_GLOBAL_PTR,
        /** Local/parameter pointer that acts as a registry base (analysis-only) */
        DYNAMIC_LOCAL_PTR
    }

    public enum EntryKind {
        /** Array of raw pointers: heap_list[i] = ptr */
        PTR_ARRAY,
        /** Array of descriptor structs: heap_list[i] = {ptr, size, used, ...} */
        DESCRIPTOR_STRUCT,
        /** Stride/layout is unknown */
        UNKNOWN
    }

    public final String baseName;              // symbol name (e.g., "heap_list", "g_slots")
    public final Address baseAddress;          // global symbol address
    public final BaseKind baseKind;
    public final long entryStride;             // stride in bytes (1, 2, 4, 8, 16, 24, ...)
    public final EntryKind entryKind;          // PTR_ARRAY / DESCRIPTOR_STRUCT / UNKNOWN
    public final Address initSite;             // (optional) where malloc was called for DYNAMIC_GLOBAL_PTR
    public final String initNote;              // evidence note for initialization
    public final Map<String, Object> metadata; // extensible metadata

    public static final String META_LOCAL_OWNER_FN_ENTRY = "local_owner_fn_entry";
    public static final String META_LOCAL_PARAM_INDEX = "local_param_index";
    public static final String META_LOCAL_STACK_OFFSET = "local_stack_offset";
    public static final String META_LOCAL_REG_OFFSET = "local_reg_offset";
    public static final String META_DESCRIPTOR_PTR_OFFSET_HINT = "descriptor_ptr_offset_hint";
    public static final String META_DESCRIPTOR_SIZE_OFFSET_HINT = "descriptor_size_offset_hint";
    public static final String META_ENTRY_CAPACITY_HINT = "entry_capacity_hint";
    public static final String META_ENTRY_BYTES_HINT = "entry_bytes_hint";

    private HeapRegistry(String baseName, Address baseAddress, BaseKind baseKind,
                        long entryStride, EntryKind entryKind,
                        Address initSite, String initNote, Map<String, Object> metadata) {
        this.baseName = baseName;
        this.baseAddress = baseAddress;
        this.baseKind = baseKind;
        this.entryStride = entryStride;
        this.entryKind = entryKind;
        this.initSite = initSite;
        this.initNote = initNote;
        this.metadata = metadata != null ? new HashMap<>(metadata) : new HashMap<>();
    }

    /**
     * Static global array or struct: base is the array itself.
     */
    public static HeapRegistry staticGlobalArray(String baseName, Address baseAddress,
                                                  long entryStride, EntryKind entryKind) {
        return new HeapRegistry(baseName, baseAddress, BaseKind.STATIC_GLOBAL,
                entryStride, entryKind, null, null, null);
    }

    /**
     * Dynamic global pointer (allocated via malloc at runtime).
     */
    public static HeapRegistry dynamicGlobalPtr(String baseName, Address baseAddress,
                                                 long entryStride, EntryKind entryKind,
                                                 Address initSite, String initNote) {
        return new HeapRegistry(baseName, baseAddress, BaseKind.DYNAMIC_GLOBAL_PTR,
                entryStride, entryKind, initSite, initNote, null);
    }

    /**
     * Dynamic local pointer registry (analysis-only).
     */
    public static HeapRegistry dynamicLocalPtr(String baseName, Address ownerFunctionEntry,
                                               long entryStride, EntryKind entryKind,
                                               Integer paramIndex, Long stackOffset, Long registerOffset,
                                               Address initSite, String initNote) {
        Map<String, Object> meta = new HashMap<>();
        if (ownerFunctionEntry != null) {
            meta.put(META_LOCAL_OWNER_FN_ENTRY, ownerFunctionEntry);
        }
        if (paramIndex != null) {
            meta.put(META_LOCAL_PARAM_INDEX, paramIndex);
        }
        if (stackOffset != null) {
            meta.put(META_LOCAL_STACK_OFFSET, stackOffset);
        }
        if (registerOffset != null) {
            meta.put(META_LOCAL_REG_OFFSET, registerOffset);
        }
        return new HeapRegistry(baseName, ownerFunctionEntry, BaseKind.DYNAMIC_LOCAL_PTR,
                entryStride, entryKind, initSite, initNote, meta);
    }

    /**
     * Add custom metadata (e.g., for evidence/audit purposes).
     */
    public HeapRegistry withMetadata(String key, Object value) {
        Map<String, Object> newMeta = new HashMap<>(metadata);
        newMeta.put(key, value);
        return new HeapRegistry(baseName, baseAddress, baseKind,
                entryStride, entryKind, initSite, initNote, newMeta);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("HeapRegistry{")
                .append("baseName='").append(baseName).append('\'')
                .append(", baseAddress=").append(baseAddress)
                .append(", baseKind=").append(baseKind)
                .append(", entryStride=").append(entryStride)
                .append(", entryKind=").append(entryKind);
        if (initSite != null) {
            sb.append(", initSite=").append(initSite);
        }
        sb.append('}');
        return sb.toString();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof HeapRegistry)) return false;
        HeapRegistry that = (HeapRegistry) o;
        return entryStride == that.entryStride
                && Objects.equals(baseName, that.baseName)
                && Objects.equals(baseAddress, that.baseAddress)
                && baseKind == that.baseKind
                && entryKind == that.entryKind;
    }

    @Override
    public int hashCode() {
        return Objects.hash(baseName, baseAddress, baseKind, entryStride, entryKind);
    }
}
