package org.awdp.helper.analysis.heap;

import org.awdp.helper.FunctionRoleFacts;
import org.awdp.helper.HeapRegistry;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.util.Objects;

/**
 * Stable key for a concrete heap sink instance.
 */
public final class HeapSinkKey {

    public enum SinkRole {
        EDIT,
        SHOW
    }

    public final HeapRegistry registry;
    public final Function function;
    public final Address sinkCallsite;
    public final SinkRole sinkRole;

    public HeapSinkKey(HeapRegistry registry,
                       Function function,
                       Address sinkCallsite,
                       SinkRole sinkRole) {
        this.registry = registry;
        this.function = function;
        this.sinkCallsite = sinkCallsite;
        this.sinkRole = sinkRole != null ? sinkRole : SinkRole.EDIT;
    }

    public static HeapSinkKey forEdit(Function fn, FunctionRoleFacts.EditHit hit) {
        return new HeapSinkKey(hit != null ? hit.registry : null,
                fn,
                hit != null ? hit.callsite : null,
                SinkRole.EDIT);
    }

    public static HeapSinkKey forShow(Function fn, FunctionRoleFacts.ShowHit hit) {
        return new HeapSinkKey(hit != null ? hit.registry : null,
                fn,
                hit != null ? hit.callsite : null,
                SinkRole.SHOW);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof HeapSinkKey that)) return false;
        return Objects.equals(registry, that.registry) &&
                Objects.equals(function, that.function) &&
                Objects.equals(sinkCallsite, that.sinkCallsite) &&
                sinkRole == that.sinkRole;
    }

    @Override
    public int hashCode() {
        return Objects.hash(registry, function, sinkCallsite, sinkRole);
    }

    @Override
    public String toString() {
        return "HeapSinkKey{" +
                "registry=" + (registry != null ? registry.baseName : "null") +
                ", function=" + (function != null ? function.getName() : "null") +
                ", sinkCallsite=" + sinkCallsite +
                ", sinkRole=" + sinkRole +
                '}';
    }
}
