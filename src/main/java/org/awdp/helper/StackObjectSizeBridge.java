package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;

/**
 * Public bridge for stack/global object-size recovery used by pipeline semantics.
 */
public final class StackObjectSizeBridge {

    public static Integer tryResolveBufObjectSize(Program program,
                                                  Function function,
                                                  HighFunction highFunction,
                                                  StorageLocation bufLoc) {
        if (program == null || function == null || bufLoc == null) {
            return null;
        }
        try {
            if (bufLoc.getKind() == StorageLocation.Kind.STACK) {
                long stackOff = bufLoc.getStackOffSigned();
                StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
                StackObject obj = resolveBestPrimaryStackObjectAtStart(layout, stackOff);
                if (obj == null || obj.sizeBytes <= 0 || obj.inferred) {
                    return null;
                }
                return obj.sizeBytes;
            }
            if (bufLoc.getKind() == StorageLocation.Kind.GLOBAL || bufLoc.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
                Address base = bufLoc.getBase();
                if (base == null) {
                    return null;
                }
                Listing listing = program.getListing();
                ghidra.program.model.listing.Data d = listing != null ? listing.getDataAt(base) : null;
                if (d == null && listing != null) {
                    d = listing.getDataContaining(base);
                }
                if (d != null && d.getAddress() != null && !d.getAddress().equals(base)) {
                    return null;
                }
                if (d != null && d.getDataType() != null) {
                    int len = d.getDataType().getLength();
                    return len > 0 ? len : null;
                }
            }
        } catch (Throwable ignored) {
            return null;
        }
        return null;
    }

    private static StackObject resolveBestPrimaryStackObjectAtStart(StackLayout layout, long writeStart) {
        if (layout == null || layout.isEmpty()) {
            return null;
        }
        StackObject best = null;
        for (StackObject obj : layout.getObjects()) {
            if (obj == null || obj.inferred || obj.sizeBytes <= 0) {
                continue;
            }
            if (!obj.containsOffset(writeStart)) {
                continue;
            }
            if (best == null || obj.sizeBytes < best.sizeBytes) {
                best = obj;
            }
        }
        return best;
    }

    private StackObjectSizeBridge() {
    }
}
