package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import org.awdp.helper.types.AddressStyle;

/**
 * Centralizes display formatting for function names and addresses.
 */
public final class DisplayFormatter {
    private final AddressStyle style;
    private final boolean pie;
    private final long imageBase;

    public DisplayFormatter(Program program, AddressStyle style, boolean pie) {
        this.style = style != null ? style : AddressStyle.GHIDRA;
        this.pie = pie;
        this.imageBase = program != null && program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
    }

    public boolean isImageRelativeDisplayEnabled() {
        return style == AddressStyle.IDA && pie;
    }

    public String formatFreeAddress(Address addr) {
        if (addr == null) {
            return "unknown";
        }
        long off = addr.getOffset();
        if (style == AddressStyle.IDA && pie && off >= imageBase) {
            off -= imageBase;
        }
        return "0x" + Long.toHexString(off);
    }

    public String formatFunctionName(Function f) {
        if (f == null) {
            return "unknown";
        }
        if (style != AddressStyle.IDA || !pie) {
            return f.getName();
        }
        Address entry = f.getEntryPoint();
        if (entry == null) {
            return f.getName();
        }
        long off = entry.getOffset();
        if (off >= imageBase) {
            off -= imageBase;
        }
        return "sub_" + Long.toHexString(off);
    }
}
