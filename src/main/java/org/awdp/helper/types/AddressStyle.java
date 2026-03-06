package org.awdp.helper.types;

/**
 * Display style for addresses and auto-named functions.
 */
public enum AddressStyle {
    GHIDRA,
    IDA;

    public static AddressStyle fromSystemProperty() {
        String raw = System.getProperty("dangling.style", "ghidra");
        if (raw == null) {
            return GHIDRA;
        }
        String v = raw.trim().toLowerCase();
        return v.equals("ida") ? IDA : GHIDRA;
    }
}
