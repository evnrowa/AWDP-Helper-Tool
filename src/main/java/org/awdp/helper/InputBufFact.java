package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

/**
 * Input buffer fact derived from a read/recv-style call.
 */
public final class InputBufFact {
    public final Function function;
    public final Address readCallAddr;
    public final StackSlotKey slotKey;
    public final long bufObjectSize;
    public final Long maxLenBound;
    public final String boundProof;
    public final String apiName;
    public final String bufSummary;

    public InputBufFact(Function function,
                        Address readCallAddr,
                        StackSlotKey slotKey,
                        long bufObjectSize,
                        Long maxLenBound,
                        String boundProof,
                        String apiName,
                        String bufSummary) {
        this.function = function;
        this.readCallAddr = readCallAddr;
        this.slotKey = slotKey;
        this.bufObjectSize = bufObjectSize;
        this.maxLenBound = maxLenBound;
        this.boundProof = boundProof;
        this.apiName = apiName;
        this.bufSummary = bufSummary;
    }
}
