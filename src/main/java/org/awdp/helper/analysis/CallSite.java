package org.awdp.helper.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;

/**
 * Minimal callsite wrapper for analysis-only utilities.
 */
public record CallSite(Function caller,
                       HighFunction highFunction,
                       PcodeOpAST callOp,
                       Address callAddress,
                       String calleeNameLower) {
}
