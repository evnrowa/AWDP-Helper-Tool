package org.awdp.helper;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.listing.Function;

/**
 * Lightweight per-function summary to accelerate goal-driven interprocedural backtraces.
 */
public final class FunctionSummary {
    public final Function function;
    public boolean isWrapper;
    /** wrapperParamIdx -> calleeArgIdx (0-based, excluding call target) */
    public final Map<Integer, Integer> passthrough = new HashMap<>();
    /** params that are used in delimiter-scan patterns */
    public final Set<Integer> delimScanParams = new HashSet<>();
    public boolean returnsInputSource;

    public FunctionSummary(Function function) {
        this.function = function;
    }
}
