package org.awdp.helper.analysis.stack;

import java.util.Collections;
import java.util.List;

/**
 * Facts about the stack region for a function (locals layout + observed bases).
 */
public record StackRegionFacts(
        List<StackObjectFacts> objects,
        boolean hasLocalSymbols,
        boolean hasStackFrame,
        int pointerSize,
        List<Long> observedStackBases
) {
    public StackRegionFacts {
        objects = objects != null ? List.copyOf(objects) : Collections.emptyList();
        observedStackBases = observedStackBases != null ? List.copyOf(observedStackBases) : Collections.emptyList();
    }
}
