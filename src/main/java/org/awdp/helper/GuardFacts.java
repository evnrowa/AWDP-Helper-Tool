package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.listing.Function;

/**
 * GuardFacts: analysis-only guards observed in a single function for a given HeapRegistry.
 *
 * <p>Design constraints:
 * - Facts-only: no vulnerability judgment.
 * - No symbolic execution.
 * - No path-sensitive reasoning.
 * - No interprocedural proving.
 */
public final class GuardFacts {

    public enum GuardStrength {
        NONE,
        PARTIAL,
        FULL
    }

    public enum IdxSignedness {
        SIGNED,
        UNSIGNED,
        MIXED,
        UNKNOWN
    }

    public final Function function;
    public final HeapRegistry registry;

    public final IdxSignedness idxSignedness;
    public final GuardStrength idxGuard;
    /**
     * Greatest valid index implied by the observed upper-bound compare.
     *
     * <p>Examples:
     * - {@code idx < C}   => {@code C - 1}
     * - {@code idx <= C}  => {@code C}
     */
    public final Long idxUpperBoundConst;

    public final GuardStrength ptrNonNullGuard;
    public final GuardStrength usedGuard;

    public final GuardStrength sizeGuard;
    public final GuardStrength nbytesGuard;
    public final boolean sizeNonZeroGuard;

    /**
     * True when no explicit guards were observed in this function, so the safety
     * likely depends on caller / dispatcher / global invariants.
     */
    public final boolean isContextDependent;

    /**
     * Overall confidence for these facts.
     *
     * <p>NOTE: This is about evidence strength, not security.
     */
    public final EvidenceQuality evidenceQuality;

    GuardFacts(Function function,
               HeapRegistry registry,
               IdxSignedness idxSignedness,
               GuardStrength idxGuard,
               Long idxUpperBoundConst,
               GuardStrength ptrNonNullGuard,
               GuardStrength usedGuard,
               GuardStrength sizeGuard,
               GuardStrength nbytesGuard,
               boolean sizeNonZeroGuard,
               boolean isContextDependent,
               EvidenceQuality evidenceQuality) {
        this.function = function;
        this.registry = registry;
        this.idxSignedness = idxSignedness;
        this.idxGuard = idxGuard;
        this.idxUpperBoundConst = idxUpperBoundConst;
        this.ptrNonNullGuard = ptrNonNullGuard;
        this.usedGuard = usedGuard;
        this.sizeGuard = sizeGuard;
        this.nbytesGuard = nbytesGuard;
        this.sizeNonZeroGuard = sizeNonZeroGuard;
        this.isContextDependent = isContextDependent;
        this.evidenceQuality = evidenceQuality;
    }

    @Override
    public String toString() {
        return "GuardFacts{" +
                "function=" + (function != null ? function.getName() : "null") +
                ", registry=" + (registry != null ? registry.baseName : "null") +
                ", idxSignedness=" + idxSignedness +
                ", idxGuard=" + idxGuard +
                ", idxUpperBoundConst=" + idxUpperBoundConst +
                ", ptrNonNullGuard=" + ptrNonNullGuard +
                ", usedGuard=" + usedGuard +
                ", sizeGuard=" + sizeGuard +
                ", nbytesGuard=" + nbytesGuard +
                ", sizeNonZeroGuard=" + sizeNonZeroGuard +
                ", isContextDependent=" + isContextDependent +
                ", evidenceQuality=" + evidenceQuality +
                "}";
    }
}
