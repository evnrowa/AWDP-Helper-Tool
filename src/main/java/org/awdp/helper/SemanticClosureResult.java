package org.awdp.helper;
import org.awdp.helper.evidence.*;

import java.util.List;

/**
 * SemanticClosureResult: analysis-only summary derived from existing facts.
 *
 * <p>Design constraints:
 * - Facts-only: must not change legacy outputs.
 * - No new JSON/UI/PatchPlanning writes.
 */
public final class SemanticClosureResult {

    public enum GuardSource {
        EXPLICIT,
        IMPLICIT,
        CONTEXT,
        NONE
    }

    /**
     * Disambiguates what kind of implicit guard reasoning is applicable.
     *
     * <p>Important: this is not a security claim, only a closure/debug classification.
     */
    public enum ImplicitGuardKind {
        NONE,
        SIZE_USED,
        PTR_ONLY
    }

    public final HeapRegistry registry;

    // idx semantics
    public final boolean idxConsistent;
    public final boolean idxTransformSafe;
    public final String idxIssue; // debug-only

    // metadata closure (DESCRIPTOR_STRUCT only)
    public final boolean ptrFieldStable;
    public final boolean sizeFieldStable;
    public final boolean usedFieldStable;

    // size / nbytes semantics
    public final boolean sizeSemanticClosed;
    public final LayoutGuess.SizeConsistency sizeConsistency;

    // guard summary
    public final boolean hasEffectiveGuard;
    public final GuardSource guardSource;

    /**
     * Additional detail for {@link #guardSource}.
     *
     * <p>For example, PTR_ARRAY may use PTR_ONLY as a weak implicit gate.
     */
    public final ImplicitGuardKind implicitKind;

    public final EvidenceQuality confidence;

    // debug-only warnings
    public final List<String> warnings;

    SemanticClosureResult(HeapRegistry registry,
                          boolean idxConsistent,
                          boolean idxTransformSafe,
                          String idxIssue,
                          boolean ptrFieldStable,
                          boolean sizeFieldStable,
                          boolean usedFieldStable,
                          boolean sizeSemanticClosed,
                          LayoutGuess.SizeConsistency sizeConsistency,
                          boolean hasEffectiveGuard,
                          GuardSource guardSource,
                          ImplicitGuardKind implicitKind,
                          EvidenceQuality confidence,
                          List<String> warnings) {
        this.registry = registry;
        this.idxConsistent = idxConsistent;
        this.idxTransformSafe = idxTransformSafe;
        this.idxIssue = idxIssue != null ? idxIssue : "";
        this.ptrFieldStable = ptrFieldStable;
        this.sizeFieldStable = sizeFieldStable;
        this.usedFieldStable = usedFieldStable;
        this.sizeSemanticClosed = sizeSemanticClosed;
        this.sizeConsistency = sizeConsistency != null ? sizeConsistency : LayoutGuess.SizeConsistency.UNKNOWN;
        this.hasEffectiveGuard = hasEffectiveGuard;
        this.guardSource = guardSource != null ? guardSource : GuardSource.NONE;
        this.implicitKind = implicitKind != null ? implicitKind : ImplicitGuardKind.NONE;
        this.confidence = confidence != null ? confidence : EvidenceQuality.unresolved();
        this.warnings = warnings != null ? List.copyOf(warnings) : List.of();
    }
}
