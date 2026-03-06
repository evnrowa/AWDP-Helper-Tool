package org.awdp.helper;
import org.awdp.helper.FindingDetails;

/**
 * P1: typed-details for stack overflow risks caused by copy-like APIs.
 *
 * <p>Detection-only payload. This must never affect patch planning or execution.
 */
public final class StackCopyOverflowDetails implements FindingDetails {
    public enum LengthKind {
        IMMEDIATE,
        VARIABLE,
        UNBOUNDED
    }

    public enum OverflowClass {
        CONFIRMED_OOB_NULL,
        CONFIRMED_OOB_WRITE,
        POTENTIAL_OOB
    }

    /**
     * Patch policy hint for UI/selector. Detection remains independent.
     */
    public enum PatchPolicyHint {
        PATCH_ELIGIBLE,
        REPORT_ONLY
    }

    public final String apiName;
    public final long destSize;
    public final LengthKind lengthKind;
    public final OverflowClass overflowClass;
    /** Optional short proof hint (analysis-only context rendered in report JSON/UI). */
    public final String proofHint;
    public final PatchPolicyHint patchPolicyHint;
    /** Nullable: absent means "guard not analyzed / not applicable". */
    public final GuardRelation guard;

    public StackCopyOverflowDetails(String apiName, long destSize, LengthKind lengthKind) {
        this.apiName = (apiName != null && !apiName.isBlank()) ? apiName : "unknown";
        this.destSize = destSize;
        this.lengthKind = lengthKind != null ? lengthKind : LengthKind.VARIABLE;
        this.overflowClass = OverflowClass.POTENTIAL_OOB;
        this.proofHint = null;
        this.patchPolicyHint = PatchPolicyHint.PATCH_ELIGIBLE;
        this.guard = null;
    }

    public StackCopyOverflowDetails(String apiName, long destSize, LengthKind lengthKind, GuardRelation guard) {
        this.apiName = (apiName != null && !apiName.isBlank()) ? apiName : "unknown";
        this.destSize = destSize;
        this.lengthKind = lengthKind != null ? lengthKind : LengthKind.VARIABLE;
        this.overflowClass = OverflowClass.POTENTIAL_OOB;
        this.proofHint = null;
        this.patchPolicyHint = PatchPolicyHint.PATCH_ELIGIBLE;
        this.guard = guard;
    }

    public StackCopyOverflowDetails(String apiName,
                                    long destSize,
                                    LengthKind lengthKind,
                                    OverflowClass overflowClass,
                                    String proofHint) {
        this(apiName, destSize, lengthKind, overflowClass, proofHint, PatchPolicyHint.PATCH_ELIGIBLE, null);
    }

    public StackCopyOverflowDetails(String apiName,
                                    long destSize,
                                    LengthKind lengthKind,
                                    OverflowClass overflowClass,
                                    String proofHint,
                                    PatchPolicyHint patchPolicyHint) {
        this(apiName, destSize, lengthKind, overflowClass, proofHint, patchPolicyHint, null);
    }

    public StackCopyOverflowDetails(String apiName,
                                    long destSize,
                                    LengthKind lengthKind,
                                    OverflowClass overflowClass,
                                    String proofHint,
                                    GuardRelation guard) {
        this(apiName, destSize, lengthKind, overflowClass, proofHint, PatchPolicyHint.PATCH_ELIGIBLE, guard);
    }

    public StackCopyOverflowDetails(String apiName,
                                    long destSize,
                                    LengthKind lengthKind,
                                    OverflowClass overflowClass,
                                    String proofHint,
                                    PatchPolicyHint patchPolicyHint,
                                    GuardRelation guard) {
        this.apiName = (apiName != null && !apiName.isBlank()) ? apiName : "unknown";
        this.destSize = destSize;
        this.lengthKind = lengthKind != null ? lengthKind : LengthKind.VARIABLE;
        this.overflowClass = overflowClass != null ? overflowClass : OverflowClass.POTENTIAL_OOB;
        this.proofHint = (proofHint != null && !proofHint.isBlank()) ? proofHint : null;
        this.patchPolicyHint = patchPolicyHint != null ? patchPolicyHint : PatchPolicyHint.PATCH_ELIGIBLE;
        this.guard = guard;
    }
}
