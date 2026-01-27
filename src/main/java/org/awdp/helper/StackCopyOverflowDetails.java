package org.awdp.helper;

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

    public final String apiName;
    public final long destSize;
    public final LengthKind lengthKind;
    /** Nullable: absent means "guard not analyzed / not applicable". */
    public final GuardRelation guard;

    public StackCopyOverflowDetails(String apiName, long destSize, LengthKind lengthKind) {
        this.apiName = (apiName != null && !apiName.isBlank()) ? apiName : "unknown";
        this.destSize = destSize;
        this.lengthKind = lengthKind != null ? lengthKind : LengthKind.VARIABLE;
        this.guard = null;
    }

    public StackCopyOverflowDetails(String apiName, long destSize, LengthKind lengthKind, GuardRelation guard) {
        this.apiName = (apiName != null && !apiName.isBlank()) ? apiName : "unknown";
        this.destSize = destSize;
        this.lengthKind = lengthKind != null ? lengthKind : LengthKind.VARIABLE;
        this.guard = guard;
    }
}

