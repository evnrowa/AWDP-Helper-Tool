package org.awdp.helper.types;

/**
 * FindingType: minimal set of analysis-only risk/vulnerability conclusions.
 */
public enum FindingType {
    IDX_NEGATIVE_BYPASS,
    IDX_UPPER_BOUND_OFF_BY_ONE,
    IDX_OVERFLOW_OR_TRUNCATION,
    IDX_GUARD_INCONSISTENT,

    OOB_WRITE_POSSIBLE,
    OOB_NULL_WRITE_POSSIBLE,
    SIZE_UNDERFLOW_POSSIBLE,
    OOB_READ_POSSIBLE,
    SIZE_FIELD_MISMATCH,

    UAF_POSSIBLE,
    DOUBLE_FREE_POSSIBLE,

    CONTEXT_DEPENDENT_GUARD,
    IMPLICIT_GUARD_ONLY
}
