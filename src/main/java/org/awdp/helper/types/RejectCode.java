package org.awdp.helper.types;

/**
 * Stable, machine-readable reject codes for patch-stage decisions.
 *
 * <p>Presentation/UI must continue to use the legacy string reason.
 */
public enum RejectCode {
    ARENA_BUDGET_EXCEEDED,
    DEDUP_SAME_GLOBAL_SLOT,
    MERGED_INTO_ONE_PAYLOAD,
    ARENA_CORRUPT,
    UNKNOWN
}
