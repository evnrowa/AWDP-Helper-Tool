package org.awdp.helper.types;

/**
 * Coarse API classification used by heap-role analysis.
 */
public enum ApiKind {
    ALLOC,
    FREE,
    WRITE_MEM,
    OUTPUT,
    OTHER
}
