package org.awdp.helper.types;

/**
 * Semantics of wrapper length guard with respect to len == 0.
 */
public enum LenGuardSemantics {
    /** No reliable zero-domain guard evidence. */
    NONE,
    /** Guard guarantees len == 0 is rejected before relevant writes. */
    EXCLUDES_ZERO,
    /** Guard exists but still allows len == 0 on the write path. */
    ALLOWS_ZERO
}
