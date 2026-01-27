package org.awdp.helper;

/**
 * Machine-readable evidence step kinds for memcpy.len user-control + bounds reasoning.
 */
public enum EvidenceKind {
    SINK,
    DERIVATION,
    PROP,
    SOURCE,
    FACT_HIT,
    BOUND,
    STOP
}
