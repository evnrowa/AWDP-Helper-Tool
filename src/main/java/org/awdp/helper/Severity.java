package org.awdp.helper;

/**
 * Severity for analysis-only findings.
 *
 * <p>Design constraints:
 * - Must be derived from existing facts/closure only.
 * - Must not affect legacy reports/JSON/patch planning.
 */
public enum Severity {
    HIGH,
    MED,
    INFO
}
