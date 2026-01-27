package org.awdp.helper.analysis;

/**
 * Best-effort representation of a value used in copy-like analysis.
 */
public sealed interface ValueRef permits ValueRef.Immediate, ValueRef.Variable {

    record Immediate(long value) implements ValueRef {
    }

    record Variable(String expr) implements ValueRef {
        public Variable {
            if (expr == null || expr.isBlank()) {
                expr = "unknown";
            }
        }
    }
}
