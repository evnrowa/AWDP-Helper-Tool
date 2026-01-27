package org.awdp.helper;

/**
 * Best-effort syntactic mark of how an index expression is transformed.
 *
 * <p>No numeric solving; CFG/dataflow is shallow and non-symbolic.
 */
public final class IndexTransform {

    public enum Kind {
        NONE,
        ADD_CONST,
        MUL,
        CAST,
        AND_MASK,
        UNKNOWN
    }

    public final Kind kind;

    public IndexTransform(Kind kind) {
        this.kind = kind != null ? kind : Kind.UNKNOWN;
    }

    public static IndexTransform none() {
        return new IndexTransform(Kind.NONE);
    }

    public static IndexTransform of(Kind kind) {
        return new IndexTransform(kind);
    }

    @Override
    public String toString() {
        return "IndexTransform{" + "kind=" + kind + '}';
    }
}
