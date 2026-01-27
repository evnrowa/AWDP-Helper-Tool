package org.awdp.helper.solver;

import java.util.Objects;

/**
 * Affine term used by the solver normalization step: scale * var + offset.
 */
public final class AffineTerm {
    public final String var;
    public final long scale;
    public final long offset;

    private AffineTerm(String var, long scale, long offset) {
        this.var = var;
        this.scale = scale;
        this.offset = offset;
    }

    public static AffineTerm of(String var, long scale, long offset) {
        if (var == null) {
            return constant(offset);
        }
        return new AffineTerm(var, scale, offset);
    }

    public static AffineTerm var(String var) {
        return new AffineTerm(var, 1, 0);
    }

    public static AffineTerm constant(long value) {
        return new AffineTerm(null, 0, value);
    }

    public AffineTerm add(long delta) {
        return new AffineTerm(var, scale, offset + delta);
    }

    public AffineTerm scale(long factor) {
        return new AffineTerm(var, scale * factor, offset * factor);
    }

    @Override
    public String toString() {
        if (var == null) {
            return Long.toString(offset);
        }
        if (offset == 0 && scale == 1) {
            return var;
        }
        return scale + "*" + var + (offset >= 0 ? "+" : "") + offset;
    }

    @Override
    public boolean equals(Object obj) {
        if (!(obj instanceof AffineTerm other)) {
            return false;
        }
        return Objects.equals(var, other.var) && scale == other.scale && offset == other.offset;
    }

    @Override
    public int hashCode() {
        return Objects.hash(var, scale, offset);
    }
}
