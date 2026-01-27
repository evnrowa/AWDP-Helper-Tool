package org.awdp.helper.solver.exec;

public final class SimValue {
    public enum Kind { UNKNOWN, CONST, PTR }

    public final Kind kind;
    public final long value;
    public final int baseId;

    private SimValue(Kind kind, long value, int baseId) {
        this.kind = kind;
        this.value = value;
        this.baseId = baseId;
    }

    public static SimValue unknown() {
        return new SimValue(Kind.UNKNOWN, 0L, -1);
    }

    public static SimValue constant(long value) {
        return new SimValue(Kind.CONST, value, -1);
    }

    public static SimValue pointer(long address, int baseId) {
        return new SimValue(Kind.PTR, address, baseId);
    }

    public boolean isUnknown() {
        return kind == Kind.UNKNOWN;
    }

    public boolean isConst() {
        return kind == Kind.CONST;
    }

    public boolean isPtr() {
        return kind == Kind.PTR;
    }

    @Override
    public String toString() {
        return switch (kind) {
            case UNKNOWN -> "unknown";
            case CONST -> String.format("const(0x%x)", value);
            case PTR -> String.format("ptr(0x%x,base=%d)", value, baseId);
        };
    }
}
