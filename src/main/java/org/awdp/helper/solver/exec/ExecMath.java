package org.awdp.helper.solver.exec;

import ghidra.program.model.pcode.PcodeOp;

final class ExecMath {

    private ExecMath() {
    }

    static SimValue addSub(SimValue a, SimValue b, boolean add) {
        if (a.isUnknown() || b.isUnknown()) {
            return SimValue.unknown();
        }
        long delta = add ? b.value : -b.value;
        if (a.isPtr() && b.isConst()) {
            return SimValue.pointer(a.value + delta, a.baseId);
        }
        if (a.isConst() && b.isConst()) {
            return SimValue.constant(a.value + delta);
        }
        if (a.isConst() && b.isPtr()) {
            long base = add ? b.value + a.value : a.value - b.value;
            return SimValue.pointer(base, b.baseId);
        }
        return SimValue.unknown();
    }

    static SimValue compare(SimValue a, SimValue b, int opc) {
        if (a.isUnknown() || b.isUnknown()) {
            return SimValue.unknown();
        }
        long av = a.value;
        long bv = b.value;
        boolean res;
        switch (opc) {
            case PcodeOp.INT_EQUAL -> res = av == bv;
            case PcodeOp.INT_NOTEQUAL -> res = av != bv;
            case PcodeOp.INT_LESS -> res = Long.compareUnsigned(av, bv) < 0;
            case PcodeOp.INT_LESSEQUAL -> res = Long.compareUnsigned(av, bv) <= 0;
            case PcodeOp.INT_SLESS -> res = av < bv;
            case PcodeOp.INT_SLESSEQUAL -> res = av <= bv;
            default -> {
                return SimValue.unknown();
            }
        }
        return SimValue.constant(res ? 1 : 0);
    }

    static SimValue shift(SimValue a, SimValue b, int opc) {
        if (!a.isConst() || !b.isConst()) {
            return SimValue.unknown();
        }
        int sh = (int) (b.value & 0x3f);
        return switch (opc) {
            case PcodeOp.INT_LEFT -> SimValue.constant(a.value << sh);
            case PcodeOp.INT_RIGHT -> SimValue.constant(a.value >>> sh);
            case PcodeOp.INT_SRIGHT -> SimValue.constant(a.value >> sh);
            default -> SimValue.unknown();
        };
    }

    static SimValue bitOp(SimValue a, SimValue b, int opc) {
        if (!a.isConst() || !b.isConst()) {
            return SimValue.unknown();
        }
        return switch (opc) {
            case PcodeOp.INT_AND -> SimValue.constant(a.value & b.value);
            case PcodeOp.INT_OR -> SimValue.constant(a.value | b.value);
            case PcodeOp.INT_XOR -> SimValue.constant(a.value ^ b.value);
            default -> SimValue.unknown();
        };
    }

    static SimValue mult(SimValue a, SimValue b) {
        if (a.isConst() && b.isConst()) {
            return SimValue.constant(a.value * b.value);
        }
        return SimValue.unknown();
    }

    static SimValue ptrAdd(SimValue base, SimValue idx, SimValue scale) {
        if (base.isPtr() && idx.isConst() && scale.isConst()) {
            long addr = base.value + idx.value * scale.value;
            return SimValue.pointer(addr, base.baseId);
        }
        if (base.isPtr() && idx.isConst()) {
            long addr = base.value + idx.value;
            return SimValue.pointer(addr, base.baseId);
        }
        return SimValue.unknown();
    }
}
