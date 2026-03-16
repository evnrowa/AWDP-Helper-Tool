package org.awdp.helper.analysis.heap;

import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.NullWriteKind;

import java.util.HashSet;
import java.util.Set;

public final class HeapContractSupport {

    private HeapContractSupport() {
    }

    public static Long minValue(Varnode vn) {
        return minValue(vn, 8, new HashSet<>());
    }

    public static Long maxValue(Varnode vn) {
        return maxValue(vn, 8, new HashSet<>());
    }

    private static Long minValue(Varnode vn, int depth, Set<Varnode> seen) {
        if (vn == null || depth < 0 || !seen.add(vn)) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INDIRECT ->
                    minValue(def.getInput(0), depth - 1, seen);
            case PcodeOp.INT_AND -> 0L;
            case PcodeOp.MULTIEQUAL -> aggregatePhiBound(def, true, depth - 1);
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> arithmeticMin(def, depth - 1, seen);
            default -> null;
        };
    }

    private static Long maxValue(Varnode vn, int depth, Set<Varnode> seen) {
        if (vn == null || depth < 0 || !seen.add(vn)) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INDIRECT ->
                    maxValue(def.getInput(0), depth - 1, seen);
            case PcodeOp.INT_AND -> maskUpperBound(def);
            case PcodeOp.MULTIEQUAL -> aggregatePhiBound(def, false, depth - 1);
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> arithmeticMax(def, depth - 1, seen);
            default -> null;
        };
    }

    private static Long aggregatePhiBound(PcodeOp def, boolean wantMin, int depth) {
        if (def == null || def.getNumInputs() <= 0 || depth < 0) {
            return null;
        }
        Long agg = null;
        Long constArm = null;
        boolean sawUnknown = false;
        for (int i = 0; i < def.getNumInputs(); i++) {
            Varnode in = def.getInput(i);
            Long bound = wantMin
                    ? minValue(in, depth, new HashSet<>())
                    : maxValue(in, depth, new HashSet<>());
            if (bound == null) {
                sawUnknown = true;
                continue;
            }
            agg = agg == null ? bound : (wantMin ? Math.min(agg, bound) : Math.max(agg, bound));
            Long constValue = constantValue(in, depth, new HashSet<>());
            if (constValue != null) {
                constArm = constArm == null ? constValue : (wantMin ? Math.min(constArm, constValue) : Math.max(constArm, constValue));
            }
        }
        if (!sawUnknown) {
            return agg;
        }
        return null;
    }

    private static Long arithmeticMin(PcodeOp def, int depth, Set<Varnode> seen) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        Varnode left = def.getInput(0);
        Varnode right = def.getInput(1);
        if (def.getOpcode() == PcodeOp.INT_ADD) {
            Long inner = minValue(left, depth, seen);
            Long c = constantValue(right, depth, new HashSet<>());
            if (inner != null && c != null) {
                return inner + c;
            }
            inner = minValue(right, depth, seen);
            c = constantValue(left, depth, new HashSet<>());
            return inner != null && c != null ? inner + c : null;
        }
        Long inner = minValue(left, depth, seen);
        Long c = constantValue(right, depth, new HashSet<>());
        return inner != null && c != null ? inner - c : null;
    }

    private static Long arithmeticMax(PcodeOp def, int depth, Set<Varnode> seen) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        Varnode left = def.getInput(0);
        Varnode right = def.getInput(1);
        if (def.getOpcode() == PcodeOp.INT_ADD) {
            Long inner = maxValue(left, depth, seen);
            Long c = constantValue(right, depth, new HashSet<>());
            if (inner != null && c != null) {
                return inner + c;
            }
            inner = maxValue(right, depth, seen);
            c = constantValue(left, depth, new HashSet<>());
            return inner != null && c != null ? inner + c : null;
        }
        Long inner = maxValue(left, depth, seen);
        Long c = constantValue(right, depth, new HashSet<>());
        return inner != null && c != null ? inner - c : null;
    }

    private static Long maskUpperBound(PcodeOp def) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        if (a != null && a.isConstant()) {
            return a.getOffset();
        }
        if (b != null && b.isConstant()) {
            return b.getOffset();
        }
        return null;
    }

    private static Long constantValue(Varnode vn, int depth, Set<Varnode> seen) {
        if (vn == null || depth < 0 || !seen.add(vn)) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        PcodeOp def = vn.getDef();
        if (def == null || def.getNumInputs() == 0) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE ->
                    constantValue(def.getInput(0), depth - 1, seen);
            default -> null;
        };
    }

    public static Long applyNullWriteDelta(Long explicitLen, NullWriteKind kind) {
        if (explicitLen == null || kind == null || kind == NullWriteKind.NONE) {
            return explicitLen;
        }
        return switch (kind) {
            case AT_LEN_MINUS1 -> explicitLen;
            case AT_LEN -> explicitLen + 1L;
            case AT_LEN_PLUS1 -> explicitLen + 2L;
            default -> explicitLen;
        };
    }

    public static boolean relates(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        return isTransparentDerived(a, b) ||
                isTransparentDerived(b, a) ||
                sameStorage(a, b) ||
                sameLoadSource(a, b);
    }

    private static boolean sameLoadSource(Varnode a, Varnode b) {
        PcodeOp da = a != null ? a.getDef() : null;
        PcodeOp db = b != null ? b.getDef() : null;
        if (da == null || db == null || da.getOpcode() != PcodeOp.LOAD || db.getOpcode() != PcodeOp.LOAD) {
            return false;
        }
        if (da.getNumInputs() < 2 || db.getNumInputs() < 2) {
            return false;
        }
        return isTransparentDerived(da.getInput(1), db.getInput(1)) ||
                isTransparentDerived(db.getInput(1), da.getInput(1)) ||
                sameStorage(da.getInput(1), db.getInput(1));
    }

    /**
     * Returns a constant delta such that {@code expr == base + delta}, if the relation can be
     * recovered through a narrow transparent/constant arithmetic slice.
     */
    public static Long constantDelta(Varnode expr, Varnode base) {
        return constantDelta(expr, base, 8, new HashSet<>());
    }

    private static Long constantDelta(Varnode expr, Varnode base, int depth, Set<Varnode> seen) {
        if (expr == null || base == null || depth < 0 || !seen.add(expr)) {
            return null;
        }
        if (expr.equals(base) || sameStorage(expr, base)) {
            return 0L;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return constantDelta(def.getInput(def.getNumInputs() - 1), base, depth - 1, seen);
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            if (right != null && right.isConstant()) {
                Long inner = constantDelta(left, base, depth - 1, seen);
                if (inner != null) {
                    long c = right.getOffset();
                    return opc == PcodeOp.INT_ADD ? inner + c : inner - c;
                }
            }
            if (opc == PcodeOp.INT_ADD && left != null && left.isConstant()) {
                Long inner = constantDelta(right, base, depth - 1, seen);
                if (inner != null) {
                    return inner + left.getOffset();
                }
            }
        }
        return null;
    }

    public static boolean sameStorage(Varnode a, Varnode b) {
        if (a == null || b == null || a.getSize() != b.getSize()) {
            return false;
        }
        HighVariable ha = a.getHigh();
        HighVariable hb = b.getHigh();
        if (ha != null && hb != null && ha == hb) {
            return true;
        }
        Address aa = a.getAddress();
        Address bb = b.getAddress();
        if (aa == null || bb == null || aa.getAddressSpace() == null || bb.getAddressSpace() == null) {
            return false;
        }
        if (aa.equals(bb)) {
            return aa.getAddressSpace().isStackSpace() || aa.getAddressSpace().isMemorySpace();
        }
        if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
            return aa.getOffset() == bb.getOffset();
        }
        return false;
    }

    public static boolean isTransparentDerived(Varnode expr, Varnode base) {
        return isTransparentDerived(expr, base, 6, new HashSet<>());
    }

    private static boolean isTransparentDerived(Varnode expr, Varnode base, int depth, Set<Varnode> seen) {
        if (expr == null || base == null || depth < 0 || !seen.add(expr)) {
            return false;
        }
        if (expr.equals(base) || sameStorage(expr, base)) {
            return true;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return isTransparentDerived(def.getInput(def.getNumInputs() - 1), base, depth - 1, seen);
        }
        return false;
    }
}
