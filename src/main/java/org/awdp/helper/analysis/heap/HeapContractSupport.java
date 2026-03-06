package org.awdp.helper.analysis.heap;

import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

import java.util.HashSet;
import java.util.Set;

public final class HeapContractSupport {

    private HeapContractSupport() {
    }

    public static Long minValue(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        return vn.getOffset();
    }

    public static Long maxValue(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        return vn.getOffset();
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
