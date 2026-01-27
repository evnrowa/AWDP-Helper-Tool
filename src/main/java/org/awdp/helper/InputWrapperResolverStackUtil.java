package org.awdp.helper;

import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

import java.util.Map;

final class InputWrapperResolverStackUtil {
    private InputWrapperResolverStackUtil() {
    }

    static boolean isParamVar(Varnode vn, int paramIndex, Map<Long, Integer> stackParamMap) {
        if (vn == null) {
            return false;
        }
        if (vn.getHigh() instanceof HighParam hp && hp.getSlot() == paramIndex) {
            return true;
        }
        if (stackParamMap != null && vn.getAddress() != null && vn.getAddress().getAddressSpace().isStackSpace()) {
            long off = vn.getAddress().getOffset();
            Integer p = stackParamMap.get(off);
            return p != null && p == paramIndex;
        }
        return false;
    }

    static boolean isLoadOfParamStack(PcodeOp def, int paramIndex, Map<Long, Integer> stackParamMap) {
        if (def == null || def.getNumInputs() < 2 || stackParamMap == null) {
            return false;
        }
        Varnode addr = def.getInput(1);
        if (addr == null || addr.getAddress() == null || !addr.getAddress().getAddressSpace().isStackSpace()) {
            return false;
        }
        long off = addr.getAddress().getOffset();
        Integer p = stackParamMap.get(off);
        return p != null && p == paramIndex;
    }

    static Long constSigned(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        long signed = bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
        return signed;
    }
}
