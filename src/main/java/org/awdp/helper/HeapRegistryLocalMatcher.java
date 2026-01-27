package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.Varnode;

final class HeapRegistryLocalMatcher {

    private HeapRegistryLocalMatcher() {
    }

    static boolean matchesOwner(HeapRegistry reg, Function fn) {
        if (reg == null || fn == null || reg.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
            return false;
        }
        Object owner = reg.metadata.get(HeapRegistry.META_LOCAL_OWNER_FN_ENTRY);
        if (!(owner instanceof Address ownerAddr)) {
            return false;
        }
        Address entry = fn.getEntryPoint();
        return entry != null && entry.equals(ownerAddr);
    }

    static boolean matchesBase(HeapRegistry reg, Varnode baseExpr) {
        if (reg == null || reg.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR || baseExpr == null) {
            return false;
        }
        Integer paramIndex = null;
        Long stackOffset = null;
        Long registerOffset = null;
        Object p = reg.metadata.get(HeapRegistry.META_LOCAL_PARAM_INDEX);
        if (p instanceof Integer) {
            paramIndex = (Integer) p;
        }
        Object s = reg.metadata.get(HeapRegistry.META_LOCAL_STACK_OFFSET);
        if (s instanceof Long) {
            stackOffset = (Long) s;
        }
        Object r = reg.metadata.get(HeapRegistry.META_LOCAL_REG_OFFSET);
        if (r instanceof Long) {
            registerOffset = (Long) r;
        }
        Varnode base = VarnodeFlowUtil.unwrapTransparent(baseExpr, 8);
        if (base == null) {
            return false;
        }
        if (paramIndex != null) {
            HighVariable hv = base.getHigh();
            if (hv instanceof HighParam hp && hp.getSlot() == paramIndex) {
                return true;
            }
        }
        if (stackOffset != null) {
            Address addr = base.getAddress();
            if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isStackSpace()) {
                if (addr.getOffset() == stackOffset) {
                    return true;
                }
            }
        }
        if (registerOffset != null) {
            Address addr = base.getAddress();
            if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isRegisterSpace()) {
                if (addr.getOffset() == registerOffset) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean matches(HeapRegistry reg, Function fn, Varnode baseExpr) {
        return matchesOwner(reg, fn) && matchesBase(reg, baseExpr);
    }
}
