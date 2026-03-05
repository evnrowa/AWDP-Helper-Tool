package org.awdp.helper.solver.exec;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

final class ExecValueSemantics {

    private ExecValueSemantics() {
    }

    static void assign(Varnode out, SimValue val, ExecState st) {
        if (out == null || val == null) {
            return;
        }
        st.vars.put(out, val);
    }

    static SimValue evalArg(PcodeOpAST op, int idx, ExecState st) {
        if (op.getNumInputs() <= idx) {
            return SimValue.unknown();
        }
        return eval(op.getInput(idx), st);
    }

    static SimValue eval(Varnode vn, ExecState st) {
        if (vn == null) {
            return SimValue.unknown();
        }
        if (vn.isConstant()) {
            return SimValue.constant(vn.getOffset());
        }
        if (vn.getHigh() instanceof HighParam hp) {
            SimValue pv = st.paramValues.get(hp.getSlot());
            if (pv != null) {
                return pv;
            }
        }
        SimValue cached = st.vars.get(vn);
        if (cached != null) {
            return cached;
        }
        if (vn.getAddress() != null && vn.getAddress().getAddressSpace().isMemorySpace()
                && !vn.getAddress().getAddressSpace().isStackSpace()) {
            return st.globalMem.getOrDefault(vn.getAddress().getOffset(), SimValue.unknown());
        }
        if (vn.getAddress() != null && vn.getAddress().getAddressSpace().isStackSpace()) {
            return st.loadStack(vn.getAddress());
        }
        return SimValue.unknown();
    }

    static SimValue load(SimValue addr, AddressSpace space, ExecState st) {
        if (addr.isConst()) {
            if (space != null && space.isStackSpace()) {
                return st.stackMem.getOrDefault(addr.value, SimValue.unknown());
            }
            SimValue v = st.globalMem.get(addr.value);
            return v != null ? v : SimValue.unknown();
        }
        return SimValue.unknown();
    }
}
