package org.awdp.helper.solver.exec;

import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

final class LibCallSemantics {

    interface Access {
        SimValue eval(Varnode vn);

        void assign(Varnode vn, SimValue val);

        void store(SimValue addr, SimValue val, PcodeOpAST op);
    }

    interface Logger {
        void log(PcodeOpAST op, String fmt, Object... args);
    }

    private LibCallSemantics() {
    }

    static boolean handleKnownCall(String callee,
                                   PcodeOpAST op,
                                   ExecState st,
                                   ExecConfig config,
                                   Access access,
                                   Logger logger,
                                   boolean debug) {
        if (callee == null || op == null || st == null || config == null || access == null) {
            return false;
        }
        String name = callee.toLowerCase();
        if (name.contains("malloc_usable_size")) {
            SimValue ptr = evalArg(op, 1, access);
            long size = resolveChunkSize(ptr, st);
            access.assign(op.getOutput(), SimValue.constant(size));
            return true;
        }
        if (name.equals("read_int") || name.equals("readint") || name.equals("getnum")
                || name.equals("readnum") || name.equals("read_number")) {
            access.assign(op.getOutput(), SimValue.constant(st.intInputValue));
            return true;
        }
        if (name.equals("atoi") || name.equals("atol")) {
            access.assign(op.getOutput(), SimValue.constant(st.intInputValue));
            return true;
        }
        if (name.equals("malloc") || name.equals("calloc")) {
            long size;
            if (name.equals("calloc")) {
                SimValue a = evalArg(op, 1, access);
                SimValue b = evalArg(op, 2, access);
                if (a.isConst() && b.isConst()) {
                    size = a.value * b.value;
                } else {
                    size = fallbackSize(a, b, st);
                }
            } else {
                SimValue a = evalArg(op, 1, access);
                size = a.isConst() ? a.value : fallbackSize(a, null, st);
            }
            size = Math.max(1L, size);
            if (debug && logger != null) {
                logger.log(op, "malloc-like %s size=%d (intInput=%d)", name, size, st.intInputValue);
            }
            SimValue ptr = st.memory.allocate(size, config.paddingSize);
            st.lastAllocPtr = ptr;
            access.assign(op.getOutput(), ptr);
            return true;
        }
        if (name.equals("realloc")) {
            SimValue ptr = evalArg(op, 1, access);
            SimValue sz = evalArg(op, 2, access);
            if (ptr.isPtr() && sz.isConst()) {
                SimValue newPtr = st.memory.allocate(Math.max(1L, sz.value), config.paddingSize);
                access.assign(op.getOutput(), newPtr);
            } else if (ptr.isPtr()) {
                long size = Math.max(1L, fallbackSize(sz, null, st));
                SimValue newPtr = st.memory.allocate(size, config.paddingSize);
                access.assign(op.getOutput(), newPtr);
            } else {
                access.assign(op.getOutput(), SimValue.unknown());
            }
            return true;
        }
        if (name.equals("read")) {
            SimValue buf = evalArg(op, 2, access);
            SimValue len = evalArg(op, 3, access);
            long n = (len.isConst() ? len.value : fallbackSize(len, null, st));
            if (buf.isUnknown() && st.lastAllocPtr != null && st.lastAllocPtr.isPtr()) {
                long allocSize = resolveChunkSize(st.lastAllocPtr, st);
                if (allocSize >= n && allocSize > 0) {
                    buf = st.lastAllocPtr;
                    access.assign(op.getInput(2), buf);
                    if (debug && logger != null) {
                        logger.log(op, "read buf fallback to lastAlloc=%s size=%d", buf, allocSize);
                    }
                }
            }
            if (debug && logger != null) {
                logger.log(op, "read size=%d (buf=%s, len=%s, intInput=%d)", n, buf, len, st.intInputValue);
                if (buf.isUnknown()) {
                    logger.log(op, "read buf vn=%s arg1=%s arg2=%s", describeVarnode(op.getInput(1)),
                            describeVarnode(op.getInput(2)), describeVarnode(op.getInput(3)));
                }
            }
            long wrote = fillInput(buf, n, st, access);
            if (debug && logger != null) {
                logger.log(op, "read wrote=%d remaining=%d", wrote, st.remainingInput);
            }
            st.lastReadBuf = buf;
            st.lastReadLen = wrote;
            st.lastReadStep = st.steps;
            access.assign(op.getOutput(), SimValue.constant(wrote));
            return true;
        }
        if (name.contains("getc")) {
            SimValue out = st.remainingInput > 0 ? SimValue.constant('A') : SimValue.constant(-1);
            if (st.remainingInput > 0) {
                st.remainingInput--;
            }
            access.assign(op.getOutput(), out);
            return true;
        }
        return false;
    }

    private static long fillInput(SimValue buf, long count, ExecState st, Access access) {
        if (!buf.isPtr() || count <= 0) {
            return 0;
        }
        long written = 0;
        while (written < count && st.remainingInput > 0) {
            long addr = buf.value + written;
            access.store(SimValue.pointer(addr, buf.baseId), SimValue.constant('A'), null);
            written++;
            st.remainingInput--;
        }
        return written;
    }

    private static long fallbackSize(SimValue a, SimValue b, ExecState st) {
        if (a != null && a.isConst() && b != null && b.isConst()) {
            return a.value * b.value;
        }
        if (a != null && a.isConst()) {
            return a.value;
        }
        if (b != null && b.isConst()) {
            return b.value;
        }
        return st.intInputValue > 0 ? st.intInputValue : 0;
    }

    private static long resolveChunkSize(SimValue ptr, ExecState st) {
        if (!ptr.isPtr()) {
            return 0;
        }
        MemoryModel.HeapChunk c = st.memory.findChunkByBaseId(ptr.baseId);
        return c != null ? c.size : 0;
    }

    private static SimValue evalArg(PcodeOpAST op, int idx, Access access) {
        if (op.getNumInputs() <= idx) {
            return SimValue.unknown();
        }
        return access.eval(op.getInput(idx));
    }

    private static String describeVarnode(Varnode vn) {
        if (vn == null) {
            return "<null>";
        }
        String space = vn.getAddress() != null && vn.getAddress().getAddressSpace() != null
                ? vn.getAddress().getAddressSpace().getName()
                : "?";
        return String.format("%s(space=%s, const=%s, off=0x%x)", vn, space, vn.isConstant(), vn.getOffset());
    }
}
