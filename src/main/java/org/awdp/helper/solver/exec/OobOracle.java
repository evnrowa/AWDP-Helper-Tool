package org.awdp.helper.solver.exec;

import ghidra.program.model.pcode.PcodeOpAST;

import org.awdp.helper.solver.FullSolver;
import org.awdp.helper.types.NullWriteKind;

final class OobOracle {

    interface Logger {
        void log(PcodeOpAST op, String fmt, Object... args);
    }

    private OobOracle() {
    }

    static ExecResult synthNullWrite(ExecState init,
                                     FullSolver.SolveRequest request,
                                     long lenValue) {
        if (init == null || request == null || request.nullWriteKind == null) {
            return null;
        }
        if (request.nullWriteKind != NullWriteKind.AT_LEN
                && request.nullWriteKind != NullWriteKind.AT_LEN_PLUS1) {
            return null;
        }
        SimValue buf = request.bufParamIndex >= 0 ? init.paramValues.get(request.bufParamIndex) : null;
        if (buf == null || !buf.isPtr()) {
            return null;
        }
        long delta = request.nullWriteKind == NullWriteKind.AT_LEN_PLUS1 ? lenValue + 1 : lenValue;
        long addr = buf.value + delta;
        MemoryModel.HeapChunk chunk = init.memory.findChunk(addr);
        if (chunk != null && chunk.inPadding(addr)) {
            return new ExecResult(true, addr, Long.MIN_VALUE, "synth-null-write");
        }
        return null;
    }

    static void observeStore(ExecState st,
                             SimValue addr,
                             SimValue val,
                             PcodeOpAST op,
                             boolean debug,
                             Logger logger) {
        SimValue resolved = resolveRecentReadStoreFallback(st, addr, val, debug, logger);
        if (resolved == null || resolved.isUnknown()) {
            return;
        }
        MemoryModel.HeapChunk chunk = st.memory.findChunk(resolved.value);
        if (chunk == null) {
            return;
        }
        if (chunk.inPadding(resolved.value)) {
            long opAddr = op != null && op.getSeqnum() != null && op.getSeqnum().getTarget() != null
                    ? op.getSeqnum().getTarget().getOffset()
                    : Long.MIN_VALUE;
            st.markOob(resolved.value, opAddr);
            if (debug && logger != null) {
                logger.log(op, "oob store addr=0x%x base=0x%x size=%d pad=%d",
                        resolved.value, chunk.baseAddr, chunk.size, chunk.padding);
            }
        } else if (debug && logger != null) {
            logger.log(op, "heap store addr=0x%x base=0x%x size=%d", resolved.value, chunk.baseAddr, chunk.size);
        }
    }

    static SimValue resolveRecentReadStoreFallback(ExecState st,
                                                   SimValue addr,
                                                   SimValue val,
                                                   boolean debug,
                                                   Logger logger) {
        if (st == null || addr == null) {
            return addr;
        }
        if (addr.isUnknown() && val != null && val.isConst() && val.value == 0
                && st.lastReadBuf != null && st.lastReadBuf.isPtr()
                && st.lastReadLen > 0
                && st.lastReadStep >= 0 && (st.steps - st.lastReadStep) <= 8) {
            long synthAddr = st.lastReadBuf.value + st.lastReadLen;
            if (debug && logger != null) {
                logger.log(null, "store addr fallback to lastRead buf=%s len=%d", st.lastReadBuf, st.lastReadLen);
            }
            return SimValue.pointer(synthAddr, st.lastReadBuf.baseId);
        }
        return addr;
    }
}
