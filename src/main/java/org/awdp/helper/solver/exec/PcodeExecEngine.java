package org.awdp.helper.solver.exec;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.awdp.helper.solver.FullSolver;

public final class PcodeExecEngine {

    private PcodeExecEngine() {
    }

    private static final boolean EXEC_DEBUG = Boolean.getBoolean("awdp.exec.debug");

    public static ExecResult run(HighFunction hf,
                                 FullSolver.SolveRequest request,
                                 long lenValue,
                                 ExecConfig config) {
        if (hf == null || request == null || config == null) {
            return ExecResult.noHit("missing-input");
        }
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op != null) {
                ops.add(op);
            }
        }
        Map<Long, Integer> addrToIndex = new HashMap<>();
        for (int i = 0; i < ops.size(); i++) {
            Address at = ops.get(i).getSeqnum() != null ? ops.get(i).getSeqnum().getTarget() : null;
            if (at != null) {
                addrToIndex.putIfAbsent(at.getOffset(), i);
            }
        }
        if (EXEC_DEBUG) {
            logCallSummary(hf, ops);
        }

        MemoryModel memory = new MemoryModel();
        int inputLimit = (int) Math.max(0, lenValue + config.inputBias);
        ExecState init = new ExecState(memory, inputLimit);
        init.intInputValue = lenValue;
        init.lenValue = lenValue;
        init.nullWriteKind = request.nullWriteKind;
        applyParams(hf, request, lenValue, init, config);

        Deque<StateFrame> queue = new ArrayDeque<>();
        queue.add(new StateFrame(init, 0));

        while (!queue.isEmpty()) {
            StateFrame frame = queue.poll();
            ExecState st = frame.state;
            int pc = frame.pc;
            while (pc >= 0 && pc < ops.size()) {
                if (st.oobHit) {
                    return new ExecResult(true, st.oobAddress, st.oobStoreOp, "exec-oob");
                }
                if (st.steps++ > config.maxSteps) {
                    break;
                }
                PcodeOpAST op = ops.get(pc);
                if (op == null) {
                    pc++;
                    continue;
                }
                int opc = op.getOpcode();
                if (opc == PcodeOp.CBRANCH) {
                    SimValue cond = eval(op.getInput(1), st);
                    Integer target = resolveBranchTarget(op, addrToIndex);
                    if (cond.isUnknown() || target == null) {
                        if (st.branches++ < config.maxBranches && target != null) {
                            ExecState fork = st.copy();
                            queue.add(new StateFrame(fork, target));
                        }
                        pc++;
                        continue;
                    }
                    if (cond.isConst() && cond.value != 0) {
                        pc = target != null ? target : pc + 1;
                    } else {
                        pc++;
                    }
                    continue;
                }
                if (opc == PcodeOp.BRANCH) {
                    Integer target = resolveBranchTarget(op, addrToIndex);
                    pc = target != null ? target : pc + 1;
                    continue;
                }
                if (opc == PcodeOp.CALL) {
                    execCall(op, hf, st, config);
                    pc++;
                    continue;
                }
                if (opc == PcodeOp.RETURN) {
                    break;
                }

                execOp(op, st, config);
                pc++;
            }
        }
        ExecResult synth = synthNullWrite(init, request, lenValue);
        return synth != null ? synth : ExecResult.noHit("no-oob-hit");
    }

    private static ExecResult synthNullWrite(ExecState init,
                                             FullSolver.SolveRequest request,
                                             long lenValue) {
        if (init == null || request == null || request.nullWriteKind == null) {
            return null;
        }
        if (request.nullWriteKind != org.awdp.helper.NullWriteKind.AT_LEN
                && request.nullWriteKind != org.awdp.helper.NullWriteKind.AT_LEN_PLUS1) {
            return null;
        }
        SimValue buf = request.bufParamIndex >= 0 ? init.paramValues.get(request.bufParamIndex) : null;
        if (buf == null || !buf.isPtr()) {
            return null;
        }
        long delta = request.nullWriteKind == org.awdp.helper.NullWriteKind.AT_LEN_PLUS1 ? lenValue + 1 : lenValue;
        long addr = buf.value + delta;
        MemoryModel.HeapChunk chunk = init.memory.findChunk(addr);
        if (chunk != null && chunk.inPadding(addr)) {
            return new ExecResult(true, addr, Long.MIN_VALUE, "synth-null-write");
        }
        return null;
    }

    private static void applyParams(HighFunction hf,
                                    FullSolver.SolveRequest request,
                                    long lenValue,
                                    ExecState st,
                                    ExecConfig config) {
        int bufIndex = request.bufParamIndex;
        int lenIndex = request.lenParamIndex;
        long allocSize = Math.max(1L, lenValue);
        SimValue bufPtr = st.memory.allocate(allocSize, config.paddingSize);

        if (bufIndex >= 0) {
            st.paramValues.put(bufIndex, bufPtr);
        }
        if (lenIndex >= 0) {
            st.paramValues.put(lenIndex, SimValue.constant(lenValue));
        }
        if (request.stackParamMap != null && !request.stackParamMap.isEmpty()) {
            Program program = hf.getFunction() != null ? hf.getFunction().getProgram() : null;
            if (program == null) {
                return;
            }
            var stackSpace = program.getAddressFactory().getStackSpace();
            for (Map.Entry<Long, Integer> e : request.stackParamMap.entrySet()) {
                if (e.getValue() == null) {
                    continue;
                }
                Address addr = stackSpace != null ? stackSpace.getAddress(e.getKey()) : null;
                if (addr == null) {
                    continue;
                }
                if (e.getValue() == bufIndex) {
                    st.storeStack(addr, bufPtr);
                } else if (e.getValue() == lenIndex) {
                    st.storeStack(addr, SimValue.constant(lenValue));
                }
            }
        }
    }

    private static void execOp(PcodeOpAST op, ExecState st, ExecConfig config) {
        int opc = op.getOpcode();
        if (opc == PcodeOp.MULTIEQUAL) {
            SimValue merged = SimValue.unknown();
            boolean seen = false;
            for (int i = 0; i < op.getNumInputs(); i++) {
                SimValue v = eval(op.getInput(i), st);
                if (v.isUnknown()) {
                    continue;
                }
                if (!seen) {
                    merged = v;
                    seen = true;
                } else if (merged.kind != v.kind || merged.value != v.value || merged.baseId != v.baseId) {
                    merged = SimValue.unknown();
                    break;
                }
            }
            assign(op.getOutput(), merged, st);
            return;
        }
        if (opc == PcodeOp.PTRSUB && op.getNumInputs() >= 2) {
            SimValue base = eval(op.getInput(0), st);
            SimValue off = eval(op.getInput(1), st);
            SimValue out = ptrAdd(base, off, SimValue.constant(1));
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE
                || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            SimValue v = eval(op.getInput(op.getNumInputs() - 1), st);
            assign(op.getOutput(), v, st);
            return;
        }
        if (opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL
                || opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL
                || opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = compare(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_LEFT || opc == PcodeOp.INT_RIGHT || opc == PcodeOp.INT_SRIGHT) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = shift(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_AND || opc == PcodeOp.INT_OR || opc == PcodeOp.INT_XOR) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = bitOp(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = addSub(a, b, opc == PcodeOp.INT_ADD);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_MULT) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = mult(a, b);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.PTRADD && op.getNumInputs() >= 3) {
            SimValue base = eval(op.getInput(0), st);
            SimValue idx = eval(op.getInput(1), st);
            SimValue scale = eval(op.getInput(2), st);
            SimValue out = ptrAdd(base, idx, scale);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.LOAD && op.getNumInputs() >= 2) {
            var spaceVn = op.getInput(0);
            var space = spaceVn != null && spaceVn.getAddress() != null
                    ? spaceVn.getAddress().getAddressSpace()
                    : null;
            SimValue addr = eval(op.getInput(1), st);
            SimValue val = load(addr, space, st);
            assign(op.getOutput(), val, st);
            return;
        }
        if (opc == PcodeOp.STORE && op.getNumInputs() >= 3) {
            Varnode spaceVn = op.getInput(0);
            var space = spaceVn != null && spaceVn.getAddress() != null
                    ? spaceVn.getAddress().getAddressSpace()
                    : null;
            SimValue addr = eval(op.getInput(1), st);
            SimValue val = eval(op.getInput(2), st);
            if (space != null && space.isStackSpace() && addr.isConst()) {
                st.stackMem.put(addr.value, val);
            } else if (addr.isConst()) {
                st.globalMem.put(addr.value, val);
                if (EXEC_DEBUG && val != null && val.isPtr()) {
                    logf(op, "store global addr=0x%x val=%s", addr.value, val);
                }
            }
            store(addr, val, op, st);
        }
    }

    private static void execCall(PcodeOpAST op, HighFunction hf, ExecState st, ExecConfig config) {
        String callee = resolveCalleeName(hf.getFunction() != null ? hf.getFunction().getProgram() : null, op);
        if (callee == null) {
            simulateUnknownWrapper(op, st);
            assign(op.getOutput(), SimValue.unknown(), st);
            return;
        }
        String name = callee.toLowerCase();
        if (name.contains("malloc_usable_size")) {
            SimValue ptr = evalArg(op, 1, st);
            long size = resolveChunkSize(ptr, st);
            assign(op.getOutput(), SimValue.constant(size), st);
            return;
        }
        if (name.equals("read_int") || name.equals("readint") || name.equals("getnum")
                || name.equals("readnum") || name.equals("read_number")) {
            assign(op.getOutput(), SimValue.constant(st.intInputValue), st);
            return;
        }
        if (name.equals("atoi") || name.equals("atol")) {
            assign(op.getOutput(), SimValue.constant(st.intInputValue), st);
            return;
        }
        if (name.equals("malloc") || name.equals("calloc")) {
            long size = 0;
            if (name.equals("calloc")) {
                SimValue a = evalArg(op, 1, st);
                SimValue b = evalArg(op, 2, st);
                if (a.isConst() && b.isConst()) {
                    size = a.value * b.value;
                } else {
                    size = fallbackSize(a, b, st);
                }
            } else {
                SimValue a = evalArg(op, 1, st);
                if (a.isConst()) {
                    size = a.value;
                } else {
                    size = fallbackSize(a, null, st);
                }
            }
            size = Math.max(1L, size);
            if (EXEC_DEBUG) {
                logf(op, "malloc-like %s size=%d (intInput=%d)", name, size, st.intInputValue);
            }
            SimValue ptr = st.memory.allocate(size, config.paddingSize);
            st.lastAllocPtr = ptr;
            assign(op.getOutput(), ptr, st);
            return;
        }
        if (name.equals("realloc")) {
            SimValue ptr = evalArg(op, 1, st);
            SimValue sz = evalArg(op, 2, st);
            if (ptr.isPtr() && sz.isConst()) {
                SimValue newPtr = st.memory.allocate(Math.max(1L, sz.value), config.paddingSize);
                assign(op.getOutput(), newPtr, st);
            } else if (ptr.isPtr()) {
                long size = Math.max(1L, fallbackSize(sz, null, st));
                SimValue newPtr = st.memory.allocate(size, config.paddingSize);
                assign(op.getOutput(), newPtr, st);
            } else {
                assign(op.getOutput(), SimValue.unknown(), st);
            }
            return;
        }
        if (name.equals("read")) {
            SimValue buf = evalArg(op, 2, st);
            SimValue len = evalArg(op, 3, st);
            long n = (len.isConst() ? len.value : fallbackSize(len, null, st));
            if (buf.isUnknown() && st.lastAllocPtr != null && st.lastAllocPtr.isPtr()) {
                long allocSize = resolveChunkSize(st.lastAllocPtr, st);
                if (allocSize >= n && allocSize > 0) {
                    buf = st.lastAllocPtr;
                    assign(op.getInput(2), buf, st);
                    if (EXEC_DEBUG) {
                        logf(op, "read buf fallback to lastAlloc=%s size=%d", buf, allocSize);
                    }
                }
            }
            if (EXEC_DEBUG) {
                logf(op, "read size=%d (buf=%s, len=%s, intInput=%d)", n, buf, len, st.intInputValue);
                if (buf.isUnknown()) {
                    logf(op, "read buf vn=%s arg1=%s arg2=%s", describeVarnode(op.getInput(1)),
                            describeVarnode(op.getInput(2)), describeVarnode(op.getInput(3)));
                }
            }
            long wrote = fillInput(buf, n, st);
            if (EXEC_DEBUG) {
                logf(op, "read wrote=%d remaining=%d", wrote, st.remainingInput);
            }
            st.lastReadBuf = buf;
            st.lastReadLen = n;
            st.lastReadStep = st.steps;
            assign(op.getOutput(), SimValue.constant(wrote), st);
            return;
        }
        if (name.contains("getc")) {
            SimValue out = st.remainingInput > 0 ? SimValue.constant('A') : SimValue.constant(-1);
            if (st.remainingInput > 0) {
                st.remainingInput--;
            }
            assign(op.getOutput(), out, st);
            return;
        }
        simulateUnknownWrapper(op, st);
        assign(op.getOutput(), SimValue.unknown(), st);
    }

    private static long fillInput(SimValue buf, long count, ExecState st) {
        if (!buf.isPtr() || count <= 0) {
            return 0;
        }
        long written = 0;
        while (written < count && st.remainingInput > 0) {
            long addr = buf.value + written;
            store(SimValue.pointer(addr, buf.baseId), SimValue.constant('A'), null, st);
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

    private static void logf(PcodeOpAST op, String fmt, Object... args) {
        if (!EXEC_DEBUG) {
            return;
        }
        long addr = op != null && op.getSeqnum() != null && op.getSeqnum().getTarget() != null
                ? op.getSeqnum().getTarget().getOffset()
                : -1L;
        String prefix = addr >= 0 ? String.format("[exec@0x%x] ", addr) : "[exec] ";
        System.err.println(prefix + String.format(fmt, args));
    }

    private static void logCallSummary(HighFunction hf, List<PcodeOpAST> ops) {
        int total = 0;
        int unknown = 0;
        int sampleBudget = 8;
        StringBuilder sb = new StringBuilder();
        Program program = hf.getFunction() != null ? hf.getFunction().getProgram() : null;
        for (PcodeOpAST op : ops) {
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            total++;
            String name = resolveCalleeName(program, op);
            if (name == null) {
                unknown++;
            }
            if (sampleBudget > 0) {
                long addr = op.getSeqnum() != null && op.getSeqnum().getTarget() != null
                        ? op.getSeqnum().getTarget().getOffset()
                        : -1L;
                sb.append(addr >= 0 ? String.format("0x%x", addr) : "?")
                        .append(":")
                        .append(name != null ? name : "<unknown>")
                        .append(" ");
                sampleBudget--;
            }
        }
        System.err.println("[exec] calls total=" + total + " unknown=" + unknown + " sample=" + sb);
    }

    private static void simulateUnknownWrapper(PcodeOpAST op, ExecState st) {
        if (st == null || op == null || st.nullWriteKind == null) {
            return;
        }
        if (st.nullWriteKind != org.awdp.helper.NullWriteKind.AT_LEN
                && st.nullWriteKind != org.awdp.helper.NullWriteKind.AT_LEN_PLUS1) {
            return;
        }
        if (op.getNumInputs() < 3) {
            return;
        }
        SimValue buf = evalArg(op, 1, st);
        SimValue len = evalArg(op, 2, st);
        if (buf.isUnknown() && st.lastAllocPtr != null && st.lastAllocPtr.isPtr()) {
            buf = st.lastAllocPtr;
        }
        if (!buf.isPtr()) {
            return;
        }
        long n = len.isConst() ? len.value : st.lenValue;
        if (n <= 0) {
            return;
        }
        long delta = st.nullWriteKind == org.awdp.helper.NullWriteKind.AT_LEN_PLUS1 ? n + 1 : n;
        SimValue addr = SimValue.pointer(buf.value + delta, buf.baseId);
        if (EXEC_DEBUG) {
            logf(op, "unknown wrapper: synth null store buf=%s len=%d", buf, n);
        }
        store(addr, SimValue.constant(0), op, st);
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

    private static long resolveChunkSize(SimValue ptr, ExecState st) {
        if (!ptr.isPtr()) {
            return 0;
        }
        MemoryModel.HeapChunk c = st.memory.findChunkByBaseId(ptr.baseId);
        return c != null ? c.size : 0;
    }

    private static SimValue evalArg(PcodeOpAST op, int idx, ExecState st) {
        if (op.getNumInputs() <= idx) {
            return SimValue.unknown();
        }
        return eval(op.getInput(idx), st);
    }

    private static void assign(Varnode out, SimValue val, ExecState st) {
        if (out == null || val == null) {
            return;
        }
        st.vars.put(out, val);
    }

    private static SimValue eval(Varnode vn, ExecState st) {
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

    private static String resolveCalleeName(Program program, PcodeOpAST op) {
        if (program == null || op == null || op.getNumInputs() < 1) {
            return null;
        }
        Varnode target = op.getInput(0);
        if (target == null || target.getAddress() == null) {
            return null;
        }
        Function fn = program.getFunctionManager().getFunctionAt(target.getAddress());
        return fn != null ? fn.getName() : null;
    }

    private static SimValue addSub(SimValue a, SimValue b, boolean add) {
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

    private static SimValue compare(SimValue a, SimValue b, int opc) {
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

    private static SimValue shift(SimValue a, SimValue b, int opc) {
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

    private static SimValue bitOp(SimValue a, SimValue b, int opc) {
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

    private static SimValue mult(SimValue a, SimValue b) {
        if (a.isConst() && b.isConst()) {
            return SimValue.constant(a.value * b.value);
        }
        return SimValue.unknown();
    }

    private static SimValue ptrAdd(SimValue base, SimValue idx, SimValue scale) {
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

    private static SimValue load(SimValue addr, AddressSpace space, ExecState st) {
        if (addr.isConst()) {
            if (space != null && space.isStackSpace()) {
                return st.stackMem.getOrDefault(addr.value, SimValue.unknown());
            }
            SimValue v = st.globalMem.get(addr.value);
            return v != null ? v : SimValue.unknown();
        }
        return SimValue.unknown();
    }

    private static void store(SimValue addr, SimValue val, PcodeOpAST op, ExecState st) {
        if (addr == null) {
            return;
        }
        if (addr.isUnknown() && val != null && val.isConst() && val.value == 0
                && st.lastReadBuf != null && st.lastReadBuf.isPtr()
                && st.lastReadStep >= 0 && (st.steps - st.lastReadStep) <= 8) {
            long synthAddr = st.lastReadBuf.value + st.lenValue;
            addr = SimValue.pointer(synthAddr, st.lastReadBuf.baseId);
            if (EXEC_DEBUG) {
                logf(op, "store addr fallback to lastRead buf=%s len=%d", st.lastReadBuf, st.lenValue);
            }
        }
        MemoryModel.HeapChunk chunk = st.memory.findChunk(addr.value);
        if (chunk == null || addr.isUnknown()) {
            return;
        }
        if (chunk != null && chunk.inPadding(addr.value)) {
            long opAddr = op != null && op.getSeqnum() != null && op.getSeqnum().getTarget() != null
                    ? op.getSeqnum().getTarget().getOffset()
                    : Long.MIN_VALUE;
            st.markOob(addr.value, opAddr);
            if (EXEC_DEBUG) {
                logf(op, "oob store addr=0x%x base=0x%x size=%d pad=%d", addr.value, chunk.baseAddr, chunk.size,
                        chunk.padding);
            }
        } else if (EXEC_DEBUG) {
            logf(op, "heap store addr=0x%x base=0x%x size=%d", addr.value, chunk.baseAddr, chunk.size);
        }
    }

    private static Integer resolveBranchTarget(PcodeOpAST op, Map<Long, Integer> addrToIndex) {
        if (op == null || op.getNumInputs() < 1) {
            return null;
        }
        Varnode dest = op.getInput(0);
        if (dest == null) {
            return null;
        }
        return addrToIndex.get(dest.getOffset());
    }

    private static final class StateFrame {
        final ExecState state;
        final int pc;

        StateFrame(ExecState state, int pc) {
            this.state = state;
            this.pc = pc;
        }
    }
}
