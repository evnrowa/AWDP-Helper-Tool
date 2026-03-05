package org.awdp.helper.solver.exec;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayList;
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

        ExecResult hit = ExecRunner.run(hf, ops, addrToIndex, init, config);
        if (hit != null) {
            return hit;
        }
        ExecResult synth = OobOracle.synthNullWrite(init, request, lenValue);
        return synth != null ? synth : ExecResult.noHit("no-oob-hit");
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

    static void execOp(PcodeOpAST op, ExecState st, ExecConfig config) {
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
            SimValue out = ExecMath.ptrAdd(base, off, SimValue.constant(1));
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
            SimValue out = ExecMath.compare(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_LEFT || opc == PcodeOp.INT_RIGHT || opc == PcodeOp.INT_SRIGHT) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = ExecMath.shift(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_AND || opc == PcodeOp.INT_OR || opc == PcodeOp.INT_XOR) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = ExecMath.bitOp(a, b, opc);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = ExecMath.addSub(a, b, opc == PcodeOp.INT_ADD);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.INT_MULT) {
            SimValue a = eval(op.getInput(0), st);
            SimValue b = eval(op.getInput(1), st);
            SimValue out = ExecMath.mult(a, b);
            assign(op.getOutput(), out, st);
            return;
        }
        if (opc == PcodeOp.PTRADD && op.getNumInputs() >= 3) {
            SimValue base = eval(op.getInput(0), st);
            SimValue idx = eval(op.getInput(1), st);
            SimValue scale = eval(op.getInput(2), st);
            SimValue out = ExecMath.ptrAdd(base, idx, scale);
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

    static void execCall(PcodeOpAST op, HighFunction hf, ExecState st, ExecConfig config) {
        String callee = resolveCalleeName(hf.getFunction() != null ? hf.getFunction().getProgram() : null, op);
        boolean handled = LibCallSemantics.handleKnownCall(
                callee,
                op,
                st,
                config,
                new LibCallSemantics.Access() {
                    @Override
                    public SimValue eval(Varnode vn) {
                        return PcodeExecEngine.eval(vn, st);
                    }

                    @Override
                    public void assign(Varnode vn, SimValue val) {
                        PcodeExecEngine.assign(vn, val, st);
                    }

                    @Override
                    public void store(SimValue addr, SimValue val, PcodeOpAST storeOp) {
                        PcodeExecEngine.store(addr, val, storeOp, st);
                    }
                },
                PcodeExecEngine::logf,
                EXEC_DEBUG);
        if (handled) {
            return;
        }
        simulateUnknownWrapper(op, st);
        assign(op.getOutput(), SimValue.unknown(), st);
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

    private static void assign(Varnode out, SimValue val, ExecState st) {
        ExecValueSemantics.assign(out, val, st);
    }

    private static SimValue evalArg(PcodeOpAST op, int idx, ExecState st) {
        return ExecValueSemantics.evalArg(op, idx, st);
    }

    static SimValue eval(Varnode vn, ExecState st) {
        return ExecValueSemantics.eval(vn, st);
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

    private static SimValue load(SimValue addr, ghidra.program.model.address.AddressSpace space, ExecState st) {
        return ExecValueSemantics.load(addr, space, st);
    }

    private static void store(SimValue addr, SimValue val, PcodeOpAST op, ExecState st) {
        OobOracle.observeStore(st, addr, val, op, EXEC_DEBUG, PcodeExecEngine::logf);
    }

    static Integer resolveBranchTarget(PcodeOpAST op, Map<Long, Integer> addrToIndex) {
        if (op == null || op.getNumInputs() < 1) {
            return null;
        }
        Varnode dest = op.getInput(0);
        if (dest == null) {
            return null;
        }
        return addrToIndex.get(dest.getOffset());
    }

}
