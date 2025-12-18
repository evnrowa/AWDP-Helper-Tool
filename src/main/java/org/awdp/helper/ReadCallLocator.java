package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

public class ReadCallLocator {
    private final Program program;
    private final DecompInterface decompInterface;

    public ReadCallLocator(Program program) {
        this.program = program;
        this.decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        decompInterface.openProgram(program);
    }

    public List<CallSite> findReadCalls(TaskMonitor monitor) throws CancelledException {
        List<CallSite> result = new ArrayList<>();
        FunctionIterator funcs = program.getFunctionManager().getFunctions(true);
        for (Function f : funcs) {
            monitor.checkCanceled();
            DecompileResults res = decompInterface.decompileFunction(f, 60, monitor);
            HighFunction hf = res.getHighFunction();
            if (hf == null) {
                continue;
            }
            Iterator<PcodeOpAST> iter = hf.getPcodeOps();
            while (iter.hasNext()) {
                PcodeOpAST op = iter.next();
                monitor.checkCanceled();
                if (op.getOpcode() != PcodeOp.CALL) {
                    continue;
                }
                Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                if (!CallLocatorUtils.isInTextSection(program, at)) {
                    CallLocatorUtils.debugSkipNotInText(program, at);
                    continue;
                }
                if (isTarget(op, "read")) {
                    result.add(new CallSite(f, hf, op));
                }
            }
        }
        return result;
    }

    private boolean isTarget(PcodeOpAST callOp, String base) {
        if (callOp.getNumInputs() < 1) {
            return false;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return false;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null || callee.getName() == null) {
            return false;
        }
        String n = callee.getName().toLowerCase();
        // Be strict: avoid matching pread@plt as read@plt, etc.
        return n.equals(base) ||
                n.equals("_" + base) ||
                n.startsWith(base + "@") ||
                n.startsWith("_" + base + "@") ||
                n.equals(base + "@plt") ||
                n.equals("_" + base + "@plt");
    }

    public static class CallSite {
        public final Function function;
        public final HighFunction highFunction;
        public final PcodeOpAST callOp;

        public CallSite(Function function, HighFunction highFunction, PcodeOpAST callOp) {
            this.function = function;
            this.highFunction = highFunction;
            this.callOp = callOp;
        }

        public Address getAddress() {
            return callOp.getSeqnum().getTarget();
        }
    }
}
