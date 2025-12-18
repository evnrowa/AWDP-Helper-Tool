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

public class ScanfCallLocator {
    private final Program program;
    private final DecompInterface decompInterface;

    public ScanfCallLocator(Program program) {
        this.program = program;
        this.decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        decompInterface.openProgram(program);
    }

    public List<CallSite> findScanfCalls(TaskMonitor monitor) throws CancelledException {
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
                if (isScanfTarget(op)) {
                    result.add(new CallSite(f, hf, op));
                }
            }
        }
        return result;
    }

    private boolean isScanfTarget(PcodeOpAST callOp) {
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
        return n.equals("scanf") ||
                n.contains("scanf@plt") ||
                n.equals("__isoc99_scanf") ||
                n.contains("__isoc99_scanf@plt");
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
