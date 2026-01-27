package org.awdp.helper;

import java.util.ArrayList;
import java.util.List;
import java.util.Iterator;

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

/**
 * Decompiles functions and finds Pcode CALLs to free().
 */
public class FreeCallLocator {
    private final Program program;
    private final DecompInterface decompInterface;

    public FreeCallLocator(Program program) {
        this.program = program;
        this.decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        decompInterface.openProgram(program);
    }

    public List<FreeCallSite> findFreeCalls(TaskMonitor monitor) throws CancelledException {
        FunctionIterator funcs = program.getFunctionManager().getFunctions(true);
        List<Function> all = new ArrayList<>();
        for (Function f : funcs) {
            all.add(f);
        }
        return findFreeCalls(all, monitor);
    }

    public List<FreeCallSite> findFreeCalls(Iterable<Function> functions, TaskMonitor monitor) throws CancelledException {
        List<FreeCallSite> result = new ArrayList<>();
        if (functions == null) {
            return result;
        }
        for (Function f : functions) {
            monitor.checkCanceled();
            if (f == null) {
                continue;
            }
            DecompileResults res = decompInterface.decompileFunction(f, 60, monitor);
            HighFunction hf = res.getHighFunction();
            if (hf == null) {
                continue;
            }
            Iterator<PcodeOpAST> iter = hf.getPcodeOps();
            while (iter.hasNext()) {
                PcodeOpAST op = iter.next();
                monitor.checkCanceled();
                if (op.getOpcode() == PcodeOp.CALL) {
                    Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                    if (!CallLocatorUtils.isInTextSection(program, at)) {
                        CallLocatorUtils.debugSkipNotInText(program, at);
                        continue;
                    }
                    if (isFreeCall(op)) {
                        result.add(new FreeCallSite(f, hf, op));
                    }
                }
            }
        }
        return result;
    }

    private boolean isFreeCall(PcodeOpAST callOp) {
        if (callOp.getNumInputs() < 1) {
            return false;
        }
        Address target = callOp.getInput(0).getAddress();
        if (target == null) {
            return false;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null) {
            return false;
        }
        String name = callee.getName();
        if ("free".equals(name) || name.endsWith("@GLIBC_2.2.5") || name.contains("free@@")) {
            return true;
        }
        // Some imports are named like free@plt in Ghidra.
        return name != null && name.toLowerCase().contains("free@plt");
    }

    public static class FreeCallSite {
        public final Function function;
        public final HighFunction highFunction;
        public final PcodeOpAST callOp;

        public FreeCallSite(Function function, HighFunction highFunction, PcodeOpAST callOp) {
            this.function = function;
            this.highFunction = highFunction;
            this.callOp = callOp;
        }

        public Address getAddress() {
            return callOp.getSeqnum().getTarget();
        }
    }
}
