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

/**
 * Decompiles functions and finds explicit Pcode CALLs to memcpy/memmove/strncpy.
 */
public class MemcpyCallLocator {
    private final Program program;
    private final DecompInterface decompInterface;

    public MemcpyCallLocator(Program program) {
        this.program = program;
        this.decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        decompInterface.openProgram(program);
    }

    @SuppressWarnings("deprecation")
    public List<MemcpyCallSite> findMemcpyLikeCalls(TaskMonitor monitor) throws CancelledException {
        List<MemcpyCallSite> result = new ArrayList<>();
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
                String callee = matchMemcpyLike(op);
                if (callee != null) {
                    result.add(new MemcpyCallSite(f, hf, op, callee));
                }
            }
        }
        return result;
    }

    private String matchMemcpyLike(PcodeOpAST callOp) {
        if (callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null || callee.getName() == null) {
            return null;
        }
        String n = callee.getName().toLowerCase();
        if (isTarget(n, "memcpy")) {
            return "memcpy";
        }
        if (isTarget(n, "memmove")) {
            return "memmove";
        }
        if (isTarget(n, "strncpy")) {
            return "strncpy";
        }
        return null;
    }

    private boolean isTarget(String lowerName, String base) {
        if (lowerName == null) {
            return false;
        }
        // Be strict: avoid matching e.g. __memcpy_chk as memcpy.
        return lowerName.equals(base) ||
                lowerName.equals("_" + base) ||
                lowerName.startsWith(base + "@") ||
                lowerName.startsWith("_" + base + "@") ||
                lowerName.equals(base + "@plt") ||
                lowerName.equals("_" + base + "@plt");
    }

    public static class MemcpyCallSite {
        public final Function function;
        public final HighFunction highFunction;
        public final PcodeOpAST callOp;
        public final String callee;

        public MemcpyCallSite(Function function, HighFunction highFunction, PcodeOpAST callOp, String callee) {
            this.function = function;
            this.highFunction = highFunction;
            this.callOp = callOp;
            this.callee = callee;
        }

        public Address getAddress() {
            return callOp != null && callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
        }
    }
}
