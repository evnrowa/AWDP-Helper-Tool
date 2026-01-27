package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.util.task.TaskMonitor;

import java.util.Iterator;

/**
 * FunctionUtils: Utility methods for working with Ghidra Functions and decompilation.
 */
public final class FunctionUtils {
    private FunctionUtils() {
        // Utility class
    }

    public static DecompInterface newDecompInterface(Program program) {
        DecompInterface decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        if (program != null) {
            decompInterface.openProgram(program);
        }
        return decompInterface;
    }

    public static HighFunction getHighFunction(DecompInterface decompInterface, Function func, TaskMonitor monitor) {
        if (decompInterface == null || func == null) {
            return null;
        }
        try {
            TaskMonitor m = monitor != null ? monitor : TaskMonitor.DUMMY;
            DecompileResults res = decompInterface.decompileFunction(func, 60, m);
            return res != null ? res.getHighFunction() : null;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Get HighFunction from a Function using decompiler.
     *
     * @param func The function to decompile
     * @return HighFunction if successful, null otherwise
     */
    public static HighFunction getHighFunction(Function func) {
        if (func == null) {
            return null;
        }

        try {
            DecompInterface decompInterface = newDecompInterface(func.getProgram());
            try {
                return getHighFunction(decompInterface, func, TaskMonitor.DUMMY);
            } finally {
                decompInterface.closeProgram();
            }
        } catch (Exception e) {
            return null;
        }
    }

    public static Function resolveDirectCallTarget(HighFunction hf, Address callsite) {
        if (hf == null || callsite == null || hf.getFunction() == null) {
            return null;
        }
        Program program = hf.getFunction().getProgram();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            if (op.getSeqnum() == null || op.getSeqnum().getTarget() == null) {
                continue;
            }
            if (!callsite.equals(op.getSeqnum().getTarget())) {
                continue;
            }
            var target = op.getInput(0);
            if (target == null || target.getAddress() == null) {
                return null;
            }
            return program.getFunctionManager().getFunctionAt(target.getAddress());
        }
        return null;
    }
}
