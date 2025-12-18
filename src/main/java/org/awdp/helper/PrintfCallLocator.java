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
 * Decompiles functions and finds Pcode CALLs to printf().
 */
public class PrintfCallLocator {
    private final Program program;
    private final DecompInterface decompInterface;

    public PrintfCallLocator(Program program) {
        this.program = program;
        this.decompInterface = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decompInterface.setOptions(opts);
        decompInterface.toggleCCode(false);
        decompInterface.toggleSyntaxTree(true);
        decompInterface.openProgram(program);
    }

    public List<PrintfCallSite> findPrintfCalls(TaskMonitor monitor) throws CancelledException {
        List<PrintfCallSite> result = new ArrayList<>();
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
                if (op.getOpcode() == PcodeOp.CALL) {
                    Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                    if (!CallLocatorUtils.isInTextSection(program, at)) {
                        CallLocatorUtils.debugSkipNotInText(program, at);
                        continue;
                    }
                    if (isPrintfCall(op)) {
                    result.add(new PrintfCallSite(f, hf, op));
                    }
                }
            }
        }
        return result;
    }

    private boolean isPrintfCall(PcodeOpAST callOp) {
        if (callOp.getNumInputs() < 1) {
            return false;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return false;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null) {
            return false;
        }
        String name = callee.getName();
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase();
        if ("printf".equals(lower) || "_printf".equals(lower) ||
                lower.startsWith("printf@") || lower.startsWith("printf@@") ||
                lower.startsWith("_printf@") || lower.startsWith("_printf@@")) {
            return true;
        }
        if ("__printf_chk".equals(lower) || "___printf_chk".equals(lower) ||
                lower.startsWith("__printf_chk@") || lower.startsWith("__printf_chk@@") ||
                lower.startsWith("___printf_chk@") || lower.startsWith("___printf_chk@@")) {
            return true;
        }
        return lower.contains("printf@plt") || lower.contains("_printf@plt") ||
                lower.contains("__printf_chk@plt") || lower.contains("___printf_chk@plt");
    }

    public static class PrintfCallSite {
        public final Function function;
        public final HighFunction highFunction;
        public final PcodeOpAST callOp;

        public PrintfCallSite(Function function, HighFunction highFunction, PcodeOpAST callOp) {
            this.function = function;
            this.highFunction = highFunction;
            this.callOp = callOp;
        }

        public Address getAddress() {
            return callOp.getSeqnum().getTarget();
        }
    }
}
