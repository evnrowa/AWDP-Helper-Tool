package org.awdp.helper.analysis;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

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
 * P1: discover copy-like callsites via the {@link CopyLikeRegistry}.
 *
 * <p>Intended usage: for APIs not already covered by dedicated locators.
 */
public final class CopyLikeCallLocator {

    private final Program program;
    private final CopyLikeRegistry registry;
    private final DecompInterface decomp;
    private final Set<String> enabledApiNamesLower;

    public CopyLikeCallLocator(Program program, CopyLikeRegistry registry, Set<String> enabledApiNamesLower) {
        this.program = program;
        this.registry = registry;
        this.enabledApiNamesLower = enabledApiNamesLower != null ? new HashSet<>(enabledApiNamesLower) : Set.of();

        this.decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        if (program != null) {
            decomp.openProgram(program);
        }
    }

    @SuppressWarnings("deprecation")
    public List<CallSite> findCopyLikeCalls(TaskMonitor monitor) throws CancelledException {
        if (monitor == null) {
            monitor = TaskMonitor.DUMMY;
        }
        List<CallSite> out = new ArrayList<>();
        if (program == null) {
            return out;
        }

        FunctionIterator funcs = program.getFunctionManager().getFunctions(true);
        for (Function f : funcs) {
            monitor.checkCanceled();
            DecompileResults res = decomp.decompileFunction(f, 60, monitor);
            HighFunction hf = res != null ? res.getHighFunction() : null;
            if (hf == null) {
                continue;
            }
            Iterator<PcodeOpAST> it = hf.getPcodeOps();
            while (it != null && it.hasNext()) {
                monitor.checkCanceled();
                PcodeOpAST op = it.next();
                if (op == null || op.getOpcode() != PcodeOp.CALL) {
                    continue;
                }
                Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                String calleeLower = resolveDirectCalleeLower(op);
                if (calleeLower == null) {
                    continue;
                }

                CallSite site = new CallSite(f, hf, op, at, calleeLower);
                var spec = registry.match(site);
                if (spec.isEmpty()) {
                    continue;
                }
                String base = CopyLikeRegistry.normalizeCalleeLower(calleeLower);
                if (!enabledApiNamesLower.isEmpty() && (base == null || !enabledApiNamesLower.contains(base))) {
                    continue;
                }
                out.add(site);
            }
        }
        return out;
    }

    private String resolveDirectCalleeLower(PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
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
        return callee.getName().toLowerCase();
    }
}
