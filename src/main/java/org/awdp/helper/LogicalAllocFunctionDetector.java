package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.util.*;

/**
 * Detects whether a value/function is logically heap-allocation.
 *
 * Contract (Step 0/1):
 * - Recognize direct malloc/calloc/realloc
 * - Recognize wrapper chains where the return value ultimately comes from malloc/calloc/realloc
 * - Record presence of guard-like checks inside wrappers (do not judge sufficiency)
 */
public final class LogicalAllocFunctionDetector {

    private static final Set<String> BASE_ALLOC_NAMES = Set.of("malloc", "calloc", "realloc");
    private static final int MAX_WRAPPER_DEPTH = 2;
    private static final int MAX_VALUE_TRACE_STEPS = 24;

    private final Program program;
    private final FunctionManager functionManager;

    // memo: function entrypoint -> result
    private final Map<Address, AllocFunctionResult> functionMemo = new HashMap<>();

    public LogicalAllocFunctionDetector(Program program) {
        this.program = Objects.requireNonNull(program);
        this.functionManager = program.getFunctionManager();
    }

    public static final class AllocFunctionResult {
        public enum AllocKind {
            DIRECT,
            WRAPPED_1_LAYER,
            WRAPPED_2_LAYERS,
            NONE
        }

        public final AllocKind kind;
        public final String allocFunctionName;
        public final boolean hasGuard;
        public final String guardEvidence;
        public final Address allocSite;

        private AllocFunctionResult(AllocKind kind, String allocFunctionName,
                                    boolean hasGuard, String guardEvidence, Address allocSite) {
            this.kind = kind;
            this.allocFunctionName = allocFunctionName;
            this.hasGuard = hasGuard;
            this.guardEvidence = guardEvidence;
            this.allocSite = allocSite;
        }

        public static AllocFunctionResult direct(String allocFunctionName, Address allocSite) {
            return new AllocFunctionResult(AllocKind.DIRECT, allocFunctionName, false, null, allocSite);
        }

        public static AllocFunctionResult wrapped1Layer(String allocFunctionName, Address allocSite,
                                                        boolean hasGuard, String guardEvidence) {
            return new AllocFunctionResult(AllocKind.WRAPPED_1_LAYER, allocFunctionName, hasGuard, guardEvidence, allocSite);
        }

        public static AllocFunctionResult wrapped2Layers(String allocFunctionName, Address allocSite,
                                                         boolean hasGuard, String guardEvidence) {
            return new AllocFunctionResult(AllocKind.WRAPPED_2_LAYERS, allocFunctionName, hasGuard, guardEvidence, allocSite);
        }

        public static AllocFunctionResult none() {
            return new AllocFunctionResult(AllocKind.NONE, null, false, null, null);
        }

        public boolean isAllocating() {
            return kind != AllocKind.NONE;
        }

        @Override
        public String toString() {
            return "AllocFunctionResult{" +
                    "kind=" + kind +
                    ", allocFunctionName='" + allocFunctionName + '\'' +
                    ", hasGuard=" + hasGuard +
                    '}';
        }
    }

    private static final class AllocTrace {
        final String allocName;
        final Address allocSite;
        final int wrapperDepth;
        final boolean hasGuard;

        AllocTrace(String allocName, Address allocSite, int wrapperDepth, boolean hasGuard) {
            this.allocName = allocName;
            this.allocSite = allocSite;
            this.wrapperDepth = wrapperDepth;
            this.hasGuard = hasGuard;
        }
    }

    /**
     * Determine if {@code function} is an allocation-returning wrapper.
     *
     * Wrapper depth is capped by {@code maxDepth}.
     */
    public AllocFunctionResult detectAllocReturnFunction(Function function, int maxDepth) {
        if (function == null) {
            return AllocFunctionResult.none();
        }

        Address ep = function.getEntryPoint();
        if (ep != null) {
            AllocFunctionResult memo = functionMemo.get(ep);
            if (memo != null) {
                return memo;
            }
        }

        String nameLower = function.getName() != null ? function.getName().toLowerCase() : "";
        if (BASE_ALLOC_NAMES.contains(nameLower)) {
            AllocFunctionResult r = AllocFunctionResult.direct(nameLower, null);
            if (ep != null) functionMemo.put(ep, r);
            return r;
        }

        if (maxDepth <= 0) {
            AllocFunctionResult r = AllocFunctionResult.none();
            if (ep != null) functionMemo.put(ep, r);
            return r;
        }

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            HighFunction hf = FunctionUtils.getHighFunction(decomp, function, TaskMonitor.DUMMY);
            if (hf == null) {
                AllocFunctionResult r = AllocFunctionResult.none();
                if (ep != null) functionMemo.put(ep, r);
                return r;
            }

            boolean hasGuardHere = detectGuardCondition(hf);

            Iterator<PcodeOpAST> it = hf.getPcodeOps();
            while (it.hasNext()) {
                PcodeOpAST op = it.next();
                if (op.getOpcode() != PcodeOp.RETURN) {
                    continue;
                }
                Varnode ret = op.getNumInputs() >= 2 ? op.getInput(1) : null;
                AllocTrace t = traceValueToAlloc(ret, maxDepth - 1);
                if (t == null || t.allocName == null) {
                    continue;
                }

                int depth = Math.min(maxDepth, t.wrapperDepth + 1);
                boolean hasGuard = hasGuardHere || t.hasGuard;
                String evidence = hasGuard ? "guard_in_wrapper" : null;

                AllocFunctionResult r;
                if (depth <= 0) {
                    r = AllocFunctionResult.direct(t.allocName, t.allocSite);
                } else if (depth == 1) {
                    r = AllocFunctionResult.wrapped1Layer(t.allocName, t.allocSite, hasGuard, evidence);
                } else {
                    r = AllocFunctionResult.wrapped2Layers(t.allocName, t.allocSite, hasGuard, evidence);
                }

                if (ep != null) functionMemo.put(ep, r);
                return r;
            }

            AllocFunctionResult r = AllocFunctionResult.none();
            if (ep != null) functionMemo.put(ep, r);
            return r;
        } catch (Exception e) {
            AllocFunctionResult r = AllocFunctionResult.none();
            if (ep != null) functionMemo.put(ep, r);
            return r;
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
    }

    /**
     * Determine whether a value in the *current* decompiled function originates from malloc/calloc/realloc
     * or a wrapper around them.
     */
    public AllocFunctionResult detectAllocValueOrigin(Varnode value) {
        AllocTrace t = traceValueToAlloc(value, MAX_WRAPPER_DEPTH);
        if (t == null || t.allocName == null) {
            return AllocFunctionResult.none();
        }

        String evidence = t.hasGuard ? "guard_in_wrapper" : null;
        if (t.wrapperDepth <= 0) {
            return AllocFunctionResult.direct(t.allocName, t.allocSite);
        }
        if (t.wrapperDepth == 1) {
            return AllocFunctionResult.wrapped1Layer(t.allocName, t.allocSite, t.hasGuard, evidence);
        }
        return AllocFunctionResult.wrapped2Layers(t.allocName, t.allocSite, t.hasGuard, evidence);
    }

    private int wrapperDepthFromKind(AllocFunctionResult.AllocKind kind) {
        if (kind == null) {
            return 0;
        }
        return switch (kind) {
            case DIRECT -> 0;
            case WRAPPED_1_LAYER -> 1;
            case WRAPPED_2_LAYERS -> 2;
            case NONE -> 0;
        };
    }

    private AllocTrace traceValueToAlloc(Varnode vn, int maxDepth) {
        if (vn == null) {
            return null;
        }

        Set<Varnode> visited = new HashSet<>();
        Deque<Varnode> q = new ArrayDeque<>();
        q.add(vn);

        int steps = 0;
        while (!q.isEmpty() && steps++ < MAX_VALUE_TRACE_STEPS) {
            Varnode cur = q.removeFirst();
            if (cur == null || !visited.add(cur)) {
                continue;
            }

            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }

            int opcode = def.getOpcode();
            if (opcode == PcodeOp.CALL) {
                Varnode target = def.getInput(0);
                Address callTarget = target != null ? target.getAddress() : null;
                Function callee = callTarget != null ? functionManager.getFunctionAt(callTarget) : null;
                if (callee != null) {
                    String calleeLower = callee.getName() != null ? callee.getName().toLowerCase() : "";
                    if (BASE_ALLOC_NAMES.contains(calleeLower)) {
                        return new AllocTrace(calleeLower,
                                def.getSeqnum() != null ? def.getSeqnum().getTarget() : null,
                                0,
                                false);
                    }

                    if (maxDepth > 0) {
                        AllocFunctionResult r = detectAllocReturnFunction(callee, maxDepth);
                        if (r != null && r.isAllocating()) {
                            return new AllocTrace(r.allocFunctionName, r.allocSite,
                                    wrapperDepthFromKind(r.kind),
                                    r.hasGuard);
                        }
                    }
                }
            }

            // Transparent / pointer-ish propagation
            if (opcode == PcodeOp.COPY || opcode == PcodeOp.CAST || opcode == PcodeOp.INT_ZEXT || opcode == PcodeOp.INT_SEXT) {
                if (def.getNumInputs() >= 1) {
                    q.add(def.getInput(0));
                }
                continue;
            }
            if (opcode == PcodeOp.MULTIEQUAL) {
                for (int i = 0; i < def.getNumInputs(); i++) {
                    q.add(def.getInput(i));
                }
                continue;
            }
            if (opcode == PcodeOp.PTRADD || opcode == PcodeOp.PTRSUB || opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_SUB) {
                if (def.getNumInputs() >= 1) {
                    q.add(def.getInput(0));
                }
            }
        }
        return null;
    }

    private boolean detectGuardCondition(HighFunction hf) {
        try {
            Iterator<PcodeOpAST> ops = hf.getPcodeOps();
            int branchCount = 0;
            int compareCount = 0;

            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                String mnemonic = op.getMnemonic();
                if (mnemonic.equals("CBRANCH") || mnemonic.equals("BRANCH")) {
                    branchCount++;
                }
                if (mnemonic.equals("INT_LESS") || mnemonic.equals("INT_LESSEQUAL") ||
                        mnemonic.equals("INT_GREATER") || mnemonic.equals("INT_GREATEREQUAL")) {
                    compareCount++;
                }
            }

            return compareCount > 0 && branchCount > 0;
        } catch (Exception e) {
            return false;
        }
    }
}
