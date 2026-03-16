package org.awdp.helper.analysis.heap;

import org.awdp.helper.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Refines function-level guards into sink-specific guard contracts.
 */
public final class HeapSinkGuardAnalyzer {

    private final Program program;
    private final ControlFlowAnalyzer cfg;

    public HeapSinkGuardAnalyzer(Program program) {
        this.program = program;
        this.cfg = new ControlFlowAnalyzer(program);
    }

    public Map<HeapSinkKey, List<HeapGuardContract>> analyzeAll(HeapContractBuilder.Result contracts,
                                                                List<GuardFacts> guardFacts) {
        if (program == null || contracts == null) {
            return Map.of();
        }

        Map<HeapSinkKey, List<HeapGuardContract>> out = new LinkedHashMap<>();
        Map<HeapRegistry, Map<Function, GuardFacts>> guardByRegistryFn = indexGuards(guardFacts);

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            Map<Function, HighFunction> hfCache = new HashMap<>();

            for (Map.Entry<HeapSinkKey, HeapObjectContract> e : contracts.objectContracts.entrySet()) {
                HeapSinkKey key = e.getKey();
                HeapObjectContract object = e.getValue();
                if (key == null || key.function == null) {
                    continue;
                }
                List<HeapGuardContract> guards = out.computeIfAbsent(key, k -> new ArrayList<>());
                GuardFacts gf = guardByRegistryFn.getOrDefault(key.registry, Map.of()).get(key.function);
                addFunctionLevelGuards(guards, key, gf);

                HighFunction hf = hfCache.get(key.function);
                if (hf == null) {
                    hf = FunctionUtils.getHighFunction(decomp, key.function, TaskMonitor.DUMMY);
                    hfCache.put(key.function, hf);
                }
                if (hf == null) {
                    continue;
                }

                HeapWriteContract write = contracts.writeContracts.get(key);
                if (write != null) {
                    if (write.lenNonZeroGuarded) {
                        guards.add(new HeapGuardContract(key,
                                HeapGuardContract.Kind.LEN_NONZERO,
                                GuardFacts.GuardStrength.FULL,
                                true,
                                true,
                                "wrapper_len_nonzero_guard"));
                    }
                    scanDirectGuards(hf, key, write.lenExpr, object != null ? object.objectSizeExpr : null, guards);
                }

                HeapReadContract read = contracts.readContracts.get(key);
                if (read != null) {
                    scanDirectGuards(hf, key, read.lenExpr, object != null ? object.objectSizeExpr : null, guards);
                }
            }
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }

        return out;
    }

    private void scanDirectGuards(HighFunction hf,
                                  HeapSinkKey key,
                                  Varnode lenExpr,
                                  Varnode objectSizeExpr,
                                  List<HeapGuardContract> out) {
        if (hf == null || key == null || key.sinkCallsite == null) {
            return;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            Address branchSite = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (!isGuardBranchForSink(key, branchSite)) {
                continue;
            }
            CompareInfo cmp = extractSupportedCompareFromCondition(op.getInput(1));
            if (cmp == null || cmp.compareOp == null) {
                continue;
            }
            Varnode a = unwrapSimple(cmp.x);
            Varnode b = unwrapSimple(cmp.y);
            if (lenExpr != null && objectSizeExpr != null && protectsSinkWithUpperBound(cmp, op, key.sinkCallsite, lenExpr, objectSizeExpr)) {
                out.add(new HeapGuardContract(key,
                        HeapGuardContract.Kind.LEN_LE_OBJECT_SIZE,
                        GuardFacts.GuardStrength.PARTIAL,
                        true,
                        true,
                        "branch_len_object_compare@" + branchSite));
            }
            if (lenExpr != null && isZeroOrOneCompare(a, b, lenExpr)) {
                out.add(new HeapGuardContract(key,
                        HeapGuardContract.Kind.LEN_NONZERO,
                        GuardFacts.GuardStrength.PARTIAL,
                        true,
                        true,
                        "branch_len_nonzero_compare@" + branchSite));
            }
            if (objectSizeExpr != null && isZeroOrOneCompare(a, b, objectSizeExpr)) {
                out.add(new HeapGuardContract(key,
                        HeapGuardContract.Kind.OBJECT_SIZE_NONZERO,
                        GuardFacts.GuardStrength.PARTIAL,
                        true,
                        true,
                        "branch_size_nonzero_compare@" + branchSite));
            }
        }
    }

    private boolean isGuardBranchForSink(HeapSinkKey key, Address branchSite) {
        if (key == null || branchSite == null || key.sinkCallsite == null) {
            return false;
        }
        if (branchSite.getOffset() >= key.sinkCallsite.getOffset()) {
            return false;
        }
        return cfg.dominates(key.function, branchSite, key.sinkCallsite);
    }

    private static boolean isZeroOrOneCompare(Varnode a, Varnode b, Varnode target) {
        if (target == null) {
            return false;
        }
        if (HeapContractSupport.relates(a, target) && b != null && b.isConstant()) {
            return b.getOffset() == 0 || b.getOffset() == 1;
        }
        if (HeapContractSupport.relates(b, target) && a != null && a.isConstant()) {
            return a.getOffset() == 0 || a.getOffset() == 1;
        }
        return false;
    }

    private static boolean protectsSinkWithUpperBound(CompareInfo cmp,
                                                      PcodeOpAST cbranch,
                                                      Address sinkCallsite,
                                                      Varnode lenExpr,
                                                      Varnode objectSizeExpr) {
        if (cmp == null || cmp.compareOp == null || cbranch == null || sinkCallsite == null ||
                lenExpr == null || objectSizeExpr == null) {
            return false;
        }
        Varnode left = unwrapSimple(cmp.x);
        Varnode right = unwrapSimple(cmp.y);
        if (left == null || right == null || left.isConstant() || right.isConstant()) {
            return false;
        }
        boolean sinkNeedsCompareTrue = compareMustBeTrueForSink(cmp, cbranch, sinkCallsite);
        int opc = cmp.compareOp.getOpcode();
        if (!isSupportedBoundCompare(opc)) {
            return false;
        }
        if (sinkNeedsCompareTrue) {
            return HeapContractSupport.relates(left, lenExpr) && HeapContractSupport.relates(right, objectSizeExpr);
        }
        return HeapContractSupport.relates(left, objectSizeExpr) && HeapContractSupport.relates(right, lenExpr);
    }

    private static boolean compareMustBeTrueForSink(CompareInfo cmp, PcodeOpAST cbranch, Address sinkCallsite) {
        long sinkOff = sinkCallsite.getOffset();
        long destOff = extractBranchDestOffset(cbranch);
        if (destOff == Long.MIN_VALUE) {
            return false;
        }
        boolean sinkExecutesWhenCondTrue = destOff < sinkOff;
        return cmp.inverted ^ sinkExecutesWhenCondTrue;
    }

    private static boolean isSupportedBoundCompare(int opc) {
        return opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL ||
                opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private static long extractBranchDestOffset(PcodeOpAST cbranch) {
        if (cbranch == null || cbranch.getOpcode() != PcodeOp.CBRANCH || cbranch.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        Varnode dest = cbranch.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private record CompareInfo(PcodeOpAST compareOp, Varnode x, Varnode y, boolean inverted) {
    }

    private static CompareInfo extractSupportedCompareFromCondition(Varnode cond) {
        Varnode cur = unwrapSimple(cond);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (!(def instanceof PcodeOpAST op)) {
            return null;
        }
        int opc = op.getOpcode();
        if (isSupportedBoundCompare(opc) && op.getNumInputs() >= 2) {
            return new CompareInfo(op, op.getInput(0), op.getInput(1), false);
        }
        if (opc == PcodeOp.BOOL_NEGATE && op.getNumInputs() >= 1) {
            CompareInfo inner = extractSupportedCompareFromCondition(op.getInput(0));
            if (inner == null) {
                return null;
            }
            return new CompareInfo(inner.compareOp, inner.x, inner.y, !inner.inverted);
        }
        if ((opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) && op.getNumInputs() >= 2) {
            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            Varnode other = null;
            if (isConstZero(a) && (b == null || !b.isConstant())) {
                other = b;
            } else if (isConstZero(b) && (a == null || !a.isConstant())) {
                other = a;
            }
            if (other != null) {
                CompareInfo inner = extractSupportedCompareFromCondition(other);
                if (inner == null) {
                    return null;
                }
                boolean inverted = inner.inverted;
                if (opc == PcodeOp.INT_EQUAL) {
                    inverted = !inverted;
                }
                return new CompareInfo(inner.compareOp, inner.x, inner.y, inverted);
            }
        }
        return null;
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static Varnode unwrapSimple(Varnode vn) {
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 12) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
                continue;
            }
            return cur;
        }
        return cur;
    }

    private static void addFunctionLevelGuards(List<HeapGuardContract> out,
                                               HeapSinkKey key,
                                               GuardFacts gf) {
        if (out == null || key == null || gf == null) {
            return;
        }
        if (gf.idxGuard != GuardFacts.GuardStrength.NONE) {
            out.add(new HeapGuardContract(key,
                    HeapGuardContract.Kind.IDX_RANGE,
                    gf.idxGuard,
                    true,
                    false,
                    "function_idx_guard"));
        }
        if (gf.ptrNonNullGuard != GuardFacts.GuardStrength.NONE) {
            out.add(new HeapGuardContract(key,
                    HeapGuardContract.Kind.PTR_NONNULL,
                    gf.ptrNonNullGuard,
                    true,
                    false,
                    "function_ptr_guard"));
        }
        if (gf.sizeNonZeroGuard) {
            out.add(new HeapGuardContract(key,
                    HeapGuardContract.Kind.OBJECT_SIZE_NONZERO,
                    GuardFacts.GuardStrength.PARTIAL,
                    true,
                    false,
                    "function_size_nonzero_guard"));
        }
        if (gf.sizeGuard != GuardFacts.GuardStrength.NONE || gf.nbytesGuard != GuardFacts.GuardStrength.NONE) {
            out.add(new HeapGuardContract(key,
                    HeapGuardContract.Kind.LEN_LE_OBJECT_SIZE,
                    stronger(gf.sizeGuard, gf.nbytesGuard),
                    true,
                    false,
                    "function_size_or_nbytes_guard"));
        }
    }

    private static GuardFacts.GuardStrength stronger(GuardFacts.GuardStrength a,
                                                     GuardFacts.GuardStrength b) {
        if (a == GuardFacts.GuardStrength.FULL || b == GuardFacts.GuardStrength.FULL) {
            return GuardFacts.GuardStrength.FULL;
        }
        if (a == GuardFacts.GuardStrength.PARTIAL || b == GuardFacts.GuardStrength.PARTIAL) {
            return GuardFacts.GuardStrength.PARTIAL;
        }
        return GuardFacts.GuardStrength.NONE;
    }

    private static Map<HeapRegistry, Map<Function, GuardFacts>> indexGuards(List<GuardFacts> guards) {
        Map<HeapRegistry, Map<Function, GuardFacts>> m = new HashMap<>();
        if (guards == null) {
            return m;
        }
        for (GuardFacts gf : guards) {
            if (gf == null || gf.registry == null || gf.function == null) {
                continue;
            }
            m.computeIfAbsent(gf.registry, k -> new HashMap<>()).put(gf.function, gf);
        }
        return m;
    }
}
