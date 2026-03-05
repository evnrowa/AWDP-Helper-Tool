package org.awdp.helper.solver;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.awdp.helper.solver.ConstraintGraph.Relation;

final class ConstraintExtractor {

    private static final int MAX_AFFINE_DEPTH = 6;
    private static final int MAX_BRANCH_SCAN = 12;

    private ConstraintExtractor() {
    }

    static void extract(FullSolver.SolveRequest request, ConstraintGraph graph) {
        if (request == null || request.highFunction == null || graph == null) {
            return;
        }
        HighFunction hf = request.highFunction;
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op != null) {
                ops.add(op);
            }
        }
        Map<Long, Integer> addrIndex = new HashMap<>();
        for (int i = 0; i < ops.size(); i++) {
            Address at = ops.get(i).getSeqnum() != null ? ops.get(i).getSeqnum().getTarget() : null;
            if (at != null) {
                addrIndex.putIfAbsent(at.getOffset(), i);
            }
        }

        for (int i = 0; i < ops.size(); i++) {
            PcodeOpAST op = ops.get(i);
            if (op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            Varnode cond = op.getInput(1);
            CompareInfo cmp = extractCompare(cond);
            if (cmp == null) {
                continue;
            }
            Relation rel = relationFromOpcode(cmp.compare.getOpcode());
            if (rel == null) {
                continue;
            }
            if (cmp.negated) {
                rel = invertRelation(rel);
            }
            long targetOff = extractBranchTarget(op);
            BranchBias bias = classifyBranchBias(ops, addrIndex, i, targetOff, hf);
            if (bias == BranchBias.COND_TRUE_IS_ERROR) {
                rel = invertRelation(rel);
            } else if (bias == BranchBias.UNKNOWN) {
                continue;
            }

            Varnode in0 = cmp.compare.getInput(0);
            Varnode in1 = cmp.compare.getInput(1);
            AffineTerm left = affineFromVarnode(in0, request, graph, MAX_AFFINE_DEPTH);
            AffineTerm right = affineFromVarnode(in1, request, graph, MAX_AFFINE_DEPTH);
            if (left == null || right == null) {
                continue;
            }
            long sourceAddress = cmp.sourceAddress;
            graph.add(left, rel, right, sourceAddress);
        }
    }

    private static Relation relationFromOpcode(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_LESS, PcodeOp.INT_SLESS -> Relation.LT;
            case PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL -> Relation.LE;
            case PcodeOp.INT_EQUAL -> Relation.EQ;
            case PcodeOp.INT_NOTEQUAL -> Relation.NE;
            default -> null;
        };
    }

    private static Relation invertRelation(Relation rel) {
        return switch (rel) {
            case LT -> Relation.GE;
            case LE -> Relation.GT;
            case GT -> Relation.LE;
            case GE -> Relation.LT;
            case EQ -> Relation.NE;
            case NE -> Relation.EQ;
        };
    }

    private static long extractBranchTarget(PcodeOpAST op) {
        if (op == null || op.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        Varnode dest = op.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private static BranchBias classifyBranchBias(List<PcodeOpAST> ops,
                                                 Map<Long, Integer> addrIndex,
                                                 int cbranchIndex,
                                                 long targetOff,
                                                 HighFunction hf) {
        Integer targetIdx = addrIndex.get(targetOff);
        boolean targetError = targetIdx != null && hasEarlyExit(ops, targetIdx, hf);
        boolean fallthroughError = hasEarlyExit(ops, cbranchIndex + 1, hf);
        if (targetError && !fallthroughError) {
            return BranchBias.COND_TRUE_IS_ERROR;
        }
        if (!targetError && fallthroughError) {
            return BranchBias.COND_FALSE_IS_ERROR;
        }
        return BranchBias.UNKNOWN;
    }

    private static boolean hasEarlyExit(List<PcodeOpAST> ops, int startIdx, HighFunction hf) {
        if (startIdx < 0 || startIdx >= ops.size()) {
            return false;
        }
        int end = Math.min(ops.size(), startIdx + MAX_BRANCH_SCAN);
        for (int i = startIdx; i < end; i++) {
            PcodeOpAST op = ops.get(i);
            if (op == null) {
                continue;
            }
            if (op.getOpcode() == PcodeOp.RETURN) {
                return true;
            }
            if (op.getOpcode() == PcodeOp.CALL && isExitCall(op, hf)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isExitCall(PcodeOpAST op, HighFunction hf) {
        if (op.getNumInputs() < 1) {
            return false;
        }
        Varnode target = op.getInput(0);
        if (target == null || target.getAddress() == null) {
            return false;
        }
        Function f = hf.getFunction();
        Program program = f != null ? f.getProgram() : null;
        if (program == null) {
            return false;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target.getAddress());
        if (callee == null || callee.getName() == null) {
            return false;
        }
        String name = callee.getName();
        return name.equals("exit")
                || name.equals("_exit")
                || name.equals("abort")
                || name.equals("__stack_chk_fail")
                || name.equals("__assert_fail");
    }

    private static CompareInfo extractCompare(Varnode cond) {
        boolean negated = false;
        Varnode cur = cond;
        for (int i = 0; i < 3 && cur != null; i++) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                break;
            }
            if (def.getOpcode() == PcodeOp.BOOL_NEGATE && def.getNumInputs() >= 1) {
                negated = !negated;
                cur = def.getInput(0);
                continue;
            }
            if (isCompareOp(def.getOpcode())) {
                long addr = def.getSeqnum() != null && def.getSeqnum().getTarget() != null
                        ? def.getSeqnum().getTarget().getOffset()
                        : Long.MIN_VALUE;
                return new CompareInfo(def, negated, addr);
            }
            break;
        }
        return null;
    }

    private static boolean isCompareOp(int opcode) {
        return opcode == PcodeOp.INT_LESS
                || opcode == PcodeOp.INT_SLESS
                || opcode == PcodeOp.INT_LESSEQUAL
                || opcode == PcodeOp.INT_SLESSEQUAL
                || opcode == PcodeOp.INT_EQUAL
                || opcode == PcodeOp.INT_NOTEQUAL;
    }

    private static AffineTerm affineFromVarnode(Varnode vn,
                                                FullSolver.SolveRequest request,
                                                ConstraintGraph graph,
                                                int depth) {
        if (vn == null || depth < 0) {
            return null;
        }
        if (vn.isConstant()) {
            return AffineTerm.constant(constSigned(vn));
        }
        if (isLenVar(vn, request)) {
            return AffineTerm.var("len");
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.LOAD && isLoadOfParamStack(def, request)) {
            return AffineTerm.var("len");
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE
                || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            return affineFromVarnode(def.getInput(def.getNumInputs() - 1), request, graph, depth - 1);
        }
        if (opc == PcodeOp.INT_2COMP && def.getNumInputs() >= 1) {
            AffineTerm base = affineFromVarnode(def.getInput(0), request, graph, depth - 1);
            return base != null ? base.scale(-1) : null;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) {
            if (def.getNumInputs() < 2) {
                return null;
            }
            AffineTerm a = affineFromVarnode(def.getInput(0), request, graph, depth - 1);
            AffineTerm b = affineFromVarnode(def.getInput(1), request, graph, depth - 1);
            if (a == null || b == null) {
                return null;
            }
            if (opc == PcodeOp.INT_ADD) {
                return combineAffine(a, b, 1);
            }
            return combineAffine(a, b, -1);
        }
        if (opc == PcodeOp.INT_MULT && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if (a.isConstant()) {
                long factor = constSigned(a);
                AffineTerm base = affineFromVarnode(b, request, graph, depth - 1);
                return base != null ? base.scale(factor) : null;
            }
            if (b.isConstant()) {
                long factor = constSigned(b);
                AffineTerm base = affineFromVarnode(a, request, graph, depth - 1);
                return base != null ? base.scale(factor) : null;
            }
            graph.addPenalty(PenaltyTerm.Kind.OTHER, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_AND) {
            graph.addPenalty(PenaltyTerm.Kind.AND, 0.6, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_DIV || opc == PcodeOp.INT_SDIV) {
            graph.addPenalty(PenaltyTerm.Kind.DIV, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_REM || opc == PcodeOp.INT_SREM) {
            graph.addPenalty(PenaltyTerm.Kind.MOD, 0.5, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.INT_RIGHT || opc == PcodeOp.INT_SRIGHT) {
            graph.addPenalty(PenaltyTerm.Kind.SHIFT_RIGHT, 0.6, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            graph.addPenalty(PenaltyTerm.Kind.PHI, 0.85, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.SUBPIECE) {
            graph.addPenalty(PenaltyTerm.Kind.SUBPIECE, 0.75, sourceAddr(def));
            return null;
        }
        if (opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            graph.addPenalty(PenaltyTerm.Kind.CAST, 0.9, sourceAddr(def));
            return null;
        }
        graph.addPenalty(PenaltyTerm.Kind.OTHER, 0.5, sourceAddr(def));
        return null;
    }

    private static long sourceAddr(PcodeOp def) {
        if (def instanceof PcodeOpAST ast && ast.getSeqnum() != null && ast.getSeqnum().getTarget() != null) {
            return ast.getSeqnum().getTarget().getOffset();
        }
        return Long.MIN_VALUE;
    }

    private static AffineTerm combineAffine(AffineTerm a, AffineTerm b, int sign) {
        if (a == null || b == null) {
            return null;
        }
        if (a.var != null && b.var != null && !a.var.equals(b.var)) {
            return null;
        }
        String var = a.var != null ? a.var : b.var;
        long scale = a.scale + sign * b.scale;
        long offset = a.offset + sign * b.offset;
        return AffineTerm.of(var, scale, offset);
    }

    private static boolean isLenVar(Varnode vn, FullSolver.SolveRequest request) {
        if (vn == null || request == null) {
            return false;
        }
        if (request.lenExpr != null) {
            if (vn.equals(request.lenExpr)) {
                return true;
            }
            HighVariable h0 = vn.getHigh();
            HighVariable h1 = request.lenExpr.getHigh();
            if (h0 != null && h1 != null && h0.equals(h1)) {
                return true;
            }
        }
        if (request.lenParamIndex >= 0 && vn.getHigh() instanceof HighParam hp) {
            return hp.getSlot() == request.lenParamIndex;
        }
        if (request.stackParamMap != null && vn.getAddress() != null && vn.getAddress().getAddressSpace().isStackSpace()) {
            Integer idx = request.stackParamMap.get(vn.getAddress().getOffset());
            return idx != null && idx == request.lenParamIndex;
        }
        return false;
    }

    private static boolean isLoadOfParamStack(PcodeOp def, FullSolver.SolveRequest request) {
        if (def == null || def.getNumInputs() < 2 || request.stackParamMap == null) {
            return false;
        }
        Varnode addr = def.getInput(1);
        if (addr == null || addr.getAddress() == null || !addr.getAddress().getAddressSpace().isStackSpace()) {
            return false;
        }
        Integer idx = request.stackParamMap.get(addr.getAddress().getOffset());
        return idx != null && idx == request.lenParamIndex;
    }

    private static long constSigned(Varnode vn) {
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        return bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
    }

    private enum BranchBias { COND_TRUE_IS_ERROR, COND_FALSE_IS_ERROR, UNKNOWN }

    private static final class CompareInfo {
        final PcodeOp compare;
        final boolean negated;
        final long sourceAddress;

        CompareInfo(PcodeOp compare, boolean negated, long sourceAddress) {
            this.compare = compare;
            this.negated = negated;
            this.sourceAddress = sourceAddress;
        }
    }
}
