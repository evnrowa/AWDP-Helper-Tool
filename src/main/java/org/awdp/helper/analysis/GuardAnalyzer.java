package org.awdp.helper.analysis;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import org.awdp.helper.GuardRelation;
import org.awdp.helper.StackCopyOverflowDetails;
import org.awdp.helper.types.Relation;
import org.awdp.helper.types.ValueDomain;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

/**
 * P2: guard analyzer for copy-like stack overflow findings.
 *
 * <p>Scope (strict): only recognizes single-level guards of the form
 * {@code if (X < C) { copy(...); }} or {@code if (X <= C) { copy(...); }}
 * where {@code C} is a compile-time constant.
 */
public final class GuardAnalyzer {

    private final Program program;

    public GuardAnalyzer(Program program) {
        this.program = program;
    }

    public GuardRelation analyzeGuard(CopyOverflowFinding f) {
        final boolean debug = debugEnabled();
        if (f == null || f.callSite() == null) {
            return null;
        }
        CallSite site = f.callSite();
        HighFunction hf = site.highFunction();
        if (hf == null || site.callOp() == null) {
            return null;
        }
        Address callAddr = site.callAddress();
        if (callAddr == null) {
            return null;
        }

        // Find the closest preceding CBRANCH near this call.
        // NOTE: requiring branch-dest == call address is too strict; common compiler layouts
        // branch to the end of the guarded block, while the call lives in the fall-through.
        PcodeOpAST cbranch = findNearestBranchNear(hf, callAddr.getOffset(), site.callOp());
        if (cbranch == null) {
            if (debug) {
                debug("[guard] call@0x%x no preceding CBRANCH found", callAddr.getOffset());
            }
            return null;
        }

        if (debug) {
            Address brAt = cbranch.getSeqnum() != null ? cbranch.getSeqnum().getTarget() : null;
            Varnode brDest = cbranch.getNumInputs() >= 1 ? cbranch.getInput(0) : null;
            Varnode brCond = cbranch.getNumInputs() >= 2 ? cbranch.getInput(1) : null;
            debug("[guard] call@0x%x found CBRANCH@%s dest=%s cond=%s",
                    callAddr.getOffset(),
                    brAt != null ? String.format("0x%x", brAt.getOffset()) : "<null>",
                    brDest != null ? brDest.toString() : "<null>",
                    brCond != null ? brCond.toString() : "<null>");
        }

        long callOffset = callAddr.getOffset();
        long destOffset = extractBranchDestOffset(cbranch);
        // Heuristic (based on Ghidra p-code CBRANCH behavior observed in harness binaries):
        // if the CBRANCH target is a forward jump past the call, the call tends to execute
        // when the condition evaluates to true.
        if (destOffset == Long.MIN_VALUE) {
            return null;
        }
        boolean callExecutesWhenCondTrue = destOffset > callOffset;

        Varnode cond = extractConditionVarnode(cbranch);
        if (cond == null) {
            if (debug) {
                debug("[guard] call@0x%x CBRANCH condition is null", callAddr.getOffset());
            }
            return null;
        }

        if (debug) {
            debug("[guard] call@0x%x rawCond=%s", callAddr.getOffset(), cond);
            dumpVarnodeDefChain("[guard] cond", cond, 6);
        }

        CompareInfo cmpInfo = extractSupportedCompareFromCondition(cond);
        if (cmpInfo == null) {
            if (debug) {
                debug("[guard] call@0x%x could not extract supported compare from condition", callAddr.getOffset());
            }
            return null;
        }

        if (debug) {
            PcodeOpAST cmp = cmpInfo.compareOp();
            debug("[guard] call@0x%x compare=%s inverted=%s x=%s y=%s",
                    callAddr.getOffset(),
                    cmp != null ? PcodeOp.getMnemonic(cmp.getOpcode()) : "<null>",
                    String.valueOf(cmpInfo.inverted()),
                    String.valueOf(cmpInfo.x()),
                    String.valueOf(cmpInfo.y()));
            dumpVarnodeDefChain("[guard] x", cmpInfo.x(), 4);
            dumpVarnodeDefChain("[guard] y", cmpInfo.y(), 4);
        }

        // Determine whether the call executes when the recovered compare is true.
        // condTruth = compareTruth XOR inverted
        // call executes when condTruth == callExecutesWhenCondTrue
        boolean compareMustBeTrueForCall = cmpInfo.inverted() ^ callExecutesWhenCondTrue;

        if (debug) {
            debug("[guard] call@0x%x branchDest=0x%x callExecutesWhenCondTrue=%s compareMustBeTrueForCall=%s",
                callAddr.getOffset(),
                destOffset,
                String.valueOf(callExecutesWhenCondTrue),
                String.valueOf(compareMustBeTrueForCall));
        }

        PcodeOpAST cmp = cmpInfo.compareOp();
        int opc = cmp.getOpcode();

        Varnode left = unwrapSimple(cmpInfo.x());
        Varnode right = unwrapSimple(cmpInfo.y());
        if (left == null || right == null) {
            return null;
        }
        boolean leftConst = left.isConstant();
        boolean rightConst = right.isConstant();
        if (leftConst == rightConst) {
            if (debug) {
                debug("[guard] call@0x%x compare has invalid const sides: leftConst=%s rightConst=%s left=%s right=%s",
                        callAddr.getOffset(),
                        String.valueOf(leftConst),
                        String.valueOf(rightConst),
                        left,
                        right);
            }
            // Require exactly one side to be a constant.
            return null;
        }

        Relation baseRel = relationOfCompare(opc);
        if (baseRel == null) {
            if (debug) {
                debug("[guard] call@0x%x unsupported compare opcode=%s", callAddr.getOffset(), PcodeOp.getMnemonic(opc));
            }
            return null;
        }

        // We only *emit* guards of the form X < C or X <= C for the call execution path.
        // This tolerates compiled patterns like:
        //   if (C < X) goto skip;  // call in fall-through => guard is !(C < X) => X <= C
        Varnode ux;
        Varnode uy;
        Relation rel;
        if (compareMustBeTrueForCall) {
            // Guard is the compare itself.
            if (leftConst) {
                // C < X  or  C <= X  implies X > C / X >= C, not representable.
                if (debug) {
                    debug("[guard] call@0x%x compare true-path is C ? X; not representable", callAddr.getOffset());
                }
                return null;
            }
            ux = left;
            uy = right;
            rel = baseRel;
        } else {
            // Guard is the negation of the compare.
            if (!leftConst) {
                // !(X < C) or !(X <= C) implies X >= C / X > C, not representable.
                if (debug) {
                    debug("[guard] call@0x%x compare false-path is !(X ? C); not representable", callAddr.getOffset());
                }
                return null;
            }
            ux = right;
            uy = left;
            // !(C < X)  => X <= C
            // !(C <= X) => X <  C
            rel = (baseRel == Relation.LESS_THAN) ? Relation.LESS_EQUAL : Relation.LESS_THAN;
        }

        if (uy == null || !uy.isConstant()) {
            return null;
        }
        if (ux == null || ux.isConstant()) {
            return null;
        }

        // Def-use relation requirement:
        // - If the copy has an explicit length varnode, it must match X by simple unwrap.
        // - For unbounded APIs (e.g., strcpy), we accept X as the implied length guard.
        if (f.lengthKind() != StackCopyOverflowDetails.LengthKind.UNBOUNDED) {
            Varnode lenVn = f.lengthVarnode();
            if (lenVn == null) {
                return null;
            }
            if (!sameVarnodeKey(unwrapSimple(lenVn), ux)) {
                if (debug) {
                    debug("[guard] call@0x%x length varnode does not match guard X", callAddr.getOffset());
                    debug("[guard]   len=%s ux=%s", unwrapSimple(lenVn), ux);
                }
                return null;
            }
        }

        ValueDomain copyUse = ValueDomain.UNSIGNED; // size_t semantics (by spec)
        ValueDomain gd = inferGuardDomain(ux, opc);
        boolean effective = (gd == ValueDomain.UNSIGNED);
        if (gd == ValueDomain.SIGNED && copyUse == ValueDomain.UNSIGNED) {
            effective = false;
        }
        if (gd == ValueDomain.UNKNOWN) {
            effective = false;
        }

        long guardAddr = extractGuardAddress(cbranch);
        return new GuardRelation(guardAddr, rel, gd, effective);
    }

    private static boolean debugEnabled() {
        String p = System.getProperty("awdp.guard.debug");
        if (p != null && (p.equalsIgnoreCase("1") || p.equalsIgnoreCase("true") || p.equalsIgnoreCase("yes"))) {
            return true;
        }
        String e = System.getenv("AWDP_GUARD_DEBUG");
        return e != null && (e.equalsIgnoreCase("1") || e.equalsIgnoreCase("true") || e.equalsIgnoreCase("yes"));
    }

    private static void debug(String fmt, Object... args) {
        try {
            System.err.println(String.format(fmt, args));
        } catch (Exception ex) {
            // best-effort
        }
    }

    private static void dumpVarnodeDefChain(String label, Varnode vn, int maxSteps) {
        if (vn == null) {
            debug("%s: <null>", label);
            return;
        }
        Varnode cur = vn;
        for (int i = 0; i < maxSteps && cur != null; i++) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                debug("%s[%d]: %s def=<null>", label, i, cur);
                return;
            }
            String m = def.getMnemonic();
            String in0 = def.getNumInputs() > 0 ? String.valueOf(def.getInput(0)) : "";
            String in1 = def.getNumInputs() > 1 ? String.valueOf(def.getInput(1)) : "";
            debug("%s[%d]: %s def=%s(%s%s%s)",
                    label,
                    i,
                    cur,
                    m,
                    in0,
                    def.getNumInputs() > 1 ? ", " : "",
                    def.getNumInputs() > 1 ? in1 : "");
            // continue following last input (matches unwrapSimple behavior)
            cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
        }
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
        if (isSupportedCompare(opc) && op.getNumInputs() >= 2) {
            return new CompareInfo(op, op.getInput(0), op.getInput(1), false);
        }

        // Common compiler forms:
        //  - BOOL_NEGATE(cmp)
        //  - (cmp == 0) / (cmp != 0)
        if (opc == PcodeOp.BOOL_NEGATE && op.getNumInputs() >= 1) {
            CompareInfo inner = extractSupportedCompareFromCondition(op.getInput(0));
            if (inner == null) {
                return null;
            }
            return new CompareInfo(inner.compareOp(), inner.x(), inner.y(), !inner.inverted());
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
                boolean inverted = inner.inverted();
                if (opc == PcodeOp.INT_EQUAL) {
                    inverted = !inverted;
                }
                return new CompareInfo(inner.compareOp(), inner.x(), inner.y(), inverted);
            }
        }

        return null;
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static long extractGuardAddress(PcodeOpAST cbranch) {
        Address at = cbranch != null && cbranch.getSeqnum() != null ? cbranch.getSeqnum().getTarget() : null;
        return at != null ? at.getOffset() : -1L;
    }

    private static boolean isSupportedCompare(int opc) {
        return opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_LESS ||
                opc == PcodeOp.INT_SLESSEQUAL || opc == PcodeOp.INT_LESSEQUAL;
    }

    private static Relation relationOfCompare(int opc) {
        if (opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_LESS) {
            return Relation.LESS_THAN;
        }
        if (opc == PcodeOp.INT_SLESSEQUAL || opc == PcodeOp.INT_LESSEQUAL) {
            return Relation.LESS_EQUAL;
        }
        return null;
    }

    private static ValueDomain inferGuardDomain(Varnode x, int compareOpc) {
        ValueDomain fromCast = inferDomainFromCastChain(x);
        if (fromCast != null) {
            return fromCast;
        }
        if (compareOpc == PcodeOp.INT_LESS || compareOpc == PcodeOp.INT_LESSEQUAL) {
            return ValueDomain.UNSIGNED;
        }
        if (compareOpc == PcodeOp.INT_SLESS || compareOpc == PcodeOp.INT_SLESSEQUAL) {
            return ValueDomain.SIGNED;
        }
        return ValueDomain.UNKNOWN;
    }

    private static ValueDomain inferDomainFromCastChain(Varnode vn) {
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 10) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.INT_ZEXT) {
                return ValueDomain.UNSIGNED;
            }
            if (opc == PcodeOp.INT_SEXT) {
                return ValueDomain.SIGNED;
            }
            if (opc == PcodeOp.CAST || opc == PcodeOp.COPY || opc == PcodeOp.SUBPIECE) {
                cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
                continue;
            }
            return null;
        }
        return null;
    }

    private static Varnode extractConditionVarnode(PcodeOpAST cbranch) {
        if (cbranch == null || cbranch.getOpcode() != PcodeOp.CBRANCH || cbranch.getNumInputs() < 2) {
            return null;
        }
        // Ghidra p-code convention: CBRANCH <dest>, <condition>
        return cbranch.getInput(1);
    }

    private static long extractBranchDestOffset(PcodeOpAST cbranch) {
        if (cbranch == null || cbranch.getOpcode() != PcodeOp.CBRANCH || cbranch.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        // Ghidra p-code convention: CBRANCH <dest>, <condition>
        Varnode dest = cbranch.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private static PcodeOpAST findNearestBranchNear(HighFunction hf, long callOffset, PcodeOpAST callOp) {
        if (hf == null) {
            return null;
        }
        List<PcodeOpAST> ops = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op != null) {
                ops.add(op);
            }
        }
        int callIdx = -1;
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) == callOp) {
                callIdx = i;
                break;
            }
        }
        if (callIdx < 0) {
            // Fallback: locate by address.
            for (int i = 0; i < ops.size(); i++) {
                Address at = ops.get(i) != null && ops.get(i).getSeqnum() != null ? ops.get(i).getSeqnum().getTarget() : null;
                if (at != null && at.getOffset() == callOffset && ops.get(i).getOpcode() == PcodeOp.CALL) {
                    callIdx = i;
                    break;
                }
            }
        }
        if (callIdx < 0) {
            return null;
        }

        for (int i = callIdx - 1; i >= 0 && i >= callIdx - 200; i--) {
            PcodeOpAST op = ops.get(i);
            if (op == null || op.getOpcode() != PcodeOp.CBRANCH) {
                continue;
            }
            // Take the nearest preceding conditional branch.
            return op;
        }
        return null;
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
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
                continue;
            }
            return cur;
        }
        return cur;
    }

    private static boolean sameVarnodeKey(Varnode a, Varnode b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        return a.getSpace() == b.getSpace()
                && a.getOffset() == b.getOffset()
                && a.getSize() == b.getSize();
    }
}
