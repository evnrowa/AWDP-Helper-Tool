package org.awdp.helper;

import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

import java.util.Iterator;
import java.util.Map;

public final class WrapperConstraintSolver {

    private WrapperConstraintSolver() {
    }

    public static ProofResult proveNullWriteOob(HighFunction hf,
                                         int bufParamIndex,
                                         int lenParamIndex,
                                         NullWriteKind kind,
                                         NullWriteSource source,
                                         Map<Long, Integer> stackParamMap) {
        if (hf == null || kind == null || kind == NullWriteKind.NONE) {
            return ProofResult.UNKNOWN;
        }
        if (source == NullWriteSource.READ_RET) {
            return ProofResult.PROVED_OOB;
        }
        CompareKind ck = findLenCompareKind(hf, lenParamIndex, stackParamMap);
        if (ck != CompareKind.NONE) {
            return ProofResult.PROVED_OOB;
        }
        return ProofResult.UNKNOWN;
    }

    private enum CompareKind { NONE, LT, LE, EQ }

    private static CompareKind findLenCompareKind(HighFunction hf, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            CompareKind ck = compareKind(op.getOpcode());
            if (ck == CompareKind.NONE) {
                continue;
            }
            Varnode in0 = op.getInput(0);
            Varnode in1 = op.getInput(1);
            if (constOffsetFromLen(in0, lenParamIndex, stackParamMap) != null) {
                return ck;
            }
            if (constOffsetFromLen(in1, lenParamIndex, stackParamMap) != null) {
                return ck;
            }
        }
        return CompareKind.NONE;
    }

    private static CompareKind compareKind(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_LESS, PcodeOp.INT_SLESS -> CompareKind.LT;
            case PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL -> CompareKind.LE;
            case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL -> CompareKind.EQ;
            default -> CompareKind.NONE;
        };
    }

    private static Long constOffsetFromLen(Varnode expr, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        if (expr == null) {
            return null;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(expr, 2);
        if (cur == null) {
            return null;
        }
        if (InputWrapperResolverStackUtil.isParamVar(cur, lenParamIndex, stackParamMap)) {
            return 0L;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        if (def.getOpcode() == PcodeOp.LOAD && InputWrapperResolverStackUtil.isLoadOfParamStack(def, lenParamIndex, stackParamMap)) {
            return 0L;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long c = InputWrapperResolverStackUtil.constSigned(b);
            if (c != null) {
                Long base = constOffsetFromLen(a, lenParamIndex, stackParamMap);
                return base != null ? base + c : null;
            }
            c = InputWrapperResolverStackUtil.constSigned(a);
            if (c != null) {
                Long base = constOffsetFromLen(b, lenParamIndex, stackParamMap);
                return base != null ? base + c : null;
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long c = InputWrapperResolverStackUtil.constSigned(b);
            if (c != null) {
                Long base = constOffsetFromLen(a, lenParamIndex, stackParamMap);
                return base != null ? base - c : null;
            }
        }
        return null;
    }
}
