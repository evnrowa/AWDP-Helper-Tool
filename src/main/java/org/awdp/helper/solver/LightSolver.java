package org.awdp.helper.solver;

import ghidra.program.model.pcode.HighFunction;

import java.util.Map;

import org.awdp.helper.NullWriteKind;
import org.awdp.helper.NullWriteSource;
import org.awdp.helper.ProofResult;
import org.awdp.helper.WrapperConstraintSolver;

/**
 * Light solver adapter: delegates to existing local proofs.
 */
public final class LightSolver {

    private LightSolver() {
    }

    public static ProofResult proveNullWriteOob(HighFunction hf,
                                                int bufParamIndex,
                                                int lenParamIndex,
                                                NullWriteKind kind,
                                                NullWriteSource source,
                                                Map<Long, Integer> stackParamMap) {
        return WrapperConstraintSolver.proveNullWriteOob(hf, bufParamIndex, lenParamIndex, kind, source, stackParamMap);
    }
}
