package org.awdp.helper.solver;

import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.Varnode;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

/**
 * Full solver interface (precise, on-demand).
 */
public interface FullSolver {

    SolveResult solveNullWrite(SolveRequest request);

    final class SolveRequest {
        public final HighFunction highFunction;
        public final int bufParamIndex;
        public final int lenParamIndex;
        public final Varnode lenExpr;
        public final NullWriteKind nullWriteKind;
        public final NullWriteSource nullWriteSource;
        public final Map<Long, Integer> stackParamMap;
        public final ProofResult proofHint;

        public SolveRequest(HighFunction highFunction,
                            int bufParamIndex,
                            int lenParamIndex,
                            Varnode lenExpr,
                            NullWriteKind nullWriteKind,
                            NullWriteSource nullWriteSource,
                            Map<Long, Integer> stackParamMap,
                            ProofResult proofHint) {
            this.highFunction = highFunction;
            this.bufParamIndex = bufParamIndex;
            this.lenParamIndex = lenParamIndex;
            this.lenExpr = lenExpr;
            this.nullWriteKind = nullWriteKind;
            this.nullWriteSource = nullWriteSource;
            this.stackParamMap = stackParamMap != null ? Map.copyOf(stackParamMap) : Collections.emptyMap();
            this.proofHint = proofHint != null ? proofHint : ProofResult.UNKNOWN;
        }
    }

    final class SolveResult {
        public final ProofResult proof;
        public final Long exampleSize;
        public final String examplePayload;
        public final String note;
        public final List<Long> evidenceAddresses;

        public SolveResult(ProofResult proof,
                           Long exampleSize,
                           String examplePayload,
                           String note,
                           List<Long> evidenceAddresses) {
            this.proof = proof != null ? proof : ProofResult.UNKNOWN;
            this.exampleSize = exampleSize;
            this.examplePayload = examplePayload;
            this.note = note != null ? note : "";
            this.evidenceAddresses = evidenceAddresses != null ? List.copyOf(evidenceAddresses) : Collections.emptyList();
        }

        public static SolveResult unknown(String note) {
            return new SolveResult(ProofResult.UNKNOWN, null, null, note, Collections.emptyList());
        }
    }
}
