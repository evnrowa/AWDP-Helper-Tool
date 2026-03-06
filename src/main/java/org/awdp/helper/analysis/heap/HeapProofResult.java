package org.awdp.helper.analysis.heap;

/**
 * Result of merging object/write-or-read/guard contracts for one sink.
 */
public final class HeapProofResult {

    public enum Verdict {
        PROVED_SAFE,
        PROVED_OOB,
        POSSIBLE_OOB,
        UNKNOWN
    }

    public final HeapSinkKey sinkKey;
    public final Verdict verdict;
    public final String reason;
    public final String proof;

    public HeapProofResult(HeapSinkKey sinkKey,
                           Verdict verdict,
                           String reason,
                           String proof) {
        this.sinkKey = sinkKey;
        this.verdict = verdict != null ? verdict : Verdict.UNKNOWN;
        this.reason = reason;
        this.proof = proof;
    }
}
