package org.awdp.helper.analysis.heap;

import org.awdp.helper.GuardFacts;

import java.util.List;

/**
 * Sink-level proof for heap read/output semantics.
 */
public final class HeapReadConstraintProver {

    public HeapProofResult prove(HeapObjectContract object,
                                 HeapReadContract read,
                                 List<HeapGuardContract> guards) {
        HeapSinkKey key = read != null ? read.sinkKey : (object != null ? object.sinkKey : null);
        if (read == null) {
            return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                    "missing_read_contract",
                    "read contract unavailable");
        }

        if (object != null && object.reliable && object.objectSizeExpr != null && read.lenExpr != null) {
            if (HeapContractSupport.relates(read.lenExpr, object.objectSizeExpr)) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                        "len_aliases_object_size",
                        "read_len directly aliases object_size");
            }
            if (read.readMax != null && object.objectSizeMin != null && read.readMax <= object.objectSizeMin) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                        "constant_len_within_object_size",
                        "constant read_len <= object_size");
            }
            if (read.readMin != null && object.objectSizeMax != null && read.readMin > object.objectSizeMax) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_OOB,
                        "constant_len_exceeds_object_size",
                        "constant read_len > object_size");
            }
        }

        if (hasFullBoundGuard(guards)) {
            return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                    "dominating_full_bound_guard",
                    "FULL LEN_LE_OBJECT_SIZE guard dominates sink");
        }

        if (hasDirectBoundGuard(guards)) {
            return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                    "dominating_partial_bound_guard",
                    "a dominating sink-level LEN_LE_OBJECT_SIZE guard exists but is not strong enough for strict proof");
        }

        if (read.lenUserControlled || !read.lenIsConst) {
            return new HeapProofResult(key, HeapProofResult.Verdict.POSSIBLE_OOB,
                    "variable_read_len_without_sink_bound",
                    "read/output length is variable and no sink-level full bound proof exists");
        }

        return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                "insufficient_sink_constraints",
                "no reliable size proof for read sink");
    }

    private static boolean hasFullBoundGuard(List<HeapGuardContract> guards) {
        if (guards == null || guards.isEmpty()) {
            return false;
        }
        for (HeapGuardContract g : guards) {
            if (g == null) {
                continue;
            }
            if (g.kind == HeapGuardContract.Kind.LEN_LE_OBJECT_SIZE &&
                    g.dominatesSink &&
                    g.directlyRelatesToSink &&
                    g.strength == GuardFacts.GuardStrength.FULL) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasDirectBoundGuard(List<HeapGuardContract> guards) {
        if (guards == null || guards.isEmpty()) {
            return false;
        }
        for (HeapGuardContract g : guards) {
            if (g == null) {
                continue;
            }
            if (g.kind == HeapGuardContract.Kind.LEN_LE_OBJECT_SIZE &&
                    g.dominatesSink &&
                    g.directlyRelatesToSink &&
                    g.strength != GuardFacts.GuardStrength.NONE) {
                return true;
            }
        }
        return false;
    }
}
