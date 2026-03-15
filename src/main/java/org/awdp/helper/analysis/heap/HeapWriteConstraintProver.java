package org.awdp.helper.analysis.heap;

import org.awdp.helper.GuardFacts;
import org.awdp.helper.types.NullWriteKind;

import java.util.List;

/**
 * Sink-level proof for heap write semantics.
 */
public final class HeapWriteConstraintProver {

    public HeapProofResult prove(HeapObjectContract object,
                                 HeapWriteContract write,
                                 List<HeapGuardContract> guards) {
        HeapSinkKey key = write != null ? write.sinkKey : (object != null ? object.sinkKey : null);
        if (write == null) {
            return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                    "missing_write_contract",
                    "write contract unavailable");
        }

        if (object != null && object.reliable && object.objectSizeExpr != null && write.lenExpr != null) {
            if (write.effectiveWriteMax != null && object.objectSizeMin != null &&
                    write.effectiveWriteMax <= object.objectSizeMin) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                        "effective_write_within_object_size",
                        "effective write footprint <= object_size");
            }
            if (write.effectiveWriteMin != null && object.objectSizeMax != null &&
                    write.effectiveWriteMin > object.objectSizeMax) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_OOB,
                        "effective_write_exceeds_object_size",
                        "effective write footprint > object_size");
            }
            if (HeapContractSupport.relates(write.lenExpr, object.objectSizeExpr)) {
                if (expandsFootprint(write.nullWriteKind)) {
                    return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                            "len_aliases_object_size_but_nullwrite_expands_footprint",
                            "explicit len aliases object_size but implicit terminator changes effective footprint");
                }
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                        "len_aliases_object_size",
                        "write_len directly aliases object_size");
            }
            Long delta = HeapContractSupport.constantDelta(write.lenExpr, object.objectSizeExpr);
            if (delta != null) {
                if (delta > 0) {
                    return new HeapProofResult(key, HeapProofResult.Verdict.POSSIBLE_OOB,
                            "len_exceeds_object_size_by_const",
                            "write_len = object_size + " + delta);
                }
                if (delta < 0) {
                    return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                            "len_is_object_size_minus_const",
                            "write_len = object_size - " + (-delta) + " but const-delta arithmetic alone is not treated as strict proof");
                }
            }
            if (write.writeMax != null && object.objectSizeMin != null && write.writeMax <= object.objectSizeMin) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_SAFE,
                        "constant_len_within_object_size",
                        "constant write_len <= object_size");
            }
            if (write.writeMin != null && object.objectSizeMax != null && write.writeMin > object.objectSizeMax) {
                return new HeapProofResult(key, HeapProofResult.Verdict.PROVED_OOB,
                        "constant_len_exceeds_object_size",
                        "constant write_len > object_size");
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

        if (write.lenUserControlled) {
            return new HeapProofResult(key, HeapProofResult.Verdict.POSSIBLE_OOB,
                    "user_controlled_len_without_sink_bound",
                    "len is user-controlled and no sink-level full bound proof exists");
        }

        if (!write.lenIsConst) {
            return new HeapProofResult(key, HeapProofResult.Verdict.POSSIBLE_OOB,
                    "variable_len_without_sink_bound",
                    "len is variable and no sink-level full bound proof exists");
        }

        return new HeapProofResult(key, HeapProofResult.Verdict.UNKNOWN,
                "insufficient_sink_constraints",
                "no reliable size proof and len is not obviously dangerous");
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

    private static boolean expandsFootprint(NullWriteKind kind) {
        return kind == NullWriteKind.AT_LEN || kind == NullWriteKind.AT_LEN_PLUS1;
    }
}
