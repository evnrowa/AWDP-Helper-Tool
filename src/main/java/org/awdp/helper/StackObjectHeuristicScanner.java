package org.awdp.helper;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Variable;

/**
 * IDA-style heuristic stack object inference for usability.
 *
 * <p>This is intentionally NOT a proof engine. It is only used when we cannot resolve a precise stack
 * object size from decompiler locals (HighFunction) and we have a constant write size. The heuristic:
 * <ul>
 *   <li>Never claims a write is SAFE.</li>
 *   <li>Never overrides a proven local variable size.</li>
 *   <li>May upgrade UNKNOWN -> OVERFLOW (heuristic) when the write exceeds an inferred size.</li>
 * </ul>
 *
 * <p>This mirrors why IDA often shows "char v4[16]; // [rbp-0x10] BYREF" in stripped binaries: it
 * infers likely object sizes from stack layout hints, but those hints are not guaranteed.</p>
 */
final class StackObjectHeuristicScanner {

    static final class Result {
        final boolean ok;
        final int inferredSizeBytes;
        final String proof;

        Result(boolean ok, int inferredSizeBytes, String proof) {
            this.ok = ok;
            this.inferredSizeBytes = inferredSizeBytes;
            this.proof = proof;
        }

        static Result no() {
            return new Result(false, 0, null);
        }

        static Result ok(int inferredSizeBytes, String proof) {
            return new Result(true, inferredSizeBytes, proof);
        }
    }

    Result infer(Function function,
                 long stackOff,
                 long nbytes,
                 StackFrameUtil.FrameInfo frame,
                 boolean byrefAddress) {
        if (function == null || !byrefAddress) {
            return Result.no();
        }
        if (nbytes <= 0 || nbytes > Integer.MAX_VALUE) {
            return Result.no();
        }
        if (frame == null || frame.allocationBytes <= 0 || frame.allocationBytes > Integer.MAX_VALUE) {
            return Result.no();
        }
        long maxPossible = StackFrameUtil.maxPossibleCapacityBytes(frame, stackOff);
        if (maxPossible <= 0) {
            return Result.no();
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[heuristic] candidates=[8,16,24,32,40,48,64,80,96,128]");
            System.err.println("[heuristic] max_possible=0x" + Long.toHexString(maxPossible));
        }
        int inferred = chooseCandidateSize(maxPossible);
        if (inferred <= 0) {
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[heuristic] inference failed (no candidate fits)");
            }
            return Result.no();
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[heuristic] inferred_buf_size=0x" + Integer.toHexString(inferred) + " (proof=heuristic_stack_scan)");
        }
        return Result.ok(inferred, "ida_stack_scan_candidates<=max_possible");
    }

    private int chooseCandidateSize(long maxPossible) {
        // Prefer common stack buffer sizes shown by IDA for BYREF locals.
        int[] candidates = new int[] { 8, 16, 24, 32, 40, 48, 64, 80, 96, 128 };
        int best = -1;
        for (int c : candidates) {
            if ((long) c <= maxPossible) {
                best = c;
            }
        }
        return best;
    }
}
