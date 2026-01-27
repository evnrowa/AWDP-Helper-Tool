package org.awdp.helper;

final class OverflowResult {
    enum Kind {
        NO_OVERFLOW,
        LOCAL_OVERFLOW,
        FRAME_POINTER_CORRUPTION,
        RETURN_ADDRESS_CORRUPTION,
        UNKNOWN
    }

    final Kind kind;
    final String confidence; // "high" or "low"
    final String reason;

    OverflowResult(Kind kind, String confidence, String reason) {
        this.kind = kind;
        this.confidence = confidence;
        this.reason = reason;
    }

    static OverflowResult unknown(String reason, boolean lowConfidence) {
        return new OverflowResult(Kind.UNKNOWN, lowConfidence ? "low" : "high", reason);
    }
}
