package org.awdp.helper.evidence;

/**
 * Evidence quality for role/callsite matches.
 *
 * <p>Analysis-only. Must not affect legacy outputs.
 */
public final class EvidenceQuality {

    public enum Confidence {
        STRONG,
        WEAK,
        UNRESOLVED
    }

    public final Confidence confidence;

    public EvidenceQuality(Confidence confidence) {
        this.confidence = confidence != null ? confidence : Confidence.UNRESOLVED;
    }

    public static EvidenceQuality strong() {
        return new EvidenceQuality(Confidence.STRONG);
    }

    public static EvidenceQuality weak() {
        return new EvidenceQuality(Confidence.WEAK);
    }

    public static EvidenceQuality unresolved() {
        return new EvidenceQuality(Confidence.UNRESOLVED);
    }

    @Override
    public String toString() {
        return "EvidenceQuality{" + "confidence=" + confidence + '}';
    }
}
