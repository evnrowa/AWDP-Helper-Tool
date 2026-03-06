package org.awdp.helper.model;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import org.awdp.helper.evidence.EvidenceQuality;
import org.awdp.helper.HeapRegistry;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.Severity;

import java.util.Objects;

/**
 * Finding: analysis-only risk/vulnerability conclusion.
 *
 * <p>Design constraints:
 * - Must be derived from facts/closure only.
 * - Must NOT change legacy outputs/reports/JSON/patch planning.
 */
public final class Finding {

    public final HeapRegistry registry;
    public final Function fn;
    public final FindingType type;
    public final Severity severity;
    public final String summary;
    public final String explanation;
    public final EvidenceQuality confidence;
    public final Address callsite;

    public Finding(HeapRegistry registry,
                   Function fn,
                   FindingType type,
                   Severity severity,
                   String summary,
                   String explanation,
                   EvidenceQuality confidence) {
        this(registry, fn, type, severity, summary, explanation, confidence, null);
    }

    public Finding(HeapRegistry registry,
                   Function fn,
                   FindingType type,
                   Severity severity,
                   String summary,
                   String explanation,
                   EvidenceQuality confidence,
                   Address callsite) {
        this.registry = registry;
        this.fn = fn;
        this.type = type;
        this.severity = severity;
        this.summary = summary != null ? summary : "";
        this.explanation = explanation != null ? explanation : "";
        this.confidence = confidence != null ? confidence : EvidenceQuality.unresolved();
        this.callsite = callsite;
    }

    @Override
    public String toString() {
        return "Finding{" +
                "registry=" + (registry != null ? registry.baseName : "null") +
                ", fn=" + (fn != null ? fn.getName() : "null") +
                ", type=" + type +
                ", severity=" + severity +
                ", confidence=" + confidence +
                ", callsite=" + callsite +
                ", summary='" + summary + '\'' +
                "}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Finding)) return false;
        Finding that = (Finding) o;
        return Objects.equals(registry, that.registry)
                && Objects.equals(fn, that.fn)
                && type == that.type
                && severity == that.severity
                && Objects.equals(summary, that.summary)
                && Objects.equals(explanation, that.explanation)
                && Objects.equals(confidence, that.confidence)
                && Objects.equals(callsite, that.callsite);
    }

    @Override
    public int hashCode() {
        return Objects.hash(registry, fn, type, severity, summary, explanation, confidence, callsite);
    }
}
