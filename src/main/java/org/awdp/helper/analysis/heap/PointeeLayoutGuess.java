package org.awdp.helper.analysis.heap;

import org.awdp.helper.HeapRegistry;
import org.awdp.helper.LayoutGuess;

import java.util.List;
import java.util.Objects;

/**
 * Analysis-only best-effort guess of the heap object layout pointed to by a PTR_ARRAY registry.
 */
public final class PointeeLayoutGuess {

    public enum FieldKind {
        PTR,
        SIZE,
        USED
    }

    public static final class FieldGuess {
        public final long absoluteOffset;
        public final List<Long> offsetChain;
        public final FieldKind kind;
        public final int observations;

        public FieldGuess(long absoluteOffset, List<Long> offsetChain, FieldKind kind, int observations) {
            this.absoluteOffset = absoluteOffset;
            this.offsetChain = offsetChain != null ? List.copyOf(offsetChain) : List.of();
            this.kind = kind != null ? kind : FieldKind.PTR;
            this.observations = Math.max(1, observations);
        }

        @Override
        public String toString() {
            return "FieldGuess{" +
                    "absoluteOffset=" + absoluteOffset +
                    ", offsetChain=" + offsetChain +
                    ", kind=" + kind +
                    ", observations=" + observations +
                    "}";
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof FieldGuess)) return false;
            FieldGuess that = (FieldGuess) o;
            return absoluteOffset == that.absoluteOffset &&
                    observations == that.observations &&
                    Objects.equals(offsetChain, that.offsetChain) &&
                    kind == that.kind;
        }

        @Override
        public int hashCode() {
            return Objects.hash(absoluteOffset, offsetChain, kind, observations);
        }
    }

    public final HeapRegistry registry;
    public final Long objectSize;
    public final List<FieldGuess> fields;
    public final LayoutGuess.Confidence confidence;
    public final LayoutGuess.SizeConsistency sizeConsistency;

    public PointeeLayoutGuess(HeapRegistry registry,
                              Long objectSize,
                              List<FieldGuess> fields,
                              LayoutGuess.Confidence confidence,
                              LayoutGuess.SizeConsistency sizeConsistency) {
        this.registry = registry;
        this.objectSize = objectSize;
        this.fields = fields != null ? List.copyOf(fields) : List.of();
        this.confidence = confidence != null ? confidence : LayoutGuess.Confidence.LOW;
        this.sizeConsistency = sizeConsistency != null ? sizeConsistency : LayoutGuess.SizeConsistency.UNKNOWN;
    }

    public boolean isValid() {
        return registry != null &&
                registry.entryKind == HeapRegistry.EntryKind.PTR_ARRAY &&
                fields != null &&
                !fields.isEmpty();
    }

    @Override
    public String toString() {
        return "PointeeLayoutGuess{" +
                "registry=" + (registry != null ? registry.baseName : "null") +
                ", objectSize=" + objectSize +
                ", fields=" + fields +
                ", confidence=" + confidence +
                ", sizeConsistency=" + sizeConsistency +
                "}";
    }
}
