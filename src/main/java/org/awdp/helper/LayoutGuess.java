package org.awdp.helper;

import java.util.List;
import java.util.Objects;

/**
 * LayoutGuess: analysis-only best-effort guess of descriptor struct layout for a HeapRegistry.
 *
 * <p>Only applicable when {@link HeapRegistry.EntryKind} is {@code DESCRIPTOR_STRUCT}.
 * Facts-only: no vulnerability judgment.
 */
public final class LayoutGuess {

    public enum Confidence {
        HIGH,
        MEDIUM,
        LOW
    }

    public enum SizeConsistency {
        STRONG_MATCH,
        WEAK_MATCH,
        NO_MATCH,
        UNKNOWN
    }

    public static final class OffsetDescriptor {
        public final long absoluteOffset;
        public final List<Long> offsetChain;

        public OffsetDescriptor(long absoluteOffset, List<Long> offsetChain) {
            this.absoluteOffset = absoluteOffset;
            this.offsetChain = offsetChain != null ? List.copyOf(offsetChain) : List.of();
        }

        @Override
        public String toString() {
            return "OffsetDescriptor{" +
                    "absoluteOffset=" + absoluteOffset +
                    ", offsetChain=" + offsetChain +
                    "}";
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof OffsetDescriptor)) return false;
            OffsetDescriptor that = (OffsetDescriptor) o;
            return absoluteOffset == that.absoluteOffset && Objects.equals(offsetChain, that.offsetChain);
        }

        @Override
        public int hashCode() {
            return Objects.hash(absoluteOffset, offsetChain);
        }
    }

    public final HeapRegistry registry;

    /**
     * Required for a valid layout guess.
     */
    public final OffsetDescriptor ptrOffset;

    public final OffsetDescriptor sizeOffset;
    public final OffsetDescriptor usedOffset;

    public final Confidence confidence;
    public final SizeConsistency sizeConsistency;

    LayoutGuess(HeapRegistry registry,
                OffsetDescriptor ptrOffset,
                OffsetDescriptor sizeOffset,
                OffsetDescriptor usedOffset,
                Confidence confidence,
                SizeConsistency sizeConsistency) {
        this.registry = registry;
        this.ptrOffset = ptrOffset;
        this.sizeOffset = sizeOffset;
        this.usedOffset = usedOffset;
        this.confidence = confidence;
        this.sizeConsistency = sizeConsistency;
    }

    public boolean isValid() {
        return registry != null && registry.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT && ptrOffset != null;
    }

    @Override
    public String toString() {
        return "LayoutGuess{" +
                "registry=" + (registry != null ? registry.baseName : "null") +
                ", ptrOffset=" + ptrOffset +
                ", sizeOffset=" + sizeOffset +
                ", usedOffset=" + usedOffset +
                ", confidence=" + confidence +
                ", sizeConsistency=" + sizeConsistency +
                "}";
    }
}
