package org.awdp.helper;

/**
 * DanglingNullificationEligibility: DECISION-level eligibility determination.
 * 
 * <p>This component is part of the Dangling Pointer Nullification upgrade (P4).
 * It combines FACT-level results (stride + storage classification) to make
 * a patch eligibility decision, following strict fail-closed principles.
 * 
 * <p><strong>DECISION Layer Contract:</strong>
 * <ul>
 *   <li>Consumes FACT-level results (AddressStrideExtractor + StorageRegionClassifier)</li>
 *   <li>Outputs eligibility level: CONFIRMED / LIKELY / BEST_EFFORT / DROP</li>
 *   <li>Fail-closed: incomplete facts → lower eligibility or DROP</li>
 *   <li>Never generates patch for non-constant stride or UNKNOWN storage</li>
 *   <li>Provides explicit reason for every decision</li>
 * </ul>
 * 
 * <p><strong>Eligibility Levels:</strong>
 * <ul>
 *   <li>CONFIRMED - safe for automatic patch (constant stride + known storage + replayable)</li>
 *   <li>LIKELY - patch with caution (some uncertainty but high confidence)</li>
 *   <li>BEST_EFFORT - patch only in permissive mode (significant uncertainty)</li>
 *   <li>DROP - do not patch (insufficient evidence or safety concern)</li>
 * </ul>
 */
public final class DanglingNullificationEligibility {
    
    /**
     * Eligibility result (DECISION).
     */
    public static final class EligibilityResult {
        public enum Level {
            /** Safe for automatic nullification patch */
            CONFIRMED,
            /** Patch with caution (some uncertainty) */
            LIKELY,
            /** Patch only in permissive mode */
            BEST_EFFORT,
            /** Do not patch (insufficient evidence or safety concern) */
            DROP
        }
        
        /** Eligibility level */
        public final Level level;
        
        /** Decision reason (for audit/report) */
        public final String reason;
        
        /** Whether patch can be generated (CONFIRMED or LIKELY) */
        public final boolean canPatch;
        
        /** Detailed explanation (for debug/explain) */
        public final String explanation;
        
        private EligibilityResult(Level level, String reason, boolean canPatch, String explanation) {
            this.level = level;
            this.reason = reason;
            this.canPatch = canPatch;
            this.explanation = explanation;
        }
        
        public static EligibilityResult confirmed(String reason) {
            return new EligibilityResult(Level.CONFIRMED, reason, true,
                    "Confirmed safe: " + reason);
        }
        
        public static EligibilityResult likely(String reason, String explanation) {
            return new EligibilityResult(Level.LIKELY, reason, true,
                    "Likely safe (caution): " + explanation);
        }
        
        public static EligibilityResult bestEffort(String reason) {
            return new EligibilityResult(Level.BEST_EFFORT, reason, false,
                    "Best-effort (permissive only): " + reason);
        }
        
        public static EligibilityResult drop(String reason) {
            return new EligibilityResult(Level.DROP, reason, false,
                    "Dropped: " + reason);
        }
        
        @Override
        public String toString() {
            return "EligibilityResult{level=" + level + ", reason=" + reason + "}";
        }
    }
    
    /**
     * Determine eligibility for nullification patch.
     * 
     * <p>This is the core decision logic that combines FACT-level results.
     * 
     * @param strideResult The stride extraction result (FACT)
     * @param regionResult The storage region classification result (FACT)
     * @param escaped Whether the pointer escaped (from DanglingPointerAnalyzer)
     * @param nullified Whether the slot was already nullified (from DanglingPointerAnalyzer)
     * @return EligibilityResult (never null)
     */
    public EligibilityResult determineEligibility(
            AddressStrideExtractor.StrideResult strideResult,
            StorageRegionClassifier.RegionResult regionResult,
            boolean escaped,
            boolean nullified) {
        
        // Short-circuit: already nullified → no patch needed
        if (nullified) {
            return EligibilityResult.drop("already nullified");
        }
        
        // Short-circuit: pointer escaped → unsafe to patch
        if (escaped) {
            return EligibilityResult.drop("pointer escaped");
        }
        
        // Check stride eligibility
        if (strideResult == null || !strideResult.isConstant) {
            String reason = strideResult != null ? strideResult.derivationNote : "no stride result";
            return EligibilityResult.drop("stride not constant: " + reason);
        }
        
        // Check storage region eligibility
        if (regionResult == null) {
            return EligibilityResult.drop("no region classification");
        }
        
        StorageRegionClassifier.RegionResult.RegionType regionType = regionResult.type;
        
        // UNKNOWN storage → cannot patch
        if (regionType == StorageRegionClassifier.RegionResult.RegionType.UNKNOWN) {
            return EligibilityResult.drop("storage region unknown: " + regionResult.evidence);
        }
        
        // Determine eligibility based on region type and stride
        return evaluateRegionEligibility(regionType, strideResult, regionResult);
    }
    
    /**
     * Evaluate eligibility based on region type.
     */
    private EligibilityResult evaluateRegionEligibility(
            StorageRegionClassifier.RegionResult.RegionType regionType,
            AddressStrideExtractor.StrideResult strideResult,
            StorageRegionClassifier.RegionResult regionResult) {
        
        long stride = strideResult.stride;
        String regionEvidence = regionResult.evidence;
        
        switch (regionType) {
            case GLOBAL_ARRAY:
                // CONFIRMED: indexed global array with constant stride
                return EligibilityResult.confirmed(
                        "global array, stride=" + stride + ", " + regionEvidence);
            
            case GLOBAL_SCALAR:
                // CONFIRMED: global scalar pointer (stride implicitly 1)
                if (stride == 1) {
                    return EligibilityResult.confirmed(
                            "global scalar, " + regionEvidence);
                } else {
                    // Unusual: scalar with non-1 stride
                    return EligibilityResult.likely(
                            "global scalar with stride=" + stride,
                            "Global scalar with unexpected stride; may be misclassified array");
                }
            
            case STACK_LOCAL:
                // LIKELY: stack local with constant stride
                // (Stack locals are replayable but less commonly patched)
                return EligibilityResult.likely(
                        "stack local, stride=" + stride,
                        "Stack local with constant stride; safe but less common use case");
            
            case STACK_ARGUMENT:
                // BEST_EFFORT: stack argument (less predictable)
                return EligibilityResult.bestEffort(
                        "stack argument, stride=" + stride + ", " + regionEvidence);
            
            case HEAP_OBJECT:
                // DROP: heap object (not replayable after free)
                return EligibilityResult.drop(
                        "heap object: index not replayable after free");
            
            case HEAP_ARRAY:
                // DROP: heap array (same issue: not replayable after free)
                return EligibilityResult.drop(
                        "heap array: index not replayable after free");
            
            case UNKNOWN:
            default:
                // DROP: unknown region
                return EligibilityResult.drop(
                        "unknown region: " + regionEvidence);
        }
    }
    
    /**
     * Check if stride is in the "legacy safe set" {1, 2, 4, 8}.
     * This can be used to preserve backward compatibility.
     */
    public static boolean isLegacySafeStride(long stride) {
        return stride == 1 || stride == 2 || stride == 4 || stride == 8;
    }
    
    /**
     * Upgrade existing storage kind to eligibility.
     * This is for backward compatibility with existing code that only has StorageLocation.Kind.
     */
    public EligibilityResult legacyKindToEligibility(
            StorageLocation.Kind kind,
            long scale,
            boolean escaped,
            boolean nullified) {
        
        // Short-circuit
        if (nullified) {
            return EligibilityResult.drop("already nullified");
        }
        if (escaped) {
            return EligibilityResult.drop("pointer escaped");
        }
        
        // Check scale
        if (!isLegacySafeStride(scale)) {
            return EligibilityResult.drop("scale " + scale + " not in legacy safe set {1,2,4,8}");
        }
        
        // Map kind to eligibility
        switch (kind) {
            case GLOBAL_ARRAY:
                return EligibilityResult.confirmed("legacy: GLOBAL_ARRAY, scale=" + scale);
            case GLOBAL:
            case GLOBAL_PTR:
                return EligibilityResult.confirmed("legacy: GLOBAL, scale=" + scale);
            case STACK:
                return EligibilityResult.likely("legacy: STACK, scale=" + scale,
                        "Stack storage; safe but less common");
            case FIELD:
                return EligibilityResult.drop("legacy: FIELD (heap, not replayable)");
            case UNKNOWN:
            default:
                return EligibilityResult.drop("legacy: UNKNOWN kind");
        }
    }
}
