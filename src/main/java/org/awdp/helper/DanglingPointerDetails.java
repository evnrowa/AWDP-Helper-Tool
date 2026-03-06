package org.awdp.helper;
import org.awdp.helper.FindingDetails;
import org.awdp.helper.model.ResultModel;

/**
 * P2/P4: Dangling pointer finding details (typed-details for ResultModel.Finding).
 * 
 * <p>P4 enhancement: adds stride + storage region + eligibility fields
 * to support structured decision-making and reporting.
 */
public final class DanglingPointerDetails implements FindingDetails {
    public final long freeAddress;
    public final String storageKind; // GLOBAL / STACK / HEAP (legacy)
    public final boolean escaped;
    
    // P4: Enhanced stride information
    /** Resolved stride (constant), or -1 if non-constant/unknown */
    public final long stride;
    /** Stride derivation source (IMUL/SHL/LEA/CONSTANT/NON_CONSTANT/UNKNOWN) */
    public final String strideDerivation;
    /** Whether stride is constant (can be used for patch) */
    public final boolean strideConstant;
    
    // P4: Storage region classification
    /** Storage region type (GLOBAL_ARRAY/GLOBAL_SCALAR/STACK_LOCAL/etc.) */
    public final String storageRegion;
    /** Storage region evidence description */
    public final String storageEvidence;
    
    // P4: Nullification eligibility
    /** Eligibility level (CONFIRMED/LIKELY/BEST_EFFORT/DROP) */
    public final String eligibilityLevel;
    /** Eligibility reason */
    public final String eligibilityReason;
    /** Whether patch can be generated */
    public final boolean canPatch;

    // Legacy constructor (backward compatibility)
    public DanglingPointerDetails(long freeAddress, String storageKind, boolean escaped) {
        this(freeAddress, storageKind, escaped, -1, "UNKNOWN", false, 
             "UNKNOWN", "", "DROP", "legacy constructor", false);
    }
    
    // P4: Enhanced constructor
    public DanglingPointerDetails(long freeAddress, String storageKind, boolean escaped,
                                 long stride, String strideDerivation, boolean strideConstant,
                                 String storageRegion, String storageEvidence,
                                 String eligibilityLevel, String eligibilityReason, boolean canPatch) {
        this.freeAddress = freeAddress;
        this.storageKind = storageKind != null ? storageKind : "GLOBAL";
        this.escaped = escaped;
        this.stride = stride;
        this.strideDerivation = strideDerivation != null ? strideDerivation : "UNKNOWN";
        this.strideConstant = strideConstant;
        this.storageRegion = storageRegion != null ? storageRegion : "UNKNOWN";
        this.storageEvidence = storageEvidence != null ? storageEvidence : "";
        this.eligibilityLevel = eligibilityLevel != null ? eligibilityLevel : "DROP";
        this.eligibilityReason = eligibilityReason != null ? eligibilityReason : "";
        this.canPatch = canPatch;
    }
}

