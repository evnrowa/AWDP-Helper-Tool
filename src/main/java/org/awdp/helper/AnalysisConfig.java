package org.awdp.helper;

import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.AnalysisMode;

/**
 * Immutable analysis configuration for a single run.
 *
 * <p>This is intentionally minimal and does not introduce new flags.
 */
public final class AnalysisConfig {

    public final AddressStyle addressStyle;
    public final boolean pie;
    public final boolean imageRelativeDisplay;
    public final AnalysisMode analysisMode;

    public AnalysisConfig(AddressStyle addressStyle, boolean pie, boolean imageRelativeDisplay) {
        this.addressStyle = addressStyle;
        this.pie = pie;
        this.imageRelativeDisplay = imageRelativeDisplay;
        this.analysisMode = AnalysisMode.LIGHT;
    }

    public AnalysisConfig(AddressStyle addressStyle,
                          boolean pie,
                          boolean imageRelativeDisplay,
                          AnalysisMode analysisMode) {
        this.addressStyle = addressStyle;
        this.pie = pie;
        this.imageRelativeDisplay = imageRelativeDisplay;
        this.analysisMode = analysisMode != null ? analysisMode : AnalysisMode.LIGHT;
    }
}
