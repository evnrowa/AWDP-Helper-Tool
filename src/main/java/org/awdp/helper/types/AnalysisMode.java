package org.awdp.helper.types;

/**
 * Analysis mode: LIGHT (fast) vs FULL (precise, on-demand).
 */
public enum AnalysisMode {
    LIGHT,
    FULL;

    public static AnalysisMode fromProperty(String value) {
        if (value == null) {
            return LIGHT;
        }
        String v = value.trim().toLowerCase();
        if ("full".equals(v)) {
            return FULL;
        }
        return LIGHT;
    }
}
