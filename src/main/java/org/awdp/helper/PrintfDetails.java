package org.awdp.helper;
import org.awdp.helper.FindingDetails;

public final class PrintfDetails implements FindingDetails {
    public final String formatKind;    // %s / %n / unknown
    public final boolean userControlled;

    public PrintfDetails(String formatKind, boolean userControlled) {
        this.formatKind = (formatKind != null && !formatKind.isBlank()) ? formatKind : "unknown";
        this.userControlled = userControlled;
    }
}
