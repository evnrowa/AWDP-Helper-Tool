package org.awdp.helper;
import org.awdp.helper.FindingDetails;

public final class StackOverflowDetails implements FindingDetails {
    public final String callKind;        // memcpy / read / gets / scanf
    public final int destSize;           // known => >=0, else -1
    public final String lengthExpr;      // n / immediate / unknown
    public final boolean userControlled; // 是否可由用户输入影响
    public final int maxSafeLen;         // 若可推导，否则 -1

    public StackOverflowDetails(String callKind, int destSize, String lengthExpr, boolean userControlled, int maxSafeLen) {
        this.callKind = (callKind != null && !callKind.isBlank()) ? callKind : "unknown";
        this.destSize = destSize;
        this.lengthExpr = (lengthExpr != null && !lengthExpr.isBlank()) ? lengthExpr : "unknown";
        this.userControlled = userControlled;
        this.maxSafeLen = maxSafeLen;
    }
}
