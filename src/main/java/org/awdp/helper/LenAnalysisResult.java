package org.awdp.helper;
import org.awdp.helper.evidence.*;

/**
 * Result of goal-driven memcpy.len analysis.
 */
public final class LenAnalysisResult {
    public final MemcpySafetyAnalyzer.TaintResult userControlled;
    public final Long maxLenBound;
    public final String lenExpr;
    public final EvidenceChain evidence;

    public LenAnalysisResult(MemcpySafetyAnalyzer.TaintResult userControlled,
                             Long maxLenBound,
                             String lenExpr,
                             EvidenceChain evidence) {
        this.userControlled = userControlled != null ? userControlled : MemcpySafetyAnalyzer.TaintResult.UNKNOWN;
        this.maxLenBound = maxLenBound;
        this.lenExpr = lenExpr != null ? lenExpr : "unknown";
        this.evidence = evidence != null ? evidence : new EvidenceChain();
    }

    public static LenAnalysisResult unknown(String lenExpr, EvidenceChain ev) {
        return new LenAnalysisResult(MemcpySafetyAnalyzer.TaintResult.UNKNOWN, null, lenExpr, ev);
    }

    public static LenAnalysisResult no(String lenExpr, Long maxLenBound, EvidenceChain ev) {
        return new LenAnalysisResult(MemcpySafetyAnalyzer.TaintResult.NO, maxLenBound, lenExpr, ev);
    }

    public static LenAnalysisResult yes(String lenExpr, Long maxLenBound, EvidenceChain ev) {
        return new LenAnalysisResult(MemcpySafetyAnalyzer.TaintResult.YES, maxLenBound, lenExpr, ev);
    }
}
