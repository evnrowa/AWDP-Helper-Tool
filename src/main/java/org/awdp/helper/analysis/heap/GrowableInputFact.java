package org.awdp.helper.analysis.heap;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.evidence.EvidenceQuality;

/**
 * Facts-only record for narrow growable heap input helpers implemented with
 * manual char-by-char loops and a trailing NUL write.
 */
public final class GrowableInputFact {

    public final Function function;
    public final Address terminatorWriteSite;
    public final Varnode baseExpr;
    public final Varnode cursorExpr;
    public final Varnode capacityExpr;
    public final String inputApi;
    public final boolean hasReallocGrowth;
    public final boolean returnsHeapBuffer;
    public final EvidenceQuality evidenceQuality;

    public GrowableInputFact(Function function,
                             Address terminatorWriteSite,
                             Varnode baseExpr,
                             Varnode cursorExpr,
                             Varnode capacityExpr,
                             String inputApi,
                             boolean hasReallocGrowth,
                             boolean returnsHeapBuffer,
                             EvidenceQuality evidenceQuality) {
        this.function = function;
        this.terminatorWriteSite = terminatorWriteSite;
        this.baseExpr = baseExpr;
        this.cursorExpr = cursorExpr;
        this.capacityExpr = capacityExpr;
        this.inputApi = inputApi != null ? inputApi : "?";
        this.hasReallocGrowth = hasReallocGrowth;
        this.returnsHeapBuffer = returnsHeapBuffer;
        this.evidenceQuality = evidenceQuality != null ? evidenceQuality : EvidenceQuality.unresolved();
    }

    @Override
    public String toString() {
        return "GrowableInputFact{" +
                "function=" + (function != null ? function.getName() : "null") +
                ", terminatorWriteSite=" + terminatorWriteSite +
                ", inputApi='" + inputApi + '\'' +
                ", hasReallocGrowth=" + hasReallocGrowth +
                ", returnsHeapBuffer=" + returnsHeapBuffer +
                ", evidenceQuality=" + evidenceQuality +
                '}';
    }
}
