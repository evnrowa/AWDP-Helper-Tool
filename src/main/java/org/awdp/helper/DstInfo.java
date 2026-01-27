package org.awdp.helper;

/**
 * Minimal destination info for memcpy-like sinks.
 */
public final class DstInfo {
    public final String dstStackVar;
    public final long dstSize;
    public final long dstRemaining;

    public DstInfo(String dstStackVar, long dstSize, long dstRemaining) {
        this.dstStackVar = dstStackVar != null ? dstStackVar : "unknown";
        this.dstSize = dstSize;
        this.dstRemaining = dstRemaining;
    }
}
