package org.awdp.helper;

/**
 * Structured arena cost estimate for a single patch plan.
 *
 * <p>All sizes are in bytes and represent incremental arena consumption starting from the
 * current arena patch_size (as read from the target ELF).
 */
final class ArenaCostEstimate {
    final int totalBytes;

    final int dispatcherBytes;
    final int bodyBytes;
    final int nodeBytes;

    final int alignmentWasteBytes;

    final boolean dispatcherReused;
    final boolean bodyReused;
    final boolean nodeReused;

    final int startPatchSize;
    final int endPatchSize;

    ArenaCostEstimate(int totalBytes,
                     int dispatcherBytes,
                     int bodyBytes,
                     int nodeBytes,
                     int alignmentWasteBytes,
                     boolean dispatcherReused,
                     boolean bodyReused,
                     boolean nodeReused,
                     int startPatchSize,
                     int endPatchSize) {
        this.totalBytes = totalBytes;
        this.dispatcherBytes = dispatcherBytes;
        this.bodyBytes = bodyBytes;
        this.nodeBytes = nodeBytes;
        this.alignmentWasteBytes = alignmentWasteBytes;
        this.dispatcherReused = dispatcherReused;
        this.bodyReused = bodyReused;
        this.nodeReused = nodeReused;
        this.startPatchSize = startPatchSize;
        this.endPatchSize = endPatchSize;
    }
}
