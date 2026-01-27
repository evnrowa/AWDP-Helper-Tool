package org.awdp.helper.analysis.stack;

/**
 * Facts about a function's stack frame.
 */
public record StackFrameFacts(
        long allocationBytes,
        long prologueAllocBytes,
        long ghidraModelBytes,
        boolean hasFramePointer,
        boolean pushRbp
) {
}
