package org.awdp.helper.analysis.stack;

/**
 * Facts-only description of a stack-referenced address.
 *
 * <p>All fields are observational facts derived from P-code or address space.
 */
public record StackRef(
        long stackOffSigned,
        long rawConstBits,
        int constSizeBytes,
        String proof,
        String baseReg
) {
}
