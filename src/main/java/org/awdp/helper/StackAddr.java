package org.awdp.helper;

/**
 * Canonical stack address representation.
 *
 * <p>stackOffSigned is the only value that must be used for logic/reporting.
 * rawConstBits is debug-only metadata from the original constant varnode.</p>
 */
final class StackAddr {
    final boolean isStack;
    final long stackOffSigned;
    final Long rawConstBits;
    final int constSizeBytes;
    final String proof;
    final String baseReg;

    StackAddr(long stackOffSigned, Long rawConstBits, int constSizeBytes, String proof, String baseReg) {
        this.isStack = true;
        this.stackOffSigned = stackOffSigned;
        this.rawConstBits = rawConstBits;
        this.constSizeBytes = constSizeBytes;
        this.proof = proof;
        this.baseReg = baseReg;
    }
}
