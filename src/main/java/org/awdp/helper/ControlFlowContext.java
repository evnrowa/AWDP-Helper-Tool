package org.awdp.helper;

/**
 * Per-callsite / per-hit control-flow context (CFG-based, no symbolic execution).
 */
public final class ControlFlowContext {
    public final boolean inLoop;
    public final int loopDepth;

    public ControlFlowContext(boolean inLoop, int loopDepth) {
        this.inLoop = inLoop;
        this.loopDepth = Math.max(0, loopDepth);
    }

    public static ControlFlowContext none() {
        return new ControlFlowContext(false, 0);
    }

    @Override
    public String toString() {
        return "ControlFlowContext{" +
                "inLoop=" + inLoop +
                ", loopDepth=" + loopDepth +
                '}';
    }
}
