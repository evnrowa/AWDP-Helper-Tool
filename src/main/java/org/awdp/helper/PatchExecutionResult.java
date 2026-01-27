package org.awdp.helper;

/**
 * Minimal, debug-only execution feedback.
 *
 * <p>R1 explicitly forbids introducing diff/effect/trace here.
 */
public final class PatchExecutionResult {

    public final boolean success;
    public final String message; // debug-only
    public final Throwable error; // debug-only

    private PatchExecutionResult(boolean success, String message, Throwable error) {
        this.success = success;
        this.message = message;
        this.error = error;
    }

    public static PatchExecutionResult ok() {
        return new PatchExecutionResult(true, null, null);
    }

    public static PatchExecutionResult fail(String msg, Throwable t) {
        return new PatchExecutionResult(false, msg, t);
    }
}
