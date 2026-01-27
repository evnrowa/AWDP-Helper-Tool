package org.awdp.helper.solver.exec;

public final class ExecResult {
    public final boolean oob;
    public final long oobAddress;
    public final long storeOpAddress;
    public final String note;

    public ExecResult(boolean oob, long oobAddress, long storeOpAddress, String note) {
        this.oob = oob;
        this.oobAddress = oobAddress;
        this.storeOpAddress = storeOpAddress;
        this.note = note != null ? note : "";
    }

    public static ExecResult noHit(String note) {
        return new ExecResult(false, Long.MIN_VALUE, Long.MIN_VALUE, note);
    }
}
