package org.awdp.helper.solver.exec;

public final class ExecConfig {
    public final int maxSteps;
    public final int maxBranches;
    public final int paddingSize;
    public final int inputBias;

    public ExecConfig(int maxSteps, int maxBranches, int paddingSize, int inputBias) {
        this.maxSteps = maxSteps;
        this.maxBranches = maxBranches;
        this.paddingSize = paddingSize;
        this.inputBias = inputBias;
    }

    public static ExecConfig defaults() {
        return new ExecConfig(5000, 32, 8, 0);
    }

    public ExecConfig withInputBias(int bias) {
        return new ExecConfig(this.maxSteps, this.maxBranches, this.paddingSize, bias);
    }
}
