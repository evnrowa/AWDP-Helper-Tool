package org.awdp.helper;

/**
 * R1: Patch execution boundary.
 *
 * <p>The executor only understands <em>how</em> to modify bytes. It does not (and must not)
 * understand <em>why</em> a patch was selected.
 */
public interface PatchExecutor {

    PatchExecutionResult execute(
            BinaryImage image,
            SelectedPatchPlan plan,
            ExecutionContext ctx
    );
}
