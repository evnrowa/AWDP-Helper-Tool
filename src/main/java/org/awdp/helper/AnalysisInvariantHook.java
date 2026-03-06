package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

/**
 * Debug-only dynamic invariant hook for {@link AnalysisRunner}.
 *
 * <p>Hard constraints:
 * <ul>
 *   <li>Must be instantiated only when {@code -Dawdp.debug.invariant=true}.</li>
 *   <li>Must never throw or change analysis results (warn-only).</li>
 *   <li>Must not be called from within stages; the runner is the sole integration point.</li>
 * </ul>
 */
public interface AnalysisInvariantHook {
    void beforeStage(String stageName, ResultModel model);

    void afterStage(String stageName, ResultModel before, ResultModel after);
}
