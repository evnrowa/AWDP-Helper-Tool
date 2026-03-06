package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Debug-only shallow snapshot helper.
 *
 * <p>Important: this does not deep-copy the object graph. It only captures the
 * frozen legacy Finding fields via {@link LegacyFindingSnapshot#capture(ResultModel)}.
 */
final class ResultModelShallowCopy {

    static ResultModel of(ResultModel model) {
        Map<Long, LegacyFindingSnapshot> snap = LegacyFindingSnapshot.capture(model);
        // Ensure the carrier always exposes a mutable map so debug-only demo injection
        // can add/modify entries without touching the real model graph.
        return new SnapshotResultModel(new LinkedHashMap<>(snap));
    }

    private static final class SnapshotResultModel extends ResultModel implements LegacyFindingSnapshot.Carrier {
        private final Map<Long, LegacyFindingSnapshot> snapshot;

        SnapshotResultModel(Map<Long, LegacyFindingSnapshot> snapshot) {
            this.snapshot = snapshot;
        }

        @Override
        public Map<Long, LegacyFindingSnapshot> legacySnapshot() {
            return snapshot;
        }
    }

    private ResultModelShallowCopy() {
    }
}
