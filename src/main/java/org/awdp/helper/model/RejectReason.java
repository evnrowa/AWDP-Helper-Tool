package org.awdp.helper.model;

import org.awdp.helper.Nullable;
import org.awdp.helper.types.RejectCode;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Structured (code + detail) reject reason for patch-stage decisions.
 *
 * <p>Compatibility policy:
 * <ul>
 *   <li>Legacy {@code dropReason} string remains the presentation/source-of-truth for UI/JSON.</li>
 *   <li>This structure is internal and must not be required by UI/presentation.</li>
 * </ul>
 */
public final class RejectReason {

    public final RejectCode code;
    @Nullable
    public final Map<String, Object> detail;

    public RejectReason(RejectCode code, @Nullable Map<String, Object> detail) {
        this.code = code != null ? code : RejectCode.UNKNOWN;
        if (detail == null || detail.isEmpty()) {
            this.detail = null;
        } else {
            this.detail = new LinkedHashMap<>(detail);
        }
    }
}
