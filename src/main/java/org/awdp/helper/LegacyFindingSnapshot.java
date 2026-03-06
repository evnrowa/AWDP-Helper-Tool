package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Read-only, lightweight snapshot of a Finding's frozen legacy fields.
 *
 * <p>Rationale: used only by {@link AnalysisInvariantChecker} in debug mode.
 * Must not deep-copy details/evidence and must avoid reflection.
 */
final class LegacyFindingSnapshot {

    interface Carrier {
        Map<Long, LegacyFindingSnapshot> legacySnapshot();
    }

    static Map<Long, LegacyFindingSnapshot> capture(ResultModel model) {
        if (model == null) {
            return java.util.Collections.emptyMap();
        }
        if (model instanceof Carrier c) {
            Map<Long, LegacyFindingSnapshot> m = c.legacySnapshot();
            return m != null ? m : java.util.Collections.emptyMap();
        }

        List<ResultModel.Finding> findings = model.getFindings();
        if (findings == null || findings.isEmpty()) {
            return java.util.Collections.emptyMap();
        }

        Map<Long, LegacyFindingSnapshot> out = new LinkedHashMap<>();
        for (int i = 0; i < findings.size(); i++) {
            ResultModel.Finding f = findings.get(i);
            if (f == null) {
                continue;
            }

            Long id = stableIdOf(f);
            if (id == null) {
                id = -1L - i; // fallback stable key within this capture
            }

            LegacyFindingSnapshot snap = new LegacyFindingSnapshot(
                    f.callAddress,
                    f.bufSize,
                    f.bufObjectSize,
                    f.bufRemaining,
                    f.writeSize,
                    f.escaped,
                    f.overflowReason,
                    f.bufLocation);
            out.put(id, snap);
        }
        return out;
    }

    private static Long stableIdOf(ResultModel.Finding f) {
        Long a = parseHexAddress(f.callAddress);
        if (a != null) {
            return a;
        }
        a = parseHexAddress(f.freeAddress);
        if (a != null) {
            return a;
        }
        return null;
    }

    private static Long parseHexAddress(String s) {
        if (s == null) {
            return null;
        }
        String v = s.trim();
        if (v.isEmpty()) {
            return null;
        }
        if (v.startsWith("0x") || v.startsWith("0X")) {
            v = v.substring(2);
        }
        // Reject non-hex strings quickly.
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) {
                return null;
            }
        }
        if (v.isEmpty()) {
            return null;
        }
        try {
            return Long.parseUnsignedLong(v, 16);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    final String callAddress;
    final Integer bufSize;
    final Integer bufObjectSize;
    final Integer bufRemaining;
    final Long writeSize;
    final boolean escaped;
    final String overflowReason;
    final String bufLocation;

    LegacyFindingSnapshot(String callAddress,
                          Integer bufSize,
                          Integer bufObjectSize,
                          Integer bufRemaining,
                          Long writeSize,
                          boolean escaped,
                          String overflowReason,
                          String bufLocation) {
        this.callAddress = callAddress;
        this.bufSize = bufSize;
        this.bufObjectSize = bufObjectSize;
        this.bufRemaining = bufRemaining;
        this.writeSize = writeSize;
        this.escaped = escaped;
        this.overflowReason = overflowReason;
        this.bufLocation = bufLocation;
    }

    boolean sameAs(LegacyFindingSnapshot other) {
        if (other == null) {
            return false;
        }
        return eq(callAddress, other.callAddress)
                && eq(bufSize, other.bufSize)
                && eq(bufObjectSize, other.bufObjectSize)
                && eq(bufRemaining, other.bufRemaining)
                && eq(writeSize, other.writeSize)
                && escaped == other.escaped
                && eq(overflowReason, other.overflowReason)
                && eq(bufLocation, other.bufLocation);
    }

    private static boolean eq(Object a, Object b) {
        return a == b || (a != null && a.equals(b));
    }
}
