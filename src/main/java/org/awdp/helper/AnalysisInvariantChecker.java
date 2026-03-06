package org.awdp.helper;
import org.awdp.helper.FindingDetails;
import org.awdp.helper.model.ResultModel;

import java.io.File;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Debug-only invariant checker for AnalysisRunner stage boundaries.
 *
 * <p>Warn-only: never throws, never mutates the model, never affects outputs.
 */
public final class AnalysisInvariantChecker implements AnalysisInvariantHook {

    private final File inputBinary;
    private Set<String> beforePatchArtifacts;

    public AnalysisInvariantChecker(File inputBinary) {
        this.inputBinary = inputBinary;
        this.beforePatchArtifacts = null;
    }

    @Override
    public void beforeStage(String stageName, ResultModel model) {
        // Capture side-effect footprint (lightweight heuristic).
        beforePatchArtifacts = listPatchArtifacts(inputBinary);
    }

    @Override
    public void afterStage(String stageName, ResultModel before, ResultModel after) {
        try {
            checkLegacyMutation(stageName, before, after);
        } catch (Throwable t) {
            // warn-only, never fail-closed
            warn(stageName, "invariant checker failed (legacy check): " + t.getMessage());
        }

        try {
            checkPatchExecutorTouch(stageName);
        } catch (Throwable t) {
            warn(stageName, "invariant checker failed (executor touch check): " + t.getMessage());
        }
    }

    private void checkLegacyMutation(String stageName, ResultModel before, ResultModel after) {
        Map<Long, LegacyFindingSnapshot> a = LegacyFindingSnapshot.capture(before);
        Map<Long, LegacyFindingSnapshot> b = LegacyFindingSnapshot.capture(after);
        if (a.isEmpty() || b.isEmpty()) {
            return;
        }

        for (Map.Entry<Long, LegacyFindingSnapshot> e : a.entrySet()) {
            Long id = e.getKey();
            LegacyFindingSnapshot beforeSnap = e.getValue();
            LegacyFindingSnapshot afterSnap = b.get(id);
            if (afterSnap == null) {
                continue; // removed or re-keyed; ignore
            }
            if (beforeSnap == null || beforeSnap.sameAs(afterSnap)) {
                continue;
            }

            // Field-by-field diffs (only for the captured frozen legacy list).
            diff(stageName, id, "callAddress", beforeSnap.callAddress, afterSnap.callAddress);
            diff(stageName, id, "bufSize", beforeSnap.bufSize, afterSnap.bufSize);
            diff(stageName, id, "bufObjectSize", beforeSnap.bufObjectSize, afterSnap.bufObjectSize);
            diff(stageName, id, "bufRemaining", beforeSnap.bufRemaining, afterSnap.bufRemaining);
            diff(stageName, id, "writeSize", beforeSnap.writeSize, afterSnap.writeSize);
            diff(stageName, id, "escaped", beforeSnap.escaped, afterSnap.escaped);
            diff(stageName, id, "overflowReason", beforeSnap.overflowReason, afterSnap.overflowReason);
            diff(stageName, id, "bufLocation", beforeSnap.bufLocation, afterSnap.bufLocation);
        }
    }

    private void diff(String stageName, long id, String field, Object before, Object after) {
        boolean same = before == after || (before != null && before.equals(after));
        if (same) {
            return;
        }
        String where = formatFindingId(id);
        String msg = "Stage " + stageName + " modified legacy field '" + field + "'\n" +
                where + "\n" +
                "Rule: Legacy fields are frozen. Use FindingDetails instead.";
        warnRaw(msg);
    }

    private String formatFindingId(long id) {
        if (id >= 0) {
            return "Finding @0x" + Long.toHexString(id);
        }
        long idx = (-1L - id);
        return "Finding #" + idx;
    }

    private void checkPatchExecutorTouch(String stageName) {
        Set<String> afterArtifacts = listPatchArtifacts(inputBinary);
        if (beforePatchArtifacts == null) {
            beforePatchArtifacts = java.util.Collections.emptySet();
        }
        if (afterArtifacts.isEmpty()) {
            return;
        }

        Set<String> created = new HashSet<>(afterArtifacts);
        created.removeAll(beforePatchArtifacts);
        if (created.isEmpty()) {
            return;
        }

        // Heuristic only: analysis stages should never emit patched binaries.
        String msg = "Stage " + stageName + " may have touched PatchExecutor (patch-like artifacts created): " + created;
        warn(stageName, msg);
    }

    private static Set<String> listPatchArtifacts(File inputBinary) {
        if (inputBinary == null) {
            return java.util.Collections.emptySet();
        }
        File dir = inputBinary.getAbsoluteFile().getParentFile();
        if (dir == null || !dir.isDirectory()) {
            return java.util.Collections.emptySet();
        }
        File[] files = dir.listFiles();
        if (files == null || files.length == 0) {
            return java.util.Collections.emptySet();
        }
        Set<String> out = new HashSet<>();
        for (File f : files) {
            if (f == null) {
                continue;
            }
            String n = f.getName();
            if (n == null) {
                continue;
            }
            if (n.endsWith("_patch") || n.contains("_patch")) {
                out.add(n);
            }
        }
        return out;
    }

    private static void warn(String stageName, String message) {
        warnRaw("[AWDP][Invariant][WARN] " + message);
    }

    private static void warnRaw(String message) {
        // ANSI red (warn-only, console).
        final String red = "\u001B[31m";
        final String reset = "\u001B[0m";
        System.err.println(red + "[AWDP][Invariant][WARN]" + reset);
        System.err.println(red + message + reset);
    }
}
