package org.awdp.helper;

import org.awdp.helper.model.ResultModel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Smoke harness for MEMCPY_CLAMP_LEN via Patch IR backend.
 *
 * <p>Contract:
 * - awdp.patchir.enable=true forces MEMCPY_CLAMP_LEN to use Patch IR backend.
 * - analysis on memcpy_len_read_smoke must yield at least one MEMCPY_CLAMP_LEN plan.
 * - applying those plans must succeed and produce a patched ELF.
 */
public final class PatchIrMemcpyClampLenSmokeHarness {

    public static void main(String[] args) throws Exception {
        System.setProperty("awdp.patchir.enable", "true");

        File elf = args != null && args.length == 1
                ? new File(args[0])
                : new File("testfile/memcpy_len_read_smoke");
        if (!elf.isFile()) {
            throw new IllegalStateException("missing ELF: " + elf.getPath());
        }

        boolean debug = envTruthy("AWDP_PATCHIR_SMOKE_DEBUG");

        PrintStream prevOut = System.out;
        PrintStream prevErr = System.err;
        ByteArrayOutputStream captured = new ByteArrayOutputStream(64 * 1024);
        if (!debug) {
            PrintStream sink = new PrintStream(captured);
            System.setOut(sink);
            System.setErr(sink);
        }

        try {
            run(elf, debug);
        } catch (Throwable t) {
            if (!debug) {
                System.setOut(prevOut);
                System.setErr(prevErr);
            }
            String capturedPrefix = captured.size() > 0 ? preview(captured.toString(), 2000) : "";
            String msg = t.getMessage() != null ? t.getMessage() : t.getClass().getName();
            if (!capturedPrefix.isBlank()) {
                msg = msg + "\n--- captured_output_prefix ---\n" + capturedPrefix;
            }
            throw new IllegalStateException(msg, t);
        } finally {
            if (!debug) {
                System.setOut(prevOut);
                System.setErr(prevErr);
            }
        }
    }

    private static void run(File elf, boolean debug) throws Exception {
        AnalysisRunner.Result r = new AnalysisRunner().analyze(elf);
        ResultModel model = r != null ? r.getModel() : null;
        if (model == null || model.getFindings() == null) {
            throw new IllegalStateException("missing model/findings");
        }

        List<PatchPlan> plans = new ArrayList<>();
        for (ResultModel.Finding f : model.getFindings()) {
            if (f == null || f.patchPlan == null) {
                continue;
            }
            if (f.patchPlan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN) {
                if (f.patchPlan.bufSize <= 0) {
                    throw new IllegalStateException("invalid MEMCPY_CLAMP_LEN plan: bufSize=" + f.patchPlan.bufSize);
                }
                if (f.patchPlan.shellcodeSizeBytes <= 0) {
                    throw new IllegalStateException("invalid MEMCPY_CLAMP_LEN plan: shellcodeSizeBytes=" + f.patchPlan.shellcodeSizeBytes);
                }
                plans.add(f.patchPlan);
            }
        }

        if (plans.isEmpty()) {
            throw new IllegalStateException("expected at least one MEMCPY_CLAMP_LEN plan");
        }

        PatchResult pr = PatchApplier.applyAll(elf, plans);
        if (pr == null) {
            throw new IllegalStateException("patch result is null");
        }
        if (pr.outcome != PatchResult.Outcome.SUCCESS || pr.appliedCount < 1 || pr.outputElf == null || !pr.outputElf.isFile()) {
            throw new IllegalStateException("expected patch SUCCESS, got outcome=" + pr.outcome + " applied=" + pr.appliedCount +
                    " output=" + (pr.outputElf != null ? pr.outputElf.getPath() : "null") +
                    " summary=" + pr.summary);
        }

        if (debug) {
            System.out.println("[smoke] in=" + elf.getPath());
            System.out.println("[smoke] out=" + pr.outputElf.getPath());
            System.out.println("[smoke] plans=" + plans.size());
        }
    }

    private static boolean envTruthy(String key) {
        String v = System.getenv(key);
        if (v == null) {
            return false;
        }
        String s = v.trim().toLowerCase();
        return s.equals("1") || s.equals("true") || s.equals("yes") || s.equals("y");
    }

    private static String preview(String s, int max) {
        if (s == null) {
            return "";
        }
        String t = s.replace("\r", " ").replace("\n", " ");
        if (t.length() <= max) {
            return t;
        }
        return t.substring(0, max) + "...";
    }
}
