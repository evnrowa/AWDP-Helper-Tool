package org.awdp.helper;

import org.awdp.helper.model.ResultModel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Minimal smoke harness for the strcpy patch path.
 *
 * Acceptance:
 * - analyzing ./testfile/all_holes produces at least one patchable finding with
 *   patch_plan.mode=STRCPY_CLAMP_REPMOVSB
 * - applying selected patches succeeds (non-NOOP)
 *
 * Notes:
 * - This harness is fail-closed and silent on success.
 * - This harness enforces binary-level invariants on the patched ELF.
 */
public final class StrcpyPatchSmokeHarness {

    public static void main(String[] args) throws Exception {
        File elf = args != null && args.length == 1 ? new File(args[0]) : new File("testfile/all_holes");
        if (!elf.isFile()) {
            throw new IllegalStateException("missing ELF: " + elf.getPath());
        }

        boolean debug = envTruthy("AWDP_STRCPY_SMOKE_DEBUG");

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
        }
        catch (Throwable t) {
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
        }
        finally {
            if (!debug) {
                System.setOut(prevOut);
                System.setErr(prevErr);
            }
        }
    }

    private static void run(File elf, boolean debug) throws Exception {

        AnalysisRunner.Result r = new AnalysisRunner().analyze(elf);
        String json = r != null ? r.getJson() : null;
        if (json == null || json.isBlank()) {
            throw new IllegalStateException("empty JSON");
        }

        String compact = stripWhitespace(json);
        if (!compact.contains("\"mode\":\"STRCPY_CLAMP_REPMOVSB\"")) {
            throw new IllegalStateException("expected patch_plan.mode=STRCPY_CLAMP_REPMOVSB" + (debug ? ("\njson_prefix=" + preview(json, 800)) : ""));
        }

        ResultModel model = r.getModel();
        if (model == null || model.getFindings() == null) {
            throw new IllegalStateException("missing model/findings");
        }

        List<PatchPlan> plans = new ArrayList<>();
        boolean sawStrcpyDestSizeZero = false;
        for (ResultModel.Finding f : model.getFindings()) {
            if (f == null || f.patchPlan == null) {
                if (f != null && f.details instanceof StackCopyOverflowDetails d) {
                    if ("strcpy".equalsIgnoreCase(d.apiName) && d.destSize == 0) {
                        sawStrcpyDestSizeZero = true;
                    }
                }
                continue;
            }
            if (f.patchPlan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
                if (f.details instanceof StackCopyOverflowDetails d) {
                    if ("strcpy".equalsIgnoreCase(d.apiName) && d.destSize == 0) {
                        // Preferred safety contract: do not emit a plan when dst_size==0.
                        throw new IllegalStateException("dst_size==0 must not produce STRCPY_CLAMP_REPMOVSB plan" + (debug ? ("\njson_prefix=" + preview(json, 800)) : ""));
                    }
                }
                if (f.patchPlan.bufSize <= 0) {
                    throw new IllegalStateException("invalid STRCPY_CLAMP_REPMOVSB plan: bufSize=" + f.patchPlan.bufSize);
                }
                if (f.patchPlan.shellcodeSizeBytes <= 0) {
                    throw new IllegalStateException("invalid STRCPY_CLAMP_REPMOVSB plan: shellcodeSizeBytes=" + f.patchPlan.shellcodeSizeBytes);
                }
                plans.add(f.patchPlan);
            }
        }

        if (sawStrcpyDestSizeZero) {
            // If analysis ever observes dst_size==0 for strcpy, the safe behavior is to emit no plan.
            // (Underflow on (dst_size-1) is not acceptable as a patch-time invariant.)
        }

        if (plans.isEmpty()) {
            throw new IllegalStateException("expected at least one STRCPY_CLAMP_REPMOVSB plan");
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
            System.out.println("[smoke] out=" + pr.outputElf.getPath());
        }

        boolean cldHit = assertClDInPatchedStubs(pr.outputElf, plans);
        boolean strlenFound = assertNoExternalStrlen(pr.outputElf, plans);

        if (debug) {
            System.out.println("[smoke] cldHit=" + cldHit);
            System.out.println("[smoke] strlenFound=" + strlenFound);
            System.out.println("[smoke] json_prefix=" + preview(json, 800));
        }
    }

    private static boolean assertClDInPatchedStubs(File patchedElf, List<PatchPlan> plans) throws Exception {
        if (patchedElf == null || !patchedElf.isFile()) {
            throw new IllegalStateException("missing patched ELF");
        }
        if (plans == null || plans.isEmpty()) {
            throw new IllegalStateException("missing plans");
        }

        ElfBinary elf = ElfBinary.parse(patchedElf.toPath());
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            throw new IllegalStateException("patched ELF missing .eh_frame");
        }
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        boolean anyHit = false;
        try (FileChannel ch = FileChannel.open(patchedElf.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.PreviewSession session = EhFramePatchArena.openPreviewSession(ch, ehFrame, bounds);
            for (PatchPlan plan : plans) {
                if (plan == null || plan.kind != PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
                    continue;
                }
                long instanceId = PatchChainManager.patchInstanceId(plan);
                EhFramePatchArena.AllocResult alloc = session.reserve(plan.shellcodeSizeBytes, instanceId);
                byte[] payload = readBytes(ch, ehFrame.offset + alloc.codeOff, alloc.codeSize);
                boolean hit = containsByte(payload, (byte) 0xFC);
                anyHit |= hit;
                if (!hit) {
                    throw new IllegalStateException("STRCPY patch stub missing CLD (0xFC): instance=0x" + Long.toHexString(instanceId));
                }
            }
        }
        return anyHit;
    }

    private static boolean assertNoExternalStrlen(File patchedElf, List<PatchPlan> plans) throws Exception {
        if (patchedElf == null || !patchedElf.isFile()) {
            throw new IllegalStateException("missing patched ELF");
        }
        if (plans == null || plans.isEmpty()) {
            throw new IllegalStateException("missing plans");
        }

        // NOTE: the input program may legitimately import/use strlen elsewhere.
        // This acceptance check is scoped to the injected strcpy stub range.
        ElfBinary elf = ElfBinary.parse(patchedElf.toPath());
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            throw new IllegalStateException("patched ELF missing .eh_frame");
        }
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        Pattern p = Pattern.compile("\\bstrlen@plt\\b|<strlen@plt>|<strlen\\b");
        try (FileChannel ch = FileChannel.open(patchedElf.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.PreviewSession session = EhFramePatchArena.openPreviewSession(ch, ehFrame, bounds);
            for (PatchPlan plan : plans) {
                if (plan == null || plan.kind != PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
                    continue;
                }
                long instanceId = PatchChainManager.patchInstanceId(plan);
                EhFramePatchArena.AllocResult alloc = session.reserve(plan.shellcodeSizeBytes, instanceId);

                // macOS: use orb-prefixed Linux ELF tooling.
                String start = "0x" + Long.toHexString(alloc.codeVa);
                String stop = "0x" + Long.toHexString(alloc.codeVa + (long) alloc.codeSize);
                String dis = runCmd(List.of(
                        "orb", "objdump", "-d",
                        "--start-address=" + start,
                        "--stop-address=" + stop,
                        patchedElf.getAbsolutePath()));
                if (p.matcher(dis).find()) {
                    throw new IllegalStateException("injected strcpy stub references strlen (forbidden): instance=0x" + Long.toHexString(instanceId));
                }
            }
        }

        return false;
    }

    private static String runCmd(List<String> cmd) throws Exception {
        if (cmd == null || cmd.isEmpty()) {
            throw new IllegalArgumentException("empty cmd");
        }
        Process p = new ProcessBuilder(cmd)
                .redirectErrorStream(true)
                .start();
        byte[] out = p.getInputStream().readAllBytes();
        int code = p.waitFor();
        String s = new String(out);
        if (code != 0) {
            throw new IllegalStateException("command failed (exit=" + code + "): " + String.join(" ", cmd) + "\noutput_prefix=" + preview(s, 800));
        }
        return s;
    }

    private static byte[] readBytes(FileChannel ch, long offset, int size) throws IOException {
        if (ch == null) {
            throw new IOException("missing channel");
        }
        if (offset < 0) {
            throw new IOException("negative offset");
        }
        if (size < 0) {
            throw new IOException("negative size");
        }
        ByteBuffer buf = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        int n = ch.read(buf, offset);
        if (n != size) {
            throw new IOException("short read");
        }
        return buf.array();
    }

    private static boolean containsByte(byte[] buf, byte needle) {
        if (buf == null) {
            return false;
        }
        for (byte b : buf) {
            if (b == needle) {
                return true;
            }
        }
        return false;
    }

    private static boolean envTruthy(String key) {
        if (key == null) {
            return false;
        }
        String v = System.getenv(key);
        if (v == null) {
            return false;
        }
        return v.equalsIgnoreCase("1") || v.equalsIgnoreCase("true") || v.equalsIgnoreCase("yes");
    }

    private static String stripWhitespace(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static String preview(String s, int max) {
        if (s == null) {
            return "null";
        }
        int n = Math.min(max, s.length());
        return s.substring(0, n);
    }
}
