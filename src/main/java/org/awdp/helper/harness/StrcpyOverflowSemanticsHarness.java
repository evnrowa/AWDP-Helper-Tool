package org.awdp.helper.harness;

import org.awdp.helper.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Manifest-driven regression for strcpy overflow semantics.
 *
 * <p>Samples and expectations:
 * src/test/resources/strcpy_boundary/expectations.manifest
 */
public final class StrcpyOverflowSemanticsHarness {

    private static final Path SAMPLES_ROOT = Path.of("src", "test", "resources", "strcpy_boundary");
    private static final Path MANIFEST = SAMPLES_ROOT.resolve("expectations.manifest");

    public static void main(String[] args) throws Exception {
        if (!Files.isRegularFile(MANIFEST)) {
            throw new IllegalStateException("missing manifest: " + MANIFEST.toAbsolutePath());
        }
        Map<String, Expectation> expectations = parseManifest(MANIFEST);
        if (expectations.isEmpty()) {
            throw new IllegalStateException("empty manifest: " + MANIFEST.toAbsolutePath());
        }

        Path outDir = Path.of("tmp_strcpy_semantics");
        boolean keepTmp = envTruthy("AWDP_KEEP_TMP");
        try {
            rmrf(outDir);
            Files.createDirectories(outDir);
            for (Map.Entry<String, Expectation> e : expectations.entrySet()) {
                runOne(outDir, e.getKey(), e.getValue());
            }
        } finally {
            if (!keepTmp) {
                rmrf(outDir);
            }
        }
    }

    private static void runOne(Path outDir, String sampleRel, Expectation expect) throws Exception {
        Path src = SAMPLES_ROOT.resolve(sampleRel).normalize();
        if (!Files.isRegularFile(src)) {
            throw new IllegalStateException("missing sample: " + src.toAbsolutePath());
        }
        String base = src.getFileName().toString();
        if (base.endsWith(".c")) {
            base = base.substring(0, base.length() - 2);
        }
        Path elf = outDir.resolve(base);

        runCmd(outDir, List.of(
                "orb", "gcc",
                "-O0", "-g",
                "-fno-pie", "-no-pie",
                "-fno-builtin",
                "-fno-inline",
                "-D_FORTIFY_SOURCE=0",
                "-o", elf.getFileName().toString(),
                src.toAbsolutePath().toString()
        ));

        AnalysisRunner.Result r = new AnalysisRunner().analyze(elf.toFile());
        String json = r != null ? r.getJson() : null;
        if (json == null || json.isBlank()) {
            throw new IllegalStateException("empty JSON for sample: " + sampleRel);
        }
        String compact = stripWhitespace(json);
        String finding = extractFirstStrcpyStackOverflowFinding(compact);

        if ("NONE".equals(expect.expectClass)) {
            if (finding != null) {
                throw new IllegalStateException("unexpected strcpy STACK_OVERFLOW for sample: " + sampleRel + "\n"
                        + preview(finding, 800));
            }
            return;
        }

        if (finding == null) {
            throw new IllegalStateException("missing strcpy STACK_OVERFLOW for sample: " + sampleRel + "\n"
                    + preview(json, 1200));
        }

        String clsNeedle = "\"overflow_class\":\"" + expect.expectClass + "\"";
        if (!finding.contains(clsNeedle)) {
            throw new IllegalStateException("expected " + clsNeedle + " for sample: " + sampleRel + "\n"
                    + preview(finding, 1000));
        }

        if ("NONE".equals(expect.patchMode)) {
            if (finding.contains("\"patchable\":true")) {
                throw new IllegalStateException("expected patchable=false for sample: " + sampleRel + "\n"
                        + preview(finding, 1200));
            }
            return;
        }

        if (!finding.contains("\"patchable\":true")) {
            throw new IllegalStateException("expected patchable=true for sample: " + sampleRel + "\n"
                    + preview(finding, 1200));
        }
        if ("SAFE".equals(expect.patchMode) && !finding.contains("\"confidence\":\"safe\"")) {
            throw new IllegalStateException("expected patch confidence safe for sample: " + sampleRel + "\n"
                    + preview(finding, 1200));
        }
        if ("TRY".equals(expect.patchMode) && !finding.contains("\"confidence\":\"try\"")) {
            throw new IllegalStateException("expected patch confidence try for sample: " + sampleRel + "\n"
                    + preview(finding, 1200));
        }
    }

    private static Map<String, Expectation> parseManifest(Path path) throws IOException {
        Map<String, Expectation> out = new LinkedHashMap<>();
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        int lineno = 0;
        for (String raw : lines) {
            lineno++;
            String line = raw != null ? raw.trim() : "";
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split("\\|");
            if (parts.length < 1) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": " + line);
            }
            String sample = parts[0].trim();
            if (sample.isEmpty() || !sample.endsWith(".c")) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid sample key");
            }
            String expectClass = null;
            String patchMode = "NONE";
            for (int i = 1; i < parts.length; i++) {
                String kv = parts[i].trim();
                if (kv.isEmpty()) {
                    continue;
                }
                int eq = kv.indexOf('=');
                if (eq <= 0 || eq == kv.length() - 1) {
                    throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid directive " + kv);
                }
                String key = kv.substring(0, eq).trim();
                String val = kv.substring(eq + 1).trim();
                if ("expect".equals(key)) {
                    expectClass = val;
                } else if ("patch".equals(key)) {
                    patchMode = val.toUpperCase();
                } else {
                    throw new IllegalArgumentException("manifest parse error @" + lineno + ": unknown directive " + key);
                }
            }
            if (expectClass == null || expectClass.isBlank()) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": missing expect");
            }
            out.put(sample, new Expectation(expectClass.toUpperCase(), patchMode));
        }
        return out;
    }

    private static String extractFirstStrcpyStackOverflowFinding(String compactJson) {
        if (compactJson == null || compactJson.isBlank()) {
            return null;
        }
        List<String> findings = extractObjectsByType(compactJson, "STACK_OVERFLOW");
        for (String f : findings) {
            if (f != null && f.contains("\"api_name\":\"strcpy\"")) {
                return f;
            }
        }
        return null;
    }

    private static List<String> extractObjectsByType(String compactJson, String findingType) {
        List<String> out = new ArrayList<>();
        if (compactJson == null || findingType == null || findingType.isBlank()) {
            return out;
        }
        String needle = "\"type\":\"" + findingType + "\"";
        int from = 0;
        while (from >= 0 && from < compactJson.length()) {
            int i = compactJson.indexOf(needle, from);
            if (i < 0) {
                break;
            }
            String obj = extractContainingObject(compactJson, i);
            if (obj != null) {
                out.add(obj);
                from = i + needle.length();
            } else {
                from = i + 1;
            }
        }
        return out;
    }

    private static String extractContainingObject(String compactJson, int pos) {
        if (compactJson == null || pos < 0 || pos >= compactJson.length()) {
            return null;
        }
        int start = -1;
        int depth = 0;
        for (int p = pos; p >= 0; p--) {
            char c = compactJson.charAt(p);
            if (c == '}') {
                depth++;
            } else if (c == '{') {
                if (depth == 0) {
                    start = p;
                    break;
                }
                depth--;
            }
        }
        if (start < 0) {
            return null;
        }
        int end = -1;
        depth = 0;
        for (int p = start; p < compactJson.length(); p++) {
            char c = compactJson.charAt(p);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    end = p;
                    break;
                }
            }
        }
        if (end < 0) {
            return null;
        }
        return compactJson.substring(start, end + 1);
    }

    private static void runCmd(Path cwd, List<String> cmd) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (cwd != null) {
            pb.directory(cwd.toFile());
        }
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out;
        try (var in = p.getInputStream()) {
            out = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("command failed (code=" + code + "): " + String.join(" ", cmd) + "\n" + out);
        }
    }

    private static void rmrf(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var s = Files.walk(root)) {
            s.sorted(Comparator.reverseOrder())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                            // best-effort cleanup
                        }
                    });
        }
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
            if (!Character.isWhitespace(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String preview(String s, int limit) {
        if (s == null) {
            return "";
        }
        int n = Math.min(Math.max(0, limit), s.length());
        return s.substring(0, n);
    }

    private record Expectation(String expectClass, String patchMode) {
    }
}
