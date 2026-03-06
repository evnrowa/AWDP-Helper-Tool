package org.awdp.helper.harness;

import org.awdp.helper.*;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;

/**
 * End-to-end regression harness for copy-like STACK_OVERFLOW guard semantics.
 *
 * <p>macOS policy (MANDATORY): any Linux/ELF tool invocation MUST be prefixed by `orb`.
 * This includes gcc/readelf/objdump/nm.
 *
 * <p>Manual inspection examples (all via orb):
 * <pre>
 * orb readelf -s tmp_guard/signed_guard
 * orb objdump -d tmp_guard/signed_guard | head
 * </pre>
 */
public final class CopyGuardRegressionHarness {

    public static void main(String[] args) throws Exception {
    Path root = Path.of("tmp_guard");
    boolean keepTmp = envTruthy("AWDP_KEEP_TMP");
    boolean debug = envTruthy("AWDP_GUARD_DEBUG");
    try {
        rmrf(root);
        Files.createDirectories(root);

        // A) No guard: still produces STACK_OVERFLOW, details.guard must be absent.
        runOne(root,
            "noguard",
            cNoGuard(),
            Expectation.guardAbsent(),
            debug);

        // B1) Guard present & effective (unsigned compare): guard_domain=UNSIGNED and is_effective=true.
        runOne(root,
            "unsigned_guard",
            cUnsignedGuard(),
            Expectation.guardPresent(true, "UNSIGNED"),
            debug);

        // B2) Guard present but ineffective (signed guard + UNSIGNED copy use): guard_domain=SIGNED and is_effective=false.
        runOne(root,
            "signed_guard",
            cSignedGuard(),
            Expectation.guardPresent(false, "SIGNED"),
            debug);
    } finally {
        if (!keepTmp) {
        rmrf(root);
        }
    }
    }

    private static void runOne(Path root, String name, String cSource, Expectation expect, boolean debug) throws Exception {
        Path cFile = root.resolve(name + ".c");
        Path elf = root.resolve(name);
        Files.writeString(cFile, cSource, StandardCharsets.UTF_8);

        // IMPORTANT: macOS -> Linux ELF build MUST go through orb.
        runCmd(root, List.of(
                "orb", "gcc",
                "-O0", "-g",
                "-fno-pie", "-no-pie",
                "-fno-builtin",
                "-fno-inline",
                "-D_FORTIFY_SOURCE=0",
            // Paths are relative to `cwd` (root) because runCmd sets pb.directory(root).
            "-o", elf.getFileName().toString(),
            cFile.getFileName().toString()
        ));

        // Run existing analysis pipeline (no selector/applier invocation).
        AnalysisRunner.Result r = new AnalysisRunner().analyze(elf.toFile());
        String json = r != null ? r.getJson() : null;
        if (json == null || json.isBlank()) {
            throw new IllegalStateException("Empty JSON output for: " + name);
        }

        // Fail-closed string-based validation (no new deps): schemaVersion + STACK_OVERFLOW + details + guard semantics.
        String compact = stripWhitespace(json);
        if (!compact.contains("\"schemaVersion\":1")) {
            throw new IllegalStateException("missing schemaVersion=1 for: " + name + "\n" + preview(json, 600));
        }

        String findingJson = extractFirstFindingObjectJson(compact, "STACK_OVERFLOW");
        if (findingJson == null) {
            throw new IllegalStateException("missing STACK_OVERFLOW finding for: " + name + "\n" + preview(json, 600));
        }
        if (!findingJson.contains("\"details\":")) {
            throw new IllegalStateException("missing details for: " + name + "\n" + preview(json, 600));
        }

        // (This harness targets the P1/P2 copy-like pipeline currently enabled for strcpy.)
        if (!findingJson.contains("\"api_name\":\"strcpy\"")) {
            throw new IllegalStateException("expected api_name=strcpy for: " + name + "\n" + preview(json, 600));
        }

        if (expect.guardMustBePresent) {
            if (!findingJson.contains("\"guard\":{")) {
                throw new IllegalStateException("expected details.guard present for: " + name + "\n" + preview(json, 600));
            }
            String wantDomain = "\"guard_domain\":\"" + expect.expectedGuardDomain + "\"";
            if (!findingJson.contains(wantDomain)) {
                throw new IllegalStateException("expected " + wantDomain + " for: " + name + "\n" + preview(json, 600));
            }
            String wantEff = "\"is_effective\":" + (expect.expectedEffective ? "true" : "false");
            if (!findingJson.contains(wantEff)) {
                throw new IllegalStateException("expected " + wantEff + " for: " + name + "\n" + preview(json, 600));
            }
        } else {
            if (findingJson.contains("\"guard\":{")) {
                throw new IllegalStateException("expected details.guard absent for: " + name + "\n" + preview(json, 600));
            }
        }

        if (debug) {
            System.out.println("[harness] ok " + name + " guard=" +
                    (expect.guardMustBePresent
                            ? (expect.expectedEffective ? "effective" : "ineffective")
                            : "absent"));
            System.out.println("[harness] finding: api_name=strcpy dest_size=16 length_kind=" +
                    (findingJson.contains("\"length_kind\":\"UNBOUNDED\"") ? "UNBOUNDED" : "OTHER") +
                    (expect.guardMustBePresent
                            ? (" guard_domain=" + expect.expectedGuardDomain + " is_effective=" + expect.expectedEffective)
                            : ""));
            System.out.println("[harness] json_prefix: " + preview(json, 520));
        }
    }

    private static String extractFirstFindingObjectJson(String compactJson, String findingType) {
        if (compactJson == null || findingType == null) {
            return null;
        }
        String needle = "\"type\":\"" + findingType + "\"";
        int i = compactJson.indexOf(needle);
        if (i < 0) {
            return null;
        }

        // Walk backwards to the start '{' of the finding object.
        int start = -1;
        int depth = 0;
        for (int p = i; p >= 0; p--) {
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

        // Walk forwards to the matching '}' of that object.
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

    private record Expectation(boolean guardMustBePresent, boolean expectedEffective, String expectedGuardDomain) {
        static Expectation guardAbsent() {
            return new Expectation(false, false, null);
        }

        static Expectation guardPresent(boolean effective, String guardDomain) {
            return new Expectation(true, effective, guardDomain);
        }
    }

    private static String cNoGuard() {
        return """
                #include <string.h>
                __attribute__((noinline))
                void test(char *src) {
                    char buf[16];
                    strcpy(buf, src);
                }
                int main(int argc, char **argv) {
                    (void)argc;
                    test(argv && argv[0] ? argv[0] : (char*)\"A\");
                    return 0;
                }
                """;
    }

    private static String cUnsignedGuard() {
        return """
                #include <string.h>
                __attribute__((noinline))
                void test(unsigned int n, char *src) {
                    char buf[16];
                    if (n < 16u) {
                        strcpy(buf, src);
                    }
                }
                int main(int argc, char **argv) {
                    test((unsigned int)argc, argv && argv[0] ? argv[0] : (char*)\"A\");
                    return 0;
                }
                """;
    }

    private static String cSignedGuard() {
        return """
                #include <string.h>
                __attribute__((noinline))
                void test(int n, char *src) {
                    char buf[16];
                    if (n < 16) {
                        strcpy(buf, src);
                    }
                }
                int main(int argc, char **argv) {
                    test(argc, argv && argv[0] ? argv[0] : (char*)\"A\");
                    return 0;
                }
                """;
    }
}
