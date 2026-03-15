package org.awdp.helper.harness;
import org.awdp.helper.model.Finding;

import org.awdp.helper.*;
import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.Severity;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Minimal (no JUnit) harness for validating heap findings end-to-end.
 *
 * <p>It will:
 * <ol>
 *   <li>Compile each .c sample under testfiles/heap/all_heap_holes via orb gcc to Linux ELF</li>
 *   <li>Run heap entry + analysis-only attachments (facts/closure/findings)</li>
 *   <li>Assert expected FindingType/Severity for each sample, or assert no HIGH/MED</li>
 * </ol>
 */
public final class AllHeapHolesHarness {

    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";

    private int passCount = 0;
    private int failCount = 0;
    private boolean heapJsonContractChecked = false;

    private static final class MustRule {
        final FindingType type;
        final Severity severity;
        final int minCount;
        final int maxCount;

        MustRule(FindingType type, Severity severity, int minCount, int maxCount) {
            this.type = Objects.requireNonNull(type);
            this.severity = Objects.requireNonNull(severity);
            this.minCount = minCount;
            this.maxCount = maxCount;
        }

        @Override
        public String toString() {
            String range = minCount == maxCount ? String.valueOf(minCount) : (minCount + ".." + maxCount);
            return type + ":" + severity + ":" + range;
        }
    }

    private static final class ForbidRule {
        final FindingType type;
        final Severity severity; // optional

        ForbidRule(FindingType type, Severity severity) {
            this.type = Objects.requireNonNull(type);
            this.severity = severity;
        }

        @Override
        public String toString() {
            return severity == null ? type.name() : (type + ":" + severity);
        }
    }

    private static final class Expectation {
        final boolean noHighMed;
        final List<MustRule> mustRules;
        final List<ForbidRule> forbidRules;

        private Expectation(boolean noHighMed, List<MustRule> mustRules, List<ForbidRule> forbidRules) {
            this.noHighMed = noHighMed;
            this.mustRules = mustRules != null ? List.copyOf(mustRules) : List.of();
            this.forbidRules = forbidRules != null ? List.copyOf(forbidRules) : List.of();
        }

        static Expectation of(boolean noHighMed, List<MustRule> mustRules, List<ForbidRule> forbidRules) {
            return new Expectation(noHighMed, mustRules, forbidRules);
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            if (noHighMed) {
                sb.append("NO_HIGH_MED");
            }
            if (!mustRules.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append(" ");
                }
                sb.append("MUST=").append(mustRules);
            }
            if (!forbidRules.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append(" ");
                }
                sb.append("FORBID=").append(forbidRules);
            }
            return sb.length() > 0 ? sb.toString() : "<EMPTY_RULE>";
        }
    }

    public static void main(String[] args) {
        System.out.println("=== AWDP all_heap_holes Harness (compile + analyze + assert) ===\n");

        String onlyRelKey = null;
        if (args != null && args.length >= 2 && "--only".equals(args[0])) {
            onlyRelKey = args[1];
        }

        AllHeapHolesHarness h = new AllHeapHolesHarness();
        try {
            // Ensure findings dump channel is on by default for this harness.
            if (System.getProperty("awdp.debug.heap.findings") == null) {
                System.setProperty("awdp.debug.heap.findings", "true");
            }

            GhidraBootstrap.initializeHeadless();

            Path samplesRoot = Paths.get("testfiles", "heap", "all_heap_holes");
            if (!Files.isDirectory(samplesRoot)) {
                throw new IllegalStateException("Missing samples dir: " + samplesRoot.toAbsolutePath());
            }

            List<Path> samples = new ArrayList<>();
            try (var walk = Files.walk(samplesRoot)) {
                walk.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".c"))
                        .sorted()
                        .forEach(samples::add);
            }

            if (samples.isEmpty()) {
                throw new IllegalStateException("No .c samples found under: " + samplesRoot.toAbsolutePath());
            }

            Path outRoot = Paths.get("build", "tmp", "all_heap_holes_bin");
            Files.createDirectories(outRoot);

            Path manifestPath = samplesRoot.resolve("expectations.manifest");
            Map<String, Expectation> expectations = parseManifest(manifestPath);
            h.validateExpectationCoverage(samplesRoot, samples, expectations);

            for (Path cFile : samples) {
                String relKey = samplesRoot.relativize(cFile).toString().replace('\\', '/');

                if (onlyRelKey != null && !onlyRelKey.equals(relKey)) {
                    continue;
                }
                Expectation exp = expectations.get(relKey);
                if (exp == null) {
                    h.testFail("No expectation declared for sample: " + relKey);
                    continue;
                }
                h.caseOne(samplesRoot, outRoot, cFile, relKey, exp);
            }

            if (onlyRelKey != null && h.passCount == 0 && h.failCount == 0) {
                throw new IllegalArgumentException("--only did not match any sample: " + onlyRelKey);
            }

            h.printSummary();
        } catch (Throwable t) {
            System.err.println(ANSI_RED + "FATAL: all_heap_holes harness error" + ANSI_RESET);
            t.printStackTrace();
            System.exit(2);
        }

        System.exit(h.failCount > 0 ? 1 : 0);
    }

    private static Map<String, Expectation> parseManifest(Path manifestPath) throws Exception {
        if (manifestPath == null || !Files.isRegularFile(manifestPath)) {
            throw new IllegalStateException("Missing manifest: " + (manifestPath != null ? manifestPath.toAbsolutePath() : "<null>"));
        }
        Map<String, Expectation> out = new LinkedHashMap<>();
        List<String> lines = Files.readAllLines(manifestPath);
        for (int i = 0; i < lines.size(); i++) {
            String raw = lines.get(i);
            String line = stripComment(raw).trim();
            if (line.isEmpty()) {
                continue;
            }
            int lineno = i + 1;
            String[] parts = line.split("\\|");
            if (parts.length < 1) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": empty line");
            }
            String sample = normalizeSampleKey(parts[0]);
            if (sample.isEmpty()) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": missing sample key");
            }
            if (out.containsKey(sample)) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": duplicate sample key: " + sample);
            }
            boolean noHm = false;
            List<MustRule> mustRules = new ArrayList<>();
            List<ForbidRule> forbidRules = new ArrayList<>();
            for (int p = 1; p < parts.length; p++) {
                String directive = parts[p].trim();
                if (directive.isEmpty()) {
                    continue;
                }
                int eq = directive.indexOf('=');
                if (eq <= 0 || eq >= directive.length() - 1) {
                    throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid directive: " + directive);
                }
                String key = directive.substring(0, eq).trim().toLowerCase();
                String value = directive.substring(eq + 1).trim();
                switch (key) {
                    case "no_hm" -> noHm = parseBooleanValue(value, lineno, key);
                    case "must" -> mustRules.addAll(parseMustRules(value, lineno));
                    case "forbid" -> forbidRules.addAll(parseForbidRules(value, lineno));
                    default -> throw new IllegalArgumentException("manifest parse error @" + lineno + ": unknown directive key: " + key);
                }
            }
            if (!noHm && mustRules.isEmpty() && forbidRules.isEmpty()) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": empty expectation for " + sample);
            }
            out.put(sample, Expectation.of(noHm, mustRules, forbidRules));
        }
        return out;
    }

    private void validateExpectationCoverage(Path samplesRoot, List<Path> samples, Map<String, Expectation> expectations) {
        Set<String> sampleKeys = new HashSet<>();
        if (samples != null) {
            for (Path sample : samples) {
                if (sample == null) {
                    continue;
                }
                String relKey = samplesRoot.relativize(sample).toString().replace('\\', '/');
                sampleKeys.add(relKey);
                if (!expectations.containsKey(relKey)) {
                    throw new IllegalStateException("Manifest missing sample expectation: " + relKey);
                }
            }
        }
        for (String k : expectations.keySet()) {
            if (!sampleKeys.contains(k)) {
                throw new IllegalStateException("Manifest has stale expectation (sample not found): " + k);
            }
        }
    }

    private static String stripComment(String s) {
        if (s == null) {
            return "";
        }
        int hash = s.indexOf('#');
        if (hash >= 0) {
            return s.substring(0, hash);
        }
        return s;
    }

    private static String normalizeSampleKey(String s) {
        if (s == null) {
            return "";
        }
        return s.trim().replace('\\', '/');
    }

    private static boolean parseBooleanValue(String raw, int lineno, String key) {
        String v = raw != null ? raw.trim().toLowerCase() : "";
        if ("true".equals(v)) {
            return true;
        }
        if ("false".equals(v)) {
            return false;
        }
        throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid boolean for " + key + ": " + raw);
    }

    private static List<MustRule> parseMustRules(String raw, int lineno) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<MustRule> out = new ArrayList<>();
        for (String token : raw.split(",")) {
            String t = token.trim();
            if (t.isEmpty()) {
                continue;
            }
            String[] p = t.split(":");
            if (p.length < 2 || p.length > 4) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid must token: " + t);
            }
            FindingType type = parseFindingType(p[0], lineno, "must");
            Severity sev = parseSeverity(p[1], lineno, "must");
            int min = 1;
            int max = Integer.MAX_VALUE;
            if (p.length >= 3) {
                min = parsePositiveInt(p[2], lineno, "must.min");
            }
            if (p.length >= 4) {
                max = parsePositiveInt(p[3], lineno, "must.max");
            }
            if (min > max) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": must min > max: " + t);
            }
            out.add(new MustRule(type, sev, min, max));
        }
        return out;
    }

    private static List<ForbidRule> parseForbidRules(String raw, int lineno) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<ForbidRule> out = new ArrayList<>();
        for (String token : raw.split(",")) {
            String t = token.trim();
            if (t.isEmpty()) {
                continue;
            }
            String[] p = t.split(":");
            if (p.length < 1 || p.length > 2) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid forbid token: " + t);
            }
            FindingType type = parseFindingType(p[0], lineno, "forbid");
            Severity sev = p.length == 2 ? parseSeverity(p[1], lineno, "forbid") : null;
            out.add(new ForbidRule(type, sev));
        }
        return out;
    }

    private static FindingType parseFindingType(String raw, int lineno, String where) {
        try {
            return FindingType.valueOf(raw.trim());
        } catch (Exception ex) {
            throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid FindingType in " + where + ": " + raw);
        }
    }

    private static Severity parseSeverity(String raw, int lineno, String where) {
        try {
            return Severity.valueOf(raw.trim());
        } catch (Exception ex) {
            throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid Severity in " + where + ": " + raw);
        }
    }

    private static int parsePositiveInt(String raw, int lineno, String where) {
        try {
            int v = Integer.parseInt(raw.trim());
            if (v < 0) {
                throw new IllegalArgumentException("manifest parse error @" + lineno + ": " + where + " must be >=0: " + raw);
            }
            return v;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("manifest parse error @" + lineno + ": invalid int in " + where + ": " + raw);
        }
    }

    private void caseOne(Path samplesRoot, Path outRoot, Path cFile, String relKey, Expectation expectation) {
        testStart("Sample: " + relKey + " => " + expectation);

        Path outElf = outRoot.resolve(relKey.replaceAll("\\.c$", ""));
        try {
            Files.createDirectories(outElf.getParent());

            compileToElf(cFile, outElf);
            assertTrue("compiled elf exists", Files.isRegularFile(outElf));

            AnalyzeResult ar = analyze(outElf.toFile());
            try {
                assertTrue("should enter heap mode (" + ar.entry.reason + ")", ar.entry.enterHeapMode);

                List<Finding> findings = ar.ctx != null && ar.ctx.getHeapFindings() != null
                        ? ar.ctx.getHeapFindings()
                        : List.of();

                if (expectation.noHighMed) {
                    boolean hasHm = findings.stream().anyMatch(f -> f != null && (f.severity == Severity.HIGH || f.severity == Severity.MED));
                    if (hasHm) {
                        throw new AssertionError("expected NO_HIGH_MED but got: " + summarizeFindings(findings));
                    }
                }

                for (MustRule rule : expectation.mustRules) {
                    int count = countMatches(findings, rule.type, rule.severity);
                    if (count < rule.minCount || count > rule.maxCount) {
                        throw new AssertionError("must rule failed: " + rule + " actual=" + count + " findings=" + summarizeFindings(findings));
                    }
                }

                for (ForbidRule rule : expectation.forbidRules) {
                    int count = countMatches(findings, rule.type, rule.severity);
                    if (count > 0) {
                        throw new AssertionError("forbid rule failed: " + rule + " actual=" + count + " findings=" + summarizeFindings(findings));
                    }
                }

                maybeAssertHeapJsonContract(outElf.toFile(), findings);

                testPass();
            } finally {
                ar.loader.close();
            }
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }

    private static String summarizeFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return "<none>";
        }
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (Finding f : findings) {
            if (f == null) {
                continue;
            }
            if (n++ > 0) {
                sb.append("; ");
            }
            sb.append(f.type).append('/').append(f.severity);
            if (n >= 12) {
                sb.append(" ...");
                break;
            }
        }
        return sb.toString();
    }

    private static int countMatches(List<Finding> findings, FindingType type, Severity severityOrNull) {
        if (findings == null || findings.isEmpty() || type == null) {
            return 0;
        }
        int n = 0;
        for (Finding f : findings) {
            if (f == null || f.type != type) {
                continue;
            }
            if (severityOrNull != null && f.severity != severityOrNull) {
                continue;
            }
            n++;
        }
        return n;
    }

    private void maybeAssertHeapJsonContract(File elf, List<Finding> findings) throws Exception {
        if (heapJsonContractChecked || elf == null || findings == null || findings.isEmpty()) {
            return;
        }

        AnalysisRunner.Result result = new AnalysisRunner().analyze(elf, AddressStyle.GHIDRA);
        String json = result != null ? result.getJson() : null;
        if (json == null || json.isBlank()) {
            throw new AssertionError("heap JSON contract failed: missing analysis JSON");
        }

        String heapFindingsJson = extractTopLevelArray(json, "heap_findings");
        if (heapFindingsJson == null) {
            throw new AssertionError("heap JSON contract failed: missing heap_findings array\n" + preview(json, 400));
        }

        List<Finding> concrete = new java.util.ArrayList<>();
        for (Finding finding : findings) {
            if (finding != null) {
                concrete.add(finding);
            }
        }
        if (concrete.isEmpty()) {
            throw new AssertionError("heap JSON contract failed: no concrete heap finding available");
        }

        List<String> heapFindingObjects = extractTopLevelObjects(heapFindingsJson);
        if (heapFindingObjects.size() != concrete.size()) {
            throw new AssertionError("heap JSON contract failed: expected " + concrete.size() +
                    " projected heap findings but got " + heapFindingObjects.size() + "\n" +
                    preview(heapFindingsJson, 400));
        }

        for (Finding expected : concrete) {
            String expectedType = "\"type\":\"" + expected.type.name() + "\"";
            String expectedSeverity = "\"severity\":\"" + expected.severity.name() + "\"";
            String expectedFunction = "\"function\":\"" +
                    escapeJson(expected.fn != null ? expected.fn.getName() : "unknown") + "\"";
            boolean matched = false;
            for (String objectJson : heapFindingObjects) {
                if (objectJson.contains(expectedType) &&
                        objectJson.contains(expectedSeverity) &&
                        objectJson.contains(expectedFunction)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                throw new AssertionError("heap JSON contract failed: projected heap finding missing expected type/severity/function\n" +
                        preview(heapFindingsJson, 400));
            }
        }
        heapJsonContractChecked = true;
    }

    private static List<String> extractTopLevelObjects(String jsonArray) {
        List<String> out = new java.util.ArrayList<>();
        if (jsonArray == null || jsonArray.isBlank()) {
            return out;
        }
        int depth = 0;
        int objectStart = -1;
        boolean inString = false;
        boolean escaped = false;
        for (int i = 0; i < jsonArray.length(); i++) {
            char ch = jsonArray.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    inString = false;
                }
                continue;
            }
            if (ch == '"') {
                inString = true;
                continue;
            }
            if (ch == '{') {
                if (depth == 0) {
                    objectStart = i;
                }
                depth++;
            } else if (ch == '}') {
                depth--;
                if (depth == 0 && objectStart >= 0) {
                    out.add(jsonArray.substring(objectStart, i + 1));
                    objectStart = -1;
                }
            }
        }
        return out;
    }

    private static String escapeJson(String value) {
        if (value == null || value.isEmpty()) {
            return value != null ? value : "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static String extractTopLevelArray(String json, String name) {
        if (json == null || name == null || name.isBlank()) {
            return null;
        }
        String needle = "\"" + name + "\":[";
        int start = json.indexOf(needle);
        if (start < 0) {
            return null;
        }
        int i = start + needle.length() - 1;
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (; i < json.length(); i++) {
            char ch = json.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    inString = false;
                }
                continue;
            }
            if (ch == '"') {
                inString = true;
                continue;
            }
            if (ch == '[') {
                depth++;
            } else if (ch == ']') {
                depth--;
                if (depth == 0) {
                    return json.substring(start + needle.length() - 1, i + 1);
                }
            }
        }
        return null;
    }

    private static String preview(String text, int maxLen) {
        if (text == null) {
            return "<null>";
        }
        if (text.length() <= maxLen) {
            return text;
        }
        return text.substring(0, Math.max(0, maxLen)) + "...";
    }

    private static void compileToElf(Path cFile, Path outElf) throws Exception {
        List<String> cmd = List.of(
                "orb", "gcc",
                "-O0", "-g",
                "-fno-pie", "-no-pie",
                cFile.toAbsolutePath().toString(),
                "-o", outElf.toAbsolutePath().toString()
        );

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();

        StringBuilder out = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                out.append(line).append('\n');
            }
        }

        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("compile failed (exit=" + code + ") for " + cFile + "\n" + out);
        }
    }

    private static final class AnalyzeResult {
        final ProgramLoader loader;
        final HeapProblemAnalysisEntrypoint.EntryResult entry;
        final AnalysisContext ctx;

        private AnalyzeResult(ProgramLoader loader, HeapProblemAnalysisEntrypoint.EntryResult entry, AnalysisContext ctx) {
            this.loader = loader;
            this.entry = entry;
            this.ctx = ctx;
        }
    }

    private static AnalyzeResult analyze(File elf) throws Exception {
        ProgramLoader loader = new ProgramLoader(elf);
        Program program = loader.loadProgram();

        AnalysisContext ctx = new AnalysisContext(
                program,
                elf,
                new DisplayFormatter(program, AddressStyle.GHIDRA, false),
                new AnalysisConfig(AddressStyle.GHIDRA, false, false),
                new Budgets(),
                "all-heap-holes",
                TaskMonitor.DUMMY);

        HeapProblemAnalysisEntrypoint entry = new HeapProblemAnalysisEntrypoint(program);
        HeapProblemAnalysisEntrypoint.EntryResult r = entry.analyze(ctx);
        return new AnalyzeResult(loader, r, ctx);
    }

    private void testStart(String name) {
        System.out.println("[TEST] " + name);
    }

    private void testPass() {
        passCount++;
        System.out.println(ANSI_GREEN + "  PASS" + ANSI_RESET + "\n");
    }

    private void testFail(String msg) {
        failCount++;
        System.out.println(ANSI_RED + "  FAIL" + ANSI_RESET + ": " + (msg != null ? msg : "<no message>") + "\n");
    }

    private void assertTrue(String what, boolean cond) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    private void printSummary() {
        System.out.println("=== SUMMARY ===");
        System.out.println("PASS: " + passCount);
        System.out.println("FAIL: " + failCount);
    }
}
