package org.awdp.helper.harness;

import org.awdp.helper.*;

import java.io.File;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Smoke harness (fail-closed) for memcpy var-len user-control semantics.
 *
 * Contract:
 * - POTENTIAL overflow must still produce a review-required memcpy patch plan.
 * - Default is silent on success.
 * - When len_user_controlled==YES and dst_size is known (>0), overflow_result must be POTENTIAL_OVERFLOW
 *   and a UI-visible risk_warning must be emitted.
 */
public final class MemcpyLenUserControlSmokeHarness {

    public static void main(String[] args) throws Exception {
        File defaultElf = new File("testfile/all_holes");
        String elfPath = System.getProperty("awdp.memcpy.len.smoke.bin", defaultElf.getAbsolutePath());
        File elf = new File(elfPath);
        if (!elf.isFile()) {
            throw new IllegalStateException("missing ELF: " + elf.getPath());
        }

        boolean debug = envTruthy("AWDP_MEMCPY_LEN_DEBUG");

        String json;
        if (debug) {
            AnalysisRunner.Result r = new AnalysisRunner().analyze(elf);
            json = r != null ? r.getJson() : null;
        } else {
            // Keep default runs silent even if downstream libraries log to stdout/stderr.
            PrintStream out0 = System.out;
            PrintStream err0 = System.err;
            try {
                System.setOut(new PrintStream(java.io.OutputStream.nullOutputStream()));
                System.setErr(new PrintStream(java.io.OutputStream.nullOutputStream()));
                AnalysisRunner.Result r = new AnalysisRunner().analyze(elf);
                json = r != null ? r.getJson() : null;
            } finally {
                System.setOut(out0);
                System.setErr(err0);
            }
        }

        if (json == null || json.isBlank()) {
            throw new IllegalStateException("empty JSON");
        }

        String compact = stripWhitespace(json);
        if (!compact.contains("\"schemaVersion\":1")) {
            throw new IllegalStateException("missing schemaVersion=1\n" + preview(json, 600));
        }

        String memcpyChecks = extractTopLevelArray(json, "memcpy_checks");
        if (memcpyChecks == null) {
            throw new IllegalStateException("missing memcpy_checks\n" + preview(json, 600));
        }

        String targetObj = findObjectInArrayByStringField(memcpyChecks, "function", "vuln_memcpy_var_user");
        if (targetObj == null) {
            throw new IllegalStateException("missing vuln_memcpy_var_user in memcpy_checks\n" + preview(json, 600));
        }

        String callAddr = extractStringField(targetObj, "call_address");
        String lenExpr = extractStringField(targetObj, "len_expr");
        String dstSize = extractStringField(targetObj, "dst_size");
        String lenUc = extractStringField(targetObj, "len_user_controlled");
        String overflow = extractStringField(targetObj, "overflow_result");
        int evidenceSteps = countArrayElements(targetObj, "evidence_steps");

        if (!"YES".equals(lenUc)) {
            throw new IllegalStateException("len_user_controlled != YES (got=" + lenUc + ")\n" +
                    "check=" + summarizeMemcpyCheck(callAddr, lenExpr, dstSize, lenUc, overflow, evidenceSteps) + "\n" +
                    preview(json, 600));
        }
        if (!"POTENTIAL_OVERFLOW".equals(overflow)) {
            throw new IllegalStateException("overflow_result != POTENTIAL_OVERFLOW (got=" + overflow + ")\n" +
                    "check=" + summarizeMemcpyCheck(callAddr, lenExpr, dstSize, lenUc, overflow, evidenceSteps) + "\n" +
                    preview(json, 600));
        }
        if (evidenceSteps < 1) {
            throw new IllegalStateException("evidence_steps.size < 1\n" +
                    "check=" + summarizeMemcpyCheck(callAddr, lenExpr, dstSize, lenUc, overflow, evidenceSteps) + "\n" +
                    preview(json, 600));
        }

        String warnings = extractTopLevelArray(json, "risk_warnings");
        if (warnings == null) {
            throw new IllegalStateException("missing risk_warnings\n" + preview(json, 600));
        }

        boolean warningOk = hasMatchingRiskWarning(warnings, callAddr, "vuln_memcpy_var_user");
        if (!warningOk) {
            throw new IllegalStateException("missing risk_warning for MEMCPY_LEN_USER_CONTROLLED\n" +
                    "check=" + summarizeMemcpyCheck(callAddr, lenExpr, dstSize, lenUc, overflow, evidenceSteps) + "\n" +
                    preview(json, 600));
        }

        String findings = extractTopLevelArray(json, "findings");
        if (findings == null) {
            throw new IllegalStateException("missing findings\n" + preview(json, 600));
        }
        String memcpyFinding = findMemcpyStackOverflowFindingByCall(findings, callAddr);
        if (memcpyFinding == null) {
            throw new IllegalStateException("missing STACK_OVERFLOW finding for potential memcpy call=" + callAddr + "\n" +
                    preview(json, 600));
        }
        String compactFinding = stripWhitespace(memcpyFinding);
        if (!compactFinding.contains("\"patchable\":true")) {
            throw new IllegalStateException("potential memcpy finding is not patchable\n" +
                    "finding=" + preview(memcpyFinding, 600));
        }
        if (!(compactFinding.contains("\"mode\":\"MEMCPY_CLAMP_LEN\"") || compactFinding.contains("\"mode\":\"MEMCPY_CLAMP_IMM\""))) {
            throw new IllegalStateException("potential memcpy finding missing MEMCPY_CLAMP_* patch mode\n" +
                    "finding=" + preview(memcpyFinding, 600));
        }
        if (!compactFinding.contains("\"confidence\":\"try\"")) {
            throw new IllegalStateException("potential memcpy finding must be review-required (confidence=try)\n" +
                    "finding=" + preview(memcpyFinding, 600));
        }
        String findingLower = compactFinding.toLowerCase();
        if (!(findingLower.contains("potential overflow risk only")
                || findingLower.contains("potential overflow risk"))) {
            throw new IllegalStateException("potential memcpy finding missing user-visible potential-risk warning\n" +
                    "finding=" + preview(memcpyFinding, 600));
        }

        if (debug) {
            System.out.println("[smoke] in=" + elf.getPath());
            System.out.println("[smoke] memcpy_check=" + summarizeMemcpyCheck(callAddr, lenExpr, dstSize, lenUc, overflow, evidenceSteps));
            String w = findAnyMatchingRiskWarning(warnings, callAddr, "vuln_memcpy_var_user");
            if (w != null) {
                System.out.println("[smoke] risk_warning=" + summarizeRiskWarning(w));
            }
            System.out.println("[smoke] json_prefix=" + preview(json, 600));
        }
    }

    private static boolean hasMatchingRiskWarning(String warningsArrayJson, String callAddr, String fn) {
        return findAnyMatchingRiskWarning(warningsArrayJson, callAddr, fn) != null;
    }

    private static String findAnyMatchingRiskWarning(String warningsArrayJson, String callAddr, String fn) {
        List<String> objs = splitTopLevelObjects(warningsArrayJson);
        for (String obj : objs) {
            if (obj == null) {
                continue;
            }
            String id = extractStringField(obj, "id");
            String wFn = extractStringField(obj, "function");
            String wCall = extractStringField(obj, "call_address");
            String summary = extractStringField(obj, "summary");

            boolean idOk = "MEMCPY_LEN_USER_CONTROLLED".equals(id);
            boolean summaryOk = summary != null && (summary.contains("len_user_controlled") || summary.contains("len derived from user input") || summary.contains("user input"));
            if (!(idOk || summaryOk)) {
                continue;
            }

            boolean linkOk = false;
            if (callAddr != null && wCall != null && callAddr.equals(wCall)) {
                linkOk = true;
            }
            if (fn != null && wFn != null && fn.equals(wFn)) {
                linkOk = true;
            }
            if (linkOk) {
                return obj;
            }
        }
        return null;
    }

    private static String summarizeMemcpyCheck(String callAddr,
                                              String lenExpr,
                                              String dstSize,
                                              String lenUc,
                                              String overflow,
                                              int evidenceSteps) {
        return "call=" + (callAddr != null ? callAddr : "unknown") +
                " len_expr=" + (lenExpr != null ? lenExpr : "unknown") +
                " dst_size=" + (dstSize != null ? dstSize : "unknown") +
                " len_user_controlled=" + (lenUc != null ? lenUc : "unknown") +
                " overflow_result=" + (overflow != null ? overflow : "unknown") +
                " evidence_steps=" + evidenceSteps;
    }

    private static String summarizeRiskWarning(String obj) {
        String id = extractStringField(obj, "id");
        String severity = extractStringField(obj, "severity");
        String fn = extractStringField(obj, "function");
        String call = extractStringField(obj, "call_address");
        String summary = extractStringField(obj, "summary");
        return "id=" + (id != null ? id : "unknown") +
                " severity=" + (severity != null ? severity : "unknown") +
                " function=" + (fn != null ? fn : "unknown") +
                " call=" + (call != null ? call : "unknown") +
                " summary=\"" + (summary != null ? summary : "") + "\"";
    }

    private static String findMemcpyStackOverflowFindingByCall(String findingsArrayJson, String callAddr) {
        List<String> objs = splitTopLevelObjects(findingsArrayJson);
        for (String obj : objs) {
            if (obj == null) {
                continue;
            }
            String compact = stripWhitespace(obj);
            if (!compact.contains("\"type\":\"STACK_OVERFLOW\"")) {
                continue;
            }
            if (!compact.contains("\"match_mode\":\"MEMCPY_")) {
                continue;
            }
            if (callAddr != null && !compact.contains("\"call_address\":\"" + callAddr + "\"")) {
                continue;
            }
            return obj;
        }
        return null;
    }

    private static boolean envTruthy(String name) {
        String v = System.getenv(name);
        if (v == null) {
            return false;
        }
        String t = v.trim().toLowerCase();
        return t.equals("1") || t.equals("true") || t.equals("yes") || t.equals("y") || t.equals("on");
    }

    private static String stripWhitespace(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        boolean inStr = false;
        boolean esc = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                sb.append(c);
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
                sb.append(c);
                continue;
            }
            if (!Character.isWhitespace(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String preview(String s, int n) {
        if (s == null) {
            return "null";
        }
        int k = Math.min(Math.max(0, n), s.length());
        return s.substring(0, k);
    }

    private static String extractTopLevelArray(String json, String fieldName) {
        if (json == null || fieldName == null) {
            return null;
        }
        int idx = indexOfTopLevelField(json, fieldName);
        if (idx < 0) {
            return null;
        }
        int colon = json.indexOf(':', idx);
        if (colon < 0) {
            return null;
        }
        int start = skipWs(json, colon + 1);
        if (start < 0 || start >= json.length() || json.charAt(start) != '[') {
            return null;
        }
        int end = findMatchingBracket(json, start);
        if (end < 0) {
            return null;
        }
        return json.substring(start, end + 1);
    }

    private static int indexOfTopLevelField(String json, String fieldName) {
        String needle = "\"" + fieldName + "\"";
        boolean inStr = false;
        boolean esc = false;
        int depthObj = 0;
        int depthArr = 0;
        for (int i = 0; i <= json.length() - needle.length(); i++) {
            if (!inStr && depthObj == 1 && depthArr == 0) {
                // top-level within the root object
                if (json.startsWith(needle, i)) {
                    return i;
                }
            }
            char c = json.charAt(i);
            if (inStr) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
                continue;
            }
            if (c == '{') {
                depthObj++;
            } else if (c == '}') {
                depthObj = Math.max(0, depthObj - 1);
            } else if (c == '[') {
                depthArr++;
            } else if (c == ']') {
                depthArr = Math.max(0, depthArr - 1);
            }
        }
        return -1;
    }

    private static int skipWs(String s, int i) {
        int k = i;
        while (k >= 0 && k < s.length() && Character.isWhitespace(s.charAt(k))) {
            k++;
        }
        return k;
    }

    private static int findMatchingBracket(String s, int openIdx) {
        boolean inStr = false;
        boolean esc = false;
        int depth = 0;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
                continue;
            }
            if (c == '[') {
                depth++;
            } else if (c == ']') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static List<String> splitTopLevelObjects(String arrayJson) {
        List<String> out = new ArrayList<>();
        if (arrayJson == null) {
            return out;
        }
        int start = skipWs(arrayJson, 0);
        if (start < 0 || start >= arrayJson.length() || arrayJson.charAt(start) != '[') {
            return out;
        }
        boolean inStr = false;
        boolean esc = false;
        int depthObj = 0;
        int objStart = -1;
        for (int i = start + 1; i < arrayJson.length(); i++) {
            char c = arrayJson.charAt(i);
            if (inStr) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
                continue;
            }
            if (c == '{') {
                if (depthObj == 0) {
                    objStart = i;
                }
                depthObj++;
            } else if (c == '}') {
                depthObj--;
                if (depthObj == 0 && objStart >= 0) {
                    out.add(arrayJson.substring(objStart, i + 1));
                    objStart = -1;
                }
            } else if (c == ']' && depthObj == 0) {
                break;
            }
        }
        return out;
    }

    private static String findObjectInArrayByStringField(String arrayJson, String field, String value) {
        if (arrayJson == null || field == null || value == null) {
            return null;
        }
        String needle = "\"" + field + "\":\"" + value + "\"";
        for (String obj : splitTopLevelObjects(arrayJson)) {
            if (obj != null && stripWhitespace(obj).contains(needle)) {
                return obj;
            }
        }
        return null;
    }

    private static String extractStringField(String objJson, String field) {
        if (objJson == null || field == null) {
            return null;
        }
        String s = stripWhitespace(objJson);
        String needle = "\"" + field + "\":";
        int idx = s.indexOf(needle);
        if (idx < 0) {
            return null;
        }
        int i = idx + needle.length();
        if (i >= s.length()) {
            return null;
        }
        if (s.charAt(i) != '"') {
            // We only extract JSON strings in this harness.
            return null;
        }
        i++;
        StringBuilder out = new StringBuilder();
        boolean esc = false;
        for (; i < s.length(); i++) {
            char c = s.charAt(i);
            if (esc) {
                out.append(c);
                esc = false;
                continue;
            }
            if (c == '\\') {
                esc = true;
                continue;
            }
            if (c == '"') {
                break;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static int countArrayElements(String objJson, String fieldName) {
        if (objJson == null || fieldName == null) {
            return 0;
        }
        String s = stripWhitespace(objJson);
        String needle = "\"" + fieldName + "\":";
        int idx = s.indexOf(needle);
        if (idx < 0) {
            return 0;
        }
        int start = idx + needle.length();
        if (start >= s.length() || s.charAt(start) != '[') {
            return 0;
        }
        int end = findMatchingBracket(s, start);
        if (end < 0) {
            return 0;
        }
        String arr = s.substring(start, end + 1);
        return splitTopLevelObjects(arr).size();
    }
}
