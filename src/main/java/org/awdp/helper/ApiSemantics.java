package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;

/**
 * Centralized API semantic classification to keep analysis pipelines disjoint.
 */
public final class ApiSemantics {

    public enum Category {
        READ_LIKE,
        PRINTF_FAMILY,
        OTHER
    }

    private ApiSemantics() {
    }

    public static Category classifyCall(Program program, PcodeOpAST callOp) {
        String lower = resolveCalleeNameLower(program, callOp);
        if (lower == null) {
            return Category.OTHER;
        }
        if (isPrintfFamilyName(lower)) {
            return Category.PRINTF_FAMILY;
        }
        if (isReadLikeName(lower)) {
            return Category.READ_LIKE;
        }
        return Category.OTHER;
    }

    public static boolean isPrintfFamilyCall(Program program, PcodeOpAST callOp) {
        String lower = resolveCalleeNameLower(program, callOp);
        return lower != null && isPrintfFamilyName(lower);
    }

    public static String resolveCalleeNameLower(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null || callee.getName() == null) {
            return null;
        }
        return callee.getName().toLowerCase();
    }

    public static boolean isPrintfFamilyName(String lowerName) {
        if (lowerName == null) {
            return false;
        }
        // printf
        if (equalsOrVersioned(lowerName, "printf") || isPlt(lowerName, "printf")) {
            return true;
        }
        // __printf_chk(int flag, const char* fmt, ...)
        if (equalsOrVersioned(lowerName, "__printf_chk") || isPlt(lowerName, "__printf_chk")) {
            return true;
        }
        // Future expansion (kept here so they never enter READ_LIKE by accident)
        if (equalsOrVersioned(lowerName, "fprintf") || isPlt(lowerName, "fprintf")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "vprintf") || isPlt(lowerName, "vprintf")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "vfprintf") || isPlt(lowerName, "vfprintf")) {
            return true;
        }
        return false;
    }

    private static boolean isReadLikeName(String lowerName) {
        if (lowerName == null) {
            return false;
        }
        // Minimal set used by current pipelines.
        if (equalsOrVersioned(lowerName, "read") || isPlt(lowerName, "read")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "recv") || isPlt(lowerName, "recv")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "gets") || isPlt(lowerName, "gets")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "scanf") || isPlt(lowerName, "scanf")) {
            return true;
        }
        if (equalsOrVersioned(lowerName, "__isoc99_scanf") || isPlt(lowerName, "__isoc99_scanf")) {
            return true;
        }
        return false;
    }

    private static boolean equalsOrVersioned(String lowerName, String base) {
        if (lowerName.equals(base) || lowerName.equals("_" + base)) {
            return true;
        }
        return lowerName.startsWith(base + "@") || lowerName.startsWith("_" + base + "@");
    }

    private static boolean isPlt(String lowerName, String base) {
        return lowerName.equals(base + "@plt") ||
                lowerName.equals("_" + base + "@plt") ||
                lowerName.endsWith("." + base + "@plt") ||
                lowerName.endsWith("._" + base + "@plt");
    }
}
