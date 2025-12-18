package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;

import java.nio.charset.StandardCharsets;

/**
 * Minimal, conservative scanf-format parser for mitigation gating.
 *
 * <p>Design invariant: we analyze memory semantics, not decompiler types.
 * This parser is only used to decide whether a scanf-family call is:
 * - scalar-only (safe w.r.t. variable-length writes) -> no finding
 * - string-only (%s / %[...] ) -> potential overflow candidate
 * - mixed/multiple -> informational only (no auto-patch)
 */
final class ScanfFormatParser {

    enum Kind {
        NON_CONST,
        NO_CONVERSIONS,
        SCALAR_SINGLE,
        STRING_SINGLE,
        MIXED_OR_MULTIPLE,
        INVALID
    }

    static final class Analysis {
        final Kind kind;
        final String reason;
        final String formatString;
        final int specCount;
        final boolean stringSpec;     // true for %s or %[
        final boolean scansetSpec;    // true for %[
        final Integer widthChars;     // width value if present; otherwise null

        private Analysis(Kind kind, String reason, String formatString, int specCount, boolean stringSpec, boolean scansetSpec, Integer widthChars) {
            this.kind = kind;
            this.reason = reason;
            this.formatString = formatString;
            this.specCount = specCount;
            this.stringSpec = stringSpec;
            this.scansetSpec = scansetSpec;
            this.widthChars = widthChars;
        }

        static Analysis nonConst(String reason) {
            return new Analysis(Kind.NON_CONST, reason, null, 0, false, false, null);
        }

        static Analysis invalid(String reason, String fmt) {
            return new Analysis(Kind.INVALID, reason, fmt, 0, false, false, null);
        }

        static Analysis noConversions(String fmt) {
            return new Analysis(Kind.NO_CONVERSIONS, null, fmt, 0, false, false, null);
        }

        static Analysis scalarSingle(String fmt) {
            return new Analysis(Kind.SCALAR_SINGLE, null, fmt, 1, false, false, null);
        }

        static Analysis stringSingle(String fmt, boolean scanset, Integer widthChars) {
            return new Analysis(Kind.STRING_SINGLE, null, fmt, 1, true, scanset, widthChars);
        }

        static Analysis mixed(String reason, String fmt, int specCount) {
            return new Analysis(Kind.MIXED_OR_MULTIPLE, reason, fmt, specCount, false, false, null);
        }
    }

    static Analysis analyzeConstFormat(Program program, Varnode fmtVn) {
        if (program == null || fmtVn == null) {
            return Analysis.nonConst("format_not_constant");
        }
        PrintfAutoPatcher.ConstCStringCheck c = PrintfAutoPatcher.isProvenConstCString(program, fmtVn);
        if (!c.ok) {
            return Analysis.nonConst("format_not_constant");
        }
        String fmt = readCString(program, c.address, 256);
        if (fmt == null) {
            return Analysis.nonConst("format_not_constant");
        }
        return parse(fmt);
    }

    static Analysis parse(String fmt) {
        if (fmt == null) {
            return Analysis.invalid("null_format", null);
        }
        int specCount = 0;
        boolean sawString = false;
        boolean sawScalar = false;
        boolean scanset = false;
        Integer width = null;

        for (int i = 0; i < fmt.length(); i++) {
            char c = fmt.charAt(i);
            if (c != '%') {
                continue;
            }
            if (i + 1 < fmt.length() && fmt.charAt(i + 1) == '%') {
                i++; // "%%" literal
                continue;
            }
            specCount++;
            if (specCount > 1) {
                // We do not auto-analyze or auto-patch mixed or multiple conversion formats in v1.
                return Analysis.mixed("format_has_multiple_or_mixed_specifiers", fmt, specCount);
            }

            int j = i + 1;
            if (j < fmt.length() && fmt.charAt(j) == '*') {
                j++; // assignment suppression
            }
            // width digits (optional)
            int w = 0;
            boolean hasWidth = false;
            while (j < fmt.length() && Character.isDigit(fmt.charAt(j))) {
                hasWidth = true;
                int d = fmt.charAt(j) - '0';
                if (w > 100000) { // guard
                    return Analysis.invalid("width_too_large", fmt);
                }
                w = w * 10 + d;
                j++;
            }
            // length modifiers (optional, minimal)
            if (j < fmt.length()) {
                char m = fmt.charAt(j);
                if (m == 'h' || m == 'l' || m == 'L' || m == 'z' || m == 'j' || m == 't') {
                    j++;
                    // handle hh / ll
                    if (j < fmt.length() && fmt.charAt(j) == m && (m == 'h' || m == 'l')) {
                        j++;
                    }
                }
            }
            if (j >= fmt.length()) {
                return Analysis.invalid("truncated_conversion", fmt);
            }
            char conv = fmt.charAt(j);
            if (conv == 's') {
                sawString = true;
                width = hasWidth ? w : null;
            } else if (conv == '[') {
                sawString = true;
                scanset = true;
                width = hasWidth ? w : null;
                // Consume scanset until closing ']'
                j++;
                if (j < fmt.length() && fmt.charAt(j) == '^') {
                    j++;
                }
                if (j < fmt.length() && fmt.charAt(j) == ']') {
                    j++; // allow leading ']' in scanset
                }
                boolean closed = false;
                for (; j < fmt.length(); j++) {
                    if (fmt.charAt(j) == ']') {
                        closed = true;
                        break;
                    }
                }
                if (!closed) {
                    return Analysis.invalid("unterminated_scanset", fmt);
                }
            } else if (isScalarConversion(conv)) {
                sawScalar = true;
            } else {
                // Unknown conversion: treat as mixed/unsupported.
                return Analysis.mixed("format_has_multiple_or_mixed_specifiers", fmt, 1);
            }
            // Advance i to end of conversion (j points at conv or closing ']' for scanset).
            i = j;
        }

        if (specCount == 0) {
            return Analysis.noConversions(fmt);
        }
        if (sawString && !sawScalar) {
            return Analysis.stringSingle(fmt, scanset, width);
        }
        if (sawScalar && !sawString) {
            return Analysis.scalarSingle(fmt);
        }
        return Analysis.mixed("format_has_multiple_or_mixed_specifiers", fmt, specCount);
    }

    static int maxWriteBytesForString(Analysis a) {
        if (a == null || a.kind != Kind.STRING_SINGLE) {
            return -1;
        }
        if (a.widthChars == null) {
            return -1;
        }
        // scanf width limits the number of characters read (excluding terminator); conservatively add 1 for '\0'.
        long v = (long) a.widthChars + 1L;
        return v > Integer.MAX_VALUE ? -1 : (int) v;
    }

    private static boolean isScalarConversion(char conv) {
        switch (conv) {
            case 'd':
            case 'i':
            case 'u':
            case 'x':
            case 'X':
            case 'o':
            case 'f':
            case 'F':
            case 'e':
            case 'E':
            case 'g':
            case 'G':
            case 'a':
            case 'A':
            case 'c':
            case 'p':
            case 'n':
                return true;
            default:
                return false;
        }
    }

    private static String readCString(Program program, Address addr, int max) {
        if (program == null || addr == null || max <= 0) {
            return null;
        }
        try {
            byte[] b = new byte[max];
            int n = program.getMemory().getBytes(addr, b);
            if (n <= 0) {
                return null;
            }
            int end = -1;
            for (int i = 0; i < n; i++) {
                if (b[i] == 0) {
                    end = i;
                    break;
                }
            }
            if (end < 0) {
                return null;
            }
            return new String(b, 0, end, StandardCharsets.US_ASCII);
        } catch (Exception e) {
            return null;
        }
    }

    private ScanfFormatParser() {
    }
}
