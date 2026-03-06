package org.awdp.helper;

import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;

/**
 * Public bridge for scanf format analysis used by pipeline package classes.
 */
public final class ScanfFormatParserBridge {

    public enum Kind {
        NON_CONST,
        NO_CONVERSIONS,
        SCALAR_SINGLE,
        STRING_SINGLE,
        MIXED_OR_MULTIPLE,
        INVALID
    }

    public static final class Analysis {
        public final Kind kind;
        public final String reason;
        public final String formatString;
        public final int specCount;
        public final boolean stringSpec;
        public final boolean scansetSpec;
        public final Integer widthChars;

        private Analysis(Kind kind,
                         String reason,
                         String formatString,
                         int specCount,
                         boolean stringSpec,
                         boolean scansetSpec,
                         Integer widthChars) {
            this.kind = kind;
            this.reason = reason;
            this.formatString = formatString;
            this.specCount = specCount;
            this.stringSpec = stringSpec;
            this.scansetSpec = scansetSpec;
            this.widthChars = widthChars;
        }
    }

    public static Analysis analyzeConstFormat(Program program, Varnode fmtVn) {
        ScanfFormatParser.Analysis a = ScanfFormatParser.analyzeConstFormat(program, fmtVn);
        if (a == null) {
            return null;
        }
        return new Analysis(
                mapKind(a.kind),
                a.reason,
                a.formatString,
                a.specCount,
                a.stringSpec,
                a.scansetSpec,
                a.widthChars
        );
    }

    public static int maxWriteBytesForString(Analysis a) {
        if (a == null || a.kind != Kind.STRING_SINGLE || a.widthChars == null) {
            return -1;
        }
        long v = (long) a.widthChars + 1L;
        return v > Integer.MAX_VALUE ? -1 : (int) v;
    }

    private static Kind mapKind(ScanfFormatParser.Kind kind) {
        if (kind == null) {
            return Kind.INVALID;
        }
        switch (kind) {
            case NON_CONST:
                return Kind.NON_CONST;
            case NO_CONVERSIONS:
                return Kind.NO_CONVERSIONS;
            case SCALAR_SINGLE:
                return Kind.SCALAR_SINGLE;
            case STRING_SINGLE:
                return Kind.STRING_SINGLE;
            case MIXED_OR_MULTIPLE:
                return Kind.MIXED_OR_MULTIPLE;
            case INVALID:
            default:
                return Kind.INVALID;
        }
    }

    private ScanfFormatParserBridge() {
    }
}
