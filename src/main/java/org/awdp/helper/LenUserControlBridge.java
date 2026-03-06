package org.awdp.helper;

import ghidra.program.model.pcode.Varnode;

/**
 * Public bridge for package-private len const-eval helper.
 */
public final class LenUserControlBridge {

    public static Long tryEvalConstForMemcpyLen(Varnode vn) {
        return LenUserControlAnalyzer.tryEvalConstForMemcpyLen(vn);
    }

    private LenUserControlBridge() {
    }
}
