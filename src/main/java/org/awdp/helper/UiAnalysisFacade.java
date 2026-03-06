package org.awdp.helper;

import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.Varnode;

/**
 * Public bridge exposing analysis helpers needed by UI layers without leaking
 * package-private analyzer implementation types.
 */
public final class UiAnalysisFacade {

    public record WrapperParams(Integer bufParamIndex, Integer lenParamIndex) {
    }

    public static Integer getParamIndex(HighFunction hf, Varnode v) {
        return LenUserControlAnalyzer.getParamIndex(hf, v);
    }

    public static Varnode unwrapTransparent(Varnode vn, int maxSteps) {
        return VarnodeFlowUtil.unwrapTransparent(vn, maxSteps);
    }

    public static WrapperParams resolveWrapperParams(Function wrapperFn) {
        if (wrapperFn == null || wrapperFn.getProgram() == null) {
            return null;
        }
        InputWrapperResolver resolver = new InputWrapperResolver(wrapperFn.getProgram());
        InputWrapperResolver.WrapperInfo wi = resolver.resolve(wrapperFn);
        if (wi == null) {
            return null;
        }
        return new WrapperParams(wi.bufParamIndex, wi.lenParamIndex);
    }

    private UiAnalysisFacade() {
    }
}
