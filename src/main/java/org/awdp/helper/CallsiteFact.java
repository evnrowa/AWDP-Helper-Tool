package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.ApiKind;
import org.awdp.helper.types.LenGuardSemantics;

import java.util.Collections;
import java.util.List;

/**
 * Unified per-callsite fact emitted by {@link CallsiteClassifier}.
 */
public final class CallsiteFact {
    public final Function caller;
    public final Address callsite;
    public final ApiKind kind;
    public final CanonicalApi canonicalApi;
    public final List<Varnode> args;
    public final Varnode ret;

    // Debug-only metadata (never used by analysis logic).
    public final String rawSymbol;
    public final ControlFlowContext controlFlow;
    public final Integer wrapperBufParamIndex;
    public final Integer wrapperLenParamIndex;
    public final String wrapperInnerCallee;
    public final boolean wrapperLenNonZeroGuarded;
    public final LenGuardSemantics wrapperLenGuardSemantics;

    public CallsiteFact(Function caller,
                        Address callsite,
                        ApiKind kind,
                        CanonicalApi canonicalApi,
                        List<Varnode> args,
                        Varnode ret,
                        String rawSymbol,
                        ControlFlowContext controlFlow) {
        this(caller, callsite, kind, canonicalApi, args, ret, rawSymbol, controlFlow,
                null, null, null, false, LenGuardSemantics.NONE);
    }

    public CallsiteFact(Function caller,
                        Address callsite,
                        ApiKind kind,
                        CanonicalApi canonicalApi,
                        List<Varnode> args,
                        Varnode ret,
                        String rawSymbol,
                        ControlFlowContext controlFlow,
                        Integer wrapperBufParamIndex,
                        Integer wrapperLenParamIndex,
                        String wrapperInnerCallee,
                        boolean wrapperLenNonZeroGuarded) {
        this(caller, callsite, kind, canonicalApi, args, ret, rawSymbol, controlFlow,
                wrapperBufParamIndex, wrapperLenParamIndex, wrapperInnerCallee,
                wrapperLenNonZeroGuarded,
                wrapperLenNonZeroGuarded ? LenGuardSemantics.EXCLUDES_ZERO : LenGuardSemantics.NONE);
    }

    public CallsiteFact(Function caller,
                        Address callsite,
                        ApiKind kind,
                        CanonicalApi canonicalApi,
                        List<Varnode> args,
                        Varnode ret,
                        String rawSymbol,
                        ControlFlowContext controlFlow,
                        Integer wrapperBufParamIndex,
                        Integer wrapperLenParamIndex,
                        String wrapperInnerCallee,
                        boolean wrapperLenNonZeroGuarded,
                        LenGuardSemantics wrapperLenGuardSemantics) {
        this.caller = caller;
        this.callsite = callsite;
        this.kind = kind != null ? kind : ApiKind.OTHER;
        this.canonicalApi = canonicalApi != null ? canonicalApi : CanonicalApi.OTHER;
        this.args = args != null ? Collections.unmodifiableList(args) : List.of();
        this.ret = ret;
        this.rawSymbol = rawSymbol;
        this.controlFlow = controlFlow != null ? controlFlow : ControlFlowContext.none();
        this.wrapperBufParamIndex = wrapperBufParamIndex;
        this.wrapperLenParamIndex = wrapperLenParamIndex;
        this.wrapperInnerCallee = wrapperInnerCallee;
        this.wrapperLenNonZeroGuarded = wrapperLenNonZeroGuarded;
        this.wrapperLenGuardSemantics = wrapperLenGuardSemantics != null
                ? wrapperLenGuardSemantics
                : (wrapperLenNonZeroGuarded ? LenGuardSemantics.EXCLUDES_ZERO : LenGuardSemantics.NONE);
    }

    @Override
    public String toString() {
        return "CallsiteFact{" +
                "caller=" + (caller != null ? caller.getName() : "null") +
                ", callsite=" + callsite +
                ", kind=" + kind +
                ", canonicalApi=" + canonicalApi +
                ", argc=" + (args != null ? args.size() : 0) +
                ", ret=" + (ret != null ? ret : "<void>") +
                ", rawSymbol='" + rawSymbol + '\'' +
                ", wrapperBufParamIndex=" + wrapperBufParamIndex +
                ", wrapperLenParamIndex=" + wrapperLenParamIndex +
                ", wrapperInnerCallee=" + wrapperInnerCallee +
                ", wrapperLenNonZeroGuarded=" + wrapperLenNonZeroGuarded +
                ", wrapperLenGuardSemantics=" + wrapperLenGuardSemantics +
                ", controlFlow=" + controlFlow +
                '}';
    }
}
