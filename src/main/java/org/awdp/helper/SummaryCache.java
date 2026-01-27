package org.awdp.helper;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

/**
 * Caches wrapper/passthrough summaries. Summary construction is linear scan only (no CFG).
 */
public final class SummaryCache {
    private final LenUserControlAnalyzer analyzer;
    private final Map<Function, FunctionSummary> cache = new HashMap<>();

    public SummaryCache(LenUserControlAnalyzer analyzer) {
        this.analyzer = analyzer;
    }

    public synchronized FunctionSummary getOrBuild(Function f) {
        if (f == null) {
            return null;
        }
        FunctionSummary got = cache.get(f);
        if (got != null) {
            return got;
        }
        FunctionSummary built = build(f);
        cache.put(f, built);
        return built;
    }

    private FunctionSummary build(Function f) {
        FunctionSummary s = new FunctionSummary(f);
        HighFunction hf = analyzer.decompileCached(f);
        if (hf == null) {
            return s;
        }

        // Linear scan only.
        int callCount = 0;
        boolean hasStore = false;
        boolean sawInputSource = false;
        boolean sawIntParse = false;
        boolean sawScanfFamily = false;
        PcodeOpAST primaryCall = null;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc == PcodeOp.STORE) {
                hasStore = true;
                continue;
            }
            if (opc == PcodeOp.CALL) {
                callCount++;
                String callee = analyzer.resolveCallName(op);
                if (InputSourceUtil.isInputSourceCallName(callee)) {
                    sawInputSource = true;
                    if (InputSourceUtil.isScanfFamilyCallName(callee)) {
                        sawScanfFamily = true;
                    }
                }
                if (InputSourceUtil.isIntParseCallName(callee)) {
                    sawIntParse = true;
                }
                // Choose the call that consumes parameters as the primary one.
                if (primaryCall == null && usesAnyParam(hf, op)) {
                    primaryCall = op;
                }
            }
        }
        s.returnsInputSource = sawInputSource && (sawIntParse || sawScanfFamily);
        if (primaryCall == null || callCount == 0) {
            return s;
        }

        // Wrapper: exactly one primary call, and its args are param or trivial wrappers of param.
        // We allow extra non-primary calls only if they do not consume parameters.
        if (!isOnlyPrimaryCall(hf, primaryCall)) {
            return s;
        }
        if (hasStore) {
            return s;
        }

        boolean ok = true;
        // Pcode CALL inputs: [0]=callee, [1]=arg0, [2]=arg1...
        for (int inIdx = 1; inIdx < primaryCall.getNumInputs(); inIdx++) {
            Varnode arg = primaryCall.getInput(inIdx);
            Integer pIdx = analyzer.reduceToParamIndex(hf, arg);
            if (pIdx == null) {
                ok = false;
                break;
            }
            // wrapperParamIdx -> calleeArgIdx
            s.passthrough.put(pIdx, inIdx - 1);
        }
        if (!ok) {
            return s;
        }
        s.isWrapper = true;

        // Delim-scan hints: scan for local len-like expressions that prove DELIM_SCAN.
        Iterator<PcodeOpAST> it2 = hf.getPcodeOps();
        while (it2 != null && it2.hasNext()) {
            PcodeOpAST op = it2.next();
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_SUB) {
                continue;
            }
            Varnode out = op.getOutput();
            if (out == null) {
                continue;
            }
            analyzer.detectDelimScan(hf, out).ifPresent(proof -> {
                if (proof.bufParamIndex != null) {
                    s.delimScanParams.add(proof.bufParamIndex);
                }
            });
        }
        return s;
    }

    private boolean usesAnyParam(HighFunction hf, PcodeOpAST call) {
        if (hf == null || call == null) {
            return false;
        }
        for (int i = 1; i < call.getNumInputs(); i++) {
            if (analyzer.reduceToParamIndex(hf, call.getInput(i)) != null) {
                return true;
            }
        }
        return false;
    }

    private boolean isOnlyPrimaryCall(HighFunction hf, PcodeOpAST primary) {
        int primaryCount = 0;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            if (op == primary) {
                primaryCount++;
                continue;
            }
            if (usesAnyParam(hf, op)) {
                // More than one param-consuming call => not a simple wrapper.
                return false;
            }
        }
        return primaryCount == 1;
    }
}
