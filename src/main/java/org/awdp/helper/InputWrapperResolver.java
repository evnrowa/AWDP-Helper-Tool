package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/**
 * Resolve lightweight "input wrapper" functions (e.g., read_input(buf, len)).
 *
 * <p>Goal: recognize wrapper calls so we can treat them as WRITE_MEM with correct
 * buffer/length parameter mapping. This is intentionally conservative.
 */
final class InputWrapperResolver {

    static final class WrapperInfo {
        final CanonicalApi canonicalApi;
        final Integer bufParamIndex;
        final Integer lenParamIndex;
        final String innerCallee;
        final boolean lenNonZeroGuarded;
        final NullWriteKind nullWriteKind;
        final NullWriteSource nullWriteSource;
        final EvidenceQuality nullWriteQuality;
        final ProofResult nullWriteProof;

        WrapperInfo(CanonicalApi canonicalApi,
                    Integer bufParamIndex,
                    Integer lenParamIndex,
                    String innerCallee,
                    boolean lenNonZeroGuarded,
                    NullWriteKind nullWriteKind,
                    NullWriteSource nullWriteSource,
                    EvidenceQuality nullWriteQuality,
                    ProofResult nullWriteProof) {
            this.canonicalApi = canonicalApi != null ? canonicalApi : CanonicalApi.OTHER;
            this.bufParamIndex = bufParamIndex;
            this.lenParamIndex = lenParamIndex;
            this.innerCallee = innerCallee;
            this.lenNonZeroGuarded = lenNonZeroGuarded;
            this.nullWriteKind = nullWriteKind != null ? nullWriteKind : NullWriteKind.NONE;
            this.nullWriteSource = nullWriteSource != null ? nullWriteSource : NullWriteSource.UNKNOWN;
            this.nullWriteQuality = nullWriteQuality != null ? nullWriteQuality : EvidenceQuality.unresolved();
            this.nullWriteProof = nullWriteProof != null ? nullWriteProof : ProofResult.UNKNOWN;
        }
    }

    private final Program program;
    private final DecompInterface decomp;
    private final PointerSliceAnalyzer pointerSliceAnalyzer;
    private final Map<Function, WrapperInfo> cache = new HashMap<>();
    private final Set<Function> misses = new HashSet<>();

    InputWrapperResolver(Program program) {
        this.program = program;
        this.decomp = new DecompInterface();
        this.pointerSliceAnalyzer = new PointerSliceAnalyzer(program);
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        if (program != null) {
            decomp.openProgram(program);
        }
    }

    WrapperInfo resolve(Function function) {
        if (function == null) {
            return null;
        }
        WrapperInfo hit = cache.get(function);
        if (hit != null) {
            return hit;
        }
        if (misses.contains(function)) {
            return null;
        }

        HighFunction hf = decompile(function);
        if (hf == null) {
            misses.add(function);
            return null;
        }

        WrapperInfo info = analyzeWrapper(function, hf);
        if (info == null) {
            misses.add(function);
            return null;
        }
        cache.put(function, info);
        return info;
    }

    boolean isInputWrapperCandidate(Function function) {
        if (function == null) {
            return false;
        }
        HighFunction hf = decompile(function);
        if (hf == null) {
            return false;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = CallsiteClassifier.resolveRawCalleeName(program, op);
            if (callee != null && InputSourceUtil.isInputSourceCallName(callee)) {
                return true;
            }
        }
        return false;
    }

    private HighFunction decompile(Function f) {
        try {
            DecompileResults res = decomp.decompileFunction(f, 60, ghidra.util.task.TaskMonitor.DUMMY);
            return res.getHighFunction();
        } catch (Exception ex) {
            return null;
        }
    }

    private WrapperInfo analyzeWrapper(Function function, HighFunction hf) {
        PcodeOpAST primary = null;
        String primaryName = null;
        Integer bufParamIndex = null;
        Integer lenParamIndex = null;

        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = CallsiteClassifier.resolveRawCalleeName(program, op);
            if (callee == null) {
                continue;
            }
            if (InputSourceUtil.isInputSourceCallName(callee)) {
                WrapperArgs wa = mapWrapperArgs(hf, op, callee);
                if (wa == null || wa.bufParamIndex == null) {
                    wa = fallbackParams(function, hf);
                    if (wa == null || wa.bufParamIndex == null) {
                        return null;
                    }
                }
                if (primary == null) {
                    primary = op;
                    primaryName = callee;
                    bufParamIndex = wa.bufParamIndex;
                    lenParamIndex = wa.lenParamIndex;
                } else {
                    if (bufParamIndex == null || !bufParamIndex.equals(wa.bufParamIndex)) {
                        return null;
                    }
                    if (lenParamIndex != null && wa.lenParamIndex != null && !lenParamIndex.equals(wa.lenParamIndex)) {
                        return null;
                    }
                }
                continue;
            }

            if (usesAnyParam(hf, op)) {
                return null;
            }
        }

        if (primary == null || primaryName == null || bufParamIndex == null) {
            return null;
        }

        CanonicalApi canon = CallsiteClassifier.canonicalize(primaryName);
        if (canon == CanonicalApi.OTHER) {
            return null;
        }
        NullWriteEvidence nwd = null;
        if (lenParamIndex == null) {
            InferredLen inferred = inferLenParamFromNullWrite(hf, bufParamIndex);
            if (inferred != null) {
                lenParamIndex = inferred.lenParamIndex;
                nwd = inferred.evidence;
            }
        }
        boolean lenNonZeroGuarded = lenParamIndex != null && hasNonZeroLenGuard(hf, lenParamIndex);
        if (nwd == null) {
            nwd = detectNullWriteEvidence(hf, bufParamIndex, lenParamIndex);
            if (nwd.kind == NullWriteKind.NONE && lenParamIndex == null) {
                nwd = detectImplicitLenNullWriteEvidence(hf, bufParamIndex);
            }
        }
        return new WrapperInfo(canon,
                bufParamIndex,
                lenParamIndex,
                primaryName,
                lenNonZeroGuarded,
                nwd.kind,
                nwd.source,
                nwd.quality,
                nwd.proof);
    }

    private static final class WrapperArgs {
        final Integer bufParamIndex;
        final Integer lenParamIndex;

        WrapperArgs(Integer bufParamIndex, Integer lenParamIndex) {
            this.bufParamIndex = bufParamIndex;
            this.lenParamIndex = lenParamIndex;
        }
    }

    private WrapperArgs mapWrapperArgs(HighFunction hf, PcodeOpAST callOp, String callee) {
        if (hf == null || callOp == null || callee == null) {
            return null;
        }
        Map<Long, Integer> stackParamMap = buildParamStackSlotMap(hf);
        Integer bufIdx = null;
        for (Integer argIdx : InputSourceUtil.inputBufferArgIndices(callOp, callee)) {
            if (argIdx == null || callOp.getNumInputs() <= argIdx) {
                continue;
            }
            Integer p = resolveParamIndexFromArg(hf, callOp.getInput(argIdx), stackParamMap);
            if (p == null) {
                return null;
            }
            bufIdx = p;
            break;
        }
        Integer lenIdx = null;
        Integer sizeArgIdx = InputSourceUtil.inputSizeArgIndex(callee);
        if (sizeArgIdx != null && callOp.getNumInputs() > sizeArgIdx) {
            lenIdx = resolveParamIndexFromArg(hf, callOp.getInput(sizeArgIdx), stackParamMap);
        }
        return new WrapperArgs(bufIdx, lenIdx);
    }

    private static final class NullWriteEvidence {
        final NullWriteKind kind;
        final NullWriteSource source;
        final EvidenceQuality quality;
        final ProofResult proof;

        NullWriteEvidence(NullWriteKind kind, NullWriteSource source, EvidenceQuality quality, ProofResult proof) {
            this.kind = kind != null ? kind : NullWriteKind.NONE;
            this.source = source != null ? source : NullWriteSource.UNKNOWN;
            this.quality = quality != null ? quality : EvidenceQuality.unresolved();
            this.proof = proof != null ? proof : ProofResult.UNKNOWN;
        }
    }

    private static final class InferredLen {
        final Integer lenParamIndex;
        final NullWriteEvidence evidence;

        InferredLen(Integer lenParamIndex, NullWriteEvidence evidence) {
            this.lenParamIndex = lenParamIndex;
            this.evidence = evidence;
        }
    }

    private InferredLen inferLenParamFromNullWrite(HighFunction hf, Integer bufParamIndex) {
        if (hf == null || bufParamIndex == null) {
            return null;
        }
        int paramCount = 0;
        if (hf.getLocalSymbolMap() != null) {
            Iterator<ghidra.program.model.pcode.HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
            while (it != null && it.hasNext()) {
                ghidra.program.model.pcode.HighSymbol sym = it.next();
                if (sym != null && sym.isParameter()) {
                    int idx = sym.getCategoryIndex() + 1;
                    if (idx > paramCount) {
                        paramCount = idx;
                    }
                }
            }
        }
        if (paramCount <= 0 && hf.getFunction() != null) {
            paramCount = hf.getFunction().getParameterCount();
        }
        if (paramCount <= 0) {
            return null;
        }
        for (int cand = 0; cand < paramCount; cand++) {
            if (cand == bufParamIndex) {
                continue;
            }
            Map<Long, Integer> stackParamMap = buildParamStackSlotMap(hf);
            boolean hasBuf = stackParamMap.containsValue(bufParamIndex);
            boolean hasLen = stackParamMap.containsValue(cand);
            if (stackParamMap.isEmpty() || !hasBuf || !hasLen) {
                Map<Long, Integer> inferred = inferWrapperStackParamMap(hf, bufParamIndex, cand);
                if (!inferred.isEmpty()) {
                    if (stackParamMap.isEmpty()) {
                        stackParamMap = inferred;
                    } else {
                        for (Map.Entry<Long, Integer> entry : inferred.entrySet()) {
                            stackParamMap.putIfAbsent(entry.getKey(), entry.getValue());
                        }
                    }
                }
            }
            Iterator<PcodeOpAST> it = hf.getPcodeOps();
            while (it != null && it.hasNext()) {
                PcodeOpAST op = it.next();
                if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                    continue;
                }
                Varnode addr = op.getInput(1);
                Varnode val = op.getInput(2);
                if (!isConstZero(val)) {
                    continue;
                }
                NullWriteKind kind = matchNullWriteAddr(hf, addr, bufParamIndex, cand, stackParamMap);
                if (kind == NullWriteKind.NONE) {
                    kind = detectLoopBoundNullWriteKind(hf, addr, bufParamIndex, cand, stackParamMap);
                }
                if (kind != NullWriteKind.NONE) {
                    ProofResult proof = org.awdp.helper.solver.LightSolver.proveNullWriteOob(
                            hf, bufParamIndex, cand, kind, NullWriteSource.DIRECT_ADDR, stackParamMap);
                    NullWriteEvidence ev = new NullWriteEvidence(kind, NullWriteSource.DIRECT_ADDR, EvidenceQuality.strong(), proof);
                    return new InferredLen(cand, ev);
                }
            }
        }
        return null;
    }

    private NullWriteEvidence detectNullWriteEvidence(HighFunction hf, Integer bufParamIndex, Integer lenParamIndex) {
        if (hf == null || bufParamIndex == null || lenParamIndex == null) {
            return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
        }
        Map<Long, Integer> stackParamMap = buildParamStackSlotMap(hf);
        boolean hasBuf = stackParamMap.containsValue(bufParamIndex);
        boolean hasLen = stackParamMap.containsValue(lenParamIndex);
        if (stackParamMap.isEmpty() || !hasBuf || !hasLen) {
            Map<Long, Integer> inferred = inferWrapperStackParamMap(hf, bufParamIndex, lenParamIndex);
            if (!inferred.isEmpty()) {
                if (stackParamMap.isEmpty()) {
                    stackParamMap = inferred;
                } else {
                    for (Map.Entry<Long, Integer> entry : inferred.entrySet()) {
                        stackParamMap.putIfAbsent(entry.getKey(), entry.getValue());
                    }
                }
            }
        }
        if (DebugGate.enabled("heap.wrapper")) {
            DebugGate.logf("heap.wrapper",
                    "nullWrite scan fn=%s bufParam=%s lenParam=%s stackMap=%s",
                    hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                    bufParamIndex,
                    lenParamIndex,
                    stackParamMap);
        }
        NullWriteEvidence readRet = detectReadReturnNullWrite(hf, bufParamIndex, lenParamIndex, stackParamMap);
        if (readRet.kind != NullWriteKind.NONE) {
            return readRet;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (!isConstZero(val)) {
                continue;
            }
            NullWriteKind kind = matchNullWriteAddr(hf, addr, bufParamIndex, lenParamIndex, stackParamMap);
            if (kind != NullWriteKind.NONE) {
                if (DebugGate.enabled("heap.wrapper")) {
                    DebugGate.logf("heap.wrapper",
                            "nullWrite matched fn=%s kind=%s via direct addr=%s",
                            hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                            kind,
                            addr);
                }
                ProofResult proof = org.awdp.helper.solver.LightSolver.proveNullWriteOob(
                        hf, bufParamIndex, lenParamIndex, kind, NullWriteSource.DIRECT_ADDR, stackParamMap);
                return new NullWriteEvidence(kind, NullWriteSource.DIRECT_ADDR, EvidenceQuality.strong(), proof);
            }
            NullWriteKind loopKind = detectLoopBoundNullWriteKind(hf, addr, bufParamIndex, lenParamIndex, stackParamMap);
            if (loopKind != NullWriteKind.NONE) {
                if (DebugGate.enabled("heap.wrapper")) {
                    DebugGate.logf("heap.wrapper",
                            "nullWrite matched fn=%s kind=%s via loop addr=%s",
                            hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                            loopKind,
                            addr);
                }
                ProofResult proof = org.awdp.helper.solver.LightSolver.proveNullWriteOob(
                        hf, bufParamIndex, lenParamIndex, loopKind, NullWriteSource.IDX_LOOP, stackParamMap);
                return new NullWriteEvidence(loopKind, NullWriteSource.IDX_LOOP, EvidenceQuality.strong(), proof);
            }
            if (isDerivedFromParam(hf, addr, bufParamIndex, 4, stackParamMap)
                    && isDerivedFromParam(hf, addr, lenParamIndex, 4, stackParamMap)) {
                if (DebugGate.enabled("heap.wrapper")) {
                    DebugGate.logf("heap.wrapper",
                            "nullWrite matched fn=%s kind=AT_LEN via param usage addr=%s",
                            hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                            addr);
                }
                ProofResult proof = org.awdp.helper.solver.LightSolver.proveNullWriteOob(hf, bufParamIndex, lenParamIndex,
                        NullWriteKind.AT_LEN, NullWriteSource.DIRECT_ADDR, stackParamMap);
                return new NullWriteEvidence(NullWriteKind.AT_LEN, NullWriteSource.DIRECT_ADDR, EvidenceQuality.weak(), proof);
            }
        }
        NullWriteEvidence ptrScan = detectPtrScanNullWrite(hf, bufParamIndex, lenParamIndex, stackParamMap);
        if (ptrScan.kind != NullWriteKind.NONE) {
            return ptrScan;
        }
        return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
    }

    private NullWriteEvidence detectImplicitLenNullWriteEvidence(HighFunction hf, Integer bufParamIndex) {
        if (hf == null || bufParamIndex == null) {
            return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
        }
        Map<Long, Integer> stackParamMap = buildParamStackSlotMap(hf);
        boolean hasPtrInc = hasPtrIncrementOnBuf(hf, bufParamIndex, stackParamMap);
        boolean hasIndexedStore = hasIndexedStoreToBuf(hf, bufParamIndex, stackParamMap);
        if (!hasPtrInc && !hasIndexedStore) {
            return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (!isConstZero(val)) {
                continue;
            }
            if (addrUsesBufAndAnyIndex(hf, addr, bufParamIndex, stackParamMap)) {
                return new NullWriteEvidence(NullWriteKind.AT_LEN, NullWriteSource.IMPLICIT_LEN,
                        EvidenceQuality.weak(), ProofResult.UNKNOWN);
            }
        }
        return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
    }

    private NullWriteEvidence detectReadReturnNullWrite(HighFunction hf,
                                                        int bufParamIndex,
                                                        int lenParamIndex,
                                                        Map<Long, Integer> stackParamMap) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = CallsiteClassifier.resolveRawCalleeName(program, op);
            if (callee == null || !"read".equalsIgnoreCase(callee)) {
                continue;
            }
            Varnode ret = op.getOutput();
            if (ret == null) {
                continue;
            }
            Integer bufIdx = null;
            for (Integer idx : InputSourceUtil.inputBufferArgIndices(op, callee)) {
                bufIdx = idx;
                break;
            }
            if (bufIdx == null || op.getNumInputs() <= bufIdx) {
                continue;
            }
            Varnode bufArg = op.getInput(bufIdx);
            NullWriteEvidence ev = matchReadRetNullWrite(hf, bufArg, ret, bufParamIndex, lenParamIndex, stackParamMap);
            if (ev.kind != NullWriteKind.NONE) {
                return ev;
            }
        }
        return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
    }

    private NullWriteEvidence matchReadRetNullWrite(HighFunction hf,
                                                    Varnode bufArg,
                                                    Varnode ret,
                                                    int bufParamIndex,
                                                    int lenParamIndex,
                                                    Map<Long, Integer> stackParamMap) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (!isConstZero(val)) {
                continue;
            }
            NullWriteKind kind = matchBufPlusVar(hf, addr, bufArg, ret, bufParamIndex, lenParamIndex, stackParamMap);
            if (kind != NullWriteKind.NONE) {
                ProofResult proof = ProofResult.PROVED_OOB;
                return new NullWriteEvidence(kind, NullWriteSource.READ_RET, EvidenceQuality.strong(), proof);
            }
        }
        return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
    }

    private NullWriteKind matchBufPlusVar(HighFunction hf,
                                          Varnode addr,
                                          Varnode bufArg,
                                          Varnode var,
                                          int bufParamIndex,
                                          int lenParamIndex,
                                          Map<Long, Integer> stackParamMap) {
        if (addr == null || var == null) {
            return NullWriteKind.NONE;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, 3);
        if (cur == null || cur.getDef() == null) {
            return NullWriteKind.NONE;
        }
        PcodeOp def = cur.getDef();
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if (exprUsesVar(a, var) && exprUsesBuf(hf, b, bufArg, bufParamIndex, stackParamMap)) {
                return kindFromOffset(0L);
            }
            if (exprUsesVar(b, var) && exprUsesBuf(hf, a, bufArg, bufParamIndex, stackParamMap)) {
                return kindFromOffset(0L);
            }
            Long c = constSigned(a);
            if (c != null && exprUsesVar(b, var) && exprUsesBuf(hf, a, bufArg, bufParamIndex, stackParamMap)) {
                return kindFromOffset(c);
            }
            c = constSigned(b);
            if (c != null && exprUsesVar(a, var) && exprUsesBuf(hf, b, bufArg, bufParamIndex, stackParamMap)) {
                return kindFromOffset(c);
            }
        }
        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = def.getInput(0);
            Varnode idx = def.getInput(1);
            Varnode scale = def.getInput(2);
            if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                return NullWriteKind.NONE;
            }
            if (exprUsesBuf(hf, base, bufArg, bufParamIndex, stackParamMap) && exprUsesVar(idx, var)) {
                return NullWriteKind.AT_LEN;
            }
        }
        return NullWriteKind.NONE;
    }

    private boolean exprUsesBuf(HighFunction hf,
                                Varnode expr,
                                Varnode bufArg,
                                int bufParamIndex,
                                Map<Long, Integer> stackParamMap) {
        if (expr == null) {
            return false;
        }
        if (bufArg != null && VarnodeFlowUtil.flowsFrom(expr, bufArg, 2)) {
            return true;
        }
        return isDerivedFromParam(hf, expr, bufParamIndex, 2, stackParamMap);
    }

    private boolean exprUsesVar(Varnode expr, Varnode var) {
        if (expr == null || var == null) {
            return false;
        }
        return VarnodeFlowUtil.flowsFrom(expr, var, 2) || VarnodeFlowUtil.flowsFrom(var, expr, 2);
    }

    private NullWriteEvidence detectPtrScanNullWrite(HighFunction hf,
                                                     int bufParamIndex,
                                                     int lenParamIndex,
                                                     Map<Long, Integer> stackParamMap) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (!isConstZero(val)) {
                continue;
            }
            if (isDerivedFromParam(hf, addr, bufParamIndex, 3, stackParamMap)) {
                NullWriteKind kind = NullWriteKind.AT_LEN;
                ProofResult proof = WrapperConstraintSolver.proveNullWriteOob(hf, bufParamIndex, lenParamIndex, kind, NullWriteSource.PTR_SCAN, stackParamMap);
                return new NullWriteEvidence(kind, NullWriteSource.PTR_SCAN, EvidenceQuality.weak(), proof);
            }
        }
        return new NullWriteEvidence(NullWriteKind.NONE, NullWriteSource.UNKNOWN, EvidenceQuality.unresolved(), ProofResult.UNKNOWN);
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private NullWriteKind matchNullWriteAddr(HighFunction hf, Varnode addr, int bufParamIndex, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, 3);
        if (cur == null) {
            return NullWriteKind.NONE;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return NullWriteKind.NONE;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            return matchBufPlusLen(hf, a, b, bufParamIndex, lenParamIndex, stackParamMap);
        }
        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = def.getInput(0);
            Varnode idx = def.getInput(1);
            Varnode scale = def.getInput(2);
            if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                return NullWriteKind.NONE;
            }
            if (isDerivedFromParam(hf, base, bufParamIndex, 3, stackParamMap)) {
                Long off = constOffsetFromLen(hf, idx, lenParamIndex, 3, stackParamMap);
                if (off != null) {
                    return kindFromOffset(off);
                }
                if (isDerivedFromParam(hf, idx, lenParamIndex, 3, stackParamMap)) {
                    return NullWriteKind.AT_LEN;
                }
            }
        }
        return NullWriteKind.NONE;
    }

    private NullWriteKind matchBufPlusLen(HighFunction hf, Varnode a, Varnode b, int bufParamIndex, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        if (isDerivedFromParam(hf, a, bufParamIndex, 3, stackParamMap)) {
            Long off = constOffsetFromLen(hf, b, lenParamIndex, 3, stackParamMap);
            if (off != null) {
                return kindFromOffset(off);
            }
            if (isDerivedFromParam(hf, b, lenParamIndex, 3, stackParamMap)) {
                return NullWriteKind.AT_LEN;
            }
        }
        if (isDerivedFromParam(hf, b, bufParamIndex, 3, stackParamMap)) {
            Long off = constOffsetFromLen(hf, a, lenParamIndex, 3, stackParamMap);
            if (off != null) {
                return kindFromOffset(off);
            }
            if (isDerivedFromParam(hf, a, lenParamIndex, 3, stackParamMap)) {
                return NullWriteKind.AT_LEN;
            }
        }
        return NullWriteKind.NONE;
    }

    private static NullWriteKind kindFromOffset(Long off) {
        if (off == null) {
            return NullWriteKind.NONE;
        }
        if (off == 0) {
            return NullWriteKind.AT_LEN;
        }
        if (off == -1) {
            return NullWriteKind.AT_LEN_MINUS1;
        }
        return NullWriteKind.NONE;
    }

    private NullWriteKind detectLoopBoundNullWriteKind(HighFunction hf, Varnode addr, int bufParamIndex, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        if (hf == null || addr == null) {
            return NullWriteKind.NONE;
        }
        if (!isDerivedFromParam(hf, addr, bufParamIndex, 4, stackParamMap)) {
            if (DebugGate.enabled("heap.wrapper")) {
                DebugGate.logf("heap.wrapper",
                        "loopNullWrite skip: addr not derived from buf param");
            }
            return NullWriteKind.NONE;
        }
        if (!hasPtrIncrementOnBuf(hf, bufParamIndex, stackParamMap)) {
            if (!hasIndexedStoreToBuf(hf, bufParamIndex, stackParamMap)) {
                if (DebugGate.enabled("heap.wrapper")) {
                    DebugGate.logf("heap.wrapper",
                            "loopNullWrite skip: no ptr increment or indexed store");
                }
                return NullWriteKind.NONE;
            }
        }
        CompareKind ck = findLenCompareKind(hf, lenParamIndex, stackParamMap);
        if (DebugGate.enabled("heap.wrapper")) {
            DebugGate.logf("heap.wrapper", "loopNullWrite compareKind=%s", ck);
        }
        return switch (ck) {
            case LT -> NullWriteKind.AT_LEN;
            case LE, EQ -> NullWriteKind.AT_LEN_PLUS1;
            default -> NullWriteKind.NONE;
        };
    }

    private enum CompareKind { NONE, LT, LE, EQ }

    private CompareKind findLenCompareKind(HighFunction hf, int lenParamIndex, Map<Long, Integer> stackParamMap) {
        if (DebugGate.enabled("heap.wrapper")) {
            Long counterOff = findCounterStackOffset(hf);
            DebugGate.logf("heap.wrapper", "lenCompare counterOff=%s", counterOff);
        }
        CompareKind best = CompareKind.NONE;
        int bestScore = Integer.MIN_VALUE;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            CompareKind ck = compareKind(op.getOpcode());
            if (ck == CompareKind.NONE) {
                continue;
            }
            Varnode in0 = op.getInput(0);
            Varnode in1 = op.getInput(1);
            boolean lenOn0 = constOffsetFromLen(hf, in0, lenParamIndex, 3, stackParamMap) != null;
            boolean lenOn1 = constOffsetFromLen(hf, in1, lenParamIndex, 3, stackParamMap) != null;
            if (!lenOn0 && !lenOn1) {
                continue;
            }
            Varnode other = lenOn0 ? in1 : in0;
            int score = 0;
            if (ck == CompareKind.EQ || ck == CompareKind.LE) {
                score += 2;
            } else if (ck == CompareKind.LT) {
                score += 1;
            }
            Long otherConst = constSigned(VarnodeFlowUtil.unwrapTransparent(other, 2));
            if (otherConst != null && (otherConst == 0 || otherConst == 1)) {
                score -= 2;
            }
            Long otherOff = resolveStackOffsetFromValue(other, op, 2);
            if (otherOff != null) {
                score += 2;
            }
            if (score > bestScore) {
                bestScore = score;
                best = ck;
            }
        }
        return best;
    }

    private static CompareKind compareKind(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_LESS, PcodeOp.INT_SLESS -> CompareKind.LT;
            case PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL -> CompareKind.LE;
            case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL -> CompareKind.EQ;
            default -> CompareKind.NONE;
        };
    }

    private boolean hasPtrIncrementOnBuf(HighFunction hf, int bufParamIndex, Map<Long, Integer> stackParamMap) {
        Set<Long> bufSlots = new HashSet<>();
        if (stackParamMap != null && !stackParamMap.isEmpty()) {
            for (Map.Entry<Long, Integer> entry : stackParamMap.entrySet()) {
                if (entry.getValue() != null && entry.getValue() == bufParamIndex) {
                    bufSlots.add(entry.getKey());
                }
            }
        }
        Long counterOff = findCounterStackOffset(hf);
        if (DebugGate.enabled("heap.wrapper")) {
            DebugGate.logf("heap.wrapper", "ptrInc counterOff=%s", counterOff);
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            if (op.getOpcode() == PcodeOp.INT_ADD) {
                Varnode a = op.getInput(0);
                Varnode b = op.getInput(1);
                if (a == null || b == null) {
                    continue;
                }
                Long c = constSigned(b);
                if (c == null) {
                    c = constSigned(a);
                    a = op.getInput(1);
                }
                if (c == null || c != 1) {
                    continue;
                }
                if (isDerivedFromParam(hf, a, bufParamIndex, 3, stackParamMap)) {
                    return true;
                }
                continue;
            }
            if (op.getOpcode() == PcodeOp.PTRADD && op.getNumInputs() >= 3) {
                Varnode base = op.getInput(0);
                Varnode idx = op.getInput(1);
                Varnode scale = op.getInput(2);
                if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                    continue;
                }
                Long idxConst = constSigned(idx);
                if (idxConst != null && idxConst == 1 && isDerivedFromParam(hf, base, bufParamIndex, 3, stackParamMap)) {
                    return true;
                }
                continue;
            }
            if (op.getOpcode() == PcodeOp.STORE && op.getNumInputs() >= 3 && !bufSlots.isEmpty()) {
                Varnode addr = op.getInput(1);
                if (DebugGate.enabled("heap.wrapper")) {
                    PcodeOp adef = addr != null ? addr.getDef() : null;
                    String in0 = adef != null && adef.getNumInputs() > 0 ? String.valueOf(adef.getInput(0)) : "null";
                    String in1 = adef != null && adef.getNumInputs() > 1 ? String.valueOf(adef.getInput(1)) : "null";
                    String in2 = adef != null && adef.getNumInputs() > 2 ? String.valueOf(adef.getInput(2)) : "null";
                    DebugGate.logf("heap.wrapper",
                            "ptrInc store addr=%s def=%s in0=%s in1=%s in2=%s",
                            addr,
                            adef != null ? adef.getMnemonic() : null,
                            in0,
                            in1,
                            in2);
                }
                Long off = stackOffsetOf(addr, op, true);
                if (off == null || !bufSlots.contains(off)) {
                    if (counterOff != null && addrUsesBufAndIndex(hf, addr, bufParamIndex, counterOff, stackParamMap)) {
                        return true;
                    }
                    continue;
                }
                Varnode val = op.getInput(2);
                Varnode uv = VarnodeFlowUtil.unwrapTransparent(val, 2);
                PcodeOp def = uv != null ? uv.getDef() : null;
                if (def == null) {
                    continue;
                }
                if (def.getOpcode() == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);
                    Long c = constSigned(b);
                    if (c == null) {
                        c = constSigned(a);
                        a = def.getInput(1);
                    }
                    if (c != null && c == 1) {
                        if (isDerivedFromParam(hf, a, bufParamIndex, 2, stackParamMap) || isLoadFromStackOff(a, off)) {
                            return true;
                        }
                    }
                }
                if (def.getOpcode() == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
                    Varnode base = def.getInput(0);
                    Varnode idx = def.getInput(1);
                    Varnode scale = def.getInput(2);
                    if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                        continue;
                    }
                    Long idxConst = constSigned(idx);
                    if (idxConst != null && idxConst == 1) {
                        if (isDerivedFromParam(hf, base, bufParamIndex, 2, stackParamMap) || isLoadFromStackOff(base, off)) {
                            return true;
                        }
                    }
                }
            }
            if (counterOff != null && op.getOpcode() == PcodeOp.STORE && op.getNumInputs() >= 3) {
                Varnode addr = op.getInput(1);
                if (addrUsesBufAndIndex(hf, addr, bufParamIndex, counterOff, stackParamMap)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean hasIndexedStoreToBuf(HighFunction hf, int bufParamIndex, Map<Long, Integer> stackParamMap) {
        if (hf == null) {
            return false;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 2) {
                continue;
            }
            Varnode addr = op.getInput(1);
            if (addrUsesBufAndAnyIndex(hf, addr, bufParamIndex, stackParamMap)) {
                return true;
            }
        }
        return false;
    }

    private boolean addrUsesBufAndAnyIndex(HighFunction hf,
                                           Varnode addr,
                                           int bufParamIndex,
                                           Map<Long, Integer> stackParamMap) {
        if (addr == null) {
            return false;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, 3);
        if (cur == null) {
            return false;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            return addrUsesBufAndAnyIndex(hf, def.getInput(def.getNumInputs() - 1), bufParamIndex, stackParamMap);
        }
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            boolean aBuf = isDerivedFromParam(hf, a, bufParamIndex, 2, stackParamMap);
            boolean bBuf = isDerivedFromParam(hf, b, bufParamIndex, 2, stackParamMap);
            if (aBuf && !isConst(b)) {
                return true;
            }
            if (bBuf && !isConst(a)) {
                return true;
            }
        }
        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = def.getInput(0);
            Varnode idx = def.getInput(1);
            Varnode scale = def.getInput(2);
            if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                return false;
            }
            return isDerivedFromParam(hf, base, bufParamIndex, 2, stackParamMap) && !isConst(idx);
        }
        return false;
    }

    private static boolean isConst(Varnode vn) {
        return vn != null && vn.isConstant();
    }

    private boolean isLoadFromStackOff(Varnode vn, Long off) {
        if (vn == null || off == null) {
            return false;
        }
        PcodeOp def = vn.getDef();
        if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            Long aoff = stackOffsetOf(def.getInput(1), def, true);
            return aoff != null && aoff.equals(off);
        }
        return false;
    }

    private boolean addrUsesBufAndIndex(HighFunction hf,
                                        Varnode addr,
                                        int bufParamIndex,
                                        Long idxOff,
                                        Map<Long, Integer> stackParamMap) {
        if (addr == null || idxOff == null) {
            return false;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, 3);
        if (cur == null) {
            return false;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long offA = resolveStackOffsetFromValue(a, def, 2);
            Long offB = resolveStackOffsetFromValue(b, def, 2);
            if (isDerivedFromParam(hf, a, bufParamIndex, 2, stackParamMap) && idxOff.equals(offB)) {
                return true;
            }
            if (isDerivedFromParam(hf, b, bufParamIndex, 2, stackParamMap) && idxOff.equals(offA)) {
                return true;
            }
        }
        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = def.getInput(0);
            Varnode idx = def.getInput(1);
            Varnode scale = def.getInput(2);
            if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
                return false;
            }
            Long offIdx = resolveStackOffsetFromValue(idx, def, 2);
            return isDerivedFromParam(hf, base, bufParamIndex, 2, stackParamMap) && idxOff.equals(offIdx);
        }
        return false;
    }

    private boolean isDerivedFromParam(HighFunction hf, Varnode vn, int paramIndex, int depth, Map<Long, Integer> stackParamMap) {
        if (vn == null || depth < 0) {
            return false;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(vn, 2);
        if (cur == null) {
            return false;
        }
        if (isParamVar(hf, cur, paramIndex, stackParamMap)) {
            return true;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        if (def.getOpcode() == PcodeOp.LOAD && isLoadOfParamStack(def, paramIndex, stackParamMap)) {
            return true;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD || opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (isDerivedFromParam(hf, def.getInput(i), paramIndex, depth - 1, stackParamMap)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isParamVar(HighFunction hf, Varnode vn, int paramIndex, Map<Long, Integer> stackParamMap) {
        if (vn == null || vn.getHigh() == null) {
            if (hf != null) {
                Integer idx = LenUserControlAnalyzer.getParamIndex(hf, vn);
                return idx != null && idx == paramIndex;
            }
            return false;
        }
        if ((vn.getHigh() instanceof HighParam hp) && hp.getSlot() == paramIndex) {
            return true;
        }
        if (hf != null) {
            Integer idx = LenUserControlAnalyzer.getParamIndex(hf, vn);
            if (idx != null && idx == paramIndex) {
                return true;
            }
        }
        if (stackParamMap != null) {
            Long stackOff = stackOffsetOf(vn, null, false);
            if (stackOff != null) {
                Integer p = stackParamMap.get(stackOff);
                return p != null && p == paramIndex;
            }
        }
        return false;
    }

    private Long constOffsetFromLen(HighFunction hf, Varnode expr, int lenParamIndex, int depth, Map<Long, Integer> stackParamMap) {
        if (expr == null || depth < 0) {
            return null;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(expr, 2);
        if (cur == null) {
            return null;
        }
        if (isParamVar(hf, cur, lenParamIndex, stackParamMap)) {
            return 0L;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        if (def.getOpcode() == PcodeOp.LOAD && isLoadOfParamStack(def, lenParamIndex, stackParamMap)) {
            return 0L;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long c = constSigned(b);
            if (c != null) {
                Long base = constOffsetFromLen(hf, a, lenParamIndex, depth - 1, stackParamMap);
                return base != null ? base + c : null;
            }
            c = constSigned(a);
            if (c != null) {
                Long base = constOffsetFromLen(hf, b, lenParamIndex, depth - 1, stackParamMap);
                return base != null ? base + c : null;
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long c = constSigned(b);
            if (c != null) {
                Long base = constOffsetFromLen(hf, a, lenParamIndex, depth - 1, stackParamMap);
                return base != null ? base - c : null;
            }
        }
        return null;
    }

    private boolean isLoadOfParamStack(PcodeOp def, int paramIndex, Map<Long, Integer> stackParamMap) {
        if (def == null || def.getNumInputs() < 2 || stackParamMap == null) {
            return false;
        }
        Varnode addr = def.getInput(1);
        Long off = stackOffsetOf(addr, def, true);
        if (off == null) {
            return false;
        }
        Integer p = stackParamMap.get(off);
        return p != null && p == paramIndex;
    }

    private Map<Long, Integer> inferWrapperStackParamMap(HighFunction hf, int bufParamIndex, int lenParamIndex) {
        Map<Long, Integer> out = new HashMap<>();
        if (hf == null) {
            return out;
        }
        Long bufOff = findBufStackOffsetFromInput(hf);
        Long counterOff = findCounterStackOffset(hf);
        Long lenOff = findLenStackOffsetFromCompare(hf, counterOff, bufOff);
        if (lenOff == null) {
            lenOff = findLenStackOffsetFromZeroGuard(hf, bufOff);
        }
        if (bufOff != null) {
            out.put(bufOff, bufParamIndex);
        }
        if (lenOff != null) {
            out.put(lenOff, lenParamIndex);
        }
        return out;
    }

    private Long findBufStackOffsetFromInput(HighFunction hf) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL) {
                continue;
            }
            String callee = CallsiteClassifier.resolveRawCalleeName(program, op);
            if (callee == null || !InputSourceUtil.isInputSourceCallName(callee)) {
                continue;
            }
            for (Integer idx : InputSourceUtil.inputBufferArgIndices(op, callee)) {
                if (idx == null || op.getNumInputs() <= idx) {
                    continue;
                }
                Varnode arg = op.getInput(idx);
                Long off = stackOffsetOf(arg, op, false);
                if (off != null) {
                    return off;
                }
                Varnode uv = VarnodeFlowUtil.unwrapTransparent(arg, 2);
                PcodeOp def = uv != null ? uv.getDef() : null;
                if (def != null && def.getOpcode() == PcodeOp.LOAD) {
                    Long aoff = stackOffsetOf(def.getInput(1), def, true);
                    if (aoff != null) {
                        return aoff;
                    }
                }
            }
        }
        return null;
    }

    private Long findCounterStackOffset(HighFunction hf) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Long off = stackOffsetOf(addr, op, true);
            if (off == null) {
                continue;
            }
            Varnode val = op.getInput(2);
            Varnode uv = VarnodeFlowUtil.unwrapTransparent(val, 2);
            PcodeOp def = uv != null ? uv.getDef() : null;
            if (def == null || def.getOpcode() != PcodeOp.INT_ADD) {
                continue;
            }
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Long c = constSigned(b);
            if (c == null) {
                c = constSigned(a);
                a = def.getInput(1);
            }
            if (c == null || c != 1) {
                continue;
            }
            Long srcOff = stackOffsetOf(a, def, false);
            if (srcOff != null && srcOff.equals(off)) {
                return off;
            }
        }
        return null;
    }

    private Long findLenStackOffsetFromCompare(HighFunction hf, Long counterOff, Long bufOff) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            if (compareKind(op.getOpcode()) == CompareKind.NONE) {
                continue;
            }
            Varnode in0 = op.getInput(0);
            Varnode in1 = op.getInput(1);
            Long off0 = resolveStackOffsetFromValue(in0, op, 3);
            Long off1 = resolveStackOffsetFromValue(in1, op, 3);
            if (counterOff != null && counterOff.equals(off0) && off1 != null) {
                return off1;
            }
            if (counterOff != null && counterOff.equals(off1) && off0 != null) {
                return off0;
            }
            if (counterOff == null) {
                if (off0 != null && (bufOff == null || !bufOff.equals(off0)) && off1 != null) {
                    return off0;
                }
                if (off1 != null && (bufOff == null || !bufOff.equals(off1)) && off0 != null) {
                    return off1;
                }
            }
        }
        return null;
    }

    private Long findLenStackOffsetFromZeroGuard(HighFunction hf, Long bufOff) {
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            if (compareKind(op.getOpcode()) == CompareKind.NONE) {
                continue;
            }
            Varnode in0 = op.getInput(0);
            Varnode in1 = op.getInput(1);
            Long c0 = constSigned(VarnodeFlowUtil.unwrapTransparent(in0, 2));
            Long c1 = constSigned(VarnodeFlowUtil.unwrapTransparent(in1, 2));
            if (c0 != null && (c0 == 0 || c0 == 1)) {
                Long off = resolveStackOffsetFromValue(in1, op, 3);
                if (DebugGate.enabled("heap.wrapper")) {
                    PcodeOp def = in1 != null ? in1.getDef() : null;
                    Integer pIdx = in1 != null ? LenUserControlAnalyzer.getParamIndex(hf, in1) : null;
                    DebugGate.logf("heap.wrapper",
                            "zeroGuard cmp=%s const=%s other=%s off=%s def=%s pIdx=%s",
                            op.getSeqnum(),
                            c0,
                            in1,
                            off,
                            def != null ? def.getMnemonic() : null,
                            pIdx);
                }
                if (off != null && (bufOff == null || !bufOff.equals(off))) {
                    return off;
                }
            }
            if (c1 != null && (c1 == 0 || c1 == 1)) {
                Long off = resolveStackOffsetFromValue(in0, op, 3);
                if (DebugGate.enabled("heap.wrapper")) {
                    PcodeOp def = in0 != null ? in0.getDef() : null;
                    Integer pIdx = in0 != null ? LenUserControlAnalyzer.getParamIndex(hf, in0) : null;
                    DebugGate.logf("heap.wrapper",
                            "zeroGuard cmp=%s const=%s other=%s off=%s def=%s pIdx=%s",
                            op.getSeqnum(),
                            c1,
                            in0,
                            off,
                            def != null ? def.getMnemonic() : null,
                            pIdx);
                }
                if (off != null && (bufOff == null || !bufOff.equals(off))) {
                    return off;
                }
            }
        }
        return null;
    }

    private static Varnode loadAddrOf(Varnode vn) {
        Varnode uv = VarnodeFlowUtil.unwrapTransparent(vn, 2);
        PcodeOp def = uv != null ? uv.getDef() : null;
        if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            return def.getInput(1);
        }
        return null;
    }

    private Long resolveStackOffsetFromValue(Varnode vn, PcodeOp contextOp, int depth) {
        if (vn == null || depth < 0) {
            return null;
        }
        Varnode uv = VarnodeFlowUtil.unwrapTransparent(vn, 2);
        Long off = stackOffsetOf(uv, contextOp, false);
        if (off != null) {
            return off;
        }
        PcodeOp def = uv != null ? uv.getDef() : null;
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            return stackOffsetOf(def.getInput(1), def, true);
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT
                || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return resolveStackOffsetFromValue(def.getInput(def.getNumInputs() - 1), def, depth - 1);
        }
        return null;
    }

    private static Long constSigned(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        long signed = bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
        return signed;
    }

    private boolean usesAnyParam(HighFunction hf, PcodeOpAST callOp) {
        if (hf == null || callOp == null) {
            return false;
        }
        for (int i = 1; i < callOp.getNumInputs(); i++) {
            if (reduceToParamIndex(hf, callOp.getInput(i)) != null) {
                return true;
            }
        }
        return false;
    }

    private Integer reduceToParamIndex(HighFunction hf, Varnode v) {
        if (hf == null || v == null) {
            return null;
        }
        Varnode cur = v;
        int steps = 0;
        while (cur != null && steps++ < 16) {
            Integer idx = LenUserControlAnalyzer.getParamIndex(hf, cur);
            if (idx != null) {
                return idx;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                continue;
            }
            return null;
        }
        return null;
    }

    private Map<Long, Integer> buildParamStackSlotMap(HighFunction hf) {
        Map<Long, Integer> out = new HashMap<>();
        if (hf == null) {
            return out;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc == PcodeOp.STORE && op.getNumInputs() >= 3) {
                Varnode addr = op.getInput(1);
                Varnode val = op.getInput(2);
                Integer pIdx = reduceToParamIndex(hf, val);
                if (pIdx == null) {
                    if (DebugGate.enabled("heap.wrapper")) {
                        PcodeOp vdef = val != null ? val.getDef() : null;
                        DebugGate.logf("heap.wrapper",
                                "paramStackMap skip store addr=%s val=%s def=%s",
                                addr,
                                val,
                                vdef != null ? vdef.getOpcode() : null);
                    }
                    continue;
                }
                Long off = stackOffsetOf(addr, op, true);
                if (DebugGate.enabled("heap.wrapper")) {
                    DebugGate.logf("heap.wrapper",
                            "paramStackMap store addr=%s off=%s val=%s pIdx=%s",
                            addr,
                            off,
                            val,
                            pIdx);
                }
                if (off != null) {
                    out.put(off, pIdx);
                }
                continue;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT
                    || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                Varnode outVn = op.getOutput();
                if (outVn == null) {
                    continue;
                }
                Long off = stackOffsetOf(outVn, op, false);
                if (off == null) {
                    continue;
                }
                Varnode in = op.getInput(op.getNumInputs() - 1);
                Integer pIdx = reduceToParamIndex(hf, in);
                if (pIdx != null) {
                    out.put(off, pIdx);
                }
            }
        }
        return out;
    }

    private Integer resolveParamIndexFromArg(HighFunction hf, Varnode arg, Map<Long, Integer> stackParamMap) {
        if (hf == null || arg == null) {
            return null;
        }
        Integer direct = reduceToParamIndex(hf, arg);
        if (direct != null) {
            return direct;
        }
        Varnode uv = VarnodeFlowUtil.unwrapTransparent(arg, 2);
        Integer uvDirect = reduceToParamIndex(hf, uv);
        if (uvDirect != null) {
            return uvDirect;
        }
        if (stackParamMap != null && !stackParamMap.isEmpty()) {
            Long off = stackOffsetOf(uv, null, false);
            if (off != null) {
                Integer idx = stackParamMap.get(off);
                if (idx != null) {
                    return idx;
                }
            }
            PcodeOp def = uv != null ? uv.getDef() : null;
            if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addr = def.getInput(1);
                Long aoff = stackOffsetOf(addr, def, true);
                if (aoff != null) {
                    Integer idx = stackParamMap.get(aoff);
                    if (idx != null) {
                        return idx;
                    }
                }
            }
        }
        return null;
    }

    boolean hasNonZeroLenGuard(HighFunction hf, Integer lenParamIndex) {
        if (hf == null || lenParamIndex == null) {
            return false;
        }
        Set<Long> paramStackSlots = findParamStackSlots(hf, lenParamIndex);
        if (DebugGate.enabled("heap.nonreg")) {
            DebugGate.logf("heap.nonreg",
                    "wrapperGuard scan fn=%s lenParam=%s stackSlots=%s",
                    hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                    lenParamIndex,
                    paramStackSlots);
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 2) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.INT_NOTEQUAL && opc != PcodeOp.INT_EQUAL
                    && opc != PcodeOp.INT_LESS && opc != PcodeOp.INT_SLESS
                    && opc != PcodeOp.INT_LESSEQUAL && opc != PcodeOp.INT_SLESSEQUAL) {
                continue;
            }
            Varnode in0 = op.getInput(0);
            Varnode in1 = op.getInput(1);
            boolean m0 = matchesLenParam(hf, in0, lenParamIndex, paramStackSlots);
            boolean m1 = matchesLenParam(hf, in1, lenParamIndex, paramStackSlots);
            if (!m0 && !m1) {
                continue;
            }
            Varnode other = m0 ? in1 : in0;
            other = VarnodeFlowUtil.unwrapTransparent(other, 2);
            if (other != null && other.isConstant()) {
                long c = other.getOffset();
                if (c == 0 || c == 1) {
                    if (DebugGate.enabled("heap.nonreg")) {
                        DebugGate.logf("heap.nonreg",
                                "wrapperGuard matched fn=%s opc=%s const=%d",
                                hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                                op.getMnemonic(),
                                c);
                    }
                    return true;
                }
            }
            if (DebugGate.enabled("heap.nonreg")) {
                DebugGate.logf("heap.nonreg",
                        "wrapperGuard near-miss fn=%s opc=%s in0=%s in1=%s",
                        hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
                        op.getMnemonic(),
                        String.valueOf(in0),
                        String.valueOf(in1));
            }
        }
        return false;
    }

    boolean hasNonZeroLenGuard(Function function, Integer lenParamIndex) {
        if (function == null) {
            return false;
        }
        HighFunction hf = decompile(function);
        if (hf == null) {
            return false;
        }
        return hasNonZeroLenGuard(hf, lenParamIndex);
    }

    private Set<Long> findParamStackSlots(HighFunction hf, Integer lenParamIndex) {
        Set<Long> slots = new HashSet<>();
        if (hf == null || lenParamIndex == null) {
            return slots;
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (!lenParamIndex.equals(reduceToParamIndex(hf, val))) {
                continue;
            }
            Long off = stackOffsetOf(addr, op, true);
            if (off != null) {
                slots.add(off);
            }
        }
        it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getNumInputs() < 1) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.COPY && opc != PcodeOp.CAST && opc != PcodeOp.INT_ZEXT
                    && opc != PcodeOp.INT_SEXT && opc != PcodeOp.SUBPIECE) {
                continue;
            }
            Varnode out = op.getOutput();
            if (out == null) {
                continue;
            }
            Long off = stackOffsetOf(out, op, false);
            if (off == null) {
                continue;
            }
            Varnode in = op.getInput(op.getNumInputs() - 1);
            if (lenParamIndex.equals(reduceToParamIndex(hf, in))) {
                slots.add(off);
            }
        }
        return slots;
    }

    private boolean matchesLenParam(HighFunction hf, Varnode v, Integer lenParamIndex, Set<Long> stackSlots) {
        if (hf == null || v == null || lenParamIndex == null) {
            return false;
        }
        Integer p = reduceToParamIndex(hf, v);
        if (lenParamIndex.equals(p)) {
            return true;
        }
        Varnode uv = VarnodeFlowUtil.unwrapTransparent(v, 2);
        if (isStackSlotVar(uv, stackSlots, null)) {
            return true;
        }
        PcodeOp def = uv != null ? uv.getDef() : null;
        if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            Varnode addr = def.getInput(1);
            if (isStackSlotVar(addr, stackSlots, def)) {
                return true;
            }
        }
        if (def != null) {
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT
                    || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                Varnode in = def.getInput(def.getNumInputs() - 1);
                Integer pIdx = reduceToParamIndex(hf, in);
                if (lenParamIndex.equals(pIdx)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isStackSlotVar(Varnode v, Set<Long> stackSlots, PcodeOp contextOp) {
        if (v == null || stackSlots == null || stackSlots.isEmpty()) {
            return false;
        }
        Long off = stackOffsetOf(v, contextOp, false);
        return off != null && stackSlots.contains(off);
    }

    private Long stackOffsetOf(Varnode v, PcodeOp contextOp, boolean isAddress) {
        if (v == null) {
            return null;
        }
        if (isAddress) {
            java.util.Optional<org.awdp.helper.analysis.stack.StackRef> stackRef =
                    org.awdp.helper.analysis.stack.StackAnalyzer.tryStackBasePlusConstRef(program, v);
            if (stackRef.isPresent()) {
                return stackRef.get().stackOffSigned();
            }
            if (v.getAddress() != null && v.getAddress().getAddressSpace().isStackSpace()) {
                return v.getAddress().getOffset();
            }
            StorageLocation loc = pointerSliceAnalyzer.identifyLocationFromAddress(v, contextOp);
            if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
                return loc.getStackOffSigned();
            }
            return null;
        }
        if (v.getAddress() == null) {
            return null;
        }
        StorageLocation loc = pointerSliceAnalyzer.resolveStorage(v, contextOp);
        if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
            return loc.getStackOffSigned();
        }
        if (v.getAddress().getAddressSpace().isStackSpace()) {
            return v.getAddress().getOffset();
        }
        return null;
    }

    private WrapperArgs fallbackParams(Function function, HighFunction hf) {
        if (function == null && hf == null) {
            return null;
        }
        int n = 0;
        if (function != null) {
            n = Math.max(n, function.getParameterCount());
        }
        if (hf != null && hf.getLocalSymbolMap() != null) {
            Iterator<ghidra.program.model.pcode.HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
            while (it != null && it.hasNext()) {
                ghidra.program.model.pcode.HighSymbol sym = it.next();
                if (sym == null || !sym.isParameter()) {
                    continue;
                }
                int idx = sym.getCategoryIndex() + 1;
                if (idx > n) {
                    n = idx;
                }
            }
        }
        if (n <= 0) {
            return null;
        }
        Integer buf = 0;
        Integer len = n >= 2 ? 1 : null;
        return new WrapperArgs(buf, len);
    }
}
