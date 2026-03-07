package org.awdp.helper.analysis.heap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.CallsiteFact;
import org.awdp.helper.FunctionUtils;
import org.awdp.helper.evidence.EvidenceQuality;
import org.awdp.helper.runtime.debug.DebugGate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Recognizes narrow growable-input helpers of the form:
 * malloc -> malloc_usable_size -> getc loop -> realloc growth -> trailing NUL.
 */
public final class GrowableInputHelperAnalyzer {

    private final Program program;

    public GrowableInputHelperAnalyzer(Program program) {
        this.program = program;
    }

    public List<GrowableInputFact> analyzeAll(List<CallsiteFact> callsiteFacts) {
        if (program == null || callsiteFacts == null || callsiteFacts.isEmpty()) {
            return List.of();
        }

        Map<Function, CallSummary> candidates = summarize(callsiteFacts);
        if (candidates.isEmpty()) {
            return List.of();
        }

        List<GrowableInputFact> out = new ArrayList<>();
        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            for (Map.Entry<Function, CallSummary> e : candidates.entrySet()) {
                Function fn = e.getKey();
                CallSummary summary = e.getValue();
                if (fn == null || summary == null || !summary.isCandidate()) {
                    continue;
                }
                HighFunction hf = FunctionUtils.getHighFunction(decomp, fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }
                GrowableInputFact fact = analyzeFunction(fn, hf, summary);
                if (fact != null) {
                    out.add(fact);
                }
            }
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
        return out;
    }

    private GrowableInputFact analyzeFunction(Function fn, HighFunction hf, CallSummary summary) {
        List<PcodeOpAST> ops = collectOps(hf);
        if (ops.isEmpty()) {
            return null;
        }

        List<Varnode> getcRets = new ArrayList<>();
        List<Varnode> allocRets = new ArrayList<>();
        List<CapacityCall> capacityCalls = new ArrayList<>();
        List<ReallocCall> reallocCalls = new ArrayList<>();
        List<StoreSite> nullStores = new ArrayList<>();
        List<StoreSite> charStores = new ArrayList<>();

        for (PcodeOpAST op : ops) {
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) {
                String callee = calleeName(program, op);
                String norm = normalize(callee);
                if (isGetcFamily(norm) && op.getOutput() != null) {
                    getcRets.add(op.getOutput());
                }
                if (("malloc".equals(norm) || "calloc".equals(norm)) && op.getOutput() != null) {
                    allocRets.add(op.getOutput());
                }
                if ("realloc".equals(norm) && op.getOutput() != null) {
                    allocRets.add(op.getOutput());
                    Varnode baseArg = op.getNumInputs() > 1 ? op.getInput(1) : null;
                    Varnode sizeArg = op.getNumInputs() > 2 ? op.getInput(2) : null;
                    reallocCalls.add(new ReallocCall(baseArg, sizeArg, op.getOutput()));
                }
                if ("malloc_usable_size".equals(norm) && op.getOutput() != null && op.getNumInputs() > 1) {
                    capacityCalls.add(new CapacityCall(op.getInput(1), op.getOutput()));
                }
                continue;
            }
            if (opc != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            Address site = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (isZeroConstant(val)) {
                nullStores.add(new StoreSite(addr, val, site));
            } else if (val != null && !val.isConstant()) {
                charStores.add(new StoreSite(addr, val, site));
            }
        }

        if (getcRets.isEmpty() || capacityCalls.isEmpty() || reallocCalls.isEmpty() || nullStores.isEmpty() || charStores.isEmpty()) {
            if (DebugGate.enabled("heap.grow")) {
                DebugGate.logf("heap.grow",
                        "skip fn=%s getc=%d cap=%d realloc=%d nullStores=%d charStores=%d",
                        fn.getName(),
                        getcRets.size(),
                        capacityCalls.size(),
                        reallocCalls.size(),
                        nullStores.size(),
                        charStores.size());
            }
            return null;
        }

        for (PcodeOpAST op : ops) {
            if (op == null || !isCompare(op) || op.getOutput() == null || !usedByCBranch(op.getOutput(), ops)) {
                continue;
            }
            CompareMatch match = matchCapacityAgainstUsed(op);
            if (match == null || match.used == null || match.used.addConst != 0) {
                continue;
            }
            if (DebugGate.enabled("heap.grow")) {
                DebugGate.logf("heap.grow",
                        "cmp fn=%s base=%s cursor=%s cap=%s",
                        fn.getName(),
                        match.used.base,
                        match.used.cursor,
                        match.capacityExpr);
            }
            if (!isHeapDerived(match.used.base, allocRets)) {
                if (DebugGate.enabled("heap.grow")) {
                    DebugGate.logf("heap.grow", "  reject heapDerived base=%s", match.used.base);
                }
                continue;
            }
            if (!capacityMatchesBase(match.capacityExpr, match.used.base, capacityCalls)) {
                if (DebugGate.enabled("heap.grow")) {
                    DebugGate.logf("heap.grow", "  reject capacityMatchesBase cap=%s base=%s", match.capacityExpr, match.used.base);
                }
                continue;
            }
            if (!hasGrowthFromCapacity(match.used.base, match.capacityExpr, reallocCalls)) {
                if (DebugGate.enabled("heap.grow")) {
                    DebugGate.logf("heap.grow", "  reject growthFromCapacity base=%s cap=%s", match.used.base, match.capacityExpr);
                }
                continue;
            }
            if (!hasCharStoreForBase(match.used.base, charStores)) {
                if (DebugGate.enabled("heap.grow")) {
                    DebugGate.logf("heap.grow", "  reject charStoreForBase base=%s", match.used.base);
                }
                continue;
            }
            StoreSite nullStore = firstNullStoreForBase(match.used.base, nullStores);
            if (nullStore == null) {
                if (DebugGate.enabled("heap.grow")) {
                    DebugGate.logf("heap.grow", "  reject nullStoreForBase base=%s", match.used.base);
                }
                continue;
            }
            Varnode cursor = unwrapTransparent(nullStore.addr, 8);
            if (cursor == null) {
                cursor = nullStore.addr;
            }
            boolean returnsHeapBuffer = returnsHeapBase(match.used.base, ops, allocRets);
            EvidenceQuality q = returnsHeapBuffer ? EvidenceQuality.strong() : EvidenceQuality.weak();
            if (DebugGate.enabled("heap.grow")) {
                DebugGate.logf("heap.grow",
                        "match fn=%s site=%s api=%s returnsHeap=%s",
                        fn.getName(),
                        nullStore.site,
                        summary.getcApi,
                        returnsHeapBuffer);
            }
            return new GrowableInputFact(
                    fn,
                    nullStore.site,
                    match.used.base,
                    cursor,
                    match.capacityExpr,
                    summary.getcApi != null ? summary.getcApi : "getc",
                    true,
                    returnsHeapBuffer,
                    q);
        }

        return null;
    }

    private static Map<Function, CallSummary> summarize(List<CallsiteFact> callsiteFacts) {
        Map<Function, CallSummary> byFn = new LinkedHashMap<>();
        for (CallsiteFact cf : callsiteFacts) {
            if (cf == null || cf.caller == null) {
                continue;
            }
            CallSummary s = byFn.computeIfAbsent(cf.caller, _k -> new CallSummary());
            String norm = normalize(cf.rawSymbol);
            if ("malloc".equals(norm) || "calloc".equals(norm)) {
                s.hasMalloc = true;
            } else if ("realloc".equals(norm)) {
                s.hasRealloc = true;
            } else if ("malloc_usable_size".equals(norm)) {
                s.hasMallocUsableSize = true;
            } else if (isGetcFamily(norm)) {
                s.hasGetc = true;
                s.getcApi = norm;
            }
        }
        return byFn;
    }

    private static List<PcodeOpAST> collectOps(HighFunction hf) {
        List<PcodeOpAST> ops = new ArrayList<>();
        if (hf == null) {
            return ops;
        }
        var it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            ops.add(it.next());
        }
        return ops;
    }

    private static String calleeName(Program program, PcodeOpAST op) {
        if (op == null || op.getNumInputs() < 1 || op.getInput(0) == null || op.getInput(0).getAddress() == null) {
            return null;
        }
        Function f = program != null ? program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress()) : null;
        return f != null ? f.getName() : null;
    }

    private static boolean isGetcFamily(String name) {
        return "getc".equals(name) || "getchar".equals(name) || "io_getc".equals(name);
    }

    private static String normalize(String name) {
        if (name == null) {
            return "";
        }
        String n = name.toLowerCase(Locale.ROOT);
        while (n.startsWith("__")) {
            n = n.substring(1);
        }
        if (n.startsWith("_")) {
            n = n.substring(1);
        }
        return n;
    }

    private static boolean isZeroConstant(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static boolean usedByCBranch(Varnode out, List<PcodeOpAST> ops) {
        if (out == null || ops == null) {
            return false;
        }
        for (PcodeOpAST op : ops) {
            if (op == null || op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            if (sameScalarValue(op.getInput(1), out)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isCompare(PcodeOpAST op) {
        int opc = op.getOpcode();
        return opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL ||
                opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private static CompareMatch matchCapacityAgainstUsed(PcodeOpAST compare) {
        if (compare == null || compare.getNumInputs() < 2) {
            return null;
        }
        Varnode a = unwrapTransparent(compare.getInput(0), 8);
        Varnode b = unwrapTransparent(compare.getInput(1), 8);
        UsedExpr ua = parseUsedExpr(a, 8, new HashSet<>());
        UsedExpr ub = parseUsedExpr(b, 8, new HashSet<>());
        if (ua != null && b != null) {
            return new CompareMatch(b, ua);
        }
        if (ub != null && a != null) {
            return new CompareMatch(a, ub);
        }
        return null;
    }

    private static StoreSite firstNullStoreForBase(Varnode base, List<StoreSite> nullStores) {
        if (base == null || nullStores == null) {
            return null;
        }
        for (StoreSite s : nullStores) {
            if (s == null || s.addr == null) {
                continue;
            }
            if (isPointerDerivedFrom(s.addr, base, 8, new HashSet<>())) {
                return s;
            }
        }
        return null;
    }

    private static UsedExpr parseUsedExpr(Varnode expr, int depth, Set<Varnode> seen) {
        if (expr == null || depth < 0 || !seen.add(expr)) {
            return null;
        }
        Varnode u = unwrapTransparent(expr, 2);
        if (u == null) {
            u = expr;
        }
        PcodeOp def = u.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if ((opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
            return new UsedExpr(def.getInput(0), def.getInput(1), 0);
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRADD) && def.getNumInputs() >= 2) {
            Varnode in0 = def.getInput(0);
            Varnode in1 = def.getInput(1);
            Long c = constSigned(in0);
            if (c != null) {
                UsedExpr sub = parseUsedExpr(in1, depth - 1, seen);
                return sub != null ? new UsedExpr(sub.cursor, sub.base, sub.addConst + c) : null;
            }
            c = constSigned(in1);
            if (c != null) {
                UsedExpr sub = parseUsedExpr(in0, depth - 1, seen);
                return sub != null ? new UsedExpr(sub.cursor, sub.base, sub.addConst + c) : null;
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Long c = constSigned(def.getInput(1));
            if (c != null) {
                UsedExpr sub = parseUsedExpr(def.getInput(0), depth - 1, seen);
                return sub != null ? new UsedExpr(sub.cursor, sub.base, sub.addConst - c) : null;
            }
        }
        return null;
    }

    private static boolean capacityMatchesBase(Varnode capacityExpr, Varnode base, List<CapacityCall> calls) {
        if (capacityExpr == null || base == null || calls == null) {
            return false;
        }
        for (CapacityCall c : calls) {
            if (c == null || c.output == null || c.baseArg == null) {
                continue;
            }
            if (!sameScalarValue(capacityExpr, c.output)) {
                continue;
            }
            if (samePointerValue(base, c.baseArg) || isPointerDerivedFrom(base, c.baseArg, 8, new HashSet<>())
                    || isPointerDerivedFrom(c.baseArg, base, 8, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasGrowthFromCapacity(Varnode base, Varnode capacityExpr, List<ReallocCall> calls) {
        if (base == null || capacityExpr == null || calls == null) {
            return false;
        }
        for (ReallocCall c : calls) {
            if (c == null || c.baseArg == null || c.sizeArg == null) {
                continue;
            }
            if (!samePointerValue(base, c.baseArg) &&
                    !isPointerDerivedFrom(base, c.baseArg, 8, new HashSet<>()) &&
                    !isPointerDerivedFrom(c.baseArg, base, 8, new HashSet<>())) {
                continue;
            }
            if (sizeDerivedFromCapacity(c.sizeArg, capacityExpr, 8, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasCharStoreForBase(Varnode base, List<StoreSite> charStores) {
        if (base == null || charStores == null) {
            return false;
        }
        for (StoreSite s : charStores) {
            if (s == null || s.addr == null) {
                continue;
            }
            if (isPointerDerivedFrom(s.addr, base, 8, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private static boolean returnsHeapBase(Varnode base, List<PcodeOpAST> ops, List<Varnode> allocRets) {
        if (base == null || ops == null) {
            return false;
        }
        for (PcodeOpAST op : ops) {
            if (op == null || op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() < 2) {
                continue;
            }
            for (int i = 1; i < op.getNumInputs(); i++) {
                Varnode ret = op.getInput(i);
                if (samePointerValue(ret, base) || isPointerDerivedFrom(ret, base, 8, new HashSet<>())) {
                    return true;
                }
                if (allocRets != null) {
                    for (Varnode alloc : allocRets) {
                        if (samePointerValue(ret, alloc) || isPointerDerivedFrom(ret, alloc, 8, new HashSet<>())) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean isHeapDerived(Varnode expr, List<Varnode> allocRets) {
        if (expr == null || allocRets == null || allocRets.isEmpty()) {
            return false;
        }
        for (Varnode alloc : allocRets) {
            if (samePointerValue(expr, alloc) || isPointerDerivedFrom(expr, alloc, 8, new HashSet<>())
                    || isPointerDerivedFrom(alloc, expr, 8, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private static boolean flowsFromAny(Varnode candidate, List<Varnode> sources, int depth) {
        if (candidate == null || sources == null || sources.isEmpty()) {
            return false;
        }
        for (Varnode src : sources) {
            if (flowsFromValue(candidate, src, depth, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    private static boolean flowsFromValue(Varnode candidate, Varnode source, int depth, Set<Varnode> seen) {
        if (candidate == null || source == null || depth < 0 || !seen.add(candidate)) {
            return false;
        }
        Varnode uc = unwrapTransparent(candidate, 6);
        Varnode us = unwrapTransparent(source, 6);
        if (uc == null) {
            uc = candidate;
        }
        if (us == null) {
            us = source;
        }
        if (uc.equals(us) || HeapContractSupport.sameStorage(uc, us)) {
            return true;
        }
        PcodeOp def = candidate.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
                opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            return def.getNumInputs() >= 1 && flowsFromValue(def.getInput(0), source, depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (flowsFromValue(def.getInput(i), source, depth - 1, seen)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isPointerDerivedFrom(Varnode expr, Varnode base, int depth, Set<Varnode> seen) {
        if (expr == null || base == null || depth < 0 || !seen.add(expr)) {
            return false;
        }
        if (samePointerValue(expr, base)) {
            return true;
        }
        Varnode u = unwrapTransparent(expr, 2);
        if (u == null) {
            u = expr;
        }
        if (samePointerValue(u, base)) {
            return true;
        }
        PcodeOp def = u.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
                opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            return def.getNumInputs() >= 1 && isPointerDerivedFrom(def.getInput(0), base, depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (isPointerDerivedFrom(def.getInput(i), base, depth - 1, seen)) {
                    return true;
                }
            }
            return false;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null || in.isConstant()) {
                    continue;
                }
                if (isPointerDerivedFrom(in, base, depth - 1, seen)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean sizeDerivedFromCapacity(Varnode sizeExpr, Varnode capacityExpr, int depth, Set<Varnode> seen) {
        if (sizeExpr == null || capacityExpr == null || depth < 0 || !seen.add(sizeExpr)) {
            return false;
        }
        if (sameScalarValue(sizeExpr, capacityExpr)) {
            return true;
        }
        Varnode u = unwrapTransparent(sizeExpr, 2);
        if (u == null) {
            u = sizeExpr;
        }
        if (sameScalarValue(u, capacityExpr)) {
            return true;
        }
        PcodeOp def = u.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
                opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            return def.getNumInputs() >= 1 && sizeDerivedFromCapacity(def.getInput(0), capacityExpr, depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (sizeDerivedFromCapacity(def.getInput(i), capacityExpr, depth - 1, seen)) {
                    return true;
                }
            }
            return false;
        }
        if (opc == PcodeOp.INT_LEFT && def.getNumInputs() >= 1) {
            return sizeDerivedFromCapacity(def.getInput(0), capacityExpr, depth - 1, seen);
        }
        if (opc == PcodeOp.INT_MULT && def.getNumInputs() >= 2) {
            if ((constSigned(def.getInput(0)) != null && sizeDerivedFromCapacity(def.getInput(1), capacityExpr, depth - 1, seen)) ||
                    (constSigned(def.getInput(1)) != null && sizeDerivedFromCapacity(def.getInput(0), capacityExpr, depth - 1, seen))) {
                return true;
            }
        }
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            return (sameScalarValue(def.getInput(0), capacityExpr) && sameScalarValue(def.getInput(1), capacityExpr)) ||
                    sizeDerivedFromCapacity(def.getInput(0), capacityExpr, depth - 1, seen) ||
                    sizeDerivedFromCapacity(def.getInput(1), capacityExpr, depth - 1, seen);
        }
        return false;
    }

    private static Varnode unwrapTransparent(Varnode vn, int maxSteps) {
        Varnode cur = vn;
        int steps = 0;
        Set<Varnode> seen = new HashSet<>();
        while (cur != null && steps++ < maxSteps && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null || def.getNumInputs() < 1) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            if (opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
                Varnode in0 = def.getInput(0);
                int inSz = in0 != null ? in0.getSize() : -1;
                int outSz = cur.getSize();
                if (inSz > 0 && outSz > 0 && outSz < inSz) {
                    return cur;
                }
                cur = in0;
                continue;
            }
            return cur;
        }
        return cur;
    }

    private static boolean sameScalarValue(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        Varnode ua = unwrapTransparent(a, 6);
        Varnode ub = unwrapTransparent(b, 6);
        if (ua == null) {
            ua = a;
        }
        if (ub == null) {
            ub = b;
        }
        return ua.equals(ub) || HeapContractSupport.sameStorage(ua, ub);
    }

    private static boolean samePointerValue(Varnode a, Varnode b) {
        return sameScalarValue(a, b);
    }

    private static Long constSigned(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        return bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
    }

    private static final class CallSummary {
        boolean hasMalloc;
        boolean hasRealloc;
        boolean hasMallocUsableSize;
        boolean hasGetc;
        String getcApi;

        boolean isCandidate() {
            return hasMalloc && hasRealloc && hasMallocUsableSize && hasGetc;
        }
    }

    private static final class CapacityCall {
        final Varnode baseArg;
        final Varnode output;

        CapacityCall(Varnode baseArg, Varnode output) {
            this.baseArg = baseArg;
            this.output = output;
        }
    }

    private static final class ReallocCall {
        final Varnode baseArg;
        final Varnode sizeArg;
        final Varnode output;

        ReallocCall(Varnode baseArg, Varnode sizeArg, Varnode output) {
            this.baseArg = baseArg;
            this.sizeArg = sizeArg;
            this.output = output;
        }
    }

    private static final class StoreSite {
        final Varnode addr;
        final Varnode value;
        final Address site;

        StoreSite(Varnode addr, Varnode value, Address site) {
            this.addr = addr;
            this.value = value;
            this.site = site;
        }
    }

    private static final class UsedExpr {
        final Varnode cursor;
        final Varnode base;
        final long addConst;

        UsedExpr(Varnode cursor, Varnode base, long addConst) {
            this.cursor = cursor;
            this.base = base;
            this.addConst = addConst;
        }
    }

    private static final class CompareMatch {
        final Varnode capacityExpr;
        final UsedExpr used;

        CompareMatch(Varnode capacityExpr, UsedExpr used) {
            this.capacityExpr = capacityExpr;
            this.used = used;
        }
    }
}
