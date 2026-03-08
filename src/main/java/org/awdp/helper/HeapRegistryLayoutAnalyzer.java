package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.util.*;

/**
 * HeapRegistryLayoutAnalyzer: derives analysis-only LayoutGuess for DESCRIPTOR_STRUCT registries.
 *
 * <p>Constraints:
 * - No symbolic execution
 * - No path-sensitive reasoning
 * - No interprocedural proving
 */
public final class HeapRegistryLayoutAnalyzer {

    private static final String DBG_LAYOUTS = "heap.layouts";

    private final Program program;
    private final List<HeapRegistry> registries;

    public HeapRegistryLayoutAnalyzer(Program program, List<HeapRegistry> registries) {
        this.program = program;
        this.registries = registries != null ? List.copyOf(registries) : List.of();
    }

    public List<LayoutGuess> analyzeAll(List<FunctionRoleFacts> functionRoleFacts) {
        if (program == null || registries.isEmpty() || functionRoleFacts == null || functionRoleFacts.isEmpty()) {
            return List.of();
        }

        Map<HeapRegistry, RegistryAcc> acc = new LinkedHashMap<>();
        for (HeapRegistry r : registries) {
            if (r != null && r.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
                acc.put(r, new RegistryAcc(r));
            }
        }
        if (acc.isEmpty()) {
            return List.of();
        }

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);

            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits.isEmpty()) {
                    continue;
                }
                Function fn = frf.fn;
                HighFunction hf = FunctionUtils.getHighFunction(decomp, fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }

                // Collect per-function alloc hits for seed size expressions / idx.
                List<FunctionRoleFacts.AllocHit> allocHits = new ArrayList<>();
                List<FunctionRoleFacts.EditHit> editHits = new ArrayList<>();
                List<FunctionRoleFacts.ShowHit> showHits = new ArrayList<>();
                for (FunctionRoleFacts.RoleHit h : frf.hits) {
                    if (h instanceof FunctionRoleFacts.AllocHit ah) {
                        if (acc.containsKey(ah.registry)) {
                            allocHits.add(ah);
                        }
                    }
                    if (h instanceof FunctionRoleFacts.EditHit eh) {
                        if (acc.containsKey(eh.registry)) {
                            editHits.add(eh);
                        }
                    }
                    if (h instanceof FunctionRoleFacts.ShowHit sh) {
                        if (acc.containsKey(sh.registry)) {
                            showHits.add(sh);
                        }
                    }
                }

                if (!allocHits.isEmpty()) {
                    scanStoresForAlloc(fn, hf, allocHits, acc);
                }

                if (!editHits.isEmpty() || !showHits.isEmpty()) {
                    scanLoadsForLenUses(hf, editHits, showHits, acc);
                }
            }

            List<LayoutGuess> out = new ArrayList<>();
            for (RegistryAcc ra : acc.values()) {
                LayoutGuess g = ra.build();
                if (g != null && g.isValid()) {
                    out.add(g);
                }
            }
            return out;
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
    }

    private void scanStoresForAlloc(Function fn,
                                   HighFunction hf,
                                   List<FunctionRoleFacts.AllocHit> allocHits,
                                   Map<HeapRegistry, RegistryAcc> acc) {
        final boolean dbg = DebugGate.enabled(DBG_LAYOUTS);
        if (dbg) {
            DebugGate.logf(DBG_LAYOUTS, "scanStoresForAlloc fn=%s allocHits=%d", fn != null ? fn.getName() : "<null>", allocHits != null ? allocHits.size() : 0);
            if (allocHits != null) {
                for (FunctionRoleFacts.AllocHit ah : allocHits) {
                    if (ah == null) {
                        continue;
                    }
                    DebugGate.logf(DBG_LAYOUTS,
                            "  allocHit reg=%s idx=%s ptrWriteOff=%d allocSizeExpr=%s",
                            ah.registry,
                            ah.idxExpr,
                            ah.ptrWriteOffset,
                            ah.allocSizeExpr);
                }
            }
        }

        int storeOps = 0;
        int parsedOk = 0;
        int idxMatched = 0;
        int sizeClassified = 0;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            storeOps++;
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (addr == null) {
                continue;
            }

            for (FunctionRoleFacts.AllocHit ah : allocHits) {
                if (ah == null || ah.registry == null || !acc.containsKey(ah.registry) || ah.idxExpr == null) {
                    continue;
                }
                HeapRegistry reg = ah.registry;

                ParsedAccess pa = ParsedAccess.parse(program, fn, addr, reg);
                if (pa == null) {
                    continue;
                }
                parsedOk++;

                // Must be same index (def-use bounded).
                if (!idxEquivalentForStores(pa.idxExpr, ah.idxExpr)) {
                    continue;
                }

                idxMatched++;

                RegistryAcc ra = acc.get(reg);
                if (ra == null) {
                    continue;
                }

                // ptrOffset seed from alloc hit's ptrWriteOffset.
                if (pa.offsetWithinEntry == ah.ptrWriteOffset) {
                    ra.observePtrOffset(normalizePtrOffset(reg, pa.toOffsetDescriptor(reg)));
                }

                // sizeOffset: store of allocSizeExpr
                if (ah.allocSizeExpr != null && val != null) {
                    sizeClassified++;
                    SizeStoreKind k = classifySizeStore(val, ah.allocSizeExpr);
                    if (k != null && k != SizeStoreKind.NONE) {
                        ra.observeSizeOffset(normalizeSizeOffset(reg, pa.toOffsetDescriptor(reg)), k);
                    }
                }

                // usedOffset: store 0/1
                if (val != null && val.isConstant() && (val.getOffset() == 0 || val.getOffset() == 1)) {
                    // Avoid treating ptr store as used.
                    if (pa.offsetWithinEntry != ah.ptrWriteOffset) {
                        ra.observeUsedOffset(normalizeSizeOffset(reg, pa.toOffsetDescriptor(reg)));
                    }
                }
            }
        }

        if (dbg) {
            DebugGate.logf(DBG_LAYOUTS,
                    "scanStoresForAlloc-summary fn=%s storeOps=%d parsedOk=%d idxMatched=%d sizeClassified=%d",
                    fn != null ? fn.getName() : "<null>",
                    storeOps,
                    parsedOk,
                    idxMatched,
                    sizeClassified);
        }
    }

    private enum SizeStoreKind {
        NONE,
        EXACT,
        DERIVED
    }

    private static SizeStoreKind classifySizeStore(Varnode storedVal, Varnode allocSizeExpr) {
        if (storedVal == null || allocSizeExpr == null) {
            return SizeStoreKind.NONE;
        }

        Varnode uAlloc = VarnodeFlowUtil.unwrapTransparent(allocSizeExpr, 3);
        if (uAlloc == null) {
            uAlloc = allocSizeExpr;
        }

        // EXACT: value is (up to transparent wrappers) the alloc size expression.
        Varnode u = VarnodeFlowUtil.unwrapTransparent(storedVal, 6);
        if (u == null) {
            u = storedVal;
        }

        if (u != null && (sameHigh(u, uAlloc) || u.equals(uAlloc) || VarnodeFlowUtil.flowsFrom(u, uAlloc, 3) || VarnodeFlowUtil.flowsFrom(uAlloc, u, 3))) {
            if (!isSimpleDerivedFromAllocSize(u, uAlloc)) {
                if (DebugGate.enabled(DBG_LAYOUTS)) {
                    String defStr = u.getDef() == null ? "<null>" : Integer.toString(u.getDef().getOpcode());
                    DebugGate.logf(DBG_LAYOUTS,
                            "size-store kind=EXACT stored=%s u=%s uDef=%s alloc=%s uAlloc=%s",
                            storedVal, u, defStr, allocSizeExpr, uAlloc);
                }
                return SizeStoreKind.EXACT;
            }
        }

        // DERIVED: simple arithmetic on alloc size (e.g., sz + C, sz - C, sz & mask).
        // Use the unwrapped value's defining op; the STORE input is often a COPY/CAST temporary.
        PcodeOp def = u != null ? u.getDef() : storedVal.getDef();
        if (def != null && def.getNumInputs() >= 2) {
            int opc = def.getOpcode();
            if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_SUB || opc == PcodeOp.INT_AND) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                if (a != null && b != null && (a.isConstant() ^ b.isConstant())) {
                    Varnode nonConst = a.isConstant() ? b : a;
                    Varnode un = VarnodeFlowUtil.unwrapTransparent(nonConst, 3);
                    if (un != null && (sameHigh(un, uAlloc) || un.equals(uAlloc) || VarnodeFlowUtil.flowsFrom(un, uAlloc, 3) || VarnodeFlowUtil.flowsFrom(uAlloc, un, 3))) {
                        if (DebugGate.enabled(DBG_LAYOUTS)) {
                            DebugGate.logf(DBG_LAYOUTS,
                                    "size-store kind=DERIVED opc=%d stored=%s u=%s alloc=%s uAlloc=%s",
                                    opc, storedVal, u, allocSizeExpr, uAlloc);
                        }
                        return SizeStoreKind.DERIVED;
                    }
                }
            }
        }

        if (DebugGate.enabled(DBG_LAYOUTS)) {
            String defStr = def == null ? "<null>" : Integer.toString(def.getOpcode());
            DebugGate.logf(DBG_LAYOUTS,
                    "size-store kind=NONE stored=%s u=%s uDef=%s alloc=%s uAlloc=%s",
                    storedVal, u, defStr, allocSizeExpr, uAlloc);
        }

        return SizeStoreKind.NONE;
    }

    private static boolean isSimpleDerivedFromAllocSize(Varnode candidate, Varnode allocSizeExpr) {
        if (candidate == null || allocSizeExpr == null) {
            return false;
        }
        PcodeOp def = candidate.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.INT_ADD && opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_SUB && opc != PcodeOp.INT_AND) {
            return false;
        }
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        if (a == null || b == null || !(a.isConstant() ^ b.isConstant())) {
            return false;
        }
        Varnode nonConst = a.isConstant() ? b : a;
        Varnode un = VarnodeFlowUtil.unwrapTransparent(nonConst, 3);
        if (un == null) {
            un = nonConst;
        }
        return sameHigh(un, allocSizeExpr) ||
                un.equals(allocSizeExpr) ||
                VarnodeFlowUtil.flowsFrom(un, allocSizeExpr, 3) ||
                VarnodeFlowUtil.flowsFrom(allocSizeExpr, un, 3);
    }

    private static boolean sameHigh(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        var ha = a.getHigh();
        var hb = b.getHigh();
        return ha != null && ha.equals(hb);
    }

    /**
     * Index equivalence for tying alloc-time STOREs together.
     *
     * <p>For this purpose we allow some narrowing/widening wrappers (e.g. SUBPIECE) to match,
     * because different STORE address expressions may use 32-bit vs 64-bit forms of the same
     * logical parameter/register. This is intentionally looser than the idx-transform checks
     * used elsewhere.
     */
    private static boolean idxEquivalentForStores(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        final int DEPTH = 6;
        Varnode ua = VarnodeFlowUtil.unwrapTransparent(a, DEPTH);
        Varnode ub = VarnodeFlowUtil.unwrapTransparent(b, DEPTH);

        if (sameHigh(ua, ub) || ua.equals(ub)) {
            return true;
        }

        // Fallback to a relaxed def-use equivalence that treats SUBPIECE(.,0) as transparent.
        return flowsFromIdx(ua, ub, DEPTH) || flowsFromIdx(ub, ua, DEPTH);
    }

    private static boolean flowsFromIdx(Varnode candidate, Varnode source, int maxDepth) {
        if (candidate == null || source == null) {
            return false;
        }
        if (candidate.equals(source) || sameHigh(candidate, source)) {
            return true;
        }
        return flowsFromIdxRec(candidate, source, maxDepth, new HashSet<>());
    }

    private static boolean flowsFromIdxRec(Varnode cur, Varnode source, int depth, Set<Varnode> seen) {
        if (cur == null || depth < 0 || !seen.add(cur)) {
            return false;
        }
        if (cur.equals(source) || sameHigh(cur, source)) {
            return true;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.CAST) {
            return flowsFromIdxRec(def.getInput(0), source, depth - 1, seen);
        }
        if (opc == PcodeOp.SUBPIECE && def.getNumInputs() >= 2) {
            Varnode in0 = def.getInput(0);
            Varnode off = def.getInput(1);
            // Only treat SUBPIECE(x,0) as transparent for idx equivalence.
            if (off != null && off.isConstant() && off.getOffset() == 0) {
                return flowsFromIdxRec(in0, source, depth - 1, seen);
            }
            return false;
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (flowsFromIdxRec(def.getInput(i), source, depth - 1, seen)) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    private void scanLoadsForLenUses(HighFunction hf,
                                    List<FunctionRoleFacts.EditHit> editHits,
                                    List<FunctionRoleFacts.ShowHit> showHits,
                                    Map<HeapRegistry, RegistryAcc> acc) {
        // Depth for local def-use equivalence when tying call arguments back to registry-field LOAD outputs.
        // Keep this modest; ParsedAccess.parse already strongly constrains the LOAD address.
        final int TRACE_DEPTH = 5;
        Function fn = hf != null ? hf.getFunction() : null;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.LOAD || op.getNumInputs() < 2) {
                continue;
            }

            Varnode out = op.getOutput();
            Varnode addr = op.getInput(1);
            if (out == null || addr == null) {
                continue;
            }

            for (FunctionRoleFacts.EditHit eh : editHits) {
                if (eh == null || eh.registry == null || !acc.containsKey(eh.registry) || eh.idxExpr == null || eh.lenExpr == null) {
                    continue;
                }
                ParsedAccess pa = ParsedAccess.parse(program, fn, addr, eh.registry);
                if (pa == null) {
                    continue;
                }
                if (!sameIdx(pa.idxExpr, eh.idxExpr)) {
                    continue;
                }

                RegistryAcc ra = acc.get(eh.registry);
                if (ra == null) {
                    continue;
                }

                LayoutGuess.OffsetDescriptor od = pa.toOffsetDescriptor(eh.registry);

                // If the edit call's length expression flows from a registry LOAD, treat this offset as
                // a size-field candidate and record a strong len-use association.
                if (VarnodeFlowUtil.flowsFrom(VarnodeFlowUtil.unwrapTransparent(eh.lenExpr, TRACE_DEPTH), out, TRACE_DEPTH)) {
                    LayoutGuess.OffsetDescriptor sizeOd = normalizeSizeOffset(eh.registry, od);
                    ra.observeLenUseOffset(sizeOd);
                    ra.observeSizeCandidateOffset(sizeOd);

                    if (DebugGate.enabled(DBG_LAYOUTS)) {
                        DebugGate.logf(DBG_LAYOUTS, "len-use fn=%s reg=%s off=%d chain=%s", hf.getFunction().getName(), eh.registry, sizeOd.absoluteOffset, sizeOd.offsetChain);
                    }
                }

                // If the edit call's destination pointer expression flows from a registry LOAD, treat this
                // offset as a pointer-field candidate.
                if (eh.dstExpr != null) {
                    Varnode uDst = VarnodeFlowUtil.unwrapTransparent(eh.dstExpr, TRACE_DEPTH);
                    if (uDst != null && (VarnodeFlowUtil.flowsFrom(uDst, out, TRACE_DEPTH) || VarnodeFlowUtil.flowsFrom(out, uDst, TRACE_DEPTH))) {
                        LayoutGuess.OffsetDescriptor ptrOd = normalizePtrOffset(eh.registry, od);
                        ra.observePtrOffset(ptrOd);

                        if (DebugGate.enabled(DBG_LAYOUTS)) {
                            DebugGate.logf(DBG_LAYOUTS, "ptr-use(edit) fn=%s reg=%s off=%d chain=%s", hf.getFunction().getName(), eh.registry, ptrOd.absoluteOffset, ptrOd.offsetChain);
                        }
                    }
                }
            }

            for (FunctionRoleFacts.ShowHit sh : showHits) {
                if (sh == null || sh.registry == null || !acc.containsKey(sh.registry) || sh.idxExpr == null || sh.lenExpr == null) {
                    continue;
                }
                ParsedAccess pa = ParsedAccess.parse(program, fn, addr, sh.registry);
                if (pa == null) {
                    continue;
                }
                if (!sameIdx(pa.idxExpr, sh.idxExpr)) {
                    continue;
                }

                RegistryAcc ra = acc.get(sh.registry);
                if (ra == null) {
                    continue;
                }

                LayoutGuess.OffsetDescriptor od = pa.toOffsetDescriptor(sh.registry);

                if (VarnodeFlowUtil.flowsFrom(VarnodeFlowUtil.unwrapTransparent(sh.lenExpr, TRACE_DEPTH), out, TRACE_DEPTH)) {
                    LayoutGuess.OffsetDescriptor sizeOd = normalizeSizeOffset(sh.registry, od);
                    ra.observeLenUseOffset(sizeOd);
                    ra.observeSizeCandidateOffset(sizeOd);

                    if (DebugGate.enabled(DBG_LAYOUTS)) {
                        DebugGate.logf(DBG_LAYOUTS, "len-use fn=%s reg=%s off=%d chain=%s", hf.getFunction().getName(), sh.registry, sizeOd.absoluteOffset, sizeOd.offsetChain);
                    }
                }

                if (sh.srcExpr != null) {
                    Varnode uSrc = VarnodeFlowUtil.unwrapTransparent(sh.srcExpr, TRACE_DEPTH);
                    if (uSrc != null && (VarnodeFlowUtil.flowsFrom(uSrc, out, TRACE_DEPTH) || VarnodeFlowUtil.flowsFrom(out, uSrc, TRACE_DEPTH))) {
                        LayoutGuess.OffsetDescriptor ptrOd = normalizePtrOffset(sh.registry, od);
                        ra.observePtrOffset(ptrOd);

                        if (DebugGate.enabled(DBG_LAYOUTS)) {
                            DebugGate.logf(DBG_LAYOUTS, "ptr-use(show) fn=%s reg=%s off=%d chain=%s", hf.getFunction().getName(), sh.registry, ptrOd.absoluteOffset, ptrOd.offsetChain);
                        }
                    }
                }
            }
        }
    }

    private static boolean sameIdx(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        final int IDX_DEPTH = 4;
        Varnode ua = VarnodeFlowUtil.unwrapTransparent(a, IDX_DEPTH);
        Varnode ub = VarnodeFlowUtil.unwrapTransparent(b, IDX_DEPTH);
        return VarnodeFlowUtil.flowsFrom(ua, ub, IDX_DEPTH) || VarnodeFlowUtil.flowsFrom(ub, ua, IDX_DEPTH);
    }

    private static LayoutGuess.OffsetDescriptor normalizePtrOffset(HeapRegistry reg, LayoutGuess.OffsetDescriptor od) {
        if (reg == null || od == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return od;
        }
        Long ptrHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_PTR_OFFSET_HINT);
        Long sizeHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT);
        if (ptrHint == null || od.absoluteOffset == ptrHint.longValue()) {
            return od;
        }
        if (od.absoluteOffset == 0 && ptrHint.longValue() != 0 && (sizeHint == null || sizeHint.longValue() == 0)) {
            return new LayoutGuess.OffsetDescriptor(ptrHint.longValue(), List.of(ptrHint.longValue()));
        }
        return od;
    }

    private static LayoutGuess.OffsetDescriptor normalizeSizeOffset(HeapRegistry reg, LayoutGuess.OffsetDescriptor od) {
        if (reg == null || od == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return od;
        }
        Long sizeHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT);
        if (sizeHint == null || od.absoluteOffset == sizeHint.longValue()) {
            return od;
        }
        if (od.absoluteOffset == 0) {
            return new LayoutGuess.OffsetDescriptor(sizeHint.longValue(), List.of(sizeHint.longValue()));
        }
        return od;
    }

    private static Long metadataLong(HeapRegistry reg, String key) {
        if (reg == null || key == null || reg.metadata == null) {
            return null;
        }
        Object raw = reg.metadata.get(key);
        if (raw instanceof Long l) {
            return l;
        }
        if (raw instanceof Integer i) {
            return i.longValue();
        }
        if (raw instanceof Number n) {
            return n.longValue();
        }
        return null;
    }

    private static final class RegistryAcc {
        final HeapRegistry reg;
        final Map<Long, LayoutGuess.OffsetDescriptor> ptrByOffset = new HashMap<>();
        final Map<Long, Integer> ptrCounts = new HashMap<>();

        final Map<Long, LayoutGuess.OffsetDescriptor> sizeByOffset = new HashMap<>();
        final Map<Long, Integer> sizeCounts = new HashMap<>();
        final Map<Long, Integer> sizeExactCounts = new HashMap<>();
        final Map<Long, Integer> sizeDerivedCounts = new HashMap<>();

        final Map<Long, LayoutGuess.OffsetDescriptor> usedByOffset = new HashMap<>();
        final Map<Long, Integer> usedCounts = new HashMap<>();

        final Map<Long, Integer> lenUseCounts = new HashMap<>();

        RegistryAcc(HeapRegistry reg) {
            this.reg = reg;
        }

        void observePtrOffset(LayoutGuess.OffsetDescriptor od) {
            if (od == null) {
                return;
            }
            ptrByOffset.putIfAbsent(od.absoluteOffset, od);
            ptrCounts.merge(od.absoluteOffset, 1, Integer::sum);
        }

        void observeSizeOffset(LayoutGuess.OffsetDescriptor od, SizeStoreKind kind) {
            if (od == null) {
                return;
            }
            sizeByOffset.putIfAbsent(od.absoluteOffset, od);
            sizeCounts.merge(od.absoluteOffset, 1, Integer::sum);

            if (kind == SizeStoreKind.EXACT) {
                sizeExactCounts.merge(od.absoluteOffset, 1, Integer::sum);
            } else if (kind == SizeStoreKind.DERIVED) {
                sizeDerivedCounts.merge(od.absoluteOffset, 1, Integer::sum);
            }
        }

        void observeSizeCandidateOffset(LayoutGuess.OffsetDescriptor od) {
            if (od == null) {
                return;
            }
            // A size-field candidate observed via LOAD use (e.g., edit/show length).
            // This does not imply anything about alloc-time stores (exact/derived).
            sizeByOffset.putIfAbsent(od.absoluteOffset, od);
            sizeCounts.merge(od.absoluteOffset, 1, Integer::sum);
        }

        void observeUsedOffset(LayoutGuess.OffsetDescriptor od) {
            if (od == null) {
                return;
            }
            usedByOffset.putIfAbsent(od.absoluteOffset, od);
            usedCounts.merge(od.absoluteOffset, 1, Integer::sum);
        }

        void observeLenUseOffset(LayoutGuess.OffsetDescriptor od) {
            if (od == null) {
                return;
            }
            lenUseCounts.merge(od.absoluteOffset, 1, Integer::sum);
        }

        LayoutGuess build() {
            if (reg == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
                return null;
            }

            LayoutGuess.OffsetDescriptor ptr = pickBest(ptrByOffset, ptrCounts);
            if (ptr == null) {
                if (DebugGate.enabled(DBG_LAYOUTS)) {
                    DebugGate.logf(DBG_LAYOUTS, "build-skip reg=%s: no ptr candidates (sizeCandidates=%d usedCandidates=%d lenUses=%d)",
                            reg,
                            sizeByOffset.size(),
                            usedByOffset.size(),
                            lenUseCounts.size());
                }
                return null;
            }

            LayoutGuess.OffsetDescriptor size = pickBest(sizeByOffset, sizeCounts);
            LayoutGuess.OffsetDescriptor used = pickBest(usedByOffset, usedCounts);

            LayoutGuess.Confidence conf;
            if (size != null && used != null) {
                conf = LayoutGuess.Confidence.HIGH;
            } else if (size != null || used != null) {
                conf = LayoutGuess.Confidence.MEDIUM;
            } else {
                conf = LayoutGuess.Confidence.LOW;
            }

            LayoutGuess.SizeConsistency sc = LayoutGuess.SizeConsistency.UNKNOWN;
            if (size != null) {
                int matches = lenUseCounts.getOrDefault(size.absoluteOffset, 0);
                if (matches > 0) {
                    sc = LayoutGuess.SizeConsistency.STRONG_MATCH;
                } else if (!lenUseCounts.isEmpty()) {
                    // explicit len uses exist, but not on chosen size offset
                    sc = LayoutGuess.SizeConsistency.NO_MATCH;
                } else {
                    sc = LayoutGuess.SizeConsistency.WEAK_MATCH;
                }

                // If the chosen size field is only ever stored as a derived expression of alloc size
                // (e.g., sz + const), downgrade consistency to reflect a probable mismatch.
                int exact = sizeExactCounts.getOrDefault(size.absoluteOffset, 0);
                int derived = sizeDerivedCounts.getOrDefault(size.absoluteOffset, 0);
                if (derived > 0 && exact == 0) {
                    sc = LayoutGuess.SizeConsistency.WEAK_MATCH;
                }
            }

            return new LayoutGuess(reg, ptr, size, used, conf, sc);
        }

        private static LayoutGuess.OffsetDescriptor pickBest(Map<Long, LayoutGuess.OffsetDescriptor> candidates,
                                                            Map<Long, Integer> counts) {
            if (candidates == null || candidates.isEmpty()) {
                return null;
            }
            long bestOff = Long.MIN_VALUE;
            int bestCount = -1;
            for (Long off : candidates.keySet()) {
                int c = counts != null ? counts.getOrDefault(off, 0) : 0;
                if (c > bestCount || (c == bestCount && (bestOff == Long.MIN_VALUE || off < bestOff))) {
                    bestCount = c;
                    bestOff = off;
                }
            }
            return candidates.get(bestOff);
        }
    }

    /**
     * Local deterministic parse for (base + idx*stride + offset) used by role analyzer.
     */
    private static final class ParsedAccess {
        final Varnode idxExpr;
        final long offsetWithinEntry;
        final List<Long> offsetChain;

        private ParsedAccess(Varnode idxExpr, long offsetWithinEntry, List<Long> offsetChain) {
            this.idxExpr = idxExpr;
            this.offsetWithinEntry = offsetWithinEntry;
            this.offsetChain = offsetChain;
        }

        LayoutGuess.OffsetDescriptor toOffsetDescriptor(HeapRegistry reg) {
            if (reg == null) {
                return new LayoutGuess.OffsetDescriptor(offsetWithinEntry, offsetChain);
            }
            return new LayoutGuess.OffsetDescriptor(offsetWithinEntry, offsetChain);
        }

        static ParsedAccess parse(Program program, Function fn, Varnode addrVn, HeapRegistry reg) {
            if (program == null || addrVn == null || reg == null) {
                return null;
            }
            LocalParsedAddress la = LocalParsedAddress.parse(addrVn, 12);
            if (la == null || la.idxExpr == null || la.stride <= 0) {
                if (DebugGate.enabled(DBG_LAYOUTS)) {
                    String reason = la == null ? "LA_NULL" : (la.idxExpr == null ? "IDX_NULL" : "STRIDE_BAD");
                    DebugGate.logf(DBG_LAYOUTS, "parse-fail reg=%s reason=%s addr=%s", reg, reason, addrVn);
                }
                return null;
            }
            if (la.stride != reg.entryStride) {
                if (DebugGate.enabled(DBG_LAYOUTS)) {
                    DebugGate.logf(DBG_LAYOUTS, "parse-fail reg=%s reason=STRIDE_MISMATCH stride=%d regStride=%d addr=%s", reg, la.stride, reg.entryStride, addrVn);
                }
                return null;
            }

            boolean baseMatches = false;
            long baseDelta = 0;
            LocalGlobalBase gb = LocalGlobalBase.resolve(program, la.baseExpr, 12);
            Long staticBaseDelta = staticBaseDelta(reg, gb);
            if (reg.baseKind == HeapRegistry.BaseKind.STATIC_GLOBAL && staticBaseDelta != null) {
                baseMatches = true;
                baseDelta = staticBaseDelta;
            }
            if (reg.baseKind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR && gb != null && gb.dynamicPtrSymbol != null && gb.dynamicPtrSymbol.equals(reg.baseAddress)) {
                baseMatches = true;
            }
            if (reg.baseKind == HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR && HeapRegistryLocalMatcher.matches(reg, fn, la.baseExpr)) {
                baseMatches = true;
            }
            if (!baseMatches) {
                if (DebugGate.enabled(DBG_LAYOUTS)) {
                    DebugGate.logf(DBG_LAYOUTS,
                            "parse-fail reg=%s reason=BASE_MISMATCH regKind=%s regBase=%s gbStatic=%s gbDyn=%s addr=%s",
                            reg,
                            reg.baseKind,
                            reg.baseAddress,
                            gb != null ? gb.staticBase : null,
                            gb != null ? gb.dynamicPtrSymbol : null,
                            addrVn);
                }
                return null;
            }

            long off = Math.floorMod(la.offset + baseDelta, reg.entryStride);
            List<Long> chain = la.offsetChain.isEmpty() ? List.of(off) : List.copyOf(la.offsetChain);
            return new ParsedAccess(la.idxExpr, off, chain);
        }

        private static Long staticBaseDelta(HeapRegistry reg, LocalGlobalBase gb) {
            if (reg == null || gb == null || reg.baseAddress == null || gb.staticBase == null || reg.entryStride <= 0) {
                return null;
            }
            if (!Objects.equals(reg.baseAddress.getAddressSpace(), gb.staticBase.getAddressSpace())) {
                return null;
            }
            long delta = gb.staticBase.getOffset() - reg.baseAddress.getOffset();
            if (delta < 0 || delta >= reg.entryStride) {
                return null;
            }
            return delta;
        }

        private static final class LocalParsedAddress {
            final Varnode baseExpr;
            final Varnode idxExpr;
            final long stride;
            final long offset;
            final List<Long> offsetChain;

            private LocalParsedAddress(Varnode baseExpr, Varnode idxExpr, long stride, long offset, List<Long> offsetChain) {
                this.baseExpr = baseExpr;
                this.idxExpr = idxExpr;
                this.stride = stride;
                this.offset = offset;
                this.offsetChain = offsetChain;
            }

            static LocalParsedAddress parse(Varnode addr, int maxSteps) {
                Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, maxSteps);
                if (cur == null) {
                    return null;
                }
                PcodeOp def = cur.getDef();
                if (def == null) {
                    return null;
                }
                int opc = def.getOpcode();

                if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
                    Varnode base = def.getInput(0);
                    Varnode idx = def.getInput(1);
                    Varnode es = def.getInput(2);
                    long stride = es != null && es.isConstant() ? es.getOffset() : -1;
                    if (stride <= 0) {
                        return null;
                    }

                    // Common decompiler pattern for struct field access:
                    //   PTRADD(ptr, constIndex, elementSize)
                    // where constIndex * elementSize is effectively a constant byte offset.
                    if (idx != null && idx.isConstant()) {
                        long delta = idx.getOffset() * stride;
                        LocalParsedAddress inner = parse(base, maxSteps - 1);
                        if (inner != null) {
                            List<Long> chain = new ArrayList<>(inner.offsetChain);
                            chain.add(delta);
                            return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + delta, chain);
                        }
                    }

                    // Base + idx*stride form.
                    if (stride == 1 && idx != null) {
                        LocalScaledIndexWithOffset sio = LocalScaledIndexWithOffset.extract(idx);
                        if (sio != null && sio.stride > 0) {
                            List<Long> chain = sio.extraOffset != 0 ? List.of(sio.extraOffset) : List.of();
                            return new LocalParsedAddress(base, sio.idx, sio.stride, sio.extraOffset, chain);
                        }
                    }

                    return new LocalParsedAddress(base, idx, stride, 0, List.of());
                }

                if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);
                    if (b != null && b.isConstant()) {
                        LocalParsedAddress inner = parse(a, maxSteps - 1);
                        if (inner != null) {
                            List<Long> chain = new ArrayList<>(inner.offsetChain);
                            chain.add(b.getOffset());
                            return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + b.getOffset(), chain);
                        }
                    }
                    if (a != null && a.isConstant()) {
                        LocalParsedAddress inner = parse(b, maxSteps - 1);
                        if (inner != null) {
                            List<Long> chain = new ArrayList<>(inner.offsetChain);
                            chain.add(a.getOffset());
                            return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + a.getOffset(), chain);
                        }
                    }
                    LocalScaledIndex siA = LocalScaledIndex.extract(a);
                    if (siA != null) {
                        return new LocalParsedAddress(b, siA.idx, siA.stride, 0, List.of());
                    }
                    LocalScaledIndex siB = LocalScaledIndex.extract(b);
                    if (siB != null) {
                        return new LocalParsedAddress(a, siB.idx, siB.stride, 0, List.of());
                    }
                }

                return null;
            }
        }

        private static final class LocalScaledIndex {
            final Varnode idx;
            final long stride;

            private LocalScaledIndex(Varnode idx, long stride) {
                this.idx = idx;
                this.stride = stride;
            }

            static LocalScaledIndex extract(Varnode vn) {
                return extract(vn, 6);
            }

            private static LocalScaledIndex extract(Varnode vn, int depth) {
                if (depth <= 0) {
                    return null;
                }
                Varnode cur = unwrapIndexLike(vn, 8);
                if (cur == null) {
                    return null;
                }
                PcodeOp def = cur.getDef();
                if (def == null || def.getNumInputs() < 2) {
                    return null;
                }
                int opc = def.getOpcode();
                if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
                    LocalScaledIndex a = extract(def.getInput(0), depth - 1);
                    LocalScaledIndex b = extract(def.getInput(1), depth - 1);
                    if (a != null && b != null && sameIndexRoot(a.idx, b.idx)) {
                        long stride = opc == PcodeOp.INT_ADD ? (a.stride + b.stride) : (a.stride - b.stride);
                        if (stride > 0) {
                            return new LocalScaledIndex(a.idx, stride);
                        }
                    }
                }
                if (opc == PcodeOp.INT_MULT) {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);
                    if (a != null && a.isConstant() && b != null) {
                        return new LocalScaledIndex(b, a.getOffset());
                    }
                    if (b != null && b.isConstant() && a != null) {
                        return new LocalScaledIndex(a, b.getOffset());
                    }
                }
                if (opc == PcodeOp.INT_LEFT) {
                    Varnode a = def.getInput(0);
                    Varnode sh = def.getInput(1);
                    if (a != null && sh != null && sh.isConstant()) {
                        long stride = 1L << sh.getOffset();
                        return new LocalScaledIndex(a, stride);
                    }
                }
                return null;
            }
        }

        private static final class LocalScaledIndexWithOffset {
            final Varnode idx;
            final long stride;
            final long extraOffset;

            private LocalScaledIndexWithOffset(Varnode idx, long stride, long extraOffset) {
                this.idx = idx;
                this.stride = stride;
                this.extraOffset = extraOffset;
            }

            static LocalScaledIndexWithOffset extract(Varnode vn) {
                return extract(vn, 6);
            }

            private static LocalScaledIndexWithOffset extract(Varnode vn, int depth) {
                if (depth <= 0 || vn == null) {
                    return null;
                }
                Varnode cur = VarnodeFlowUtil.unwrapTransparent(vn, 8);
                if (cur == null) {
                    return null;
                }
                PcodeOp def = cur.getDef();
                if (def != null && def.getNumInputs() >= 2) {
                    int opc = def.getOpcode();
                    if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) {
                        Varnode a = def.getInput(0);
                        Varnode b = def.getInput(1);
                        if (a != null && a.isConstant()) {
                            LocalScaledIndexWithOffset inner = extract(b, depth - 1);
                            if (inner != null) {
                                return new LocalScaledIndexWithOffset(inner.idx, inner.stride, inner.extraOffset + a.getOffset());
                            }
                        }
                        if (b != null && b.isConstant()) {
                            LocalScaledIndexWithOffset inner = extract(a, depth - 1);
                            if (inner != null) {
                                long extra = opc == PcodeOp.PTRSUB ? inner.extraOffset - b.getOffset() : inner.extraOffset + b.getOffset();
                                return new LocalScaledIndexWithOffset(inner.idx, inner.stride, extra);
                            }
                        }
                    }
                }
                LocalScaledIndex si = LocalScaledIndex.extract(cur);
                if (si != null) {
                    return new LocalScaledIndexWithOffset(si.idx, si.stride, 0);
                }
                return null;
            }
        }

        private static Varnode unwrapIndexLike(Varnode vn, int maxDepth) {
            Varnode cur = vn;
            int depth = 0;
            while (cur != null && depth++ < maxDepth) {
                PcodeOp def = cur.getDef();
                if (def == null) {
                    return cur;
                }
                int opcode = def.getOpcode();
                switch (opcode) {
                    case PcodeOp.COPY:
                    case PcodeOp.CAST:
                    case PcodeOp.SUBPIECE:
                    case PcodeOp.INT_ZEXT:
                    case PcodeOp.INT_SEXT:
                        cur = def.getInput(0);
                        continue;
                    case PcodeOp.INT_ADD:
                    case PcodeOp.INT_SUB: {
                        if (def.getNumInputs() < 2) {
                            return cur;
                        }
                        Varnode a = def.getInput(0);
                        Varnode b = def.getInput(1);
                        if (a != null && a.isConstant() && b != null) {
                            cur = b;
                            continue;
                        }
                        if (b != null && b.isConstant() && a != null) {
                            cur = a;
                            continue;
                        }
                        return cur;
                    }
                    case PcodeOp.INT_AND: {
                        if (def.getNumInputs() < 2) {
                            return cur;
                        }
                        Varnode a = def.getInput(0);
                        Varnode b = def.getInput(1);
                        if (a != null && a.isConstant() && b != null) {
                            cur = b;
                            continue;
                        }
                        if (b != null && b.isConstant() && a != null) {
                            cur = a;
                            continue;
                        }
                        return cur;
                    }
                    default:
                        return cur;
                }
            }
            return cur;
        }

        private static boolean sameIndexRoot(Varnode a, Varnode b) {
            if (a == b) {
                return true;
            }
            if (a == null || b == null) {
                return false;
            }
            HighVariable ha = a.getHigh();
            HighVariable hb = b.getHigh();
            if (ha != null && hb != null && ha == hb) {
                return true;
            }
            Address aa = a.getAddress();
            Address bb = b.getAddress();
            if (aa != null && bb != null && aa.getAddressSpace() != null && bb.getAddressSpace() != null) {
                if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
                    return aa.getOffset() == bb.getOffset();
                }
                if (aa.getAddressSpace().isRegisterSpace() && bb.getAddressSpace().isRegisterSpace()) {
                    return aa.getOffset() == bb.getOffset();
                }
            }
            return false;
        }

        private static final class LocalGlobalBase {
            final ghidra.program.model.address.Address staticBase;
            final ghidra.program.model.address.Address dynamicPtrSymbol;

            private LocalGlobalBase(ghidra.program.model.address.Address staticBase, ghidra.program.model.address.Address dynamicPtrSymbol) {
                this.staticBase = staticBase;
                this.dynamicPtrSymbol = dynamicPtrSymbol;
            }

            static LocalGlobalBase resolve(Program program, Varnode base, int maxSteps) {
                if (program == null || base == null || maxSteps <= 0) {
                    return null;
                }

                Varnode cur = VarnodeFlowUtil.unwrapTransparent(base, maxSteps);
                if (cur == null) {
                    return null;
                }

                // Constant pointer.
                if (cur.isConstant()) {
                    ghidra.program.model.address.Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(cur.getOffset());
                    return a != null ? new LocalGlobalBase(a, null) : null;
                }

                // Direct RAM/global address varnode (not stack/register/unique).
                ghidra.program.model.address.Address addr = cur.getAddress();
                if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isMemorySpace() &&
                        !addr.getAddressSpace().isStackSpace() && !addr.getAddressSpace().isRegisterSpace() && !addr.getAddressSpace().isUniqueSpace()) {
                    // In many decompiler outputs, the base of a static global array appears as a direct RAM address varnode
                    // (not a constant). Treat it as a static base; dynamic global pointers are handled via LOAD below.
                    return new LocalGlobalBase(addr, null);
                }

                PcodeOp def = cur.getDef();
                if (def == null) {
                    return null;
                }

                int opc = def.getOpcode();

                // Peel common single-input wrappers (often produce UNIQUE temporaries).
                if ((opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE ||
                    opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) && def.getNumInputs() >= 1) {
                    return resolve(program, def.getInput(0), maxSteps - 1);
                }

                // Handle global pointer symbol load: LOAD(&global_ptr)
                if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                    Varnode ptrSym = def.getInput(1);
                    LocalGlobalBase gb = resolve(program, ptrSym, maxSteps - 1);
                    if (gb != null && (gb.staticBase != null || gb.dynamicPtrSymbol != null)) {
                        ghidra.program.model.address.Address sym = gb.dynamicPtrSymbol != null ? gb.dynamicPtrSymbol : gb.staticBase;
                        return new LocalGlobalBase(null, sym);
                    }
                }

                // Base + const arithmetic: ignore the constant and keep chasing the base.
                if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD) && def.getNumInputs() >= 2) {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);

                    // Common decompiler pattern for constructing an absolute pointer constant:
                    //   PTRSUB((const, 0), (const, 0xADDR))  -> (ptr)0xADDR
                    // and sometimes INT_ADD((const, 0), (const, 0xADDR)).
                    if ((opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_ADD) && a != null && b != null && a.isConstant() && b.isConstant()) {
                        long off;
                        if (a.getOffset() == 0) {
                            off = b.getOffset();
                        } else if (b.getOffset() == 0) {
                            off = a.getOffset();
                        } else {
                            off = Long.MIN_VALUE;
                        }
                        if (off != Long.MIN_VALUE) {
                            ghidra.program.model.address.Address abs = program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
                            return abs != null ? new LocalGlobalBase(abs, null) : null;
                        }
                    }

                    // PTRADD(base, idx, elemSize): treat as base when idx is const.
                    if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
                        Varnode basePtr = def.getInput(0);
                        Varnode idx = def.getInput(1);
                        if (idx != null && idx.isConstant()) {
                            return resolve(program, basePtr, maxSteps - 1);
                        }
                        // If idx isn't constant, fall through to the generic const-handling below.
                        a = basePtr;
                        b = idx;
                    }

                    if (a != null && b != null && (a.isConstant() ^ b.isConstant())) {
                        Varnode nonConst = a.isConstant() ? b : a;
                        return resolve(program, nonConst, maxSteps - 1);
                    }

                    // For INT_SUB, if subtracting a constant from a base-like thing, still treat as same global base.
                    if (opc == PcodeOp.INT_SUB && a != null && b != null && b.isConstant()) {
                        return resolve(program, a, maxSteps - 1);
                    }
                }

                if (opc == PcodeOp.MULTIEQUAL) {
                    if (def.getNumInputs() > 2) {
                        return null;
                    }
                    ghidra.program.model.address.Address s = null;
                    ghidra.program.model.address.Address d = null;
                    for (int i = 0; i < def.getNumInputs(); i++) {
                        LocalGlobalBase g = resolve(program, def.getInput(i), maxSteps - 1);
                        if (g == null) {
                            continue;
                        }
                        if (g.staticBase != null) {
                            s = s == null ? g.staticBase : (s.equals(g.staticBase) ? s : null);
                        }
                        if (g.dynamicPtrSymbol != null) {
                            d = d == null ? g.dynamicPtrSymbol : (d.equals(g.dynamicPtrSymbol) ? d : null);
                        }
                    }
                    if (s != null) {
                        return new LocalGlobalBase(s, null);
                    }
                    if (d != null) {
                        return new LocalGlobalBase(null, d);
                    }
                }

                return null;
            }

            static String describeBaseChain(Program program, Varnode base, int maxSteps) {
                if (base == null) {
                    return "<null>";
                }
                StringBuilder sb = new StringBuilder();
                Varnode cur = base;
                for (int step = 0; step < maxSteps && cur != null; step++) {
                    if (step > 0) {
                        sb.append(" ; ");
                    }
                    sb.append(cur);
                    ghidra.program.model.address.Address a = cur.getAddress();
                    if (a != null) {
                        sb.append("@").append(a);
                    }
                    PcodeOp def = cur.getDef();
                    if (def == null) {
                        break;
                    }
                    sb.append(" <- ");
                    sb.append(PcodeOp.getMnemonic(def.getOpcode()));
                    sb.append("(");
                    int n = Math.min(def.getNumInputs(), 3);
                    for (int i = 0; i < n; i++) {
                        if (i > 0) {
                            sb.append(", ");
                        }
                        sb.append(def.getInput(i));
                    }
                    if (def.getNumInputs() > n) {
                        sb.append(", ...");
                    }
                    sb.append(")");

                    // Follow the first input by default; we only need a hint of what produces the base.
                    cur = def.getNumInputs() >= 1 ? def.getInput(0) : null;
                }
                return sb.toString();
            }
        }
    }
}
