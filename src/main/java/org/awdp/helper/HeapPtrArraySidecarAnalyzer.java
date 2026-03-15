package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * HeapPtrArraySidecarAnalyzer: analysis-only metadata abstraction for PTR_ARRAY registries.
 *
 * <p>Goal:
 * - Identify sidecar tables keyed by the same idx as the pointer table:
 *   - sizeTable[idx] = allocSize (or derived)
 *   - usedTable[idx] = 0/1
 * - Mark EDIT/SHOW functions whose len argument is coupled to sizeTable[idx],
 *   so that facts-only OOB heuristics can avoid false positives.
 *
 * <p>Constraints:
 * - Best-effort, non path-sensitive.
 * - Safe fail-open: never throws; only attaches metadata when confidence is decent.
 */
public final class HeapPtrArraySidecarAnalyzer {

    private static final String DBG_KEY = "heap.ptrarray.meta";

    public static final String META_SIZE_TABLE = "ptrArray.sizeTable";
    public static final String META_USED_TABLE = "ptrArray.usedTable";
    public static final String META_LEN_COUPLED_EDIT_FNS = "ptrArray.lenCoupledEditFns";
    public static final String META_LEN_COUPLED_SHOW_FNS = "ptrArray.lenCoupledShowFns";

    private final Program program;
    private final List<HeapRegistry> registries;

    public HeapPtrArraySidecarAnalyzer(Program program, List<HeapRegistry> registries) {
        this.program = Objects.requireNonNull(program);
        this.registries = registries != null ? List.copyOf(registries) : List.of();
    }

    /**
     * Analyze and attach metadata into {@link HeapRegistry#metadata}.
     */
    public void analyzeAndAttach(List<FunctionRoleFacts> functionRoleFacts) {
        if (registries.isEmpty() || functionRoleFacts == null || functionRoleFacts.isEmpty()) {
            return;
        }

        // Only care about PTR_ARRAY registries.
        Set<HeapRegistry> ptrRegs = new HashSet<>();
        for (HeapRegistry r : registries) {
            if (r != null && r.entryKind == HeapRegistry.EntryKind.PTR_ARRAY
                    && r.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
                ptrRegs.add(r);
            }
        }
        if (ptrRegs.isEmpty()) {
            return;
        }

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);

            // Pass 1: infer size/used tables from ALLOC functions.
            Map<HeapRegistry, CandidateTables> inferred = new HashMap<>();
            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits == null || frf.hits.isEmpty()) {
                    continue;
                }
                List<FunctionRoleFacts.AllocHit> allocHits = new ArrayList<>();
                for (FunctionRoleFacts.RoleHit h : frf.hits) {
                    if (h instanceof FunctionRoleFacts.AllocHit ah && ah.registry != null && ptrRegs.contains(ah.registry)) {
                        if (ah.allocSizeExpr != null) {
                            allocHits.add(ah);
                        }
                    }
                }
                if (allocHits.isEmpty()) {
                    continue;
                }

                HighFunction hf = FunctionUtils.getHighFunction(decomp, frf.fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }

                for (FunctionRoleFacts.AllocHit ah : allocHits) {
                    CandidateTables ct = inferred.computeIfAbsent(ah.registry, _k -> new CandidateTables());
                    scanAllocForSidecars(hf, ah, ct);
                }
            }

            // Commit best candidates into registry metadata.
            for (Map.Entry<HeapRegistry, CandidateTables> e : inferred.entrySet()) {
                HeapRegistry reg = e.getKey();
                CandidateTables ct = e.getValue();
                if (reg == null || ct == null) {
                    continue;
                }

                PtrArraySidecarTable sizeTable = ct.pickBestSizeTable();
                if (sizeTable != null) {
                    reg.metadata.putIfAbsent(META_SIZE_TABLE, sizeTable);
                    if (DebugGate.enabled(DBG_KEY)) {
                        DebugGate.logf(DBG_KEY, "sizeTable reg=%s => %s", reg, sizeTable);
                    }
                }

                PtrArraySidecarTable usedTable = ct.pickBestUsedTable();
                if (usedTable != null) {
                    reg.metadata.putIfAbsent(META_USED_TABLE, usedTable);
                    if (DebugGate.enabled(DBG_KEY)) {
                        DebugGate.logf(DBG_KEY, "usedTable reg=%s => %s", reg, usedTable);
                    }
                }
            }

            // Pass 2: mark EDIT/SHOW len coupling for registries with a known size table.
            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits == null || frf.hits.isEmpty()) {
                    continue;
                }
                HighFunction hf = FunctionUtils.getHighFunction(decomp, frf.fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }

                for (FunctionRoleFacts.RoleHit h : frf.hits) {
                    if (h == null || h.registry() == null || !ptrRegs.contains(h.registry())) {
                        continue;
                    }
                    HeapRegistry reg = h.registry();
                    PtrArraySidecarTable sizeTable = reg != null ? (PtrArraySidecarTable) reg.metadata.get(META_SIZE_TABLE) : null;

                    if (h instanceof FunctionRoleFacts.EditHit eh) {
                        if (eh.lenExpr != null) {
                            if (sizeTable == null) {
                                if (DebugGate.enabled(DBG_KEY)) {
                                    DebugGate.logf(DBG_KEY, "inferTableFromLen start fn=%s reg=%s idx=%s len=%s",
                                            frf.fn.getName(),
                                            reg,
                                            String.valueOf(eh.idxExpr),
                                            String.valueOf(eh.lenExpr));
                                }
                                sizeTable = inferTableFromLen(program, eh.lenExpr, eh.idxExpr, reg);
                                if (sizeTable != null) {
                                    reg.metadata.putIfAbsent(META_SIZE_TABLE, sizeTable);
                                    if (DebugGate.enabled(DBG_KEY)) {
                                        DebugGate.logf(DBG_KEY, "sizeTable(inferLen) reg=%s => %s", reg, sizeTable);
                                    }
                                }
                            }
                        }
                        if (eh.lenExpr != null && sizeTable != null && lenFlowsFromTableLoad(program, eh.lenExpr, sizeTable)) {
                            rememberCoupledFn(reg, frf.fn, META_LEN_COUPLED_EDIT_FNS);
                            if (DebugGate.enabled(DBG_KEY)) {
                                DebugGate.logf(DBG_KEY, "lenCoupled EDIT fn=%s reg=%s sizeTable=%s", frf.fn.getName(), reg, sizeTable);
                            }
                        }
                    }

                    if (h instanceof FunctionRoleFacts.ShowHit sh) {
                        if (sh.lenExpr != null) {
                            if (sizeTable == null) {
                                if (DebugGate.enabled(DBG_KEY)) {
                                    DebugGate.logf(DBG_KEY, "inferTableFromLen start fn=%s reg=%s idx=%s len=%s",
                                            frf.fn.getName(),
                                            reg,
                                            String.valueOf(sh.idxExpr),
                                            String.valueOf(sh.lenExpr));
                                }
                                sizeTable = inferTableFromLen(program, sh.lenExpr, sh.idxExpr, reg);
                                if (sizeTable != null) {
                                    reg.metadata.putIfAbsent(META_SIZE_TABLE, sizeTable);
                                    if (DebugGate.enabled(DBG_KEY)) {
                                        DebugGate.logf(DBG_KEY, "sizeTable(inferLen) reg=%s => %s", reg, sizeTable);
                                    }
                                }
                            }
                        }
                        if (sh.lenExpr != null && sizeTable != null && lenFlowsFromTableLoad(program, sh.lenExpr, sizeTable)) {
                            rememberCoupledFn(reg, frf.fn, META_LEN_COUPLED_SHOW_FNS);
                            if (DebugGate.enabled(DBG_KEY)) {
                                DebugGate.logf(DBG_KEY, "lenCoupled SHOW fn=%s reg=%s sizeTable=%s", frf.fn.getName(), reg, sizeTable);
                            }
                        }
                    }
                }
            }

        } catch (Throwable t) {
            if (DebugGate.enabled(DBG_KEY)) {
                DebugGate.logf(DBG_KEY, "ERROR: %s", String.valueOf(t));
            }
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void rememberCoupledFn(HeapRegistry reg, Function fn, String metaKey) {
        if (reg == null || fn == null || fn.getEntryPoint() == null) {
            return;
        }
        long ep = fn.getEntryPoint().getOffset();
        Object cur = reg.metadata.get(metaKey);
        Set<Long> s;
        if (cur instanceof Set) {
            s = (Set<Long>) cur;
        } else {
            s = new HashSet<>();
        }
        s.add(ep);
        reg.metadata.put(metaKey, s);
    }

    private static final class CandidateTables {
        final Map<TableKey, Integer> sizeScores = new HashMap<>();
        final Map<TableKey, Integer> usedScores = new HashMap<>();

        void observeSize(TableKey k, boolean exact) {
            if (k == null) {
                return;
            }
            // EXACT store is stronger than derived.
            sizeScores.merge(k, exact ? 3 : 2, Integer::sum);
        }

        void observeUsed(TableKey k) {
            if (k == null) {
                return;
            }
            usedScores.merge(k, 1, Integer::sum);
        }

        PtrArraySidecarTable pickBestSizeTable() {
            return pickBest(sizeScores, "size");
        }

        PtrArraySidecarTable pickBestUsedTable() {
            return pickBest(usedScores, "used");
        }

        private static PtrArraySidecarTable pickBest(Map<TableKey, Integer> scores, String kind) {
            if (scores == null || scores.isEmpty()) {
                return null;
            }
            TableKey best = null;
            int bestScore = 0;
            for (Map.Entry<TableKey, Integer> e : scores.entrySet()) {
                if (e == null || e.getKey() == null || e.getValue() == null) {
                    continue;
                }
                int sc = e.getValue();
                if (best == null || sc > bestScore) {
                    best = e.getKey();
                    bestScore = sc;
                }
            }
            if (best == null) {
                return null;
            }
            // Require at least minimal evidence (avoid random single store).
            if (bestScore < 2 && "size".equals(kind)) {
                return null;
            }
            String note = String.format(Locale.ROOT, "inferred-%s score=%d", kind, bestScore);
            return new PtrArraySidecarTable(best.baseKind, best.baseAddress, best.baseName, best.stride, best.entryOffset, note);
        }
    }

    private record TableKey(HeapRegistry.BaseKind baseKind, Address baseAddress, String baseName, long stride, long entryOffset) {
    }

    private void scanAllocForSidecars(HighFunction hf, FunctionRoleFacts.AllocHit ah, CandidateTables out) {
        if (hf == null || ah == null || out == null || ah.registry == null || ah.allocSizeExpr == null) {
            return;
        }

        final boolean dbg = DebugGate.enabled(DBG_KEY);
        int dbgPrinted = 0;

        if (dbg) {
            DebugGate.logf(DBG_KEY, "scanAllocForSidecars fn=%s reg=%s idx=%s sizeExpr=%s",
                    hf.getFunction() != null ? hf.getFunction().getName() : "<no-fn>",
                    ah.registry,
                    String.valueOf(ah.idxExpr),
                    String.valueOf(ah.allocSizeExpr));
        }

        HeapRegistry reg = ah.registry;
        Address regBase = reg.baseAddress;
        HeapRegistry.BaseKind regKind = reg.baseKind;

        for (var it = hf.getPcodeOps(); it != null && it.hasNext(); ) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }

            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (addr == null || val == null) {
                continue;
            }

            GlobalIndexedAccess.Parsed pa = GlobalIndexedAccess.parse(program, addr);
            if (pa == null) {
                if (dbg && dbgPrinted++ < 20) {
                    String site = op.getSeqnum() != null ? String.valueOf(op.getSeqnum().getTarget()) : "<no-site>";
                    PcodeOp def = addr.getDef();
                    String defInfo = def != null ? (PcodeOp.getMnemonic(def.getOpcode()) + " inputs=" + def.getNumInputs()) : "<no-def>";
                    DebugGate.logf(DBG_KEY, "allocSidecarStoreParseFail fn=%s reg=%s store@%s addr=%s def=%s",
                            hf.getFunction() != null ? hf.getFunction().getName() : "<no-fn>",
                            ah.registry,
                            site,
                            String.valueOf(addr),
                            defInfo);
                }
                continue;
            }
            if (!pa.isIndexed || pa.baseAddress == null || pa.baseKind == null) {
                continue;
            }

            // Must be same idx (best-effort def-use equivalence).
            if (!idxLikelySame(pa.idxExpr, ah.idxExpr)) {
                continue;
            }

            // Skip writes to the pointer registry itself.
            if (pa.baseKind == regKind && regBase != null && regBase.equals(pa.baseAddress)) {
                continue;
            }

            SizeStoreKind sizeKind = classifySizeStore(val, ah.allocSizeExpr);

            if (dbg && dbgPrinted++ < 20) {
                String site = op.getSeqnum() != null ? String.valueOf(op.getSeqnum().getTarget()) : "<no-site>";
                String v = val.isConstant() ? ("const:0x" + Long.toHexString(val.getOffset())) : String.valueOf(val);
                DebugGate.logf(DBG_KEY,
                        "allocSidecarCandidate fn=%s reg=%s store@%s base=%s/%s stride=%d val=%s sizeKind=%s",
                        hf.getFunction() != null ? hf.getFunction().getName() : "<no-fn>",
                        reg,
                        site,
                        String.valueOf(pa.baseKind),
                        String.valueOf(pa.baseName),
                        pa.stride,
                        v,
                        String.valueOf(sizeKind));
            }

            if (sizeKind != SizeStoreKind.NONE) {
                TableKey tk = new TableKey(pa.baseKind, pa.baseAddress, pa.baseName, pa.stride, pa.displacement);
                out.observeSize(tk, sizeKind == SizeStoreKind.EXACT);
                continue;
            }

            // usedTable heuristic: store 0/1 to an indexed global table with same idx.
            if (val.isConstant() && (val.getOffset() == 0 || val.getOffset() == 1)) {
                TableKey tk = new TableKey(pa.baseKind, pa.baseAddress, pa.baseName, pa.stride, pa.displacement);
                out.observeUsed(tk);
            }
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

        Varnode u = VarnodeFlowUtil.unwrapTransparent(storedVal, 6);
        if (u == null) {
            u = storedVal;
        }

        if (u != null && (sameHigh(u, uAlloc)
                || u.equals(uAlloc)
                || VarnodeFlowUtil.flowsFrom(u, uAlloc, 6)
                || VarnodeFlowUtil.flowsFrom(uAlloc, u, 6))) {
            PcodeOp def = u.getDef();
            if (def == null) {
                return SizeStoreKind.EXACT;
            }
        }

        PcodeOp def = u != null ? u.getDef() : storedVal.getDef();
        if (def != null && def.getNumInputs() >= 2) {
            int opc = def.getOpcode();
            if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_SUB || opc == PcodeOp.INT_AND) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                if (a != null && b != null && (a.isConstant() ^ b.isConstant())) {
                    Varnode nonConst = a.isConstant() ? b : a;
                    Varnode un = VarnodeFlowUtil.unwrapTransparent(nonConst, 3);
                    if (un != null && (sameHigh(un, uAlloc)
                            || un.equals(uAlloc)
                            || VarnodeFlowUtil.flowsFrom(un, uAlloc, 6)
                            || VarnodeFlowUtil.flowsFrom(uAlloc, un, 6))) {
                        return SizeStoreKind.DERIVED;
                    }
                }
            }
        }

        return SizeStoreKind.NONE;
    }

    private static boolean sameHigh(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        try {
            return a.getHigh() != null && a.getHigh().equals(b.getHigh());
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean idxLikelySame(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        Varnode ua = VarnodeFlowUtil.unwrapTransparent(a, 4);
        Varnode ub = VarnodeFlowUtil.unwrapTransparent(b, 4);
        if (ua == null) ua = a;
        if (ub == null) ub = b;
        if (sameHigh(ua, ub) || ua.equals(ub)) {
            return true;
        }
        return VarnodeFlowUtil.flowsFrom(ua, ub, 3) || VarnodeFlowUtil.flowsFrom(ub, ua, 3);
    }

    /**
     * Check whether a len varnode flows from a LOAD of table[idx].
     */
    public static Varnode findTableLoadExpr(Program program, Varnode lenExpr, PtrArraySidecarTable table) {
        if (program == null || lenExpr == null || table == null || table.baseAddress == null || table.baseKind == null) {
            return null;
        }

        // Traverse def graph for a few steps to find a LOAD feeding len.
        ArrayDeque<Varnode> q = new ArrayDeque<>();
        Set<Varnode> seen = new HashSet<>();

        Varnode start = VarnodeFlowUtil.unwrapTransparent(lenExpr, 8);
        if (start == null) {
            start = lenExpr;
        }

        q.add(start);
        seen.add(start);

        int steps = 0;
        while (!q.isEmpty() && steps++ < 80) {
            Varnode v = q.removeFirst();
            if (v == null) {
                continue;
            }

            PcodeOp def = v.getDef();
            if (def == null) {
                continue;
            }

            int opc = def.getOpcode();
            if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addr = def.getInput(1);
                if (table.entryOffset != 0) {
                    HeapRegistry tmp = tempRegistryForTable(table);
                    if (tmp != null) {
                        HeapRegistryRoleAnalyzer.RegistryAccess ra =
                                HeapRegistryRoleAnalyzer.RegistryAccess.parse(program, null, addr, List.of(tmp));
                        if (ra != null && ra.offsetWithinEntry == table.entryOffset) {
                            return v;
                        }
                    }
                } else {
                    GlobalIndexedAccess.Parsed pa = GlobalIndexedAccess.parse(program, addr);
                    if (pa != null && pa.isIndexed
                            && pa.baseKind == table.baseKind
                            && pa.baseAddress != null
                            && pa.baseAddress.equals(table.baseAddress)
                            && pa.stride == table.stride
                            && pa.displacement == table.entryOffset) {
                        return v;
                    }
                }
            }

            // Otherwise, continue through inputs.
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null) {
                    continue;
                }
                Varnode un = VarnodeFlowUtil.unwrapTransparent(in, 4);
                if (un == null) {
                    un = in;
                }
                if (seen.add(un)) {
                    q.add(un);
                }
            }
        }

        return null;
    }

    public static Varnode findTableIdxExpr(Program program, Varnode tableLoadExpr, PtrArraySidecarTable table) {
        if (program == null || tableLoadExpr == null || table == null) {
            return null;
        }
        PcodeOp def = tableLoadExpr.getDef();
        if (def == null || def.getOpcode() != PcodeOp.LOAD || def.getNumInputs() < 2) {
            return null;
        }
        Varnode addr = def.getInput(1);
        if (table.entryOffset != 0) {
            HeapRegistry tmp = tempRegistryForTable(table);
            HeapRegistryRoleAnalyzer.RegistryAccess ra =
                    tmp != null ? HeapRegistryRoleAnalyzer.RegistryAccess.parse(program, null, addr, List.of(tmp)) : null;
            return ra != null ? ra.idxExpr : null;
        }
        GlobalIndexedAccess.Parsed pa = GlobalIndexedAccess.parse(program, addr);
        return pa != null ? pa.idxExpr : null;
    }

    /**
     * Check whether a len varnode flows from a LOAD of table[idx].
     */
    private static boolean lenFlowsFromTableLoad(Program program, Varnode lenExpr, PtrArraySidecarTable table) {
        return findTableLoadExpr(program, lenExpr, table) != null;
    }

    private static HeapRegistry tempRegistryForTable(PtrArraySidecarTable table) {
        if (table == null || table.baseKind == null) {
            return null;
        }
        return switch (table.baseKind) {
            case STATIC_GLOBAL -> HeapRegistry.staticGlobalArray(table.baseName, table.baseAddress,
                    table.stride, HeapRegistry.EntryKind.PTR_ARRAY);
            case DYNAMIC_GLOBAL_PTR -> HeapRegistry.dynamicGlobalPtr(table.baseName, table.baseAddress,
                    table.stride, HeapRegistry.EntryKind.PTR_ARRAY, null, "sidecar-temp");
            case DYNAMIC_LOCAL_PTR -> HeapRegistry.dynamicLocalPtr(table.baseName, table.baseAddress,
                    table.stride, HeapRegistry.EntryKind.PTR_ARRAY, null, null, null, null, "sidecar-temp");
        };
    }

    /**
     * Best-effort inference: if {@code lenExpr} is fed by a {@code LOAD} from a global indexed table
     * using the same idx as the PTR_ARRAY registry, treat that table as the sizeTable candidate.
     */
    private static PtrArraySidecarTable inferTableFromLen(Program program, Varnode lenExpr, Varnode hitIdxExpr, HeapRegistry reg) {
        if (program == null || lenExpr == null || hitIdxExpr == null || reg == null || reg.baseKind == null || reg.baseAddress == null) {
            return null;
        }

        ArrayDeque<Varnode> q = new ArrayDeque<>();
        Set<Varnode> seen = new HashSet<>();

        Varnode start = VarnodeFlowUtil.unwrapTransparent(lenExpr, 8);
        if (start == null) {
            start = lenExpr;
        }
        q.add(start);
        seen.add(start);

        int steps = 0;
        int dbgLoads = 0;
        while (!q.isEmpty() && steps++ < 120) {
            Varnode v = q.removeFirst();
            if (v == null) {
                continue;
            }
            PcodeOp def = v.getDef();
            if (def == null) {
                continue;
            }

            if (def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode addr = def.getInput(1);
                GlobalIndexedAccess.Parsed pa = GlobalIndexedAccess.parse(program, addr);
                if (DebugGate.enabled(DBG_KEY) && dbgLoads++ < 10) {
                    PcodeOp addrDef = addr != null ? addr.getDef() : null;
                    String addrDefInfo = addrDef != null ? (PcodeOp.getMnemonic(addrDef.getOpcode()) + " inputs=" + addrDef.getNumInputs()) : "<no-def>";
                    Varnode uAddr = addr != null ? VarnodeFlowUtil.unwrapTransparent(addr, 12) : null;
                    if (uAddr == null) {
                        uAddr = addr;
                    }
                    PcodeOp uDef = uAddr != null ? uAddr.getDef() : null;
                    String uDefInfo = uDef != null ? (PcodeOp.getMnemonic(uDef.getOpcode()) + " inputs=" + uDef.getNumInputs()) : "<no-def>";
                        String uExtra = "";
                        if (uDef != null && uDef.getOpcode() == PcodeOp.PTRADD && uDef.getNumInputs() >= 3) {
                        Varnode b0 = VarnodeFlowUtil.unwrapTransparent(uDef.getInput(0), 6);
                        Varnode b1 = VarnodeFlowUtil.unwrapTransparent(uDef.getInput(1), 6);
                        Varnode b2 = VarnodeFlowUtil.unwrapTransparent(uDef.getInput(2), 6);

                            String baseDefInfo = "<no-def>";
                            String baseLoadAddr = "";
                            if (b0 != null) {
                                PcodeOp bd = b0.getDef();
                                baseDefInfo = bd != null ? (PcodeOp.getMnemonic(bd.getOpcode()) + " inputs=" + bd.getNumInputs()) : "<no-def>";
                                if (bd != null && bd.getOpcode() == PcodeOp.LOAD && bd.getNumInputs() >= 2) {
                                    baseLoadAddr = " loadAddr=" + String.valueOf(bd.getInput(1));
                                }
                            }

                            String idxDefInfo = "<no-def>";
                            if (b1 != null) {
                                PcodeOp id = b1.getDef();
                                idxDefInfo = id != null ? (PcodeOp.getMnemonic(id.getOpcode()) + " inputs=" + id.getNumInputs()) : "<no-def>";
                            }

                            uExtra = " ptraddBase=" + String.valueOf(b0) + "{def=" + baseDefInfo + baseLoadAddr + "}" +
                                    " ptraddIdx=" + String.valueOf(b1) + "{def=" + idxDefInfo + "}" +
                                    " ptraddElem=" + String.valueOf(b2);
                        }
                    DebugGate.logf(DBG_KEY, "inferTableFromLen saw LOAD addr=%s parsed=%s",
                            String.valueOf(addr) + " def=" + addrDefInfo + " unwrapped=" + String.valueOf(uAddr) + " unwrappedDef=" + uDefInfo + uExtra,
                        String.valueOf(pa));
                }
                if (pa != null && pa.isIndexed && pa.baseKind != null && pa.baseAddress != null && pa.idxExpr != null) {
                    // Must be same idx as the ptr registry hit.
                    if (!idxLikelySame(pa.idxExpr, hitIdxExpr)) {
                        // keep searching
                    } else {
                        // Must not be the pointer registry itself.
                        if (!(pa.baseKind == reg.baseKind && reg.baseAddress.equals(pa.baseAddress) && pa.stride == reg.entryStride)) {
                            String note = "inferred-from-len";
                            return new PtrArraySidecarTable(pa.baseKind, pa.baseAddress, pa.baseName, pa.stride, pa.displacement, note);
                        }
                        if (pa.displacement != 0) {
                            String note = "embedded-offset=0x" + Long.toHexString(pa.displacement);
                            return new PtrArraySidecarTable(pa.baseKind, pa.baseAddress, pa.baseName, pa.stride, pa.displacement, note);
                        }
                    }
                }

                if (reg != null) {
                    HeapRegistryRoleAnalyzer.RegistryAccess ra =
                            HeapRegistryRoleAnalyzer.RegistryAccess.parse(program, null, addr, List.of(reg));
                    if (ra != null && idxLikelySame(ra.idxExpr, hitIdxExpr) && ra.offsetWithinEntry != 0) {
                        String note = "embedded-offset=0x" + Long.toHexString(ra.offsetWithinEntry);
                        return new PtrArraySidecarTable(reg.baseKind, reg.baseAddress, reg.baseName, reg.entryStride,
                                ra.offsetWithinEntry, note);
                    }
                }
            }

            // Walk backwards through inputs.
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null) {
                    continue;
                }
                Varnode u = VarnodeFlowUtil.unwrapTransparent(in, 4);
                if (u == null) {
                    u = in;
                }
                if (seen.add(u)) {
                    q.add(u);
                }
            }
        }

        return null;
    }
}
