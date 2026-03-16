package org.awdp.helper.analysis.heap;

import org.awdp.helper.FunctionUtils;
import org.awdp.helper.FunctionRoleFacts;
import org.awdp.helper.CallsiteClassifier;
import org.awdp.helper.ControlFlowAnalyzer;
import org.awdp.helper.HeapRegistry;
import org.awdp.helper.HeapPtrArraySidecarAnalyzer;
import org.awdp.helper.InputBufFact;
import org.awdp.helper.InputBufFactIndex;
import org.awdp.helper.LayoutGuess;
import org.awdp.helper.MemoryRegionResolver;
import org.awdp.helper.PointerSliceAnalyzer;
import org.awdp.helper.SrcTerminatorAnalyzer;
import org.awdp.helper.StorageLocation;
import org.awdp.helper.analysis.CallSite;
import org.awdp.helper.evidence.EvidenceQuality;
import org.awdp.helper.types.NullWriteKind;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Builds sink-level contracts shared by EDIT(write) and SHOW(read) paths.
 * Object-size modeling is shared; sink semantics diverge into write/read contracts.
 */
public final class HeapContractBuilder {

    private final Program program;
    private final PointeeFieldAccessResolver pointeeResolver;
    private final SrcTerminatorAnalyzer srcTerminatorAnalyzer;
    private final PointerSliceAnalyzer pointerSliceAnalyzer;
    private final InputBufFactIndex inputBufFactIndex;
    private final Map<Function, HighFunction> highFunctionCache = new HashMap<>();
    private final ControlFlowAnalyzer cfg;

    public HeapContractBuilder(Program program) {
        this(program, null);
    }

    public HeapContractBuilder(Program program, InputBufFactIndex inputBufFactIndex) {
        this.program = program;
        this.pointerSliceAnalyzer = program != null ? new PointerSliceAnalyzer(program) : null;
        this.pointeeResolver = program != null ? new PointeeFieldAccessResolver(program) : null;
        this.srcTerminatorAnalyzer = program != null ? new SrcTerminatorAnalyzer(program, pointerSliceAnalyzer) : null;
        this.inputBufFactIndex = inputBufFactIndex;
        this.cfg = program != null ? new ControlFlowAnalyzer(program) : null;
    }

    private static final class AllocSite {
        final Function function;
        final FunctionRoleFacts.AllocHit hit;

        AllocSite(Function function, FunctionRoleFacts.AllocHit hit) {
            this.function = function;
            this.hit = hit;
        }
    }

    private static final class PointeeSource {
        final Varnode sizeExpr;
        final boolean reliable;
        final PointeeFieldRelation relation;
        final String evidence;

        PointeeSource(Varnode sizeExpr, boolean reliable, PointeeFieldRelation relation, String evidence) {
            this.sizeExpr = sizeExpr;
            this.reliable = reliable;
            this.relation = relation;
            this.evidence = evidence;
        }
    }

    private static final class SidecarSource {
        final Varnode sizeExpr;
        final boolean reliable;
        final String evidence;

        SidecarSource(Varnode sizeExpr, boolean reliable, String evidence) {
            this.sizeExpr = sizeExpr;
            this.reliable = reliable;
            this.evidence = evidence;
        }
    }

    public static final class Result {
        public final Map<HeapSinkKey, HeapObjectContract> objectContracts;
        public final Map<HeapSinkKey, HeapWriteContract> writeContracts;
        public final Map<HeapSinkKey, HeapReadContract> readContracts;
        public final Map<HeapSinkKey, PointeeFieldRelation> pointeeRelations;

        Result(Map<HeapSinkKey, HeapObjectContract> objectContracts,
               Map<HeapSinkKey, HeapWriteContract> writeContracts,
               Map<HeapSinkKey, HeapReadContract> readContracts,
               Map<HeapSinkKey, PointeeFieldRelation> pointeeRelations) {
            this.objectContracts = objectContracts != null ? objectContracts : Map.of();
            this.writeContracts = writeContracts != null ? writeContracts : Map.of();
            this.readContracts = readContracts != null ? readContracts : Map.of();
            this.pointeeRelations = pointeeRelations != null ? pointeeRelations : Map.of();
        }

        public static Result empty() {
            return new Result(Map.of(), Map.of(), Map.of(), Map.of());
        }
    }

    public Result analyzeAll(List<FunctionRoleFacts> roleFacts) {
        return analyzeAll(roleFacts, List.of());
    }

    public Result analyzeAll(List<FunctionRoleFacts> roleFacts, List<PointeeLayoutGuess> pointeeGuesses) {
        if (roleFacts == null || roleFacts.isEmpty()) {
            return Result.empty();
        }

        Map<HeapRegistry, List<AllocSite>> allocByRegistry = indexAllocs(roleFacts);
        Map<HeapRegistry, PointeeLayoutGuess> pointeeByRegistry = indexPointeeGuesses(pointeeGuesses);
        Map<HeapSinkKey, HeapObjectContract> objects = new LinkedHashMap<>();
        Map<HeapSinkKey, HeapWriteContract> writes = new LinkedHashMap<>();
        Map<HeapSinkKey, HeapReadContract> reads = new LinkedHashMap<>();
        Map<HeapSinkKey, PointeeFieldRelation> relations = new LinkedHashMap<>();

        for (FunctionRoleFacts frf : roleFacts) {
            if (frf == null || frf.fn == null || frf.hits == null || frf.hits.isEmpty()) {
                continue;
            }
            Function fn = frf.fn;
            for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                if (hit instanceof FunctionRoleFacts.EditHit eh) {
                    HeapSinkKey key = HeapSinkKey.forEdit(fn, eh);
                    HeapObjectContract object = buildObjectContract(key, fn, eh.registry, eh.idxExpr, eh.dstExpr, eh.lenExpr,
                            allocByRegistry, pointeeByRegistry);
                    objects.put(key, object);
                    if (object != null && object.pointeeFieldRelation != null) {
                        relations.put(key, object.pointeeFieldRelation);
                    }
                    writes.put(key, buildWriteContract(key, eh));
                } else if (hit instanceof FunctionRoleFacts.ShowHit sh) {
                    HeapSinkKey key = HeapSinkKey.forShow(fn, sh);
                    HeapObjectContract object = buildObjectContract(key, fn, sh.registry, sh.idxExpr, sh.srcExpr, sh.lenExpr,
                            allocByRegistry, pointeeByRegistry);
                    objects.put(key, object);
                    if (object != null && object.pointeeFieldRelation != null) {
                        relations.put(key, object.pointeeFieldRelation);
                    }
                    reads.put(key, buildReadContract(key, sh));
                }
            }
        }

        return new Result(objects, writes, reads, relations);
    }

    private static Map<HeapRegistry, List<AllocSite>> indexAllocs(List<FunctionRoleFacts> roleFacts) {
        Map<HeapRegistry, List<AllocSite>> out = new LinkedHashMap<>();
        for (FunctionRoleFacts frf : roleFacts) {
            if (frf == null || frf.hits == null) {
                continue;
            }
            for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                if (hit instanceof FunctionRoleFacts.AllocHit ah && ah.registry != null) {
                    out.computeIfAbsent(ah.registry, k -> new ArrayList<>()).add(new AllocSite(frf.fn, ah));
                }
            }
        }
        return out;
    }

    private static Map<HeapRegistry, PointeeLayoutGuess> indexPointeeGuesses(List<PointeeLayoutGuess> pointeeGuesses) {
        Map<HeapRegistry, PointeeLayoutGuess> out = new LinkedHashMap<>();
        if (pointeeGuesses == null) {
            return out;
        }
        for (PointeeLayoutGuess guess : pointeeGuesses) {
            if (guess != null && guess.registry != null) {
                out.put(guess.registry, guess);
            }
        }
        return out;
    }

    private HeapObjectContract buildObjectContract(HeapSinkKey key,
                                                   Function fn,
                                                   HeapRegistry registry,
                                                   Varnode sinkIdxExpr,
                                                   Varnode objectPtrExpr,
                                                   Varnode lenExpr,
                                                   Map<HeapRegistry, List<AllocSite>> allocByRegistry,
                                                   Map<HeapRegistry, PointeeLayoutGuess> pointeeByRegistry) {
        AllocSite allocSite = pickAllocHit(key, registry, sinkIdxExpr, allocByRegistry);
        FunctionRoleFacts.AllocHit alloc = allocSite != null ? allocSite.hit : null;
        PointeeSource pointeeSource = derivePointeeSource(fn, registry, objectPtrExpr, lenExpr,
                pointeeByRegistry != null ? pointeeByRegistry.get(registry) : null);
        SidecarSource sidecarSource = pointeeSource == null
                ? deriveSidecarSource(key, fn, registry, sinkIdxExpr, lenExpr)
                : null;
        Varnode reloadedAllocSizeExpr = pointeeSource == null
                ? deriveStoredReloadSizeExpr(key, fn, lenExpr, alloc)
                : null;

        Varnode objectSizeExpr = pointeeSource != null && pointeeSource.sizeExpr != null
                ? pointeeSource.sizeExpr
                : (sidecarSource != null && sidecarSource.sizeExpr != null
                ? sidecarSource.sizeExpr
                : (reloadedAllocSizeExpr != null
                ? reloadedAllocSizeExpr
                : (alloc != null ? alloc.allocSizeExpr : null)));
        boolean fromPointee = pointeeSource != null && pointeeSource.sizeExpr != null;
        boolean fromSidecar = !fromPointee && sidecarSource != null && sidecarSource.sizeExpr != null;
        boolean fromStoredReload = !fromPointee && !fromSidecar && reloadedAllocSizeExpr != null;
        boolean fromAlloc = !fromPointee && !fromSidecar && !fromStoredReload && alloc != null && alloc.allocSizeExpr != null;
        boolean reliable = fromPointee ? pointeeSource.reliable : (fromSidecar ? sidecarSource.reliable : (fromStoredReload || fromAlloc));
        Long objectMin = HeapContractSupport.minValue(objectSizeExpr);
        Long objectMax = HeapContractSupport.maxValue(objectSizeExpr);

        String evidence;
        if (fromPointee) {
            evidence = pointeeSource.evidence;
        } else if (fromSidecar) {
            evidence = sidecarSource.evidence;
        } else if (fromStoredReload) {
            evidence = "size_from_store_reload_of_alloc_size";
        } else if (fromAlloc) {
            evidence = allocSite != null && allocSite.function == key.function
                    ? "size_from_same_function_alloc"
                    : "size_from_registry_alloc_fallback";
        } else {
            evidence = "size_source_unknown";
        }

        return new HeapObjectContract(
                key,
                objectPtrExpr,
                objectSizeExpr,
                objectMin,
                objectMax,
                fromPointee || (alloc != null && alloc.allocSizeUserControlled),
                fromAlloc,
                false,
                fromPointee,
                fromSidecar,
                pointeeSource != null ? pointeeSource.relation : null,
                reliable,
                evidence);
    }

    private SidecarSource deriveSidecarSource(HeapSinkKey key,
                                              Function fn,
                                              HeapRegistry registry,
                                              Varnode sinkIdxExpr,
                                              Varnode lenExpr) {
        if (program == null || fn == null || registry == null || registry.metadata == null || lenExpr == null) {
            return null;
        }
        Object meta = registry.metadata.get(HeapPtrArraySidecarAnalyzer.META_SIZE_TABLE);
        if (!(meta instanceof org.awdp.helper.PtrArraySidecarTable table)) {
            return null;
        }
        Varnode sizeExpr = HeapPtrArraySidecarAnalyzer.findTableLoadExpr(program, lenExpr, table);
        if (sizeExpr == null) {
            return null;
        }
        boolean reliable = isLenCoupledToSidecar(registry, fn, key != null ? key.sinkRole : null) ||
                sameSlot(sinkIdxExpr, HeapPtrArraySidecarAnalyzer.findTableIdxExpr(program, sizeExpr, table));
        String evidence = String.format(Locale.ROOT,
                "size_from_sidecar_table base=%s entryOff=0x%x note=%s",
                table.baseName != null ? table.baseName : String.valueOf(table.baseAddress),
                table.entryOffset,
                table.note != null ? table.note : "none");
        return new SidecarSource(sizeExpr, reliable, evidence);
    }

    @SuppressWarnings("unchecked")
    private static boolean isLenCoupledToSidecar(HeapRegistry registry,
                                                 Function fn,
                                                 HeapSinkKey.SinkRole sinkRole) {
        if (registry == null || registry.metadata == null || fn == null || fn.getEntryPoint() == null || sinkRole == null) {
            return false;
        }
        long ep = fn.getEntryPoint().getOffset();
        String key = sinkRole == HeapSinkKey.SinkRole.EDIT
                ? HeapPtrArraySidecarAnalyzer.META_LEN_COUPLED_EDIT_FNS
                : HeapPtrArraySidecarAnalyzer.META_LEN_COUPLED_SHOW_FNS;
        Object v = registry.metadata.get(key);
        if (v instanceof Set<?> s && s.contains(ep)) {
            return true;
        }
        return false;
    }

    private Varnode deriveStoredReloadSizeExpr(HeapSinkKey key,
                                               Function fn,
                                               Varnode lenExpr,
                                               FunctionRoleFacts.AllocHit alloc) {
        if (key == null || fn == null || lenExpr == null || alloc == null || alloc.allocSizeExpr == null) {
            return null;
        }
        PcodeOp loadDef = definingLoad(lenExpr);
        if (loadDef == null || loadDef.getNumInputs() < 2) {
            return null;
        }
        Address sinkCallsite = key.sinkCallsite;
        Address loadSite = loadDef.getSeqnum() != null ? loadDef.getSeqnum().getTarget() : null;
        if (sinkCallsite != null && loadSite != null && loadSite.compareTo(sinkCallsite) > 0) {
            return null;
        }
        Varnode loadAddr = loadDef.getInput(1);
        HighFunction hf = highFunctionCache.computeIfAbsent(fn, FunctionUtils::getHighFunction);
        if (hf == null) {
            return null;
        }
        for (PcodeOpAST op : iterable(hf)) {
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Address storeSite = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (loadSite != null && storeSite != null && storeSite.compareTo(loadSite) > 0) {
                continue;
            }
            Varnode storedVal = unwrapTransparent(op.getInput(2), 6);
            if (!sameScalarValue(storedVal != null ? storedVal : op.getInput(2), alloc.allocSizeExpr)) {
                continue;
            }
            if (sameAddressExpr(op.getInput(1), loadAddr)) {
                return lenExpr;
            }
        }
        return null;
    }

    private static PcodeOp definingLoad(Varnode expr) {
        Varnode cur = unwrapTransparent(expr, 6);
        if (cur == null) {
            cur = expr;
        }
        PcodeOp def = cur != null ? cur.getDef() : null;
        return def != null && def.getOpcode() == PcodeOp.LOAD ? def : null;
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
        return ua.equals(ub) ||
                HeapContractSupport.sameStorage(ua, ub) ||
                flowsFrom(ua, ub, 6) ||
                flowsFrom(ub, ua, 6);
    }

    private static boolean sameAddressExpr(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        LinearAddr pa = parseLinearAddr(a, 6, new HashSet<>());
        LinearAddr pb = parseLinearAddr(b, 6, new HashSet<>());
        if (pa != null && pb != null && pa.disp == pb.disp && sameScalarValue(pa.base, pb.base)) {
            return true;
        }
        Varnode ua = unwrapTransparent(a, 6);
        Varnode ub = unwrapTransparent(b, 6);
        if (ua == null) {
            ua = a;
        }
        if (ub == null) {
            ub = b;
        }
        return ua.equals(ub) ||
                HeapContractSupport.sameStorage(ua, ub) ||
                flowsFrom(ua, ub, 6) ||
                flowsFrom(ub, ua, 6);
    }

    private static final class LinearAddr {
        final Varnode base;
        final long disp;

        LinearAddr(Varnode base, long disp) {
            this.base = base;
            this.disp = disp;
        }
    }

    private static LinearAddr parseLinearAddr(Varnode expr, int depth, Set<Varnode> seen) {
        if (expr == null || depth < 0 || !seen.add(expr)) {
            return null;
        }
        Varnode u = unwrapTransparent(expr, 2);
        if (u == null) {
            u = expr;
        }
        PcodeOp def = u.getDef();
        if (def == null) {
            return new LinearAddr(u, 0);
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.PTRADD) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                if (in == null || !in.isConstant()) {
                    continue;
                }
                long disp = in.getOffset();
                for (int j = 0; j < def.getNumInputs(); j++) {
                    if (i == j) {
                        continue;
                    }
                    LinearAddr base = parseLinearAddr(def.getInput(j), depth - 1, seen);
                    if (base != null) {
                        return new LinearAddr(base.base, base.disp + disp);
                    }
                }
            }
        }
        return new LinearAddr(u, 0);
    }

    private static Iterable<PcodeOpAST> iterable(HighFunction hf) {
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

    private static boolean flowsFrom(Varnode candidate, Varnode source, int maxDepth) {
        if (candidate == null || source == null) {
            return false;
        }
        if (candidate.equals(source)) {
            return true;
        }
        return flowsFromRec(candidate, source, maxDepth, new HashSet<>());
    }

    private static boolean flowsFromRec(Varnode cur, Varnode source, int depth, Set<Varnode> seen) {
        if (cur == null || depth < 0 || !seen.add(cur)) {
            return false;
        }
        if (cur.equals(source)) {
            return true;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            return flowsFromRec(def.getInput(0), source, depth - 1, seen);
        }
        if (opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            Varnode in0 = def.getNumInputs() >= 1 ? def.getInput(0) : null;
            int inSz = in0 != null ? in0.getSize() : -1;
            int outSz = cur.getSize();
            if (inSz > 0 && outSz > 0 && outSz < inSz) {
                return false;
            }
            return flowsFromRec(in0, source, depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (flowsFromRec(def.getInput(i), source, depth - 1, seen)) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    private PointeeSource derivePointeeSource(Function fn,
                                              HeapRegistry registry,
                                              Varnode objectPtrExpr,
                                              Varnode lenExpr,
                                              PointeeLayoutGuess guess) {
        if (program == null || pointeeResolver == null || fn == null || registry == null || guess == null ||
                registry.entryKind != HeapRegistry.EntryKind.PTR_ARRAY || !guess.isValid()) {
            return null;
        }
        PointeeFieldAccessResolver.ResolvedFieldAccess ptrField = pointeeResolver.resolvePtrField(fn, registry, objectPtrExpr);
        PointeeFieldAccessResolver.ResolvedFieldAccess sizeField = pointeeResolver.resolveSizeField(fn, registry, lenExpr);
        if (ptrField == null || sizeField == null || sizeField.fieldExpr == null) {
            return null;
        }
        if (findField(guess, PointeeLayoutGuess.FieldKind.PTR, ptrField.fieldOffset) == null ||
                findField(guess, PointeeLayoutGuess.FieldKind.SIZE, sizeField.fieldOffset) == null) {
            return null;
        }
        boolean reliable = guess.confidence != LayoutGuess.Confidence.LOW &&
                guess.sizeConsistency != LayoutGuess.SizeConsistency.NO_MATCH;
        String evidence = String.format(Locale.ROOT,
                "size_from_pointee_field ptr=+0x%x size=+0x%x consistency=%s",
                ptrField.fieldOffset,
                sizeField.fieldOffset,
                guess.sizeConsistency);
        return new PointeeSource(
                sizeField.fieldExpr,
                reliable,
                new PointeeFieldRelation(registry, ptrField.fieldOffset, sizeField.fieldOffset, guess.confidence, evidence),
                evidence);
    }

    private static PointeeLayoutGuess.FieldGuess findField(PointeeLayoutGuess guess,
                                                           PointeeLayoutGuess.FieldKind kind,
                                                           long offset) {
        if (guess == null || guess.fields == null) {
            return null;
        }
        for (PointeeLayoutGuess.FieldGuess field : guess.fields) {
            if (field != null && field.kind == kind && field.absoluteOffset == offset) {
                return field;
            }
        }
        return null;
    }

    private static AllocSite pickAllocHit(HeapSinkKey key,
                                          HeapRegistry registry,
                                          Varnode sinkIdxExpr,
                                          Map<HeapRegistry, List<AllocSite>> allocByRegistry) {
        if (registry == null) {
            return null;
        }
        List<AllocSite> cands = allocByRegistry.get(registry);
        if (cands == null || cands.isEmpty()) {
            return null;
        }

        for (AllocSite site : cands) {
            FunctionRoleFacts.AllocHit ah = site != null ? site.hit : null;
            if (ah == null || ah.allocSizeExpr == null) {
                continue;
            }
            if (key != null && key.function != null && key.function.equals(site.function) &&
                    sameSlot(sinkIdxExpr, ah.idxExpr)) {
                return site;
            }
        }

        for (AllocSite site : cands) {
            FunctionRoleFacts.AllocHit ah = site != null ? site.hit : null;
            if (ah == null || ah.allocSizeExpr == null) {
                continue;
            }
            if (sameSlot(sinkIdxExpr, ah.idxExpr)) {
                return site;
            }
        }

        return cands.size() == 1 ? cands.get(0) : null;
    }

    private static boolean sameSlot(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        if (a.isConstant() && b.isConstant()) {
            return a.getOffset() == b.getOffset();
        }
        return HeapContractSupport.relates(a, b);
    }

    private HeapWriteContract buildWriteContract(HeapSinkKey key, FunctionRoleFacts.EditHit eh) {
        Varnode lenExpr = eh != null ? eh.lenExpr : null;
        boolean lenConst = lenExpr != null && lenExpr.isConstant();
        Long min = HeapContractSupport.minValue(lenExpr);
        Long max = HeapContractSupport.maxValue(lenExpr);
        if (max == null) {
            max = inferInputBoundMax(lenExpr, 8, new HashSet<>());
        }
        if (max == null) {
            max = inferDominatingClampMax(key, lenExpr);
        }
        NullWriteKind nullWriteKind = eh != null ? eh.nullWriteKind : NullWriteKind.NONE;
        Long effectiveMin = HeapContractSupport.applyNullWriteDelta(min, nullWriteKind);
        Long effectiveMax = HeapContractSupport.applyNullWriteDelta(max, nullWriteKind);
        String evidence = String.format(Locale.ROOT,
                "api=%s lenCtl=%s wrapperLenGuard=%s nullWrite=%s",
                eh != null ? String.valueOf(eh.writeApi) : "?",
                eh != null && eh.lenUserControlled ? "true" : "false",
                eh != null && eh.wrapperLenNonZeroGuarded ? "true" : "false",
                nullWriteKind);
        return new HeapWriteContract(
                key,
                eh != null && eh.writeApi != null ? eh.writeApi.name().toLowerCase(Locale.ROOT) : "other",
                eh != null ? eh.dstExpr : null,
                lenExpr,
                min,
                max,
                effectiveMin,
                effectiveMax,
                nullWriteKind,
                eh != null && eh.lenUserControlled,
                lenConst,
                eh != null && eh.lenControlSource != null && eh.lenControlSource.contains("param"),
                eh != null && eh.wrapperLenNonZeroGuarded,
                eh != null && eh.dstExpr != null && lenExpr != null,
                evidence);
    }

    private HeapReadContract buildReadContract(HeapSinkKey key, FunctionRoleFacts.ShowHit sh) {
        Varnode lenExpr = sh != null ? sh.lenExpr : null;
        boolean lenConst = lenExpr != null && lenExpr.isConstant();
        Long min = HeapContractSupport.minValue(lenExpr);
        Long max = HeapContractSupport.maxValue(lenExpr);
        Long effectiveMin = min;
        Long effectiveMax = max;
        EvidenceQuality.Confidence terminatorConfidence = EvidenceQuality.Confidence.UNRESOLVED;
        String terminatorEvidence = null;
        if (sh != null && lenExpr == null && isStringConsumer(sh.outputApi) && srcTerminatorAnalyzer != null &&
                key != null && key.function != null && sh.callsite != null && sh.srcExpr != null) {
            HighFunction hf = highFunctionCache.computeIfAbsent(key.function, FunctionUtils::getHighFunction);
            PcodeOpAST callOp = findCallOp(hf, sh.callsite);
            if (hf != null && callOp != null) {
                SrcTerminatorAnalyzer.TerminatorFact tf = srcTerminatorAnalyzer.analyze(
                        new CallSite(key.function, hf, callOp, sh.callsite, sh.outputApi.name().toLowerCase(Locale.ROOT)),
                        sh.srcExpr);
                if (tf != null && tf.boundValue() != null) {
                    long footprint = tf.boundValue() + 1L;
                    terminatorConfidence = tf.quality() != null ? tf.quality() : EvidenceQuality.Confidence.UNRESOLVED;
                    if (tf.boundKind() == SrcTerminatorAnalyzer.BoundKind.EQUAL) {
                        effectiveMin = footprint;
                        effectiveMax = footprint;
                    } else if (tf.boundKind() == SrcTerminatorAnalyzer.BoundKind.UPPER) {
                        effectiveMax = footprint;
                    }
                    terminatorEvidence = tf.evidence();
                }
            }
        }
        String evidence = String.format(Locale.ROOT,
                "api=%s lenConst=%s terminator=%s",
                sh != null ? String.valueOf(sh.outputApi) : "?",
                lenConst ? "true" : "false",
                terminatorEvidence != null ? terminatorEvidence : "none");
        return new HeapReadContract(
                key,
                sh != null && sh.outputApi != null ? sh.outputApi.name().toLowerCase(Locale.ROOT) : "other",
                sh != null ? sh.srcExpr : null,
                lenExpr,
                min,
                max,
                effectiveMin,
                effectiveMax,
                terminatorConfidence,
                false,
                lenConst,
                sh != null && sh.srcExpr != null,
                evidence);
    }

    private static boolean isStringConsumer(org.awdp.helper.CanonicalApi api) {
        return api == org.awdp.helper.CanonicalApi.PUTS || api == org.awdp.helper.CanonicalApi.PRINTF;
    }

    private Long inferInputBoundMax(Varnode expr, int depth, Set<Varnode> seen) {
        if (expr == null || depth < 0 || !seen.add(expr)) {
            return null;
        }
        Long direct = HeapContractSupport.maxValue(expr);
        if (direct != null) {
            return direct;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INDIRECT ->
                    inferInputBoundMax(def.getInput(0), depth - 1, seen);
            case PcodeOp.MULTIEQUAL -> inferPhiBound(expr, def, depth - 1, seen);
            case PcodeOp.CALL, PcodeOp.CALLIND -> inferBoundFromCall(def, depth - 1, seen);
            default -> null;
        };
    }

    private Long inferPhiBound(Varnode phiOut, PcodeOp def, int depth, Set<Varnode> seen) {
        if (def == null || def.getNumInputs() <= 0 || depth < 0) {
            return null;
        }
        Long best = null;
        Long clampConst = null;
        boolean sawUnknown = false;
        boolean skippedSelfArm = false;
        for (int i = 0; i < def.getNumInputs(); i++) {
            Varnode in = def.getInput(i);
            if (isPhiSelfArm(phiOut, in)) {
                skippedSelfArm = true;
                continue;
            }
            Long bound = inferInputBoundMax(in, depth, new HashSet<>(seen));
            if (bound == null) {
                sawUnknown = true;
            } else {
                best = best == null ? bound : Math.max(best, bound);
            }
            if (in != null && in.isConstant()) {
                clampConst = clampConst == null ? in.getOffset() : Math.max(clampConst, in.getOffset());
            }
        }
        if (best != null && skippedSelfArm && !sawUnknown) {
            return clampConst != null ? Math.max(best, clampConst) : best;
        }
        if (!sawUnknown) {
            return best;
        }
        return null;
    }

    private static boolean isPhiSelfArm(Varnode phiOut, Varnode in) {
        if (phiOut == null || in == null || phiOut.getSize() != in.getSize()) {
            return false;
        }
        if (phiOut.equals(in)) {
            return true;
        }
        Address outAddr = phiOut.getAddress();
        Address inAddr = in.getAddress();
        if (outAddr == null || inAddr == null) {
            return false;
        }
        if (outAddr.equals(inAddr)) {
            return outAddr.getAddressSpace().isStackSpace() || outAddr.getAddressSpace().isMemorySpace();
        }
        if (outAddr.getAddressSpace().isStackSpace() && inAddr.getAddressSpace().isStackSpace()) {
            return outAddr.getOffset() == inAddr.getOffset();
        }
        return false;
    }

    private Long inferBoundFromCall(PcodeOp def, int depth, Set<Varnode> seen) {
        if (program == null || def == null || def.getNumInputs() < 1 || depth < 0) {
            return null;
        }
        String rawName = resolveRawCalleeName(def);
        org.awdp.helper.CanonicalApi api = CallsiteClassifier.canonicalize(rawName);
        Long bufferBound = switch (api) {
            case READ, RECV -> inferReadBoundFromBufferArg(def, 2);
            default -> null;
        };
        if (bufferBound != null) {
            return bufferBound;
        }
        int sizeArgIndex = switch (api) {
            case READ, RECV -> 3;
            default -> -1;
        };
        if (sizeArgIndex < 0 || def.getNumInputs() <= sizeArgIndex) {
            return null;
        }
        return inferInputBoundMax(def.getInput(sizeArgIndex), depth - 1, seen);
    }

    private Long inferReadBoundFromBufferArg(PcodeOp callOp, int argIndex) {
        if (program == null || inputBufFactIndex == null || pointerSliceAnalyzer == null ||
                callOp == null || callOp.getNumInputs() <= argIndex) {
            return null;
        }
        Address callsite = callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
        Function fn = callsite != null ? program.getFunctionManager().getFunctionContaining(callsite) : null;
        if (fn == null) {
            return null;
        }
        StorageLocation loc = pointerSliceAnalyzer.resolveStorage(callOp.getInput(argIndex), callOp);
        if (loc == null || loc.getKind() != StorageLocation.Kind.STACK) {
            return null;
        }
        InputBufFact fact = inputBufFactIndex.lookupByOffset(fn, loc.getStackOffSigned()).orElse(null);
        if (fact != null && fact.maxLenBound != null) {
            return fact.maxLenBound;
        }
        if (!(callOp instanceof PcodeOpAST ast)) {
            return null;
        }
        HighFunction hf = highFunctionCache.computeIfAbsent(fn, FunctionUtils::getHighFunction);
        if (hf == null) {
            return null;
        }
        MemoryRegionResolver.StackLocalRegionResolver resolver =
                new MemoryRegionResolver.StackLocalRegionResolver(program, pointerSliceAnalyzer);
        MemoryRegionResolver.ResolvedRegion region = resolver.resolveDst(fn, hf, ast, callOp.getInput(argIndex));
        if (region == null || region.objectSize <= 0) {
            return null;
        }
        long remaining = region.remainingBytesFromWriteStart();
        return remaining > 0 ? remaining : null;
    }

    private String resolveRawCalleeName(PcodeOp callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Varnode targetVn = callOp.getInput(0);
        Address target = targetVn != null ? targetVn.getAddress() : null;
        String byTarget = resolveNameByTargetAddress(target);
        if (byTarget != null) {
            return byTarget;
        }
        Address callsite = callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
        if (callsite == null) {
            return null;
        }
        Reference[] refs = program.getReferenceManager() != null ? program.getReferenceManager().getReferencesFrom(callsite) : null;
        if (refs == null) {
            return null;
        }
        for (Reference ref : refs) {
            if (ref == null) {
                continue;
            }
            RefType type = ref.getReferenceType();
            if (type == null || !type.isCall()) {
                continue;
            }
            String byRef = resolveNameByTargetAddress(ref.getToAddress());
            if (byRef != null) {
                return byRef;
            }
        }
        return null;
    }

    private String resolveNameByTargetAddress(Address target) {
        if (program == null || target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null) {
            callee = program.getFunctionManager().getFunctionContaining(target);
        }
        if (callee != null) {
            return callee.getName();
        }
        Symbol primary = program.getSymbolTable() != null ? program.getSymbolTable().getPrimarySymbol(target) : null;
        if (primary != null && primary.getName() != null && !primary.getName().isBlank()) {
            return primary.getName();
        }
        Symbol[] symbols = program.getSymbolTable() != null ? program.getSymbolTable().getSymbols(target) : null;
        if (symbols == null) {
            return null;
        }
        for (Symbol symbol : symbols) {
            if (symbol != null && symbol.getName() != null && !symbol.getName().isBlank()) {
                return symbol.getName();
            }
        }
        return null;
    }

    private static PcodeOpAST findCallOp(HighFunction hf, Address callsite) {
        if (hf == null || callsite == null) {
            return null;
        }
        for (PcodeOpAST op : iterable(hf)) {
            Address at = op != null && op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (at != null && at.equals(callsite) && (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND)) {
                return op;
            }
        }
        return null;
    }

    private Long inferDominatingClampMax(HeapSinkKey key, Varnode lenExpr) {
        if (cfg == null || key == null || key.function == null || key.sinkCallsite == null || lenExpr == null) {
            return null;
        }
        HighFunction hf = highFunctionCache.computeIfAbsent(key.function, FunctionUtils::getHighFunction);
        if (hf == null) {
            return null;
        }

        Long best = null;
        for (PcodeOpAST op : iterable(hf)) {
            if (op == null || op.getOpcode() != PcodeOp.CBRANCH || op.getNumInputs() < 2) {
                continue;
            }
            Address branchSite = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (branchSite == null || branchSite.getOffset() >= key.sinkCallsite.getOffset()) {
                continue;
            }
            if (!cfg.dominates(key.function, branchSite, key.sinkCallsite)) {
                continue;
            }
            CompareInfo cmp = extractSupportedCompareFromCondition(op.getInput(1));
            if (cmp == null || cmp.compareOp == null) {
                continue;
            }
            BranchUpperBound upper = extractUpperBoundForSinkPath(cmp, op, key.sinkCallsite);
            if (upper == null || !exprProvenLeConst(lenExpr, upper.subject, upper.maxConst, 8, new HashSet<>())) {
                continue;
            }
            best = best == null ? upper.maxConst : Math.min(best, upper.maxConst);
        }
        return best;
    }

    private boolean exprProvenLeConst(Varnode expr, Varnode subject, long maxConst, int depth, Set<Varnode> seen) {
        if (expr == null || depth < 0 || !seen.add(expr)) {
            return false;
        }
        Long direct = HeapContractSupport.maxValue(expr);
        if (direct != null && direct <= maxConst) {
            return true;
        }
        if (subject != null && HeapContractSupport.relates(expr, subject)) {
            return true;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return false;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INDIRECT ->
                    exprProvenLeConst(def.getInput(0), subject, maxConst, depth - 1, seen);
            case PcodeOp.MULTIEQUAL -> phiArmsProvenLeConst(expr, def, subject, maxConst, depth - 1, seen);
            default -> false;
        };
    }

    private boolean phiArmsProvenLeConst(Varnode phiOut,
                                         PcodeOp def,
                                         Varnode subject,
                                         long maxConst,
                                         int depth,
                                         Set<Varnode> seen) {
        if (def == null || def.getNumInputs() <= 0 || depth < 0) {
            return false;
        }
        boolean sawArm = false;
        for (int i = 0; i < def.getNumInputs(); i++) {
            Varnode in = def.getInput(i);
            if (isPhiSelfArm(phiOut, in)) {
                continue;
            }
            sawArm = true;
            if (!exprProvenLeConst(in, subject, maxConst, depth, new HashSet<>(seen))) {
                return false;
            }
        }
        return sawArm;
    }

    private record CompareInfo(PcodeOpAST compareOp, Varnode x, Varnode y, boolean inverted) {
    }

    private record BranchUpperBound(Varnode subject, long maxConst) {
    }

    private static BranchUpperBound extractUpperBoundForSinkPath(CompareInfo cmp,
                                                                 PcodeOpAST cbranch,
                                                                 Address sinkCallsite) {
        if (cmp == null || cmp.compareOp == null || cbranch == null || sinkCallsite == null) {
            return null;
        }
        Varnode left = unwrapSimple(cmp.x);
        Varnode right = unwrapSimple(cmp.y);
        if (left == null || right == null || left.isConstant() == right.isConstant()) {
            return null;
        }
        int opc = cmp.compareOp.getOpcode();
        boolean strict = opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS;
        boolean compareMustBeTrue = compareMustBeTrueForSink(cmp, cbranch, sinkCallsite);
        if (!left.isConstant() && right.isConstant() && compareMustBeTrue) {
            long max = right.getOffset() - (strict ? 1L : 0L);
            return new BranchUpperBound(left, max);
        }
        if (left.isConstant() && !right.isConstant() && compareMustBeTrue) {
            long max = left.getOffset() - (strict ? 1L : 0L);
            return new BranchUpperBound(right, max);
        }
        if (left.isConstant() && !right.isConstant() && !compareMustBeTrue) {
            long max = left.getOffset() - (strict ? 0L : 1L);
            return new BranchUpperBound(right, max);
        }
        return null;
    }

    private static boolean compareMustBeTrueForSink(CompareInfo cmp, PcodeOpAST cbranch, Address sinkCallsite) {
        long destOff = extractBranchDestOffset(cbranch);
        if (cmp == null || cbranch == null || sinkCallsite == null || destOff == Long.MIN_VALUE) {
            return false;
        }
        boolean sinkExecutesWhenCondTrue = destOff < sinkCallsite.getOffset();
        return cmp.inverted ^ sinkExecutesWhenCondTrue;
    }

    private static CompareInfo extractSupportedCompareFromCondition(Varnode cond) {
        Varnode cur = unwrapSimple(cond);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (!(def instanceof PcodeOpAST op)) {
            return null;
        }
        int opc = op.getOpcode();
        if (isSupportedBoundCompare(opc) && op.getNumInputs() >= 2) {
            return new CompareInfo(op, op.getInput(0), op.getInput(1), false);
        }
        if (opc == PcodeOp.BOOL_NEGATE && op.getNumInputs() >= 1) {
            CompareInfo inner = extractSupportedCompareFromCondition(op.getInput(0));
            if (inner == null) {
                return null;
            }
            return new CompareInfo(inner.compareOp, inner.x, inner.y, !inner.inverted);
        }
        if ((opc == PcodeOp.INT_EQUAL || opc == PcodeOp.INT_NOTEQUAL) && op.getNumInputs() >= 2) {
            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            Varnode other = null;
            if (isConstZero(a) && (b == null || !b.isConstant())) {
                other = b;
            } else if (isConstZero(b) && (a == null || !a.isConstant())) {
                other = a;
            }
            if (other == null) {
                return null;
            }
            CompareInfo inner = extractSupportedCompareFromCondition(other);
            if (inner == null) {
                return null;
            }
            boolean inverted = inner.inverted;
            if (opc == PcodeOp.INT_EQUAL) {
                inverted = !inverted;
            }
            return new CompareInfo(inner.compareOp, inner.x, inner.y, inverted);
        }
        return null;
    }

    private static boolean isSupportedBoundCompare(int opc) {
        return opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_LESSEQUAL ||
                opc == PcodeOp.INT_SLESS || opc == PcodeOp.INT_SLESSEQUAL;
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static long extractBranchDestOffset(PcodeOpAST cbranch) {
        if (cbranch == null || cbranch.getOpcode() != PcodeOp.CBRANCH || cbranch.getNumInputs() < 2) {
            return Long.MIN_VALUE;
        }
        Varnode dest = cbranch.getInput(0);
        return dest != null ? dest.getOffset() : Long.MIN_VALUE;
    }

    private static Varnode unwrapSimple(Varnode vn) {
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 12) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                    opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getNumInputs() > 0 ? def.getInput(def.getNumInputs() - 1) : null;
                continue;
            }
            return cur;
        }
        return cur;
    }
}
