package org.awdp.helper.analysis.heap;

import org.awdp.helper.FunctionRoleFacts;
import org.awdp.helper.HeapRegistry;
import org.awdp.helper.HeapPtrArraySidecarAnalyzer;
import org.awdp.helper.LayoutGuess;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Builds sink-level contracts shared by EDIT(write) and SHOW(read) paths.
 * Object-size modeling is shared; sink semantics diverge into write/read contracts.
 */
public final class HeapContractBuilder {

    private final Program program;
    private final PointeeFieldAccessResolver pointeeResolver;

    public HeapContractBuilder(Program program) {
        this.program = program;
        this.pointeeResolver = program != null ? new PointeeFieldAccessResolver(program) : null;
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

        Varnode objectSizeExpr = pointeeSource != null && pointeeSource.sizeExpr != null
                ? pointeeSource.sizeExpr
                : (alloc != null ? alloc.allocSizeExpr : null);
        boolean fromPointee = pointeeSource != null && pointeeSource.sizeExpr != null;
        boolean fromAlloc = !fromPointee && alloc != null && alloc.allocSizeExpr != null;
        boolean fromSidecar = registry != null && registry.metadata != null &&
                registry.metadata.containsKey(HeapPtrArraySidecarAnalyzer.META_SIZE_TABLE);
        boolean reliable = fromPointee ? pointeeSource.reliable : fromAlloc;
        Long objectMin = HeapContractSupport.minValue(objectSizeExpr);
        Long objectMax = HeapContractSupport.maxValue(objectSizeExpr);

        String evidence;
        if (fromPointee) {
            evidence = pointeeSource.evidence;
        } else if (fromAlloc) {
            evidence = allocSite != null && allocSite.function == key.function
                    ? "size_from_same_function_alloc"
                    : "size_from_registry_alloc_fallback";
        } else if (fromSidecar) {
            evidence = "size_from_sidecar_metadata";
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

    private static HeapWriteContract buildWriteContract(HeapSinkKey key, FunctionRoleFacts.EditHit eh) {
        Varnode lenExpr = eh != null ? eh.lenExpr : null;
        boolean lenConst = lenExpr != null && lenExpr.isConstant();
        Long min = HeapContractSupport.minValue(lenExpr);
        Long max = HeapContractSupport.maxValue(lenExpr);
        String evidence = String.format(Locale.ROOT,
                "api=%s lenCtl=%s wrapperLenGuard=%s",
                eh != null ? String.valueOf(eh.writeApi) : "?",
                eh != null && eh.lenUserControlled ? "true" : "false",
                eh != null && eh.wrapperLenNonZeroGuarded ? "true" : "false");
        return new HeapWriteContract(
                key,
                eh != null && eh.writeApi != null ? eh.writeApi.name().toLowerCase(Locale.ROOT) : "other",
                eh != null ? eh.dstExpr : null,
                lenExpr,
                min,
                max,
                eh != null && eh.lenUserControlled,
                lenConst,
                eh != null && eh.lenControlSource != null && eh.lenControlSource.contains("param"),
                eh != null && eh.wrapperLenNonZeroGuarded,
                eh != null && eh.dstExpr != null && lenExpr != null,
                evidence);
    }

    private static HeapReadContract buildReadContract(HeapSinkKey key, FunctionRoleFacts.ShowHit sh) {
        Varnode lenExpr = sh != null ? sh.lenExpr : null;
        boolean lenConst = lenExpr != null && lenExpr.isConstant();
        Long min = HeapContractSupport.minValue(lenExpr);
        Long max = HeapContractSupport.maxValue(lenExpr);
        String evidence = String.format(Locale.ROOT,
                "api=%s lenConst=%s",
                sh != null ? String.valueOf(sh.outputApi) : "?",
                lenConst ? "true" : "false");
        return new HeapReadContract(
                key,
                sh != null && sh.outputApi != null ? sh.outputApi.name().toLowerCase(Locale.ROOT) : "other",
                sh != null ? sh.srcExpr : null,
                lenExpr,
                min,
                max,
                false,
                lenConst,
                sh != null && sh.srcExpr != null,
                evidence);
    }
}
