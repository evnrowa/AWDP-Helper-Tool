package org.awdp.helper.analysis.heap;

import org.awdp.helper.*;

import ghidra.program.model.listing.Function;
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

    private static final class AllocSite {
        final Function function;
        final FunctionRoleFacts.AllocHit hit;

        AllocSite(Function function, FunctionRoleFacts.AllocHit hit) {
            this.function = function;
            this.hit = hit;
        }
    }

    public static final class Result {
        public final Map<HeapSinkKey, HeapObjectContract> objectContracts;
        public final Map<HeapSinkKey, HeapWriteContract> writeContracts;
        public final Map<HeapSinkKey, HeapReadContract> readContracts;

        Result(Map<HeapSinkKey, HeapObjectContract> objectContracts,
               Map<HeapSinkKey, HeapWriteContract> writeContracts,
               Map<HeapSinkKey, HeapReadContract> readContracts) {
            this.objectContracts = objectContracts != null ? objectContracts : Map.of();
            this.writeContracts = writeContracts != null ? writeContracts : Map.of();
            this.readContracts = readContracts != null ? readContracts : Map.of();
        }

        public static Result empty() {
            return new Result(Map.of(), Map.of(), Map.of());
        }
    }

    public Result analyzeAll(List<FunctionRoleFacts> roleFacts) {
        if (roleFacts == null || roleFacts.isEmpty()) {
            return Result.empty();
        }

        Map<HeapRegistry, List<AllocSite>> allocByRegistry = indexAllocs(roleFacts);
        Map<HeapSinkKey, HeapObjectContract> objects = new LinkedHashMap<>();
        Map<HeapSinkKey, HeapWriteContract> writes = new LinkedHashMap<>();
        Map<HeapSinkKey, HeapReadContract> reads = new LinkedHashMap<>();

        for (FunctionRoleFacts frf : roleFacts) {
            if (frf == null || frf.fn == null || frf.hits == null || frf.hits.isEmpty()) {
                continue;
            }
            Function fn = frf.fn;
            for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                if (hit instanceof FunctionRoleFacts.EditHit eh) {
                    HeapSinkKey key = HeapSinkKey.forEdit(fn, eh);
                    objects.put(key, buildObjectContract(key, eh.registry, eh.idxExpr, eh.dstExpr, allocByRegistry));
                    writes.put(key, buildWriteContract(key, eh));
                } else if (hit instanceof FunctionRoleFacts.ShowHit sh) {
                    HeapSinkKey key = HeapSinkKey.forShow(fn, sh);
                    objects.put(key, buildObjectContract(key, sh.registry, sh.idxExpr, sh.srcExpr, allocByRegistry));
                    reads.put(key, buildReadContract(key, sh));
                }
            }
        }

        return new Result(objects, writes, reads);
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

    private static HeapObjectContract buildObjectContract(HeapSinkKey key,
                                                          HeapRegistry registry,
                                                          Varnode sinkIdxExpr,
                                                          Varnode objectPtrExpr,
                                                          Map<HeapRegistry, List<AllocSite>> allocByRegistry) {
        AllocSite allocSite = pickAllocHit(key, registry, sinkIdxExpr, allocByRegistry);
        FunctionRoleFacts.AllocHit alloc = allocSite != null ? allocSite.hit : null;
        Varnode objectSizeExpr = alloc != null ? alloc.allocSizeExpr : null;
        boolean fromAlloc = alloc != null && alloc.allocSizeExpr != null;
        boolean fromSidecar = registry != null && registry.metadata != null &&
                registry.metadata.containsKey(HeapPtrArraySidecarAnalyzer.META_SIZE_TABLE);
        boolean reliable = fromAlloc;
        Long objectMin = HeapContractSupport.minValue(objectSizeExpr);
        Long objectMax = HeapContractSupport.maxValue(objectSizeExpr);
        String evidence;
        if (fromAlloc) {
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
                alloc != null && alloc.allocSizeUserControlled,
                fromAlloc,
                false,
                fromSidecar,
                reliable,
                evidence);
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
