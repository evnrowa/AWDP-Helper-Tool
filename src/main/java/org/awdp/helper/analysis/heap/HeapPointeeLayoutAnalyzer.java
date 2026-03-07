package org.awdp.helper.analysis.heap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.CallsiteFact;
import org.awdp.helper.CanonicalApi;
import org.awdp.helper.FunctionRoleFacts;
import org.awdp.helper.FunctionUtils;
import org.awdp.helper.GlobalIndexedAccess;
import org.awdp.helper.HeapRegistry;
import org.awdp.helper.LayoutGuess;
import org.awdp.helper.PointerSliceAnalyzer;
import org.awdp.helper.StorageLocation;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Infers the second-hop layout of heap objects pointed to by PTR_ARRAY registries.
 */
public final class HeapPointeeLayoutAnalyzer {

    private final Program program;
    private final List<HeapRegistry> registries;
    private final PointerSliceAnalyzer pointerSliceAnalyzer;

    public HeapPointeeLayoutAnalyzer(Program program, List<HeapRegistry> registries) {
        this.program = program;
        this.registries = registries != null ? List.copyOf(registries) : List.of();
        this.pointerSliceAnalyzer = program != null ? new PointerSliceAnalyzer(program) : null;
    }

    public List<PointeeLayoutGuess> analyzeAll(List<FunctionRoleFacts> functionRoleFacts,
                                               List<CallsiteFact> callsiteFacts) {
        if (program == null || registries.isEmpty() || functionRoleFacts == null || functionRoleFacts.isEmpty()) {
            return List.of();
        }

        Map<HeapRegistry, RegistryAcc> acc = new LinkedHashMap<>();
        for (HeapRegistry reg : registries) {
            if (reg != null && reg.entryKind == HeapRegistry.EntryKind.PTR_ARRAY) {
                acc.put(reg, new RegistryAcc(reg));
            }
        }
        if (acc.isEmpty()) {
            return List.of();
        }

        Map<String, List<CallsiteFact>> callsitesByFn = indexCallsites(callsiteFacts);

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits == null || frf.hits.isEmpty()) {
                    continue;
                }
                var hf = FunctionUtils.getHighFunction(decomp, frf.fn, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }

                Map<HeapRegistry, List<FunctionRoleFacts.AllocHit>> allocHitsByReg = new HashMap<>();
                Map<HeapRegistry, List<FunctionRoleFacts.EditHit>> editHitsByReg = new HashMap<>();
                Map<HeapRegistry, List<FunctionRoleFacts.ShowHit>> showHitsByReg = new HashMap<>();
                Map<HeapRegistry, List<Varnode>> idxExprsByReg = new HashMap<>();
                Set<HeapRegistry> touched = new HashSet<>();

                for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                    if (hit == null || hit.registry() == null || !acc.containsKey(hit.registry())) {
                        continue;
                    }
                    touched.add(hit.registry());
                    if (hit.idxExpr() != null) {
                        idxExprsByReg.computeIfAbsent(hit.registry(), _k -> new ArrayList<>()).add(hit.idxExpr());
                    }
                    if (hit instanceof FunctionRoleFacts.AllocHit ah) {
                        allocHitsByReg.computeIfAbsent(ah.registry, _k -> new ArrayList<>()).add(ah);
                    } else if (hit instanceof FunctionRoleFacts.EditHit eh) {
                        editHitsByReg.computeIfAbsent(eh.registry, _k -> new ArrayList<>()).add(eh);
                    } else if (hit instanceof FunctionRoleFacts.ShowHit sh) {
                        showHitsByReg.computeIfAbsent(sh.registry, _k -> new ArrayList<>()).add(sh);
                    }
                }

                if (touched.isEmpty()) {
                    continue;
                }

                List<CallsiteFact> fnCallsites = callsitesByFn.getOrDefault(fnKey(frf.fn), List.of());

                for (HeapRegistry reg : touched) {
                    RegistryAcc ra = acc.get(reg);
                    if (ra == null) {
                        continue;
                    }
                    List<Seed> localSeeds = collectLocalSeeds(
                            frf.fn,
                            hf,
                            reg,
                            allocHitsByReg.getOrDefault(reg, List.of()),
                            idxExprsByReg.getOrDefault(reg, List.of()),
                            ra);
                    scanAllocSeedsAndStores(frf.fn,
                            hf,
                            reg,
                            allocHitsByReg.getOrDefault(reg, List.of()),
                            fnCallsites,
                            ra,
                            localSeeds);
                    scanRoleBasedFieldUses(frf.fn,
                            reg,
                            editHitsByReg.getOrDefault(reg, List.of()),
                            showHitsByReg.getOrDefault(reg, List.of()),
                            ra,
                            localSeeds);
                    scanFreeFieldUses(frf.fn, reg, fnCallsites, ra, localSeeds);
                }
            }
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }

        List<PointeeLayoutGuess> out = new ArrayList<>();
        for (RegistryAcc ra : acc.values()) {
            PointeeLayoutGuess guess = ra.build();
            if (guess != null && guess.isValid()) {
                out.add(guess);
            }
        }
        return out;
    }

    private void scanAllocSeedsAndStores(Function fn,
                                         ghidra.program.model.pcode.HighFunction hf,
                                         HeapRegistry reg,
                                         List<FunctionRoleFacts.AllocHit> allocHits,
                                         List<CallsiteFact> fnCallsites,
                                         RegistryAcc acc,
                                         List<Seed> localSeeds) {
        if ((allocHits == null || allocHits.isEmpty()) && (localSeeds == null || localSeeds.isEmpty())) {
            return;
        }

        List<Seed> seeds = new ArrayList<>();
        if (localSeeds != null && !localSeeds.isEmpty()) {
            seeds.addAll(localSeeds);
        }
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            ParsedRegistryAccess pa = ParsedRegistryAccess.parse(program, fn, op.getInput(1), reg);
            if (pa == null || pa.offsetWithinEntry != 0) {
                continue;
            }
            Varnode stored = unwrapTransparent(op.getInput(2), 4);
            if (stored == null) {
                stored = op.getInput(2);
            }
            if (stored == null || stored.isConstant()) {
                continue;
            }
            for (FunctionRoleFacts.AllocHit ah : allocHits) {
                if (ah == null || ah.idxExpr == null || !idxEquivalent(pa.idxExpr, ah.idxExpr)) {
                    continue;
                }
                seeds.add(new Seed(ah.idxExpr, stored));
                Long objectSize = resolveConstant(ah.allocSizeExpr);
                if (objectSize != null) {
                    acc.observeObjectSize(objectSize);
                }
            }
        }
        seeds = dedupeSeeds(seeds);
        if (seeds.isEmpty()) {
            return;
        }

        List<Varnode> mallocSizeExprs = collectMallocSizeExprs(fnCallsites);

        it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode value = op.getInput(2);
            if (addr == null || value == null) {
                continue;
            }
            for (Seed seed : seeds) {
                FieldAccess fa = parseFieldStoreAddress(addr, seed);
                if (fa == null) {
                    continue;
                }
                PointeeLayoutGuess.FieldKind kind = classifyStoredField(value, mallocSizeExprs, seed.baseExpr);
                if (kind != null) {
                    acc.observeFieldOffset(fa.offsetDescriptor(), kind);
                }
            }
        }
    }

    private void scanRoleBasedFieldUses(Function fn,
                                        HeapRegistry reg,
                                        List<FunctionRoleFacts.EditHit> editHits,
                                        List<FunctionRoleFacts.ShowHit> showHits,
                                        RegistryAcc acc,
                                        List<Seed> localSeeds) {
        for (FunctionRoleFacts.EditHit eh : editHits) {
            if (eh == null || eh.derefLevel < 2) {
                continue;
            }
            FieldAccess ptr = parseFieldLoadFromSeeds(eh.dstExpr, localSeeds);
            if (ptr == null) {
                ptr = parseFieldLoad(fn, eh.dstExpr, reg);
            }
            if (ptr != null && idxEquivalent(ptr.idxExpr, eh.idxExpr)) {
                acc.observeFieldOffset(ptr.offsetDescriptor(), PointeeLayoutGuess.FieldKind.PTR);
            }
            FieldAccess len = parseFieldLoadFromSeeds(eh.lenExpr, localSeeds);
            if (len == null) {
                len = parseFieldLoad(fn, eh.lenExpr, reg);
            }
            if (len != null && idxEquivalent(len.idxExpr, eh.idxExpr)) {
                acc.observeSizeLenUseOffset(len.offsetDescriptor());
            }
        }
        for (FunctionRoleFacts.ShowHit sh : showHits) {
            if (sh == null || sh.derefLevel < 2) {
                continue;
            }
            FieldAccess ptr = parseFieldLoadFromSeeds(sh.srcExpr, localSeeds);
            if (ptr == null) {
                ptr = parseFieldLoad(fn, sh.srcExpr, reg);
            }
            if (ptr != null && idxEquivalent(ptr.idxExpr, sh.idxExpr)) {
                acc.observeFieldOffset(ptr.offsetDescriptor(), PointeeLayoutGuess.FieldKind.PTR);
            }
            FieldAccess len = parseFieldLoadFromSeeds(sh.lenExpr, localSeeds);
            if (len == null) {
                len = parseFieldLoad(fn, sh.lenExpr, reg);
            }
            if (len != null && idxEquivalent(len.idxExpr, sh.idxExpr)) {
                acc.observeSizeLenUseOffset(len.offsetDescriptor());
            }
        }
    }

    private void scanFreeFieldUses(Function fn,
                                   HeapRegistry reg,
                                   List<CallsiteFact> fnCallsites,
                                   RegistryAcc acc,
                                   List<Seed> localSeeds) {
        if (fnCallsites == null || fnCallsites.isEmpty()) {
            return;
        }
        for (CallsiteFact cs : fnCallsites) {
            if (cs == null || cs.caller == null || !cs.caller.equals(fn) || cs.canonicalApi != CanonicalApi.FREE) {
                continue;
            }
            if (cs.args == null || cs.args.isEmpty()) {
                continue;
            }
            FieldAccess ptr = parseFieldLoadFromSeeds(cs.args.get(0), localSeeds);
            if (ptr == null) {
                ptr = parseFieldLoad(fn, cs.args.get(0), reg);
            }
            if (ptr != null) {
                acc.observeFieldOffset(ptr.offsetDescriptor(), PointeeLayoutGuess.FieldKind.PTR);
            }
        }
    }

    private static List<Varnode> collectMallocSizeExprs(List<CallsiteFact> callsites) {
        if (callsites == null || callsites.isEmpty()) {
            return List.of();
        }
        List<Varnode> out = new ArrayList<>();
        for (CallsiteFact cs : callsites) {
            if (cs == null || cs.args == null || cs.args.isEmpty()) {
                continue;
            }
            if (cs.canonicalApi == CanonicalApi.MALLOC || cs.canonicalApi == CanonicalApi.CALLOC || cs.canonicalApi == CanonicalApi.REALLOC) {
                Varnode size = cs.args.get(0);
                if (size != null) {
                    out.add(size);
                }
            }
        }
        return out;
    }

    private List<Seed> collectLocalSeeds(Function fn,
                                         ghidra.program.model.pcode.HighFunction hf,
                                         HeapRegistry reg,
                                         List<FunctionRoleFacts.AllocHit> allocHits,
                                         List<Varnode> candidateIdxExprs,
                                         RegistryAcc acc) {
        if (hf == null || reg == null) {
            return List.of();
        }
        List<Seed> out = new ArrayList<>();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            if (op.getOpcode() == PcodeOp.STORE && op.getNumInputs() >= 3) {
                ParsedRegistryAccess pa = ParsedRegistryAccess.parse(program, fn, op.getInput(1), reg);
                if (pa != null && pa.offsetWithinEntry == 0 && matchesAnyIdx(pa.idxExpr, candidateIdxExprs)) {
                    Varnode stored = unwrapTransparent(op.getInput(2), 4);
                    if (stored == null) {
                        stored = op.getInput(2);
                    }
                    if (stored != null && !stored.isConstant()) {
                        out.add(new Seed(pa.idxExpr, stored));
                        for (FunctionRoleFacts.AllocHit ah : allocHits) {
                            if (ah != null && ah.idxExpr != null && idxEquivalent(pa.idxExpr, ah.idxExpr)) {
                                Long objectSize = resolveConstant(ah.allocSizeExpr);
                                if (objectSize != null) {
                                    acc.observeObjectSize(objectSize);
                                }
                            }
                        }
                    }
                }
            } else if (op.getOpcode() == PcodeOp.LOAD && op.getNumInputs() >= 2 && op.getOutput() != null) {
                ParsedRegistryAccess pa = ParsedRegistryAccess.parse(program, fn, op.getInput(1), reg);
                if (pa != null && pa.offsetWithinEntry == 0 && matchesAnyIdx(pa.idxExpr, candidateIdxExprs)) {
                    out.add(new Seed(pa.idxExpr, op.getOutput()));
                }
            }
        }
        return dedupeSeeds(out);
    }

    private static boolean matchesAnyIdx(Varnode idxExpr, List<Varnode> candidates) {
        if (idxExpr == null) {
            return false;
        }
        if (candidates == null || candidates.isEmpty()) {
            return true;
        }
        for (Varnode c : candidates) {
            if (idxEquivalent(idxExpr, c)) {
                return true;
            }
        }
        return false;
    }

    private static List<Seed> dedupeSeeds(List<Seed> seeds) {
        if (seeds == null || seeds.isEmpty()) {
            return List.of();
        }
        List<Seed> out = new ArrayList<>();
        for (Seed seed : seeds) {
            boolean exists = false;
            for (Seed prev : out) {
                if (idxEquivalent(prev.idxExpr, seed.idxExpr) && varnodeEquivalent(prev.baseExpr, seed.baseExpr)) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                out.add(seed);
            }
        }
        return out;
    }

    private FieldAccess parseFieldLoadFromSeeds(Varnode value, List<Seed> seeds) {
        if (value == null || seeds == null || seeds.isEmpty()) {
            return null;
        }
        Varnode cur = unwrapTransparent(value, 6);
        if (cur == null) {
            cur = value;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        Varnode derivedInput = derivedLenFieldOperand(def);
        if (derivedInput != null) {
            return parseFieldLoadFromSeeds(derivedInput, seeds);
        }
        if (def.getOpcode() != PcodeOp.LOAD || def.getNumInputs() < 2) {
            return null;
        }
        Varnode addr = def.getInput(1);
        for (Seed seed : seeds) {
            FieldAccess fa = parseFieldStoreAddress(addr, seed);
            if (fa != null) {
                return fa;
            }
        }
        return null;
    }

    private FieldAccess parseFieldStoreAddress(Varnode addr, Seed seed) {
        if (addr == null || seed == null || seed.baseExpr == null) {
            return null;
        }
        LocalParsedAddress la = LocalParsedAddress.parse(addr, 10);
        if (la == null || la.baseExpr == null) {
            return null;
        }
        if (!varnodeEquivalent(la.baseExpr, seed.baseExpr)) {
            return null;
        }
        List<Long> chain = la.offsetChain.isEmpty() ? List.of(la.offset) : la.offsetChain;
        return new FieldAccess(seed.idxExpr, la.offset, chain);
    }

    private FieldAccess parseFieldLoad(Function fn, Varnode value, HeapRegistry reg) {
        return parseFieldLoad(fn, value, reg, new HashSet<>(), 0);
    }

    private FieldAccess parseFieldLoad(Function fn,
                                       Varnode value,
                                       HeapRegistry reg,
                                       Set<Varnode> seen,
                                       int depth) {
        if (value == null || reg == null || depth > 8 || !seen.add(value)) {
            return null;
        }
        Varnode cur = unwrapTransparent(value, 6);
        if (cur == null) {
            cur = value;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.INDIRECT) {
            return parseFieldLoad(fn, def.getInput(0), reg, seen, depth + 1);
        }
        Varnode derivedInput = derivedLenFieldOperand(def);
        if (derivedInput != null) {
            return parseFieldLoad(fn, derivedInput, reg, seen, depth + 1);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                FieldAccess branch = parseFieldLoad(fn, def.getInput(i), reg, seen, depth + 1);
                if (branch != null) {
                    return branch;
                }
            }
            return null;
        }
        if (opc != PcodeOp.LOAD || def.getNumInputs() < 2) {
            return null;
        }
        return parseFieldAddress(fn, def.getInput(1), reg);
    }

    private FieldAccess parseFieldAddress(Function fn, Varnode addr, HeapRegistry reg) {
        if (addr == null || reg == null) {
            return null;
        }
        LocalParsedAddress la = LocalParsedAddress.parse(addr, 10);
        if (la == null || la.baseExpr == null) {
            return null;
        }
        RegistryBaseRef baseRef = resolveRegistryPointeeBase(fn, la.baseExpr, reg, new HashSet<>(), 0);
        if (baseRef == null || baseRef.idxExpr == null) {
            return null;
        }
        List<Long> chain = la.offsetChain.isEmpty() ? List.of(la.offset) : la.offsetChain;
        return new FieldAccess(baseRef.idxExpr, la.offset, chain);
    }

    private RegistryBaseRef resolveRegistryPointeeBase(Function fn,
                                                       Varnode baseExpr,
                                                       HeapRegistry reg,
                                                       Set<Varnode> seen,
                                                       int depth) {
        if (baseExpr == null || reg == null || depth > 8 || !seen.add(baseExpr)) {
            return null;
        }
        Varnode cur = unwrapTransparent(baseExpr, 6);
        if (cur == null) {
            cur = baseExpr;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.INDIRECT) {
            return resolveRegistryPointeeBase(fn, def.getInput(0), reg, seen, depth + 1);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                RegistryBaseRef branch = resolveRegistryPointeeBase(fn, def.getInput(i), reg, seen, depth + 1);
                if (branch != null) {
                    return branch;
                }
            }
            return null;
        }
        if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            ParsedRegistryAccess pa = ParsedRegistryAccess.parse(program, fn, def.getInput(1), reg);
            if (pa != null && pa.offsetWithinEntry == 0) {
                return new RegistryBaseRef(pa.idxExpr);
            }
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 1) {
            RegistryBaseRef left = resolveRegistryPointeeBase(fn, def.getInput(0), reg, seen, depth + 1);
            if (left != null) {
                return left;
            }
            if (def.getNumInputs() > 1) {
                return resolveRegistryPointeeBase(fn, def.getInput(1), reg, seen, depth + 1);
            }
        }
        return null;
    }

    /**
     * Accept narrow derived-length patterns such as field-1 or field+const.
     * This keeps second-hop size inference aligned with common CTF heap code
     * without treating arbitrary arithmetic as a field load.
     */
    private static Varnode derivedLenFieldOperand(PcodeOp def) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        int opc = def.getOpcode();
        Varnode in0 = def.getInput(0);
        Varnode in1 = def.getInput(1);
        if (opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRSUB) {
            return in0 != null && in1 != null && !in0.isConstant() && in1.isConstant() ? in0 : null;
        }
        if (opc == PcodeOp.INT_ADD) {
            if (in0 != null && in1 != null && (in0.isConstant() ^ in1.isConstant())) {
                return in0.isConstant() ? in1 : in0;
            }
        }
        return null;
    }

    private PointeeLayoutGuess.FieldKind classifyStoredField(Varnode value,
                                                             Collection<Varnode> mallocSizeExprs,
                                                             Varnode objectBaseExpr) {
        if (value == null) {
            return null;
        }
        Varnode unwrapped = unwrapTransparent(value, 6);
        if (unwrapped == null) {
            unwrapped = value;
        }
        if (unwrapped.isConstant() && (unwrapped.getOffset() == 0 || unwrapped.getOffset() == 1)) {
            return PointeeLayoutGuess.FieldKind.USED;
        }
        if (mallocSizeExprs != null) {
            for (Varnode sizeExpr : mallocSizeExprs) {
                if (scalarOriginEquivalent(unwrapped, sizeExpr)) {
                    return PointeeLayoutGuess.FieldKind.SIZE;
                }
            }
        }
        if (varnodeEquivalent(unwrapped, objectBaseExpr)) {
            return PointeeLayoutGuess.FieldKind.PTR;
        }
        return looksPointerLike(unwrapped) ? PointeeLayoutGuess.FieldKind.PTR : null;
    }

    private boolean scalarOriginEquivalent(Varnode a, Varnode b) {
        if (varnodeEquivalent(a, b)) {
            return true;
        }
        if (pointerSliceAnalyzer == null || a == null || b == null) {
            return false;
        }
        StorageLocation sa = pointerSliceAnalyzer.resolveStorage(a);
        StorageLocation sb = pointerSliceAnalyzer.resolveStorage(b);
        if (sa == null || sb == null) {
            return false;
        }
        if (sa.getKind() != sb.getKind() || sa.getKind() == StorageLocation.Kind.UNKNOWN) {
            return false;
        }
        return switch (sa.getKind()) {
            case STACK -> sa.getStackOffSigned() == sb.getStackOffSigned();
            case GLOBAL, GLOBAL_PTR, FIELD, GLOBAL_ARRAY -> sa.equals(sb);
            default -> false;
        };
    }

    private boolean looksPointerLike(Varnode vn) {
        if (vn == null) {
            return false;
        }
        if (vn.isAddress()) {
            return true;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        if (isAllocLikeCall(def)) {
            return true;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.LOAD) {
            return true;
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            return looksPointerLike(def.getInput(0));
        }
        return false;
    }

    private boolean isAllocLikeCall(PcodeOp def) {
        if (program == null || def == null || def.getNumInputs() < 1) {
            return false;
        }
        if (def.getOpcode() != PcodeOp.CALL && def.getOpcode() != PcodeOp.CALLIND) {
            return false;
        }
        var target = def.getInput(0) != null ? def.getInput(0).getAddress() : null;
        if (target == null) {
            return false;
        }
        Function fn = program.getFunctionManager().getFunctionAt(target);
        if (fn == null || fn.getName() == null) {
            return false;
        }
        String lower = fn.getName().toLowerCase();
        return lower.contains("malloc") || lower.contains("calloc") || lower.contains("realloc");
    }

    private static Long resolveConstant(Varnode expr) {
        if (expr == null) {
            return null;
        }
        Varnode unwrapped = unwrapTransparent(expr, 6);
        if (unwrapped == null) {
            unwrapped = expr;
        }
        return unwrapped.isConstant() ? unwrapped.getOffset() : null;
    }

    private static Map<String, List<CallsiteFact>> indexCallsites(List<CallsiteFact> callsites) {
        Map<String, List<CallsiteFact>> out = new HashMap<>();
        if (callsites == null) {
            return out;
        }
        for (CallsiteFact cs : callsites) {
            if (cs == null || cs.caller == null) {
                continue;
            }
            out.computeIfAbsent(fnKey(cs.caller), _k -> new ArrayList<>()).add(cs);
        }
        return out;
    }

    private static String fnKey(Function fn) {
        long entry = fn != null && fn.getEntryPoint() != null ? fn.getEntryPoint().getOffset() : -1;
        String name = fn != null && fn.getName() != null ? fn.getName() : "?";
        return name + "@" + entry;
    }

    private static boolean varnodeEquivalent(Varnode a, Varnode b) {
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
        return ua.equals(ub) || sameHigh(ua, ub) || flowsFrom(ua, ub, 4) || flowsFrom(ub, ua, 4);
    }

    private static boolean idxEquivalent(Varnode a, Varnode b) {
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
        return ua.equals(ub) || sameHigh(ua, ub) || flowsFromIdx(ua, ub, 6) || flowsFromIdx(ub, ua, 6);
    }

    private static boolean sameHigh(Varnode a, Varnode b) {
        if (a == null || b == null) {
            return false;
        }
        HighVariable ha = a.getHigh();
        HighVariable hb = b.getHigh();
        return ha != null && ha.equals(hb);
    }

    private static boolean flowsFromIdx(Varnode candidate, Varnode source, int depth) {
        return flowsFromIdxRec(candidate, source, depth, new HashSet<>());
    }

    private static boolean flowsFromIdxRec(Varnode cur, Varnode source, int depth, Set<Varnode> seen) {
        if (cur == null || source == null || depth < 0 || !seen.add(cur)) {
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
            Varnode off = def.getInput(1);
            if (off != null && off.isConstant() && off.getOffset() == 0) {
                return flowsFromIdxRec(def.getInput(0), source, depth - 1, seen);
            }
            return false;
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (flowsFromIdxRec(def.getInput(i), source, depth - 1, seen)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static final class Seed {
        final Varnode idxExpr;
        final Varnode baseExpr;

        Seed(Varnode idxExpr, Varnode baseExpr) {
            this.idxExpr = idxExpr;
            this.baseExpr = baseExpr;
        }
    }

    private static final class RegistryBaseRef {
        final Varnode idxExpr;

        RegistryBaseRef(Varnode idxExpr) {
            this.idxExpr = idxExpr;
        }
    }

    private static final class FieldAccess {
        final Varnode idxExpr;
        final long offset;
        final List<Long> offsetChain;

        FieldAccess(Varnode idxExpr, long offset, List<Long> offsetChain) {
            this.idxExpr = idxExpr;
            this.offset = offset;
            this.offsetChain = offsetChain != null ? List.copyOf(offsetChain) : List.of();
        }

        LayoutGuess.OffsetDescriptor offsetDescriptor() {
            return new LayoutGuess.OffsetDescriptor(offset, offsetChain);
        }
    }

    private static final class RegistryAcc {
        final HeapRegistry reg;
        final Map<Long, LayoutGuess.OffsetDescriptor> ptrByOffset = new HashMap<>();
        final Map<Long, Integer> ptrCounts = new HashMap<>();
        final Map<Long, LayoutGuess.OffsetDescriptor> sizeByOffset = new HashMap<>();
        final Map<Long, Integer> sizeCounts = new HashMap<>();
        final Map<Long, Integer> sizeLenUseCounts = new HashMap<>();
        final Map<Long, LayoutGuess.OffsetDescriptor> usedByOffset = new HashMap<>();
        final Map<Long, Integer> usedCounts = new HashMap<>();
        final Map<Long, Integer> objectSizeCounts = new HashMap<>();

        RegistryAcc(HeapRegistry reg) {
            this.reg = reg;
        }

        void observeObjectSize(long size) {
            if (size <= 0) {
                return;
            }
            objectSizeCounts.merge(size, 1, Integer::sum);
        }

        void observeFieldOffset(LayoutGuess.OffsetDescriptor od, PointeeLayoutGuess.FieldKind kind) {
            if (od == null || kind == null) {
                return;
            }
            long off = od.absoluteOffset;
            switch (kind) {
                case PTR -> {
                    ptrByOffset.putIfAbsent(off, od);
                    ptrCounts.merge(off, 1, Integer::sum);
                }
                case SIZE -> {
                    sizeByOffset.putIfAbsent(off, od);
                    sizeCounts.merge(off, 1, Integer::sum);
                }
                case USED -> {
                    usedByOffset.putIfAbsent(off, od);
                    usedCounts.merge(off, 1, Integer::sum);
                }
            }
        }

        void observeSizeLenUseOffset(LayoutGuess.OffsetDescriptor od) {
            if (od == null) {
                return;
            }
            sizeByOffset.putIfAbsent(od.absoluteOffset, od);
            sizeLenUseCounts.merge(od.absoluteOffset, 1, Integer::sum);
            sizeCounts.merge(od.absoluteOffset, 1, Integer::sum);
        }

        PointeeLayoutGuess build() {
            List<PointeeLayoutGuess.FieldGuess> fields = new ArrayList<>();
            LayoutGuess.OffsetDescriptor size = pickBest(sizeByOffset, sizeCounts);
            LayoutGuess.OffsetDescriptor used = pickBest(usedByOffset, usedCounts);

            Set<Long> excludedPtrOffsets = new HashSet<>();
            if (size != null && ptrCounts.containsKey(size.absoluteOffset)) {
                int ptrVotes = ptrCounts.getOrDefault(size.absoluteOffset, 0);
                int sizeVotes = sizeCounts.getOrDefault(size.absoluteOffset, 0);
                int lenVotes = sizeLenUseCounts.getOrDefault(size.absoluteOffset, 0);
                if (lenVotes > 0 || sizeVotes >= ptrVotes) {
                    excludedPtrOffsets.add(size.absoluteOffset);
                } else {
                    size = pickBestExcluding(sizeByOffset, sizeCounts, Set.of(size.absoluteOffset));
                }
            }

            List<Long> ptrOffsets = new ArrayList<>(ptrCounts.keySet());
            ptrOffsets.sort(Long::compareTo);
            for (Long off : ptrOffsets) {
                if (excludedPtrOffsets.contains(off)) {
                    continue;
                }
                LayoutGuess.OffsetDescriptor od = ptrByOffset.get(off);
                fields.add(new PointeeLayoutGuess.FieldGuess(
                        off,
                        od != null ? od.offsetChain : List.of(off),
                        PointeeLayoutGuess.FieldKind.PTR,
                        ptrCounts.getOrDefault(off, 1)));
            }

            if (size != null) {
                fields.add(new PointeeLayoutGuess.FieldGuess(
                        size.absoluteOffset,
                        size.offsetChain,
                        PointeeLayoutGuess.FieldKind.SIZE,
                        sizeCounts.getOrDefault(size.absoluteOffset, 1)));
            }

            if (used != null) {
                fields.add(new PointeeLayoutGuess.FieldGuess(
                        used.absoluteOffset,
                        used.offsetChain,
                        PointeeLayoutGuess.FieldKind.USED,
                        usedCounts.getOrDefault(used.absoluteOffset, 1)));
            }

            fields.sort(Comparator.comparingLong(f -> f.absoluteOffset));
            if (fields.isEmpty()) {
                return null;
            }

            int ptrEvidence = ptrCounts.values().stream().mapToInt(Integer::intValue).sum();
            int sizeEvidence = sizeCounts.values().stream().mapToInt(Integer::intValue).sum();
            int kinds = 0;
            if (!ptrCounts.isEmpty()) kinds++;
            if (!sizeCounts.isEmpty()) kinds++;
            if (!usedCounts.isEmpty()) kinds++;

            LayoutGuess.Confidence conf;
            if (ptrCounts.size() >= 2 || (ptrEvidence >= 3 && kinds >= 2)) {
                conf = LayoutGuess.Confidence.HIGH;
            } else if (ptrEvidence >= 1 && kinds >= 1) {
                conf = LayoutGuess.Confidence.MEDIUM;
            } else {
                conf = LayoutGuess.Confidence.LOW;
            }

            LayoutGuess.SizeConsistency sc = LayoutGuess.SizeConsistency.UNKNOWN;
            if (size != null) {
                int storeVotes = sizeCounts.getOrDefault(size.absoluteOffset, 0) - sizeLenUseCounts.getOrDefault(size.absoluteOffset, 0);
                int lenVotes = sizeLenUseCounts.getOrDefault(size.absoluteOffset, 0);
                if (storeVotes > 0 && lenVotes > 0) {
                    sc = LayoutGuess.SizeConsistency.STRONG_MATCH;
                } else if (lenVotes > 0 || storeVotes > 0) {
                    sc = LayoutGuess.SizeConsistency.WEAK_MATCH;
                } else {
                    sc = LayoutGuess.SizeConsistency.NO_MATCH;
                }
            }

            Long objectSize = pickBestLong(objectSizeCounts);
            return new PointeeLayoutGuess(reg, objectSize, fields, conf, sc);
        }

        private static LayoutGuess.OffsetDescriptor pickBest(Map<Long, LayoutGuess.OffsetDescriptor> candidates,
                                                             Map<Long, Integer> counts) {
            if (candidates.isEmpty()) {
                return null;
            }
            long bestOff = Long.MIN_VALUE;
            int bestCount = Integer.MIN_VALUE;
            for (Long off : candidates.keySet()) {
                int count = counts.getOrDefault(off, 0);
                if (count > bestCount || (count == bestCount && (bestOff == Long.MIN_VALUE || off < bestOff))) {
                    bestCount = count;
                    bestOff = off;
                }
            }
            return candidates.get(bestOff);
        }

        private static LayoutGuess.OffsetDescriptor pickBestExcluding(Map<Long, LayoutGuess.OffsetDescriptor> candidates,
                                                                      Map<Long, Integer> counts,
                                                                      Set<Long> excluded) {
            if (candidates.isEmpty()) {
                return null;
            }
            long bestOff = Long.MIN_VALUE;
            int bestCount = Integer.MIN_VALUE;
            for (Long off : candidates.keySet()) {
                if (excluded != null && excluded.contains(off)) {
                    continue;
                }
                int count = counts.getOrDefault(off, 0);
                if (count > bestCount || (count == bestCount && (bestOff == Long.MIN_VALUE || off < bestOff))) {
                    bestCount = count;
                    bestOff = off;
                }
            }
            return bestOff != Long.MIN_VALUE ? candidates.get(bestOff) : null;
        }

        private static Long pickBestLong(Map<Long, Integer> counts) {
            if (counts.isEmpty()) {
                return null;
            }
            Long best = null;
            int bestCount = Integer.MIN_VALUE;
            for (Map.Entry<Long, Integer> e : counts.entrySet()) {
                if (e.getValue() > bestCount || (e.getValue() == bestCount && (best == null || e.getKey() < best))) {
                    best = e.getKey();
                    bestCount = e.getValue();
                }
            }
            return best;
        }
    }

    private static final class ParsedRegistryAccess {
        final Varnode idxExpr;
        final long offsetWithinEntry;

        ParsedRegistryAccess(Varnode idxExpr, long offsetWithinEntry) {
            this.idxExpr = idxExpr;
            this.offsetWithinEntry = offsetWithinEntry;
        }

        static ParsedRegistryAccess parse(Program program, Function fn, Varnode addrVn, HeapRegistry reg) {
            if (program == null || fn == null || addrVn == null || reg == null) {
                return null;
            }
            GlobalIndexedAccess.Parsed parsed = GlobalIndexedAccess.parse(program, addrVn);
            if (parsed != null &&
                    parsed.isIndexed &&
                    parsed.idxExpr != null &&
                    parsed.stride == reg.entryStride &&
                    parsed.baseKind == reg.baseKind &&
                    parsed.baseAddress != null &&
                    parsed.baseAddress.equals(reg.baseAddress)) {
                return new ParsedRegistryAccess(parsed.idxExpr, Math.floorMod(parsed.displacement, reg.entryStride));
            }

            if (reg.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
                return null;
            }
            LocalParsedAddress la = LocalParsedAddress.parse(addrVn, 12);
            if (la == null || la.idxExpr == null || la.stride <= 0 || la.stride != reg.entryStride) {
                return null;
            }
            if (!matchesDynamicLocal(reg, fn, la.baseExpr)) {
                return null;
            }
            return new ParsedRegistryAccess(la.idxExpr, Math.floorMod(la.offset, reg.entryStride));
        }
    }

    private static final class LocalParsedAddress {
        final Varnode baseExpr;
        final Varnode idxExpr;
        final long stride;
        final long offset;
        final List<Long> offsetChain;

        LocalParsedAddress(Varnode baseExpr, Varnode idxExpr, long stride, long offset, List<Long> offsetChain) {
            this.baseExpr = baseExpr;
            this.idxExpr = idxExpr;
            this.stride = stride;
            this.offset = offset;
            this.offsetChain = offsetChain != null ? List.copyOf(offsetChain) : List.of();
        }

        static LocalParsedAddress parse(Varnode addr, int maxSteps) {
            Varnode cur = unwrapTransparent(addr, maxSteps);
            if (cur == null) {
                return null;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return new LocalParsedAddress(cur, null, 0, 0, List.of());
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
                if (idx != null && idx.isConstant()) {
                    long delta = idx.getOffset() * stride;
                    LocalParsedAddress inner = parse(base, maxSteps - 1);
                    if (inner != null) {
                        List<Long> chain = new ArrayList<>(inner.offsetChain);
                        chain.add(delta);
                        return new LocalParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + delta, chain);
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

            return new LocalParsedAddress(cur, null, 0, 0, List.of());
        }
    }

    private static final class LocalScaledIndex {
        final Varnode idx;
        final long stride;

        LocalScaledIndex(Varnode idx, long stride) {
            this.idx = idx;
            this.stride = stride;
        }

        static LocalScaledIndex extract(Varnode vn) {
            return extract(vn, 6);
        }

        static LocalScaledIndex extract(Varnode vn, int depth) {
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
                    return new LocalScaledIndex(a, 1L << sh.getOffset());
                }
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
            switch (def.getOpcode()) {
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
        var aa = a.getAddress();
        var bb = b.getAddress();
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
        }
        return false;
    }

    private static boolean matchesDynamicLocal(HeapRegistry reg, Function fn, Varnode baseExpr) {
        if (reg == null || fn == null || baseExpr == null || reg.baseKind != HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR) {
            return false;
        }
        Object owner = reg.metadata.get(HeapRegistry.META_LOCAL_OWNER_FN_ENTRY);
        if (!(owner instanceof ghidra.program.model.address.Address ownerAddr)) {
            return false;
        }
        if (fn.getEntryPoint() == null || !fn.getEntryPoint().equals(ownerAddr)) {
            return false;
        }

        Integer paramIndex = reg.metadata.get(HeapRegistry.META_LOCAL_PARAM_INDEX) instanceof Integer pi ? pi : null;
        Long stackOffset = reg.metadata.get(HeapRegistry.META_LOCAL_STACK_OFFSET) instanceof Long so ? so : null;
        Long registerOffset = reg.metadata.get(HeapRegistry.META_LOCAL_REG_OFFSET) instanceof Long ro ? ro : null;

        Varnode base = unwrapTransparent(baseExpr, 8);
        if (base == null) {
            return false;
        }
        if (paramIndex != null) {
            HighVariable hv = base.getHigh();
            if (hv instanceof HighParam hp && hp.getSlot() == paramIndex) {
                return true;
            }
        }
        var addr = base.getAddress();
        if (stackOffset != null && addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isStackSpace()) {
            if (addr.getOffset() == stackOffset) {
                return true;
            }
        }
        if (registerOffset != null && addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isRegisterSpace()) {
            return addr.getOffset() == registerOffset;
        }
        return false;
    }

    private static final class LocalGlobalBase {
        final ghidra.program.model.address.Address staticBase;
        final ghidra.program.model.address.Address dynamicPtrSymbol;

        LocalGlobalBase(ghidra.program.model.address.Address staticBase,
                        ghidra.program.model.address.Address dynamicPtrSymbol) {
            this.staticBase = staticBase;
            this.dynamicPtrSymbol = dynamicPtrSymbol;
        }

        static LocalGlobalBase resolve(Program program, Varnode base, int maxSteps) {
            if (program == null || base == null || maxSteps <= 0) {
                return null;
            }
            Varnode cur = unwrapTransparent(base, maxSteps);
            if (cur == null) {
                return null;
            }
            if (cur.isConstant()) {
                var addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(cur.getOffset());
                return addr != null ? new LocalGlobalBase(addr, null) : null;
            }
            var addr = cur.getAddress();
            if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isMemorySpace() &&
                    !addr.getAddressSpace().isStackSpace() && !addr.getAddressSpace().isRegisterSpace() && !addr.getAddressSpace().isUniqueSpace()) {
                return new LocalGlobalBase(addr, null);
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if ((opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE ||
                    opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) && def.getNumInputs() >= 1) {
                return resolve(program, def.getInput(0), maxSteps - 1);
            }
            if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
                Varnode ptrSym = def.getInput(1);
                LocalGlobalBase gb = resolve(program, ptrSym, maxSteps - 1);
                if (gb != null && (gb.staticBase != null || gb.dynamicPtrSymbol != null)) {
                    var sym = gb.dynamicPtrSymbol != null ? gb.dynamicPtrSymbol : gb.staticBase;
                    return new LocalGlobalBase(null, sym);
                }
            }
            if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD) && def.getNumInputs() >= 2) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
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
                        var abs = program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
                        return abs != null ? new LocalGlobalBase(abs, null) : null;
                    }
                }
                if (a != null && a.isConstant()) {
                    return resolve(program, b, maxSteps - 1);
                }
                if (b != null && b.isConstant()) {
                    return resolve(program, a, maxSteps - 1);
                }
            }
            return null;
        }
    }
}
