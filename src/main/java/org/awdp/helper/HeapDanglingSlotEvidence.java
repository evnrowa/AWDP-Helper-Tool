package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * HeapDanglingSlotEvidence:
 * Bridge between the existing dangling-slot UAF logic (free-call based) and heap registry mode.
 *
 * <p>Design: Reuses DanglingPointerAnalyzer (the same analyzer used by DanglingUAFScanner)
 * to ensure UAF detection is unified across heap and non-heap analysis paths.
 * The analyzer's output (dangling slot presence) is the canonical decision point
 * when free-call evidence is available.
 *
 * <p>This is analysis-only evidence. It must not affect JSON output or patch planning.
 */
public final class HeapDanglingSlotEvidence {

    public static final class Summary {
        public final HeapRegistry registry;
        public final int matchedFreeCalls;
        public final int danglingSlots;
        public final int nullifiedSlots;
        public final int escaped;
        public final String example;

        Summary(HeapRegistry registry,
                int matchedFreeCalls,
                int danglingSlots,
                int nullifiedSlots,
                int escaped,
                String example) {
            this.registry = registry;
            this.matchedFreeCalls = matchedFreeCalls;
            this.danglingSlots = danglingSlots;
            this.nullifiedSlots = nullifiedSlots;
            this.escaped = escaped;
            this.example = example != null ? example : "";
        }

        public boolean observed() {
            return matchedFreeCalls > 0;
        }

        public boolean hasDanglingSlot() {
            return danglingSlots > 0;
        }

        @Override
        public String toString() {
            return String.format(Locale.ROOT,
                    "Summary{registry=%s matched=%d dangling=%d nullified=%d escaped=%d example=%s}",
                    registry != null ? registry.baseName : "?",
                    matchedFreeCalls,
                    danglingSlots,
                    nullifiedSlots,
                    escaped,
                    example);
        }
    }

    private HeapDanglingSlotEvidence() {
    }

    public static Map<HeapRegistry, Summary> collect(Program program,
                                                    List<HeapRegistry> registries,
                                                    List<FunctionRoleFacts> functionRoleFacts,
                                                    DisplayFormatter formatter,
                                                    TaskMonitor monitor) throws CancelledException {
        if (program == null || registries == null || registries.isEmpty() || functionRoleFacts == null) {
            return Map.of();
        }
        if (monitor == null) {
            monitor = TaskMonitor.DUMMY;
        }

        // Only consider functions that are classified as DELETE in heap registry mode.
        Set<Function> deleteFns = new HashSet<>();
        Map<Function, Set<HeapRegistry>> deleteFnRegs = new HashMap<>();
        for (FunctionRoleFacts frf : functionRoleFacts) {
            if (frf == null || frf.fn == null || frf.roles == null) {
                continue;
            }
            if (frf.roles.contains(FunctionRoleFacts.Role.DELETE)) {
                deleteFns.add(frf.fn);
                Set<HeapRegistry> regs = deleteFnRegs.computeIfAbsent(frf.fn, k -> new HashSet<>());
                for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                    if (hit != null && hit.registry() != null && hit.role() == FunctionRoleFacts.Role.DELETE) {
                        regs.add(hit.registry());
                    }
                }
            }
        }
        if (deleteFns.isEmpty()) {
            return Map.of();
        }

        boolean imageRel = formatter != null && formatter.isImageRelativeDisplayEnabled();
        PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, imageRel);
        DanglingPointerAnalyzer danglingAnalyzer = new DanglingPointerAnalyzer(program, sliceAnalyzer, formatter);
        FreeCallLocator freeLocator = new FreeCallLocator(program);

        List<FreeCallLocator.FreeCallSite> frees = freeLocator.findFreeCalls(deleteFns, monitor);

        // Index registries by base address for quick matching.
        Map<Address, List<HeapRegistry>> regsByBase = new HashMap<>();
        for (HeapRegistry r : registries) {
            if (r == null || r.baseAddress == null) {
                continue;
            }
            regsByBase.computeIfAbsent(r.baseAddress, k -> new ArrayList<>()).add(r);
        }

        // Accumulate per registry.
        class Acc {
            int matched;
            int dangling;
            int nullified;
            int escaped;
            String example;
        }
        Map<HeapRegistry, Acc> acc = new HashMap<>();

        Map<Function, Map<HeapRegistry, Boolean>> clearCache = new HashMap<>();
        for (FreeCallLocator.FreeCallSite site : frees) {
            monitor.checkCanceled();
            if (site == null) {
                continue;
            }
            ResultModel.Finding f = danglingAnalyzer.analyze(site, monitor);
            HeapRegistry matchedReg = null;
            if (f != null && f.storageLocation != null) {
                matchedReg = matchRegistry(regsByBase, f.storageLocation);
            }
            if (matchedReg == null) {
                Set<HeapRegistry> regs = deleteFnRegs.get(site.function);
                if (regs != null && regs.size() == 1) {
                    matchedReg = regs.iterator().next();
                }
            }
            if (matchedReg == null) {
                continue;
            }

            boolean cleared = false;
            Map<HeapRegistry, Boolean> fnCache = clearCache.computeIfAbsent(site.function, k -> new HashMap<>());
            Boolean cached = fnCache.get(matchedReg);
            if (cached != null) {
                cleared = cached;
            } else {
                cleared = detectsSlotClear(program, site, matchedReg);
                fnCache.put(matchedReg, cleared);
            }

            Acc a = acc.computeIfAbsent(matchedReg, k -> new Acc());
            a.matched++;
            if (f != null && f.escaped) {
                a.escaped++;
            }
            if (f != null && f.danglingSlot && !cleared) {
                a.dangling++;
            }
            if ((f != null && f.nullified) || cleared) {
                a.nullified++;
            }
            if (a.example == null || a.example.isBlank()) {
                String where = site.getAddress() != null ? site.getAddress().toString() : "?";
                String storage = f != null ? String.valueOf(f.storageLocation) : "<unknown>";
                boolean dangling = f != null && f.danglingSlot && !cleared;
                boolean nullified = (f != null && f.nullified) || cleared;
                a.example = "free@" + where + " storage=" + storage + " danglingSlot=" + dangling + " nullified=" + nullified;
            }
        }

        Map<HeapRegistry, Summary> out = new HashMap<>();
        for (Map.Entry<HeapRegistry, Acc> e : acc.entrySet()) {
            HeapRegistry r = e.getKey();
            Acc a = e.getValue();
            out.put(r, new Summary(r, a.matched, a.dangling, a.nullified, a.escaped, a.example));
        }
        return out;
    }

    private static boolean detectsSlotClear(Program program, FreeCallLocator.FreeCallSite site, HeapRegistry reg) {
        if (program == null || site == null || site.highFunction == null || reg == null) {
            return false;
        }
        Iterator<PcodeOpAST> it = site.highFunction.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            Varnode addr = op.getInput(1);
            Varnode val = op.getInput(2);
            if (val == null || !val.isConstant() || val.getOffset() != 0) {
                continue;
            }
            HeapRegistryRoleAnalyzer.RegistryAccess ra =
                    HeapRegistryRoleAnalyzer.RegistryAccess.parse(program, site.function, addr, List.of(reg));
            if (ra != null && ra.offsetWithinEntry == 0) {
                return true;
            }
        }
        return false;
    }

    private static HeapRegistry matchRegistry(Map<Address, List<HeapRegistry>> regsByBase, StorageLocation loc) {
        if (loc == null) {
            return null;
        }
        Address base = loc.getBase();
        if (base == null) {
            return null;
        }
        List<HeapRegistry> candidates = regsByBase.get(base);
        if (candidates == null || candidates.isEmpty()) {
            return null;
        }

        // Prefer exact-kind matches when possible.
        for (HeapRegistry r : candidates) {
            if (r == null) {
                continue;
            }
            if (r.entryKind == HeapRegistry.EntryKind.PTR_ARRAY && loc.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
                return r;
            }
        }
        return candidates.get(0);
    }
}
