package org.awdp.helper;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Array;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.types.ApiKind;

import java.util.*;

/**
 * HeapRegistryDetector: Identifies global heap registration tables in a program.
 *
 * <p>Supports:
 * <ul>
 *   <li>Static global arrays: global_ptr_array[idx]</li>
 *   <li>Dynamic global pointers: heap_list = malloc(...); then heap_list[idx]</li>
 *   <li>Descriptor structs with stride ≠ {1,2,4,8}</li>
 * </ul>
 *
 * <p>Once identified, matches each registry with logical allocation functions
 * to confirm entry into "heap problem analysis mode".
 */
public final class HeapRegistryDetector {

    private static final String DEBUG_PROP = "awdp.debug.heap.registry";
    private static final String DEBUG_PREFIX = "[debug][heap.registry] ";

    private static boolean debugEnabled() {
        return Boolean.getBoolean(DEBUG_PROP);
    }

    private static void debug(String msg) {
        if (!debugEnabled()) {
            return;
        }
        System.err.println(DEBUG_PREFIX + msg);
    }

    private final Program program;
    private final LogicalAllocFunctionDetector allocDetector;
    private final AddressStrideExtractor strideExtractor;

    public HeapRegistryDetector(Program program) {
        this.program = Objects.requireNonNull(program);
        this.allocDetector = new LogicalAllocFunctionDetector(program);
        this.strideExtractor = new AddressStrideExtractor(program);
    }

    /**
     * Result of heap registry detection.
     */
    public static final class DetectionResult {
        public final List<HeapRegistry> registries;      // identified registries
        public final List<HeapAllocCandidate> allocCandidates; // allocation functions
        public final boolean enterHeapAnalysisMode;      // true if ≥1 registry matched with allocator
        public final String evidenceNote;                // why we entered (or didn't enter) heap mode

        private DetectionResult(List<HeapRegistry> registries,
                               List<HeapAllocCandidate> allocCandidates,
                               boolean enterHeapAnalysisMode,
                               String evidenceNote) {
            this.registries = registries;
            this.allocCandidates = allocCandidates;
            this.enterHeapAnalysisMode = enterHeapAnalysisMode;
            this.evidenceNote = evidenceNote;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("DetectionResult{\n");
            sb.append("  enterHeapAnalysisMode=").append(enterHeapAnalysisMode).append("\n");
            sb.append("  registries=").append(registries.size()).append("\n");
            for (HeapRegistry reg : registries) {
                sb.append("    - ").append(reg).append("\n");
            }
            sb.append("  allocCandidates=").append(allocCandidates.size()).append("\n");
            for (HeapAllocCandidate cand : allocCandidates) {
                sb.append("    - ").append(cand.functionName)
                        .append(" @ ").append(cand.functionAddress).append("\n");
            }
            sb.append("  evidence=").append(evidenceNote).append("\n");
            sb.append("}");
            return sb.toString();
        }
    }

    /**
     * A candidate allocation function that writes to a heap registry.
     */
    public static final class HeapAllocCandidate {
        public final String functionName;
        public final Address functionAddress;
        public final LogicalAllocFunctionDetector.AllocFunctionResult allocResult;
        public final HeapRegistry targetRegistry;  // which registry does it write to

        public HeapAllocCandidate(String functionName, Address functionAddress,
                                 LogicalAllocFunctionDetector.AllocFunctionResult allocResult,
                                 HeapRegistry targetRegistry) {
            this.functionName = functionName;
            this.functionAddress = functionAddress;
            this.allocResult = allocResult;
            this.targetRegistry = targetRegistry;
        }
    }

    /**
     * Run full detection: identify registries and allocators, determine analysis mode.
     */
    public DetectionResult detect() {
        ScanResult scan = scanStoresForRegistries();
        boolean enterMode = !scan.allocCandidates.isEmpty();
        String evidence = enterMode
                ? "Found " + scan.registries.size() + " heap registry(ies) with " + scan.allocCandidates.size() + " heap alloc store(s)"
                : (scan.registries.isEmpty() ? "No heap registry-like indexed stores" : "No alloc-origin values written into registries");
        return new DetectionResult(scan.registries, scan.allocCandidates, enterMode, evidence);
    }


    private static final class ScanResult {
        final List<HeapRegistry> registries;
        final List<HeapAllocCandidate> allocCandidates;

        ScanResult(List<HeapRegistry> registries, List<HeapAllocCandidate> allocCandidates) {
            this.registries = registries;
            this.allocCandidates = allocCandidates;
        }
    }

    private static final class RegistryKey {
        final Address base;
        final HeapRegistry.BaseKind kind;

        RegistryKey(Address base, HeapRegistry.BaseKind kind) {
            this.base = base;
            this.kind = kind;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof RegistryKey)) return false;
            RegistryKey that = (RegistryKey) o;
            return Objects.equals(base, that.base) && kind == that.kind;
        }

        @Override
        public int hashCode() {
            return Objects.hash(base, kind);
        }
    }

    private static final class LocalRegistryKey {
        final Address functionEntry;
        final Integer paramIndex;
        final Long stackOffset;
        final Long registerOffset;

        LocalRegistryKey(Address functionEntry, Integer paramIndex, Long stackOffset, Long registerOffset) {
            this.functionEntry = functionEntry;
            this.paramIndex = paramIndex;
            this.stackOffset = stackOffset;
            this.registerOffset = registerOffset;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof LocalRegistryKey)) return false;
            LocalRegistryKey that = (LocalRegistryKey) o;
            return Objects.equals(functionEntry, that.functionEntry)
                    && Objects.equals(paramIndex, that.paramIndex)
                    && Objects.equals(stackOffset, that.stackOffset)
                    && Objects.equals(registerOffset, that.registerOffset);
        }

        @Override
        public int hashCode() {
            return Objects.hash(functionEntry, paramIndex, stackOffset, registerOffset);
        }
    }

    private static final class StoreHit {
        final RegistryKey key;
        final String baseName;
        final Address storeSite;
        final long stride;
        final long offsetWithinEntry;
        final HeapRegistry.EntryKind entryKind;
        final Address initSite;
        final String initNote;
        final LogicalAllocFunctionDetector.AllocFunctionResult allocResult;

        StoreHit(RegistryKey key, String baseName, Address storeSite, long stride, long offsetWithinEntry,
                 HeapRegistry.EntryKind entryKind, Address initSite, String initNote,
                 LogicalAllocFunctionDetector.AllocFunctionResult allocResult) {
            this.key = key;
            this.baseName = baseName;
            this.storeSite = storeSite;
            this.stride = stride;
            this.offsetWithinEntry = offsetWithinEntry;
            this.entryKind = entryKind;
            this.initSite = initSite;
            this.initNote = initNote;
            this.allocResult = allocResult;
        }
    }

    private static final class LocalStoreHit {
        final LocalRegistryKey key;
        final String baseName;
        final Address storeSite;
        final long stride;
        final long offsetWithinEntry;
        final HeapRegistry.EntryKind entryKind;
        final Address initSite;
        final String initNote;
        final LogicalAllocFunctionDetector.AllocFunctionResult allocResult;

        LocalStoreHit(LocalRegistryKey key, String baseName, Address storeSite, long stride, long offsetWithinEntry,
                      HeapRegistry.EntryKind entryKind, Address initSite, String initNote,
                      LogicalAllocFunctionDetector.AllocFunctionResult allocResult) {
            this.key = key;
            this.baseName = baseName;
            this.storeSite = storeSite;
            this.stride = stride;
            this.offsetWithinEntry = offsetWithinEntry;
            this.entryKind = entryKind;
            this.initSite = initSite;
            this.initNote = initNote;
            this.allocResult = allocResult;
        }
    }

    private static final class RegistryShapeEvidence {
        boolean sawOffsetZero;
        boolean sawNonZeroOffset;
        boolean sawAllocOriginStore;
        boolean sawNonAllocOriginStore;
        Long allocOriginOffset;
        Long nonAllocOffset;

        void observe(long offsetWithinEntry, LogicalAllocFunctionDetector.AllocFunctionResult allocResult) {
            if (offsetWithinEntry == 0) {
                sawOffsetZero = true;
            } else {
                sawNonZeroOffset = true;
            }
            if (allocResult != null && allocResult.isAllocating()) {
                sawAllocOriginStore = true;
                if (allocOriginOffset == null) {
                    allocOriginOffset = offsetWithinEntry;
                }
            } else {
                sawNonAllocOriginStore = true;
                if (nonAllocOffset == null) {
                    nonAllocOffset = offsetWithinEntry;
                }
            }
        }

        HeapRegistry.EntryKind resolve(long stride, HeapRegistry.EntryKind fallback) {
            if (stride == 8 && !sawNonZeroOffset) {
                return HeapRegistry.EntryKind.PTR_ARRAY;
            }
            if (stride > 8) {
                if (sawNonZeroOffset || (sawOffsetZero && sawAllocOriginStore && sawNonAllocOriginStore)) {
                    return HeapRegistry.EntryKind.DESCRIPTOR_STRUCT;
                }
                return HeapRegistry.EntryKind.DESCRIPTOR_STRUCT;
            }
            return fallback;
        }
    }

    private ScanResult scanStoresForRegistries() {
        Map<RegistryKey, StoreHit> bestHitByKey = new HashMap<>();
        Map<LocalRegistryKey, LocalStoreHit> bestLocalByKey = new HashMap<>();
        Map<RegistryKey, RegistryShapeEvidence> shapeByKey = new HashMap<>();
        Map<LocalRegistryKey, RegistryShapeEvidence> shapeByLocalKey = new HashMap<>();
        List<HeapAllocCandidate> allocCandidates = new ArrayList<>();

        final boolean dbg = debugEnabled();
        long storeSeen = 0;
        long storeWithAddrDef = 0;
        long storeAddrParsed = 0;
        long storeAddrIndexed = 0;
        long storeClassified = 0;
        long storeAllocOrigin = 0;
        Map<String, Integer> rejectReasons = dbg ? new LinkedHashMap<>() : null;
        int sampleLogsLeft = dbg ? 60 : 0;

        FunctionManager fm = program.getFunctionManager();
        CallsiteClassifier callsiteClassifier = new CallsiteClassifier(program);

        DecompInterface decomp = null;
        try {
            decomp = FunctionUtils.newDecompInterface(program);
            for (Function f : fm.getFunctions(true)) {
                HighFunction hf = FunctionUtils.getHighFunction(decomp, f, TaskMonitor.DUMMY);
                if (hf == null) {
                    continue;
                }
                List<CallsiteFact> callsites = callsiteClassifier.classify(f, hf);

                Iterator<PcodeOpAST> it = hf.getPcodeOps();
                while (it.hasNext()) {
                    PcodeOpAST op = it.next();
                    if (op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                        continue;
                    }

                    storeSeen++;
                    Varnode addrVn = op.getInput(1);
                    Varnode valVn = op.getInput(2);

                    if (dbg) {
                        String defInfo = AddressExpr.describeTop(op, addrVn);
                        if (!defInfo.equals("no-def")) {
                            storeWithAddrDef++;
                        }
                    }

                    StoreHit hit = classifyHeapRegistryStore(op, addrVn, valVn);
                    if (hit == null) {
                        LocalStoreHit localHit = classifyLocalRegistryStore(f, hf, callsites, op, addrVn, valVn);
                        if (localHit != null) {
                            bestLocalByKey.putIfAbsent(localHit.key, localHit);
                            shapeByLocalKey.computeIfAbsent(localHit.key, unused -> new RegistryShapeEvidence())
                                    .observe(localHit.offsetWithinEntry, localHit.allocResult);
                            if (localHit.allocResult != null && localHit.allocResult.isAllocating()) {
                                allocCandidates.add(new HeapAllocCandidate(f.getName(), f.getEntryPoint(), localHit.allocResult,
                                        buildRegistryFromLocalHit(localHit, shapeByLocalKey.get(localHit.key))));
                            }
                            continue;
                        }
                        if (dbg && sampleLogsLeft > 0) {
                            sampleLogsLeft--;
                            String site = op.getSeqnum() != null ? String.valueOf(op.getSeqnum().getTarget()) : "<no-site>";
                            String defInfo = AddressExpr.describeTop(op, addrVn);
                            String parseInfo = AddressExpr.tryDescribeParse(program, addrVn);
                            String fn = f != null ? f.getName() : "<no-fn>";
                            String reason = AddressExpr.lastDebugReason();
                            if (reason == null) {
                                reason = "unclassified";
                            }
                            rejectReasons.merge(reason, 1, Integer::sum);
                            String localInfo = LocalAddressExpr.tryDescribeParse(addrVn);
                            String addrExpr = formatVarnode(addrVn, 10);
                            debug("REJECT store@" + site + " fn=" + fn + " addrTop=" + defInfo + " parse=" + parseInfo +
                                    " local=" + localInfo + " reason=" + reason + " expr=" + addrExpr);
                        }
                        continue;
                    }

                    if (dbg) {
                        storeClassified++;
                        if (hit.allocResult != null && hit.allocResult.isAllocating()) {
                            storeAllocOrigin++;
                        }
                        // Best-effort counters: re-parse quickly to see indexed/stride.
                        AddressExpr parts = AddressExpr.parse(program, addrVn);
                        if (parts != null) {
                            storeAddrParsed++;
                            if (parts.isIndexed) {
                                storeAddrIndexed++;
                            }
                        }
                    }

                    // Keep a best-effort representative for each registry.
                    bestHitByKey.putIfAbsent(hit.key, hit);
                    shapeByKey.computeIfAbsent(hit.key, unused -> new RegistryShapeEvidence())
                            .observe(hit.offsetWithinEntry, hit.allocResult);

                    if (hit.allocResult != null && hit.allocResult.isAllocating()) {
                        allocCandidates.add(new HeapAllocCandidate(f.getName(), f.getEntryPoint(), hit.allocResult,
                                buildRegistryFromHit(hit, shapeByKey.get(hit.key))));
                    }
                }
            }
        } catch (Exception e) {
            // fail-open: return whatever was collected
        } finally {
            if (decomp != null) {
                decomp.dispose();
            }
        }

        if (dbg) {
            debug("STORE summary: seen=" + storeSeen +
                    " addrDef=" + storeWithAddrDef +
                    " addrParsed=" + storeAddrParsed +
                    " addrIndexed=" + storeAddrIndexed +
                    " classified=" + storeClassified +
                    " allocOrigin=" + storeAllocOrigin +
                    " registries=" + bestHitByKey.size() +
                    " allocCandidates=" + allocCandidates.size());
            if (rejectReasons != null && !rejectReasons.isEmpty()) {
                // Print top reasons (stable order: insertion order)
                debug("Reject reasons: " + rejectReasons);
            }
        }

        List<HeapRegistry> registries = new ArrayList<>();
        for (StoreHit hit : bestHitByKey.values()) {
            registries.add(buildRegistryFromHit(hit, shapeByKey.get(hit.key)));
        }
        for (LocalStoreHit hit : bestLocalByKey.values()) {
            registries.add(buildRegistryFromLocalHit(hit, shapeByLocalKey.get(hit.key)));
        }
        return new ScanResult(registries, allocCandidates);
    }

    private HeapRegistry buildRegistryFromHit(StoreHit hit, RegistryShapeEvidence shape) {
        if (hit == null) {
            return null;
        }
        HeapRegistry.EntryKind entryKind = resolveEntryKind(hit.stride, hit.entryKind, shape);
        HeapRegistry reg;
        if (hit.key.kind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR) {
            reg = HeapRegistry.dynamicGlobalPtr(hit.baseName, hit.key.base, hit.stride, entryKind, hit.initSite, hit.initNote);
        } else {
            reg = HeapRegistry.staticGlobalArray(hit.baseName, hit.key.base, hit.stride, entryKind);
        }
        reg = applyStaticCapacityHints(reg, hit.stride);
        return applyDescriptorHints(reg, shape);
    }

    private HeapRegistry buildRegistryFromLocalHit(LocalStoreHit hit, RegistryShapeEvidence shape) {
        if (hit == null || hit.key == null) {
            return null;
        }
        HeapRegistry.EntryKind entryKind = resolveEntryKind(hit.stride, hit.entryKind, shape);
        HeapRegistry reg = HeapRegistry.dynamicLocalPtr(hit.baseName, hit.key.functionEntry, hit.stride, entryKind,
                hit.key.paramIndex, hit.key.stackOffset, hit.key.registerOffset, hit.initSite, hit.initNote);
        return applyDescriptorHints(reg, shape);
    }

    private HeapRegistry.EntryKind resolveEntryKind(long stride,
                                                    HeapRegistry.EntryKind fallback,
                                                    RegistryShapeEvidence shape) {
        if (shape != null) {
            return shape.resolve(stride, fallback);
        }
        return inferEntryKind(stride);
    }

    private HeapRegistry applyDescriptorHints(HeapRegistry reg, RegistryShapeEvidence shape) {
        if (reg == null || shape == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return reg;
        }
        HeapRegistry out = reg;
        if (shape.allocOriginOffset != null) {
            out = out.withMetadata(HeapRegistry.META_DESCRIPTOR_PTR_OFFSET_HINT, shape.allocOriginOffset);
        }
        if (shape.nonAllocOffset != null) {
            out = out.withMetadata(HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT, shape.nonAllocOffset);
        }
        return out;
    }

    private HeapRegistry applyStaticCapacityHints(HeapRegistry reg, long stride) {
        if (reg == null || reg.baseKind != HeapRegistry.BaseKind.STATIC_GLOBAL || reg.baseAddress == null || stride <= 0) {
            return reg;
        }
        Long totalBytes = inferStaticGlobalSize(reg.baseAddress, stride);
        if (totalBytes == null || totalBytes <= 0) {
            return reg;
        }
        HeapRegistry out = reg.withMetadata(HeapRegistry.META_ENTRY_BYTES_HINT, totalBytes);
        if (totalBytes % stride == 0) {
            long capacity = totalBytes / stride;
            if (capacity > 0) {
                out = out.withMetadata(HeapRegistry.META_ENTRY_CAPACITY_HINT, capacity);
            }
        }
        return out;
    }

    private Long inferStaticGlobalSize(Address base, long stride) {
        if (program == null || base == null) {
            return null;
        }
        try {
            Listing listing = program.getListing();
            if (listing == null) {
                return null;
            }
            Data data = listing.getDefinedDataAt(base);
            if (data == null) {
                data = listing.getDataAt(base);
            }
            if (data == null) {
                data = listing.getDataContaining(base);
                if (data != null && !base.equals(data.getAddress())) {
                    data = null;
                }
            }
            if (data == null) {
                return inferSizeFromNextPrimarySymbol(base, stride);
            }
            int len = data.getLength();
            if (isLikelyWholeRegistryObject(data) && len > stride) {
                return (long) len;
            }
            Long repeatedScalarSpan = inferRepeatedScalarArraySize(base, data, stride);
            if (repeatedScalarSpan != null && repeatedScalarSpan > 0) {
                return repeatedScalarSpan;
            }
            Long symbolBound = inferSizeFromNextPrimarySymbol(base, stride);
            return symbolBound != null && symbolBound > 0 ? symbolBound : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private boolean isLikelyWholeRegistryObject(Data data) {
        if (data == null) {
            return false;
        }
        try {
            if (data.getNumComponents() > 1) {
                return true;
            }
        } catch (Exception ignored) {
            // Fall back to datatype-based checks below.
        }
        try {
            return data.getDataType() instanceof Array;
        } catch (Exception ignored) {
            return false;
        }
    }

    private Long inferRepeatedScalarArraySize(Address base, Data first, long stride) {
        if (program == null || base == null || first == null || stride <= 0) {
            return null;
        }
        try {
            int elemLen = first.getLength();
            if (elemLen <= 0 || elemLen != stride) {
                return null;
            }
            MemoryBlock block = program.getMemory() != null ? program.getMemory().getBlock(base) : null;
            if (block == null || block.getEnd() == null) {
                return null;
            }
            Listing listing = program.getListing();
            long baseOff = base.getOffset();
            long endOff = block.getEnd().getOffset();
            Long symbolBound = inferSizeFromNextPrimarySymbol(base, stride);
            if (symbolBound != null && symbolBound > 0) {
                endOff = Math.min(endOff, baseOff + symbolBound - stride);
            }
            long total = stride;
            for (long off = baseOff + stride; off <= endOff; off += stride) {
                Address cur = base.getAddressSpace().getAddress(off);
                if (cur == null) {
                    break;
                }
                Data curData = listing != null ? listing.getDefinedDataAt(cur) : null;
                if (!sameScalarElementShape(first, curData)) {
                    break;
                }
                total += stride;
            }
            return total > stride ? total : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean sameScalarElementShape(Data first, Data candidate) {
        if (first == null || candidate == null || first.getLength() != candidate.getLength()) {
            return false;
        }
        try {
            if (first.getDataType() != null && candidate.getDataType() != null &&
                    first.getDataType().isEquivalent(candidate.getDataType())) {
                return true;
            }
        } catch (Exception ignored) {
            // Fall back to mnemonic comparison below.
        }
        try {
            return String.valueOf(first.getMnemonicString()).equals(String.valueOf(candidate.getMnemonicString()));
        } catch (Exception ignored) {
            return false;
        }
    }

    private Long inferSizeFromNextPrimarySymbol(Address base, long stride) {
        if (program == null || base == null || stride <= 0) {
            return null;
        }
        try {
            MemoryBlock baseBlock = program.getMemory() != null ? program.getMemory().getBlock(base) : null;
            SymbolTable st = program.getSymbolTable();
            if (st == null) {
                return null;
            }
            SymbolIterator it = st.getPrimarySymbolIterator(base, true);
            if (it == null) {
                return null;
            }
            boolean skippedBase = false;
            while (it.hasNext()) {
                Symbol s = it.next();
                if (s == null || s.getAddress() == null) {
                    continue;
                }
                Address a = s.getAddress();
                if (!skippedBase && a.equals(base)) {
                    skippedBase = true;
                    continue;
                }
                MemoryBlock symbolBlock = program.getMemory() != null ? program.getMemory().getBlock(a) : null;
                if (baseBlock != null && symbolBlock != null && !baseBlock.equals(symbolBlock)) {
                    continue;
                }
                if (a.getAddressSpace() != null && base.getAddressSpace() != null &&
                        !a.getAddressSpace().equals(base.getAddressSpace())) {
                    continue;
                }
                long delta = a.getOffset() - base.getOffset();
                if (delta > stride && delta % stride == 0) {
                    return delta;
                }
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    /**
     * Classify whether a STORE writes into a heap-registry-like global array.
     *
     * Recognizes:
     * - STATIC_GLOBAL: base is a global address and address expr is indexed
     * - DYNAMIC_GLOBAL_PTR: base is loaded from a global pointer (itself malloc-initialized)
     */
    private StoreHit classifyHeapRegistryStore(PcodeOpAST storeOp, Varnode addrVn, Varnode valVn) {
        if (addrVn == null) {
            AddressExpr.setLastDebugReason("addr-null");
            return null;
        }

        AddressExpr parts = AddressExpr.parse(program, addrVn);
        if (parts == null || !parts.isIndexed || parts.stride <= 0) {
            if (parts == null) {
                // AddressExpr already set a best-effort reason
                if (AddressExpr.lastDebugReason() == null) {
                    AddressExpr.setLastDebugReason("addr-parse-null");
                }
            } else if (!parts.isIndexed) {
                AddressExpr.setLastDebugReason("addr-not-indexed");
            } else {
                AddressExpr.setLastDebugReason("addr-bad-stride");
            }
            return null;
        }

        // Case A: static global array (base is const global address)
        if (parts.baseGlobalAddress != null) {
            String baseName = parts.baseSymbolName != null ? parts.baseSymbolName : ("0x" + Long.toHexString(parts.baseGlobalAddress.getOffset()));
            RegistryKey key = new RegistryKey(parts.baseGlobalAddress, HeapRegistry.BaseKind.STATIC_GLOBAL);
            HeapRegistry.EntryKind entryKind = inferEntryKind(parts.stride);
            LogicalAllocFunctionDetector.AllocFunctionResult ar = allocDetector.detectAllocValueOrigin(valVn);
            AddressExpr.setLastDebugReason(null);
            return new StoreHit(key, baseName,
                    storeOp.getSeqnum() != null ? storeOp.getSeqnum().getTarget() : null,
                    parts.stride, parts.offsetWithinEntry, entryKind, null, null, ar);
        }

        // Case B: dynamic global pointer: base comes from LOAD of a global scalar pointer
        if (parts.baseGlobalPointerSymbolAddress != null) {
            String baseName = parts.basePointerSymbolName != null ? parts.basePointerSymbolName
                    : ("0x" + Long.toHexString(parts.baseGlobalPointerSymbolAddress.getOffset()));
            RegistryKey key = new RegistryKey(parts.baseGlobalPointerSymbolAddress, HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR);
            HeapRegistry.EntryKind entryKind = inferEntryKind(parts.stride);

            // best-effort init site: find one STORE to this global pointer whose value is alloc-origin
            Address initSite = parts.initSite;
            String initNote = parts.initNote;

            LogicalAllocFunctionDetector.AllocFunctionResult ar = allocDetector.detectAllocValueOrigin(valVn);
            AddressExpr.setLastDebugReason(null);
            return new StoreHit(key, baseName,
                    storeOp.getSeqnum() != null ? storeOp.getSeqnum().getTarget() : null,
                    parts.stride, parts.offsetWithinEntry, entryKind, initSite, initNote, ar);
        }

        AddressExpr.setLastDebugReason("addr-base-not-global");

        return null;
    }

    private LocalStoreHit classifyLocalRegistryStore(Function fn,
                                                     HighFunction hf,
                                                     List<CallsiteFact> callsites,
                                                     PcodeOpAST storeOp,
                                                     Varnode addrVn,
                                                     Varnode valVn) {
        if (fn == null || hf == null || addrVn == null || valVn == null) {
            return null;
        }
        LocalAddressExpr parts = LocalAddressExpr.parse(addrVn, 12);
        if (parts == null || parts.idxExpr == null || parts.stride <= 0) {
            return null;
        }
        Varnode base = resolveLocalRoot(parts.baseExpr, 12);
        if (base == null) {
            return null;
        }
        if (!isLocalBase(base)) {
            return null;
        }

        Integer paramIndex = null;
        Long stackOffset = null;
        Long registerOffset = null;
        HighVariable hv = base.getHigh();
        if (hv instanceof HighParam hp) {
            paramIndex = hp.getSlot();
        }
        if (paramIndex == null) {
            Integer pi = LenUserControlAnalyzer.getParamIndex(hf, base);
            if (pi != null) {
                paramIndex = pi;
            }
        }
        Address baseAddr = base.getAddress();
        if (baseAddr != null && baseAddr.getAddressSpace() != null && baseAddr.getAddressSpace().isStackSpace()) {
            stackOffset = baseAddr.getOffset();
        }
        if (baseAddr != null && baseAddr.getAddressSpace() != null && baseAddr.getAddressSpace().isRegisterSpace()) {
            registerOffset = baseAddr.getOffset();
        }
        if (paramIndex == null && stackOffset == null && registerOffset == null) {
            return null;
        }

        if (paramIndex == null && registerOffset == null && stackOffset != null &&
                !usedAsCallArg(callsites, stackOffset, null, null)) {
            return null;
        }

        LogicalAllocFunctionDetector.AllocFunctionResult ar = allocDetector.detectAllocValueOrigin(valVn);
        if (ar == null || !ar.isAllocating()) {
            return null;
        }

        Address storeSite = storeOp.getSeqnum() != null ? storeOp.getSeqnum().getTarget() : null;
        Long minOtherHeapCall = minOtherHeapCallsite(callsites);
        if (ar.allocSite != null && minOtherHeapCall != null && ar.allocSite.getOffset() > minOtherHeapCall) {
            return null;
        }
        if (ar.allocSite != null && storeSite != null && ar.allocSite.getOffset() > storeSite.getOffset()) {
            return null;
        }

        String baseName = buildLocalBaseName(fn, paramIndex, stackOffset, registerOffset);
        LocalRegistryKey key = new LocalRegistryKey(fn.getEntryPoint(), paramIndex, stackOffset, registerOffset);
        HeapRegistry.EntryKind entryKind = inferEntryKind(parts.stride);
        String initNote = ar.allocFunctionName != null ? ("local base via " + ar.allocFunctionName) : "local base";
        return new LocalStoreHit(key, baseName, storeSite, parts.stride, parts.offset, entryKind, ar.allocSite, initNote, ar);
    }

    private static Long minOtherHeapCallsite(List<CallsiteFact> callsites) {
        if (callsites == null || callsites.isEmpty()) {
            return null;
        }
        Long min = null;
        for (CallsiteFact cs : callsites) {
            if (cs == null || cs.kind == null || cs.callsite == null) {
                continue;
            }
            if (cs.kind == ApiKind.WRITE_MEM || cs.kind == ApiKind.FREE) {
                long off = cs.callsite.getOffset();
                if (min == null || off < min) {
                    min = off;
                }
            }
        }
        return min;
    }

    private static String buildLocalBaseName(Function fn, Integer paramIndex, Long stackOffset, Long registerOffset) {
        String fnName = fn != null ? fn.getName() : "fn";
        if (paramIndex != null) {
            return fnName + ":param" + paramIndex;
        }
        if (stackOffset != null) {
            return fnName + ":stack@0x" + Long.toHexString(stackOffset);
        }
        if (registerOffset != null) {
            return fnName + ":reg@0x" + Long.toHexString(registerOffset);
        }
        return fnName + ":local";
    }

    private static boolean usedAsCallArg(List<CallsiteFact> callsites, Long stackOffset, Long registerOffset, Integer paramIndex) {
        if (callsites == null || callsites.isEmpty()) {
            return false;
        }
        for (CallsiteFact cs : callsites) {
            if (cs == null || cs.args == null) {
                continue;
            }
            for (Varnode arg : cs.args) {
                if (arg == null) {
                    continue;
                }
                Varnode ua = VarnodeFlowUtil.unwrapTransparent(arg, 6);
                if (ua == null) {
                    continue;
                }
                if (paramIndex != null) {
                    HighVariable hv = ua.getHigh();
                    if (hv instanceof HighParam hp && hp.getSlot() == paramIndex) {
                        return true;
                    }
                }
                if (stackOffset != null) {
                    Address a = ua.getAddress();
                    if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isStackSpace()) {
                        if (a.getOffset() == stackOffset) {
                            return true;
                        }
                    }
                }
                if (registerOffset != null) {
                    Address a = ua.getAddress();
                    if (a != null && a.getAddressSpace() != null && a.getAddressSpace().isRegisterSpace()) {
                        if (a.getOffset() == registerOffset) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean isLocalBase(Varnode base) {
        if (base == null) {
            return false;
        }
        if (base.isConstant()) {
            return false;
        }
        Address a = base.getAddress();
        if (a == null || a.getAddressSpace() == null) {
            return false;
        }
        return a.getAddressSpace().isStackSpace() || a.getAddressSpace().isRegisterSpace() || a.getAddressSpace().isUniqueSpace();
    }

    private static Varnode resolveLocalRoot(Varnode vn, int maxDepth) {
        if (vn == null || maxDepth <= 0) {
            return vn;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(vn, maxDepth);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return cur;
        }
        int opcode = def.getOpcode();
        if ((opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_SUB || opcode == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if (a != null && a.isConstant()) {
                return resolveLocalRoot(b, maxDepth - 1);
            }
            if (b != null && b.isConstant()) {
                return resolveLocalRoot(a, maxDepth - 1);
            }
        }
        if (opcode == PcodeOp.MULTIEQUAL && def.getNumInputs() > 0) {
            Varnode candidate = null;
            for (int i = 0; i < def.getNumInputs(); i++) {
                Varnode in = def.getInput(i);
                Varnode resolved = resolveLocalRoot(in, maxDepth - 1);
                if (resolved == null) {
                    continue;
                }
                if (candidate == null) {
                    candidate = resolved;
                } else if (!sameLocalRoot(candidate, resolved)) {
                    return cur;
                }
            }
            return candidate != null ? candidate : cur;
        }
        return cur;
    }

    private static boolean sameLocalRoot(Varnode a, Varnode b) {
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

    private static String formatVarnode(Varnode vn, int maxNodes) {
        if (vn == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder();
        Set<Varnode> seen = new HashSet<>();
        formatVarnodeInto(vn, sb, seen, maxNodes);
        return sb.toString();
    }

    private static void formatVarnodeInto(Varnode vn, StringBuilder sb, Set<Varnode> seen, int remaining) {
        if (vn == null) {
            sb.append("null");
            return;
        }
        if (remaining <= 0) {
            sb.append("...");
            return;
        }
        if (vn.isConstant()) {
            sb.append("0x").append(Long.toHexString(vn.getOffset()));
            return;
        }
        if (!seen.add(vn)) {
            sb.append(vn.toString());
            return;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            sb.append(vn.toString());
            return;
        }
        String op = PcodeOp.getMnemonic(def.getOpcode());
        sb.append(op).append("(");
        for (int i = 0; i < def.getNumInputs(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            formatVarnodeInto(def.getInput(i), sb, seen, remaining - 1);
        }
        sb.append(")");
    }

    private static final class LocalAddressExpr {
        final Varnode baseExpr;
        final Varnode idxExpr;
        final long stride;
        final long offset;

        LocalAddressExpr(Varnode baseExpr, Varnode idxExpr, long stride, long offset) {
            this.baseExpr = baseExpr;
            this.idxExpr = idxExpr;
            this.stride = stride;
            this.offset = offset;
        }

        static LocalAddressExpr parse(Varnode addr, int maxSteps) {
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
                if (stride == 1 && idx != null) {
                    ScaledIndex si = ScaledIndex.extract(idx);
                    if (si != null && si.stride > 0) {
                        return new LocalAddressExpr(base, si.idx, si.stride, 0);
                    }
                }
                return new LocalAddressExpr(base, idx, stride, 0);
            }

            if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                if (b != null && b.isConstant()) {
                    LocalAddressExpr inner = parse(a, maxSteps - 1);
                    if (inner != null) {
                        return new LocalAddressExpr(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + b.getOffset());
                    }
                }
                if (a != null && a.isConstant()) {
                    LocalAddressExpr inner = parse(b, maxSteps - 1);
                    if (inner != null) {
                        return new LocalAddressExpr(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + a.getOffset());
                    }
                }
                ScaledIndex siA = ScaledIndex.extract(a);
                if (siA != null) {
                    return new LocalAddressExpr(b, siA.idx, siA.stride, 0);
                }
                ScaledIndex siB = ScaledIndex.extract(b);
                if (siB != null) {
                    return new LocalAddressExpr(a, siB.idx, siB.stride, 0);
                }
            }
            return null;
        }

        static String tryDescribeParse(Varnode addr) {
            LocalAddressExpr r = parse(addr, 10);
            if (r == null) {
                return "null";
            }
            return "ok[stride=" + r.stride + ",offset=" + r.offset +
                    ",base=" + formatVarnode(r.baseExpr, 6) +
                    ",idx=" + formatVarnode(r.idxExpr, 6) + "]";
        }
    }

    private static final class ScaledIndex {
        final Varnode idx;
        final long stride;

        ScaledIndex(Varnode idx, long stride) {
            this.idx = idx;
            this.stride = stride;
        }

        static ScaledIndex extract(Varnode vn) {
            return extract(vn, 6);
        }

        private static ScaledIndex extract(Varnode vn, int depth) {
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
                ScaledIndex a = extract(def.getInput(0), depth - 1);
                ScaledIndex b = extract(def.getInput(1), depth - 1);
                if (a != null && b != null && sameLocalRoot(a.idx, b.idx)) {
                    long stride = opc == PcodeOp.INT_ADD ? (a.stride + b.stride) : (a.stride - b.stride);
                    if (stride > 0) {
                        return new ScaledIndex(a.idx, stride);
                    }
                }
            }
            if (opc == PcodeOp.INT_MULT) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                if (a != null && a.isConstant() && b != null) {
                    return new ScaledIndex(b, a.getOffset());
                }
                if (b != null && b.isConstant() && a != null) {
                    return new ScaledIndex(a, b.getOffset());
                }
            }
            if (opc == PcodeOp.INT_LEFT) {
                Varnode a = def.getInput(0);
                Varnode sh = def.getInput(1);
                if (a != null && sh != null && sh.isConstant()) {
                    long stride = 1L << sh.getOffset();
                    return new ScaledIndex(a, stride);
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

    private HeapRegistry.EntryKind inferEntryKind(long stride) {
        if (stride == 8) {
            return HeapRegistry.EntryKind.PTR_ARRAY;
        }
        if (stride > 8) {
            return HeapRegistry.EntryKind.DESCRIPTOR_STRUCT;
        }
        return HeapRegistry.EntryKind.UNKNOWN;
    }

    /**
     * Small address-expression parser for STORE destination expressions.
     * Only the patterns needed for Step0/1 are supported.
     */
    private static final class AddressExpr {

        // Thread-local so classifyHeapRegistryStore() can report a reason without altering return types.
        private static final ThreadLocal<String> LAST_DEBUG_REASON = new ThreadLocal<>();

        final boolean isIndexed;
        final long stride;
        final long offsetWithinEntry;
        final Address baseGlobalAddress;
        final String baseSymbolName;
        final Address baseGlobalPointerSymbolAddress;
        final String basePointerSymbolName;
        final Address initSite;
        final String initNote;

        private AddressExpr(boolean isIndexed, long stride,
                            long offsetWithinEntry,
                            Address baseGlobalAddress, String baseSymbolName,
                            Address baseGlobalPointerSymbolAddress, String basePointerSymbolName,
                            Address initSite, String initNote) {
            this.isIndexed = isIndexed;
            this.stride = stride;
            this.offsetWithinEntry = offsetWithinEntry;
            this.baseGlobalAddress = baseGlobalAddress;
            this.baseSymbolName = baseSymbolName;
            this.baseGlobalPointerSymbolAddress = baseGlobalPointerSymbolAddress;
            this.basePointerSymbolName = basePointerSymbolName;
            this.initSite = initSite;
            this.initNote = initNote;
        }

        static AddressExpr parse(Program program, Varnode addrVn) {
            if (program == null || addrVn == null) {
                setLastDebugReason("parse-null-arg");
                return null;
            }

            Varnode normalizedAddr = unwrapTransparent(addrVn, 12);
            if (normalizedAddr == null) {
                setLastDebugReason("parse-normalize-null");
                return null;
            }

            // Prefer PTRADD(base, index, elemSize)

            PcodeOp def = normalizedAddr.getDef();
            if (def == null) {
                setLastDebugReason("parse-no-def");
                return null;
            }

            // Common wrapper: PTRSUB(x, 0) (field offset 0 still shows up this way).
            // Unwrap it so we can recognize PTRADD/INT_ADD underneath.
            if (def.getOpcode() == PcodeOp.PTRSUB && def.getNumInputs() >= 2) {
                Varnode off = unwrapTransparent(def.getInput(1), 6);
                if (off != null && off.isConstant() && off.getOffset() == 0) {
                    Varnode base = unwrapTransparent(def.getInput(0), 6);
                    if (base != null) {
                        // Preserve the original reason if deeper parse fails.
                        String prev = lastDebugReason();
                        AddressExpr r = parse(program, base);
                        if (r != null) {
                            return r;
                        }
                        if (lastDebugReason() == null) {
                            setLastDebugReason(prev != null ? prev : "parse-ptrsub0-unwrapped-but-failed");
                        }
                        return null;
                    }
                }
                setLastDebugReason("parse-ptrsub-nonzero-or-unknown");
                return null;
            }

            if (def.getOpcode() == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
                AddressExpr r = parsePtrAdd(program, def);
                if (r != null) {
                    setLastDebugReason(null);
                    return r;
                }
                setLastDebugReason("parse-ptradd-unresolved-base");
            }

            // Common compiler form: INT_ADD(base, INT_MULT(idx, stride)) or INT_ADD(base, INT_LEFT(idx, sh))
            if (def.getOpcode() == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
                AddressExpr r = parseIntAddIndexed(program, def);
                if (r != null) {
                    setLastDebugReason(null);
                    return r;
                }
                setLastDebugReason("parse-intadd-not-indexed-or-unresolved-base");
            }

            if (lastDebugReason() == null) {
                setLastDebugReason("parse-unsupported-top-op:" + PcodeOp.getMnemonic(def.getOpcode()));
            }

            return null;
        }

        static void setLastDebugReason(String reason) {
            if (reason == null) {
                LAST_DEBUG_REASON.remove();
            } else {
                LAST_DEBUG_REASON.set(reason);
            }
        }

        static String lastDebugReason() {
            return LAST_DEBUG_REASON.get();
        }

        static String describeTop(PcodeOpAST storeOp, Varnode addrVn) {
            if (addrVn == null) {
                return "addr-null";
            }
            Varnode normalized = unwrapTransparent(addrVn, 12);
            if (normalized == null) {
                return "normalize-null";
            }
            PcodeOp def = normalized.getDef();
            if (def == null) {
                return "no-def";
            }
            String op = PcodeOp.getMnemonic(def.getOpcode());
            int n = def.getNumInputs();
            String site = storeOp != null && storeOp.getSeqnum() != null ? String.valueOf(storeOp.getSeqnum().getTarget()) : "<no-site>";
            return op + "(n=" + n + ")@" + site;
        }

        static String tryDescribeParse(Program program, Varnode addrVn) {
            AddressExpr r = parse(program, addrVn);
            if (r == null) {
                String reason = lastDebugReason();
                return "null" + (reason != null ? "(" + reason + ")" : "");
            }
            String base = r.baseSymbolName != null ? r.baseSymbolName : (r.basePointerSymbolName != null ? r.basePointerSymbolName : "<no-base-name>");
            String kind = r.baseGlobalAddress != null ? "STATIC" : (r.baseGlobalPointerSymbolAddress != null ? "DYN_PTR" : "<no-base>");
            return "ok[indexed=" + r.isIndexed + ",stride=" + r.stride + ",off=" + r.offsetWithinEntry +
                    ",baseKind=" + kind + ",base=" + base + "]";
        }

        private static AddressExpr parsePtrAdd(Program program, PcodeOp ptrAdd) {
            Varnode base = ptrAdd.getInput(0);
            Varnode index = ptrAdd.getInput(1);
            Varnode elemSizeVn = ptrAdd.getInput(2);
            long elemSize = elemSizeVn != null && elemSizeVn.isConstant() ? elemSizeVn.getOffset() : -1;
            if (elemSize <= 0) {
                return null;
            }

            // Some binaries pre-scale the index and use PTRADD with elemSize=1:
            //   PTRADD(base, (idx * 8), 1)
            // In that case we want stride=8, not 1.
            long effectiveStride = elemSize;
            long extraOffset = 0;
            if (elemSize == 1 && index != null) {
                ScaledIndexWithOffset scaled = extractScaledIndexWithOffset(index);
                if (scaled != null && scaled.stride > 0) {
                    effectiveStride = scaled.stride;
                    extraOffset = scaled.extraOffset;
                }
            }

            GlobalBase gb = resolveGlobalBase(program, base);
            if (gb == null) {
                return null;
            }
            if (gb.staticGlobalBase != null) {
                return buildFromGlobalBase(program, gb, effectiveStride, extraOffset);
            }
            if (gb.dynamicGlobalPtrSymbol != null) {
                return new AddressExpr(true, effectiveStride, extraOffset,
                        null, null,
                        gb.dynamicGlobalPtrSymbol, gb.dynamicBaseName,
                        gb.dynamicInitSite, gb.dynamicInitNote);
            }
            return null;
        }

        private static final class ScaledIndex {
            final Varnode index;
            final long stride;

            ScaledIndex(Varnode index, long stride) {
                this.index = index;
                this.stride = stride;
            }
        }

        private static final class ScaledIndexWithOffset {
            final Varnode index;
            final long stride;
            final long extraOffset;

            private ScaledIndexWithOffset(Varnode index, long stride, long extraOffset) {
                this.index = index;
                this.stride = stride;
                this.extraOffset = extraOffset;
            }
        }

        private static AddressExpr parseIntAddIndexed(Program program, PcodeOp intAdd) {
            Varnode a = unwrapTransparent(intAdd.getInput(0), 10);
            Varnode b = unwrapTransparent(intAdd.getInput(1), 10);

            if (a != null && a.isConstant()) {
                AddressExpr nested = parse(program, b);
                if (nested != null) {
                    return nested.withAddedOffset(a.getOffset());
                }
            }
            if (b != null && b.isConstant()) {
                AddressExpr nested = parse(program, a);
                if (nested != null) {
                    return nested.withAddedOffset(b.getOffset());
                }
            }

            ScaledIndex scaledA = extractScaledIndex(a);
            ScaledIndex scaledB = extractScaledIndex(b);

            // Try: base=b, scaled=a
            if (scaledA != null) {
                GlobalBase gb = resolveGlobalBase(program, b);
                if (gb != null) {
                    return buildFromGlobalBase(program, gb, scaledA.stride);
                }
            }

            // Try: base=a, scaled=b
            if (scaledB != null) {
                GlobalBase gb = resolveGlobalBase(program, a);
                if (gb != null) {
                    return buildFromGlobalBase(program, gb, scaledB.stride);
                }
            }

            return null;
        }

        private static AddressExpr buildFromGlobalBase(Program program, GlobalBase gb, long stride) {
            return buildFromGlobalBase(program, gb, stride, 0);
        }

        private static AddressExpr buildFromGlobalBase(Program program, GlobalBase gb, long stride, long offsetWithinEntry) {
            if (stride <= 0) {
                return null;
            }
            if (gb.staticGlobalBase != null) {
                StaticBaseAnchor anchor = canonicalizeStaticBase(program, gb.staticGlobalBase, gb.staticBaseName, stride);
                Address base = anchor != null ? anchor.base : gb.staticGlobalBase;
                String name = anchor != null ? anchor.name : gb.staticBaseName;
                long off = offsetWithinEntry + (anchor != null ? anchor.extraOffset : 0);
                return new AddressExpr(true, stride, off, base, name,
                        null, null, null, null);
            }
            if (gb.dynamicGlobalPtrSymbol != null) {
                return new AddressExpr(true, stride, offsetWithinEntry,
                        null, null,
                        gb.dynamicGlobalPtrSymbol, gb.dynamicBaseName,
                        gb.dynamicInitSite, gb.dynamicInitNote);
            }
            return null;
        }

        private AddressExpr withAddedOffset(long extraOffset) {
            return new AddressExpr(isIndexed, stride, offsetWithinEntry + extraOffset,
                    baseGlobalAddress, baseSymbolName,
                    baseGlobalPointerSymbolAddress, basePointerSymbolName,
                    initSite, initNote);
        }

        private static StaticBaseAnchor canonicalizeStaticBase(Program program, Address base, String name, long stride) {
            if (program == null || base == null || stride <= 1) {
                return name != null ? new StaticBaseAnchor(base, name, 0) : null;
            }
            if (name != null && !name.isBlank() && !isAutoGeneratedSymbolName(name)) {
                return new StaticBaseAnchor(base, name, 0);
            }
            try {
                SymbolTable st = program.getSymbolTable();
                if (st == null) {
                    return name != null && !name.isBlank() ? new StaticBaseAnchor(base, name, 0) : null;
                }
                for (long delta = 1; delta < stride; delta++) {
                    Address prev = base.subtract(delta);
                    Symbol s = st.getPrimarySymbol(prev);
                    if (s != null && s.getName() != null && !s.getName().isBlank()) {
                        return new StaticBaseAnchor(prev, s.getName(), delta);
                    }
                }
            } catch (Exception ignored) {
            }
            return name != null && !name.isBlank() ? new StaticBaseAnchor(base, name, 0) : null;
        }

        private static boolean isAutoGeneratedSymbolName(String name) {
            if (name == null || name.isBlank()) {
                return true;
            }
            return name.startsWith("DAT_")
                    || name.startsWith("PTR_")
                    || name.startsWith("LAB_")
                    || name.startsWith("UNK_")
                    || name.startsWith("SUB_")
                    || name.startsWith("code_");
        }

        private static final class StaticBaseAnchor {
            final Address base;
            final String name;
            final long extraOffset;

            private StaticBaseAnchor(Address base, String name, long extraOffset) {
                this.base = base;
                this.name = name;
                this.extraOffset = extraOffset;
            }
        }

        private static ScaledIndex extractScaledIndex(Varnode vn) {
            return extractScaledIndex(vn, 6);
        }

        private static ScaledIndex extractScaledIndex(Varnode vn, int depth) {
            if (depth <= 0) {
                return null;
            }
            Varnode cur = unwrapIndexLike(vn, 10);
            if (cur == null) {
                return null;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int op = def.getOpcode();

            if ((op == PcodeOp.INT_ADD || op == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
                ScaledIndex a = extractScaledIndex(def.getInput(0), depth - 1);
                ScaledIndex b = extractScaledIndex(def.getInput(1), depth - 1);
                if (a != null && b != null && sameLocalRoot(a.index, b.index)) {
                    long stride = op == PcodeOp.INT_ADD ? (a.stride + b.stride) : (a.stride - b.stride);
                    if (stride > 0) {
                        return new ScaledIndex(a.index, stride);
                    }
                }
            }

            if (op == PcodeOp.INT_MULT && def.getNumInputs() >= 2) {
                Varnode in0 = unwrapTransparent(def.getInput(0), 6);
                Varnode in1 = unwrapTransparent(def.getInput(1), 6);
                if (in0 != null && in0.isConstant()) {
                    long stride = in0.getOffset();
                    if (stride > 0) {
                        return new ScaledIndex(in1, stride);
                    }
                }
                if (in1 != null && in1.isConstant()) {
                    long stride = in1.getOffset();
                    if (stride > 0) {
                        return new ScaledIndex(in0, stride);
                    }
                }
            }

            if (op == PcodeOp.INT_LEFT && def.getNumInputs() >= 2) {
                Varnode shiftAmount = unwrapTransparent(def.getInput(1), 6);
                if (shiftAmount != null && shiftAmount.isConstant()) {
                    long sh = shiftAmount.getOffset();
                    if (sh >= 0 && sh <= 63) {
                        long stride = 1L << sh;
                        if (stride > 0) {
                            return new ScaledIndex(def.getInput(0), stride);
                        }
                    }
                }
            }

            return null;
        }

        private static ScaledIndexWithOffset extractScaledIndexWithOffset(Varnode vn) {
            return extractScaledIndexWithOffset(vn, 6);
        }

        private static ScaledIndexWithOffset extractScaledIndexWithOffset(Varnode vn, int depth) {
            if (depth <= 0 || vn == null) {
                return null;
            }
            Varnode cur = unwrapTransparent(vn, 10);
            if (cur == null) {
                return null;
            }
            PcodeOp def = cur.getDef();
            if (def != null && def.getNumInputs() >= 2) {
                int op = def.getOpcode();
                if (op == PcodeOp.INT_ADD || op == PcodeOp.PTRSUB) {
                    Varnode a = def.getInput(0);
                    Varnode b = def.getInput(1);
                    if (a != null && a.isConstant()) {
                        ScaledIndexWithOffset inner = extractScaledIndexWithOffset(b, depth - 1);
                        if (inner != null) {
                            return new ScaledIndexWithOffset(inner.index, inner.stride, inner.extraOffset + a.getOffset());
                        }
                    }
                    if (b != null && b.isConstant()) {
                        ScaledIndexWithOffset inner = extractScaledIndexWithOffset(a, depth - 1);
                        if (inner != null) {
                            long extra = op == PcodeOp.PTRSUB ? inner.extraOffset - b.getOffset() : inner.extraOffset + b.getOffset();
                            return new ScaledIndexWithOffset(inner.index, inner.stride, extra);
                        }
                    }
                }
            }
            ScaledIndex si = extractScaledIndex(cur);
            if (si != null) {
                return new ScaledIndexWithOffset(si.index, si.stride, 0);
            }
            return null;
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

        private static Varnode unwrapTransparent(Varnode vn, int maxDepth) {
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
                    default:
                        return cur;
                }
            }
            return cur;
        }

        private static final class GlobalBase {
            final Address staticGlobalBase;
            final String staticBaseName;
            final Address dynamicGlobalPtrSymbol;
            final String dynamicBaseName;
            final Address dynamicInitSite;
            final String dynamicInitNote;

            private GlobalBase(Address staticGlobalBase, String staticBaseName,
                               Address dynamicGlobalPtrSymbol, String dynamicBaseName,
                               Address dynamicInitSite, String dynamicInitNote) {
                this.staticGlobalBase = staticGlobalBase;
                this.staticBaseName = staticBaseName;
                this.dynamicGlobalPtrSymbol = dynamicGlobalPtrSymbol;
                this.dynamicBaseName = dynamicBaseName;
                this.dynamicInitSite = dynamicInitSite;
                this.dynamicInitNote = dynamicInitNote;
            }

            static GlobalBase staticBase(Address base, String name) {
                return new GlobalBase(base, name, null, null, null, null);
            }

            static GlobalBase dynamicPtr(Address symAddr, String name, Address initSite, String initNote) {
                return new GlobalBase(null, null, symAddr, name, initSite, initNote);
            }
        }

        private static GlobalBase resolveGlobalBase(Program program, Varnode baseVn) {
            if (baseVn == null) {
                return null;
            }

            Varnode normalized = unwrapTransparent(baseVn, 12);
            Varnode start = normalized != null ? normalized : baseVn;

            // 1) Static global array base: try to resolve to an address constant (including via unique temporaries).
            Address staticAddr = resolveStaticAddress(program, start, 12);
            if (staticAddr != null) {
                String sym = resolveSymbolName(program, staticAddr);
                return GlobalBase.staticBase(staticAddr, sym);
            }

            // 2) Dynamic global pointer base: the base itself may be a RAM varnode representing a global scalar pointer.
            Address directGlobalPtrSym = resolveGlobalPointerSymbolAddress(program, start, 8);
            if (directGlobalPtrSym != null) {
                String name = resolveSymbolName(program, directGlobalPtrSym);
                InitInfo init = findMallocInitSite(program, directGlobalPtrSym);
                return GlobalBase.dynamicPtr(directGlobalPtrSym, name, init != null ? init.site : null, init != null ? init.note : null);
            }

            // 3) Dynamic: base computed by LOAD from a global pointer symbol (or equivalent).
            Varnode cur = start;
            int depth = 0;
            while (cur != null && depth++ < 10) {
                PcodeOp def = cur.getDef();
                if (def == null) {
                    break;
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
                    case PcodeOp.MULTIEQUAL: {
                        Address a = null;
                        boolean allSame = true;
                        for (int i = 0; i < def.getNumInputs(); i++) {
                            Address ai = resolveGlobalPointerSymbolAddress(program, def.getInput(i), 6);
                            if (ai == null) {
                                allSame = false;
                                break;
                            }
                            if (a == null) {
                                a = ai;
                            } else if (!a.equals(ai)) {
                                allSame = false;
                                break;
                            }
                        }
                        if (allSame && a != null) {
                            String name = resolveSymbolName(program, a);
                            InitInfo init = findMallocInitSite(program, a);
                            return GlobalBase.dynamicPtr(a, name, init != null ? init.site : null, init != null ? init.note : null);
                        }
                        break;
                    }
                    case PcodeOp.LOAD: {
                        if (def.getNumInputs() < 2) {
                            break;
                        }
                        Varnode addrVn = def.getInput(1);
                        Address symAddr = resolveStaticAddress(program, addrVn, 10);
                        if (symAddr == null) {
                            // sometimes the decompiler uses a RAM varnode directly as the address expression
                            symAddr = resolveGlobalPointerSymbolAddress(program, addrVn, 6);
                        }
                        if (symAddr != null) {
                            String name = resolveSymbolName(program, symAddr);
                            InitInfo init = findMallocInitSite(program, symAddr);
                            return GlobalBase.dynamicPtr(symAddr, name, init != null ? init.site : null, init != null ? init.note : null);
                        }
                        break;
                    }
                    default:
                        break;
                }
                break;
            }
            return null;
        }

        private static Address resolveStaticAddress(Program program, Varnode vn, int maxDepth) {
            if (program == null || vn == null || maxDepth <= 0) {
                return null;
            }
            Varnode cur = unwrapTransparent(vn, 12);
            int depth = 0;
            while (cur != null && depth++ < maxDepth) {
                cur = unwrapTransparent(cur, 12);
                if (cur == null) {
                    return null;
                }
                if (cur.isConstant()) {
                    return toDefaultAddress(program, cur.getOffset());
                }
                PcodeOp def = cur.getDef();
                if (def == null) {
                    return null;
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
                    case PcodeOp.INT_ADD: {
                        if (def.getNumInputs() < 2) {
                            return null;
                        }
                        Varnode a = unwrapTransparent(def.getInput(0), 10);
                        Varnode b = unwrapTransparent(def.getInput(1), 10);
                        if (a != null && a.isConstant()) {
                            Address base = resolveStaticAddress(program, b, maxDepth - depth);
                            return base != null ? base.add(a.getOffset()) : null;
                        }
                        if (b != null && b.isConstant()) {
                            Address base = resolveStaticAddress(program, a, maxDepth - depth);
                            return base != null ? base.add(b.getOffset()) : null;
                        }
                        return null;
                    }
                    case PcodeOp.PTRSUB: {
                        if (def.getNumInputs() < 2) {
                            return null;
                        }
                        Varnode baseV = unwrapTransparent(def.getInput(0), 10);
                        Varnode offV = unwrapTransparent(def.getInput(1), 10);
                        if (offV == null || !offV.isConstant()) {
                            return null;
                        }
                        Address base = resolveStaticAddress(program, baseV, maxDepth - depth);
                        return base != null ? base.add(offV.getOffset()) : null;
                    }
                    case PcodeOp.MULTIEQUAL: {
                        Address a = null;
                        for (int i = 0; i < def.getNumInputs(); i++) {
                            Address ai = resolveStaticAddress(program, def.getInput(i), maxDepth - depth);
                            if (ai == null) {
                                return null;
                            }
                            if (a == null) {
                                a = ai;
                            } else if (!a.equals(ai)) {
                                return null;
                            }
                        }
                        return a;
                    }
                    default:
                        return null;
                }
            }
            return null;
        }

        private static Address resolveGlobalPointerSymbolAddress(Program program, Varnode vn, int maxDepth) {
            if (program == null || vn == null || maxDepth <= 0) {
                return null;
            }
            Varnode cur = unwrapTransparent(vn, 12);
            int depth = 0;
            while (cur != null && depth++ < maxDepth) {
                cur = unwrapTransparent(cur, 12);
                if (cur == null) {
                    return null;
                }
                Address a = cur.getAddress();
                if (a != null) {
                    AddressSpace sp = a.getAddressSpace();
                    if (sp != null && sp.isMemorySpace() && !sp.isUniqueSpace() && !sp.isRegisterSpace() && !sp.isStackSpace()) {
                        return a;
                    }
                }
                PcodeOp def = cur.getDef();
                if (def == null) {
                    return null;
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
                    default:
                        return null;
                }
            }
            return null;
        }

        private static final class InitInfo {
            final Address site;
            final String note;

            InitInfo(Address site, String note) {
                this.site = site;
                this.note = note;
            }
        }

        private static InitInfo findMallocInitSite(Program program, Address globalPtrSymbolAddr) {
            if (program == null || globalPtrSymbolAddr == null) {
                return null;
            }
            // Best-effort: scan a few functions; fail-open.
            LogicalAllocFunctionDetector allocDetector = new LogicalAllocFunctionDetector(program);
            DecompInterface decomp = null;
            try {
                decomp = FunctionUtils.newDecompInterface(program);
                for (Function f : program.getFunctionManager().getFunctions(true)) {
                    HighFunction hf = FunctionUtils.getHighFunction(decomp, f, TaskMonitor.DUMMY);
                    if (hf == null) {
                        continue;
                    }
                    Iterator<PcodeOpAST> it = hf.getPcodeOps();
                    while (it.hasNext()) {
                        PcodeOpAST op = it.next();
                        if (op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                            continue;
                        }
                        Varnode addrVn = op.getInput(1);
                        Varnode valVn = op.getInput(2);
                        Address a = resolveStaticAddress(program, addrVn, 10);
                        if (a == null && addrVn != null) {
                            AddressSpace sp = addrVn.getAddress() != null ? addrVn.getAddress().getAddressSpace() : null;
                            if (sp != null && sp.isMemorySpace() && !sp.isUniqueSpace() && !sp.isRegisterSpace() && !sp.isStackSpace()) {
                                a = addrVn.getAddress();
                            }
                        }
                        if (globalPtrSymbolAddr.equals(a)) {
                            LogicalAllocFunctionDetector.AllocFunctionResult r = allocDetector.detectAllocValueOrigin(valVn);
                            if (r != null && r.isAllocating()) {
                                return new InitInfo(op.getSeqnum() != null ? op.getSeqnum().getTarget() : null,
                                        "init via alloc-origin store in " + f.getName());
                            }
                        }
                    }
                }
            } catch (Exception e) {
                return null;
            } finally {
                if (decomp != null) {
                    decomp.dispose();
                }
            }
            return null;
        }

        private static Address toDefaultAddress(Program program, long offset) {
            if (program == null) {
                return null;
            }
            AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
            return space != null ? space.getAddress(offset) : null;
        }

        private static String resolveSymbolName(Program program, Address addr) {
            if (program == null || addr == null) {
                return null;
            }
            try {
                SymbolTable st = program.getSymbolTable();
                if (st == null) {
                    return null;
                }
                Symbol s = st.getPrimarySymbol(addr);
                if (s != null && s.getName() != null && !s.getName().isBlank()) {
                    return s.getName();
                }
            } catch (Exception ignored) {
            }
            return null;
        }
    }
}
