package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.ResultModel;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Scans forward from a free() call to see if the freed storage escapes or if the
 * underlying slot is left dangling. A dangling slot is a re-visitable storage
 * location (global/field/stack slot) that is freed and never overwritten or cleared.
 */
public class DanglingPointerAnalyzer {
    private static final boolean ASSERT_STORE_CONSISTENCY = Boolean.parseBoolean(System.getProperty("dangling.assert.store", "true"));
    private static final boolean ASSERT_STORE_STRICT = Boolean.parseBoolean(System.getProperty("dangling.assert.store.strict", "false"));
    private final Program program;
    private final PointerSliceAnalyzer sliceAnalyzer;
    private final Register returnRegister;
    private final DisplayFormatter formatter;
    
    // P4: Enhanced stride/storage analysis components (FACT + DECISION layers)
    private final AddressStrideExtractor strideExtractor;
    private final StorageRegionClassifier regionClassifier;
    private final DanglingNullificationEligibility eligibility;

    public DanglingPointerAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer) {
        this(program, sliceAnalyzer, null);
    }

    public DanglingPointerAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer, DisplayFormatter formatter) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.returnRegister = program.getRegister("RAX");
        this.formatter = formatter;
        
        // P4: Initialize enhanced analysis components
        this.strideExtractor = new AddressStrideExtractor(program);
        this.regionClassifier = new StorageRegionClassifier(program);
        this.eligibility = new DanglingNullificationEligibility();
    }

    public ResultModel.Finding analyze(FreeCallLocator.FreeCallSite site, TaskMonitor monitor) throws CancelledException {
        StorageLocation storage = sliceAnalyzer.findStorageForArgument(site.callOp);
        if (storage != null && storage.getKind() == StorageLocation.Kind.STACK) {
            // Default policy: ignore stack-local pointer dangling findings. Most targets
            // only care about revisitable persistent slots (global/field/registry entries).
            return null;
        }
        PointerSliceAnalyzer.ParentSlotRef parentSlotRef = sliceAnalyzer.findParentPersistentSlotForArgument(site.callOp);
        StorageLocation parentSlot = parentSlotRef != null ? parentSlotRef.getSlot() : null;
        storage = promoteChildFieldStorage(storage, parentSlotRef);
        boolean childFieldOfPersistentSlot = parentSlotRef != null &&
                parentSlotRef.isViaFieldDeref() &&
                parentSlot != null &&
                parentSlot.getKind() != StorageLocation.Kind.UNKNOWN;
        boolean nullified = false;
        boolean escaped = false;
        boolean slotCleared = false;
        boolean parentSlotKilled = false;
        boolean trackSlot = isRevisitable(storage);

        SequenceNumber freeSeq = site.callOp.getSeqnum();
        Iterator<PcodeOpAST> iter = site.highFunction.getPcodeOps();
        boolean afterFree = false;
        while (iter.hasNext()) {
            monitor.checkCanceled();
            PcodeOpAST op = iter.next();
            if (!afterFree) {
                if (sameInstruction(freeSeq, op.getSeqnum())) {
                    afterFree = true;
                }
                continue;
            }
            switch (op.getOpcode()) {
                case PcodeOp.STORE:
                    StorageLocation storeTarget = sliceAnalyzer.identifyLocationFromAddress(op.getInput(1), op);
                    if (trackSlot) {
                        assertStoreMatchesTracked(storage, storeTarget, op);
                        slotCleared |= observeSlotWrite(storage, op, storeTarget);
                        nullified |= checkNullification(storage, op, storeTarget);
                    }
                    if (childFieldOfPersistentSlot) {
                        parentSlotKilled |= observeSlotWrite(parentSlot, op, storeTarget);
                        parentSlotKilled |= checkNullification(parentSlot, op, storeTarget);
                    }
                    escaped |= checkStoreEscape(storage, op);
                    break;
                case PcodeOp.CALL:
                case PcodeOp.CALLIND:
                    escaped |= checkCallEscape(storage, op);
                    break;
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                    escaped |= checkReturnEscape(storage, op);
                    break;
                default:
                    break;
            }
        }

        boolean danglingSlot = trackSlot && !(slotCleared || nullified);
        if (shouldSuppressByParentSlotKill(storage, childFieldOfPersistentSlot, parentSlotKilled, escaped)) {
            return null;
        }
        Address freeAddr = site.getAddress();
        if (isPltThunk(freeAddr)) {
            return null;
        }
        Function func = site.function;
        String section = resolveSectionName(freeAddr);
        
        // P4: Enhanced stride and storage analysis (FACT layer)
        AddressStrideExtractor.StrideResult strideResult = strideExtractor.extractStride(storage, site.callOp);
        StorageRegionClassifier.RegionResult regionResult = regionClassifier.classify(storage, site.callOp, site.highFunction);
        
        // P4: Eligibility determination (DECISION layer)
        DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
            eligibility.determineEligibility(strideResult, regionResult, escaped, nullified);
        
        if (formatter != null) {
            String fn = formatter.formatFunctionName(func);
            String fa = formatter.formatFreeAddress(freeAddr);
            ResultModel.Finding f = new ResultModel.Finding(fn, fa, section, storage, nullified, escaped, danglingSlot);
            
            // P4: Enhanced DanglingPointerDetails with stride + region + eligibility
            f.details = new DanglingPointerDetails(
                    freeAddr != null ? freeAddr.getOffset() : 0L,
                    mapStorageKind(storage),
                    escaped,
                    strideResult.stride,
                    strideResult.derivation.name(),
                    strideResult.isConstant,
                    regionResult.type.name(),
                    regionResult.evidence,
                    eligibilityResult.level.name(),
                    eligibilityResult.reason,
                    eligibilityResult.canPatch);
            
            // P3(V2) evidence (additive; not serialized; not used for logic).
            f.confidence = "CONFIRMED";
            long off = freeAddr != null ? freeAddr.getOffset() : -1L;
            f.addEvidence(new CallsiteEvidence("free", off, new EvidenceOrigin("instruction", off, "free callsite")));
            
            // P4: Add stride evidence
            if (strideResult.isConstant) {
                f.addEvidence(new HeuristicEvidence("stride_constant", 
                    "stride=" + strideResult.stride + " from " + strideResult.derivation,
                    new EvidenceOrigin("stride_analysis", strideResult.derivationAddress, strideResult.derivationNote)));
            } else {
                f.addEvidence(new HeuristicEvidence("stride_non_constant",
                    "stride not constant: " + strideResult.derivationNote,
                    new EvidenceOrigin("stride_analysis", strideResult.derivationAddress, "non-constant")));
            }
            
            // P4: Add storage region evidence
            f.addEvidence(new HeuristicEvidence("storage_region",
                "region=" + regionResult.type + ": " + regionResult.evidence,
                new EvidenceOrigin("storage_classification", -1, regionResult.evidence)));
            
            // P4: Add eligibility decision evidence
            f.addEvidence(new HeuristicEvidence("nullification_eligibility",
                "level=" + eligibilityResult.level + ": " + eligibilityResult.reason,
                new EvidenceOrigin("eligibility_decision", -1, eligibilityResult.explanation)));
            
            return f;
        }
        ResultModel.Finding f = new ResultModel.Finding(func.getName(), freeAddr, section, storage, nullified, escaped, danglingSlot);
        
        // P4: Enhanced DanglingPointerDetails with stride + region + eligibility
        f.details = new DanglingPointerDetails(
                freeAddr != null ? freeAddr.getOffset() : 0L,
                mapStorageKind(storage),
                escaped,
                strideResult.stride,
                strideResult.derivation.name(),
                strideResult.isConstant,
                regionResult.type.name(),
                regionResult.evidence,
                eligibilityResult.level.name(),
                eligibilityResult.reason,
                eligibilityResult.canPatch);
        
        // P3(V2) evidence (additive; not serialized; not used for logic).
        f.confidence = "CONFIRMED";
        long off = freeAddr != null ? freeAddr.getOffset() : -1L;
        f.addEvidence(new CallsiteEvidence("free", off, new EvidenceOrigin("instruction", off, "free callsite")));
        
        // P4: Add stride evidence (non-formatter path)
        if (strideResult.isConstant) {
            f.addEvidence(new HeuristicEvidence("stride_constant", 
                "stride=" + strideResult.stride + " from " + strideResult.derivation,
                new EvidenceOrigin("stride_analysis", strideResult.derivationAddress, strideResult.derivationNote)));
        } else {
            f.addEvidence(new HeuristicEvidence("stride_non_constant",
                "stride not constant: " + strideResult.derivationNote,
                new EvidenceOrigin("stride_analysis", strideResult.derivationAddress, "non-constant")));
        }
        
        // P4: Add storage region evidence (non-formatter path)
        f.addEvidence(new HeuristicEvidence("storage_region",
            "region=" + regionResult.type + ": " + regionResult.evidence,
            new EvidenceOrigin("storage_classification", -1, regionResult.evidence)));
        
        // P4: Add eligibility decision evidence (non-formatter path)
        f.addEvidence(new HeuristicEvidence("nullification_eligibility",
            "level=" + eligibilityResult.level + ": " + eligibilityResult.reason,
            new EvidenceOrigin("eligibility_decision", -1, eligibilityResult.explanation)));
        
        return f;
    }

    private static String mapStorageKind(StorageLocation storage) {
        StorageLocation.Kind k = storage != null ? storage.getKind() : StorageLocation.Kind.UNKNOWN;
        if (k == StorageLocation.Kind.STACK) {
            return "STACK";
        }
        if (k == StorageLocation.Kind.FIELD) {
            return "HEAP";
        }
        return "GLOBAL";
    }

    private String resolveSectionName(Address addr) {
        if (addr == null) {
            return "unknown";
        }
        MemoryBlock block = program.getMemory().getBlock(addr);
        return block != null ? block.getName() : "unknown";
    }

    private boolean isPltThunk(Address addr) {
        if (addr == null) {
            return false;
        }
        MemoryBlock block = program.getMemory().getBlock(addr);
        if (block == null) {
            return false;
        }
        String name = block.getName();
        return name != null && name.equalsIgnoreCase(".plt");
    }

    private boolean observeSlotWrite(StorageLocation targetStorage, PcodeOp store, StorageLocation writeTarget) {
        if (!storageMatchesSlot(targetStorage, writeTarget)) {
            return false;
        }
        // Any overwrite (zero, fresh allocation, or unknown data) neutralizes the dangling slot.
        Varnode value = store.getInput(2);
        if (isZeroConstant(value)) {
            return true;
        }
        if (isAllocationValue(value)) {
            return true;
        }
        return true;
    }

    private boolean checkNullification(StorageLocation targetStorage, PcodeOp store, StorageLocation writeTarget) {
        Varnode value = store.getInput(2);
        if (!isZeroConstant(value)) {
            return false;
        }
        return storageMatchesSlot(targetStorage, writeTarget);
    }

    private boolean checkStoreEscape(StorageLocation targetStorage, PcodeOp store) {
        Varnode value = store.getInput(2);
        StorageLocation valueStorage = sliceAnalyzer.resolveStorage(value);
        if (!targetStorage.equals(valueStorage)) {
            return false;
        }
        // If the freed pointer is written anywhere else in memory, it escapes.
        return true;
    }

    private boolean checkCallEscape(StorageLocation targetStorage, PcodeOp call) {
        for (int i = 1; i < call.getNumInputs(); i++) {
            StorageLocation argLoc = sliceAnalyzer.resolveStorage(call.getInput(i));
            if (targetStorage.equals(argLoc)) {
                return true;
            }
        }
        return false;
    }

    private boolean checkReturnEscape(StorageLocation targetStorage, PcodeOp op) {
        if (op.getOutput() == null || returnRegister == null) {
            return false;
        }
        Varnode out = op.getOutput();
        if (!out.getAddress().equals(returnRegister.getAddress())) {
            return false;
        }
        StorageLocation src = sliceAnalyzer.resolveStorage(op.getInput(0));
        return targetStorage.equals(src);
    }

    private boolean isZeroConstant(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private boolean sameInstruction(SequenceNumber a, SequenceNumber b) {
        if (a == null || b == null) {
            return false;
        }
        Address at = a.getTarget();
        Address bt = b.getTarget();
        return at != null && at.equals(bt);
    }

    private boolean isRevisitable(StorageLocation storage) {
        StorageLocation.Kind kind = storage.getKind();
        return kind == StorageLocation.Kind.GLOBAL ||
                kind == StorageLocation.Kind.GLOBAL_PTR ||
                kind == StorageLocation.Kind.FIELD ||
                kind == StorageLocation.Kind.GLOBAL_ARRAY;
    }

    private static StorageLocation promoteChildFieldStorage(StorageLocation storage,
                                                            PointerSliceAnalyzer.ParentSlotRef parentSlotRef) {
        if (storage == null || parentSlotRef == null || !parentSlotRef.isViaFieldDeref()) {
            return storage;
        }
        StorageLocation parent = parentSlotRef.getSlot();
        if (parent == null || parent.getKind() == StorageLocation.Kind.UNKNOWN || parent.getBase() == null) {
            return storage;
        }
        if ((parent.getKind() != StorageLocation.Kind.GLOBAL_PTR && parent.getKind() != StorageLocation.Kind.GLOBAL_ARRAY) ||
                storage.getBase() == null ||
                !parent.getBase().equals(storage.getBase())) {
            return storage;
        }
        if (storage.getKind() == StorageLocation.Kind.FIELD) {
            return storage;
        }
        long parentDisp = parent.getKind() == StorageLocation.Kind.GLOBAL_ARRAY ? parent.getDisplacement() : parent.getOffset();
        long childDisp;
        if (storage.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
            childDisp = storage.getDisplacement();
        } else if (storage.getKind() == StorageLocation.Kind.GLOBAL) {
            childDisp = storage.getOffset();
        } else {
            return storage;
        }
        if (childDisp <= parentDisp) {
            return storage;
        }
        long fieldOff = childDisp - parentDisp;
        return new StorageLocation(
                StorageLocation.Kind.FIELD,
                parent.getBase(),
                fieldOff,
                parent.getIndexRegister(),
                parent.getScale(),
                parentDisp);
    }

    public static boolean shouldSuppressByParentSlotKill(StorageLocation storage,
                                                         boolean childFieldOfPersistentSlot,
                                                         boolean parentSlotKilled,
                                                         boolean escaped) {
        if (storage == null || storage.getKind() != StorageLocation.Kind.FIELD) {
            return false;
        }
        if (!childFieldOfPersistentSlot || !parentSlotKilled) {
            return false;
        }
        // Only keep the finding when the freed field itself was clearly re-exported.
        return !escaped;
    }

    private boolean isAllocationValue(Varnode value) {
        Set<Varnode> seen = new HashSet<>();
        Varnode cursor = value;
        while (cursor != null && seen.add(cursor)) {
            PcodeOp def = cursor.getDef();
            if (def == null) {
                return false;
            }
            if (def.getOpcode() == PcodeOp.CALL || def.getOpcode() == PcodeOp.CALLIND) {
                String callee = resolveCalleeName(def);
                return callee != null && isAllocatorName(callee);
            }
            if (def.getOpcode() == PcodeOp.COPY || def.getOpcode() == PcodeOp.CAST) {
                cursor = def.getInput(0);
                continue;
            }
            break;
        }
        return false;
    }

    private String resolveCalleeName(PcodeOp call) {
        if (call.getNumInputs() == 0) {
            return null;
        }
        Varnode targetVn = call.getInput(0);
        Address addr = targetVn != null ? targetVn.getAddress() : null;
        if (addr == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(addr);
        return callee != null ? callee.getName() : null;
    }

    private boolean isAllocatorName(String name) {
        String lower = name.toLowerCase();
        return lower.contains("malloc") ||
                lower.contains("realloc") ||
                lower.contains("calloc") ||
                lower.contains("operator_new") ||
                lower.contains("_zn") || // common Itanium new manglings
                lower.equals("new");
    }

    private void assertStoreMatchesTracked(StorageLocation expected, StorageLocation actual, PcodeOp store) {
        if (!ASSERT_STORE_CONSISTENCY) {
            return;
        }
        if (expected.getKind() != StorageLocation.Kind.GLOBAL_ARRAY) {
            return;
        }
        if (actual.getKind() == StorageLocation.Kind.UNKNOWN) {
            System.err.println("[dangling][assert] store at " + store + " did not resolve to an addressable slot");
            return;
        }
        if (!storageMatchesSlot(expected, actual)) {
            String msg = "[dangling][assert] mismatch between freed slot " + expected + " and store target " + actual +
                    " at op " + store;
            System.err.println(msg);
            if (ASSERT_STORE_STRICT) {
                throw new IllegalStateException(msg);
            }
        }
    }

    private boolean storageMatchesSlot(StorageLocation expected, StorageLocation actual) {
        if (expected == null || actual == null) {
            return false;
        }
        if (expected.equals(actual)) {
            return true;
        }
        if (expected.getBase() == null || actual.getBase() == null) {
            return false;
        }
        if (!expected.getBase().equals(actual.getBase())) {
            return false;
        }
        StorageLocation.Kind ek = expected.getKind();
        StorageLocation.Kind ak = actual.getKind();
        if (ek == StorageLocation.Kind.GLOBAL_PTR && ak == StorageLocation.Kind.GLOBAL_ARRAY) {
            return expected.getOffset() == 0 && actual.getDisplacement() == 0;
        }
        if (ek == StorageLocation.Kind.GLOBAL_ARRAY && ak == StorageLocation.Kind.GLOBAL_PTR) {
            return actual.getOffset() == 0 && expected.getDisplacement() == 0;
        }
        if (ek == StorageLocation.Kind.GLOBAL_ARRAY && ak == StorageLocation.Kind.GLOBAL_ARRAY) {
            if (expected.getScale() == actual.getScale()
                    && expected.getDisplacement() == actual.getDisplacement()) {
                if (expected.getIndexRegister() == null || actual.getIndexRegister() == null) {
                    return true;
                }
                return expected.getIndexRegister().equals(actual.getIndexRegister());
            }
        }
        return false;
    }
}
