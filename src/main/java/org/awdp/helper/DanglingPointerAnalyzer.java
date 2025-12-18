package org.awdp.helper;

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

    public DanglingPointerAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer) {
        this(program, sliceAnalyzer, null);
    }

    public DanglingPointerAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer, DisplayFormatter formatter) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.returnRegister = program.getRegister("RAX");
        this.formatter = formatter;
    }

    public ResultModel.Finding analyze(FreeCallLocator.FreeCallSite site, TaskMonitor monitor) throws CancelledException {
        StorageLocation storage = sliceAnalyzer.findStorageForArgument(site.callOp);
        boolean nullified = false;
        boolean escaped = false;
        boolean slotCleared = false;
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
        Address freeAddr = site.getAddress();
        if (isPltThunk(freeAddr)) {
            return null;
        }
        Function func = site.function;
        String section = resolveSectionName(freeAddr);
        if (formatter != null) {
            String fn = formatter.formatFunctionName(func);
            String fa = formatter.formatFreeAddress(freeAddr);
            return new ResultModel.Finding(fn, fa, section, storage, nullified, escaped, danglingSlot);
        }
        return new ResultModel.Finding(func.getName(), freeAddr, section, storage, nullified, escaped, danglingSlot);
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
        if (!targetStorage.equals(writeTarget)) {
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
        return targetStorage.equals(writeTarget);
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
                kind == StorageLocation.Kind.STACK ||
                kind == StorageLocation.Kind.FIELD ||
                kind == StorageLocation.Kind.GLOBAL_ARRAY;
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
        if (!expected.equals(actual)) {
            String msg = "[dangling][assert] mismatch between freed slot " + expected + " and store target " + actual +
                    " at op " + store;
            System.err.println(msg);
            if (ASSERT_STORE_STRICT) {
                throw new IllegalStateException(msg);
            }
        }
    }
}
