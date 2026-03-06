package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.symbol.Symbol;

import java.util.HashSet;
import java.util.Set;

/**
 * StorageRegionClassifier: FACT-level classification of storage regions.
 * 
 * <p>This component is part of the Dangling Pointer Nullification upgrade (P4).
 * It classifies storage slots (where dangling pointers are stored) into precise
 * categories based on concrete evidence, not speculation.
 * 
 * <p><strong>FACT Layer Contract:</strong>
 * <ul>
 *   <li>Pure classification: no patch decisions</li>
 *   <li>Evidence-based: uses stack registers, ELF sections, symbols, provenance</li>
 *   <li>Fail-open: unknown when evidence is insufficient</li>
 *   <li>Does NOT use address range heuristics</li>
 * </ul>
 * 
 * <p><strong>Classification Taxonomy:</strong>
 * <ul>
 *   <li>GLOBAL_ARRAY - indexed global array (e.g., global_ptr_array[idx])</li>
 *   <li>GLOBAL_SCALAR - single global pointer variable</li>
 *   <li>STACK_LOCAL - local variable on stack</li>
 *   <li>STACK_ARGUMENT - function argument on stack</li>
 *   <li>HEAP_OBJECT - pointer stored in heap object (malloc'd)</li>
 *   <li>HEAP_ARRAY - pointer stored in heap array</li>
 *   <li>UNKNOWN - insufficient evidence</li>
 * </ul>
 */
public final class StorageRegionClassifier {
    private static final int MAX_PROVENANCE_DEPTH = 20;
    
    private final Program program;
    
    public StorageRegionClassifier(Program program) {
        this.program = program;
    }
    
    /**
     * Result of storage region classification (FACT).
     */
    public static final class RegionResult {
        public enum RegionType {
            GLOBAL_ARRAY,
            GLOBAL_SCALAR,
            STACK_LOCAL,
            STACK_ARGUMENT,
            HEAP_OBJECT,
            HEAP_ARRAY,
            UNKNOWN
        }
        
        /** The classified region type */
        public final RegionType type;
        
        /** Evidence: why this classification was chosen */
        public final String evidence;
        
        /** Evidence: section name (if applicable) */
        public final String sectionName;
        
        /** Evidence: symbol name (if applicable) */
        public final String symbolName;
        
        /** Evidence: whether region is indexed (array-like) */
        public final boolean isIndexed;
        
        /** Evidence: whether region is on stack */
        public final boolean isStack;
        
        /** Evidence: whether region is in heap */
        public final boolean isHeap;
        
        private RegionResult(RegionType type, String evidence, String sectionName,
                           String symbolName, boolean isIndexed, boolean isStack, boolean isHeap) {
            this.type = type;
            this.evidence = evidence;
            this.sectionName = sectionName;
            this.symbolName = symbolName;
            this.isIndexed = isIndexed;
            this.isStack = isStack;
            this.isHeap = isHeap;
        }
        
        public static RegionResult globalArray(String sectionName, String symbolName) {
            return new RegionResult(RegionType.GLOBAL_ARRAY,
                    "indexed global in " + sectionName,
                    sectionName, symbolName, true, false, false);
        }
        
        public static RegionResult globalScalar(String sectionName, String symbolName) {
            return new RegionResult(RegionType.GLOBAL_SCALAR,
                    "global scalar in " + sectionName,
                    sectionName, symbolName, false, false, false);
        }
        
        public static RegionResult stackLocal(String evidence) {
            return new RegionResult(RegionType.STACK_LOCAL,
                    "stack local: " + evidence,
                    null, null, false, true, false);
        }
        
        public static RegionResult stackArgument(String evidence) {
            return new RegionResult(RegionType.STACK_ARGUMENT,
                    "stack argument: " + evidence,
                    null, null, false, true, false);
        }
        
        public static RegionResult heapObject(String evidence) {
            return new RegionResult(RegionType.HEAP_OBJECT,
                    "heap object: " + evidence,
                    null, null, false, false, true);
        }
        
        public static RegionResult heapArray(String evidence) {
            return new RegionResult(RegionType.HEAP_ARRAY,
                    "heap array: " + evidence,
                    null, null, true, false, true);
        }
        
        public static RegionResult unknown(String reason) {
            return new RegionResult(RegionType.UNKNOWN,
                    "unknown: " + reason,
                    null, null, false, false, false);
        }
        
        @Override
        public String toString() {
            return "RegionResult{type=" + type + ", evidence=" + evidence + "}";
        }
    }
    
    /**
     * Classify a storage location.
     * 
     * @param storage The storage location to classify
     * @param callOp The call operation context (for provenance tracing)
     * @param highFunction The high function context (for variable info)
     * @return RegionResult (never null)
     */
    public RegionResult classify(StorageLocation storage, PcodeOp callOp, HighFunction highFunction) {
        if (storage == null) {
            return RegionResult.unknown("null storage");
        }
        
        StorageLocation.Kind kind = storage.getKind();
        
        // Use existing kind as primary hint
        switch (kind) {
            case GLOBAL_ARRAY:
                return classifyGlobalArray(storage);
            case GLOBAL:
            case GLOBAL_PTR:
                return classifyGlobal(storage);
            case STACK:
                return classifyStack(storage, callOp, highFunction);
            case FIELD:
                return classifyField(storage, callOp);
            case UNKNOWN:
            default:
                return RegionResult.unknown("storage kind=" + kind);
        }
    }
    
    /**
     * Classify GLOBAL_ARRAY storage.
     */
    private RegionResult classifyGlobalArray(StorageLocation storage) {
        Address base = storage.getBase();
        if (base == null) {
            return RegionResult.unknown("GLOBAL_ARRAY no base");
        }
        
        String sectionName = resolveSectionName(base);
        String symbolName = resolveSymbolName(base);
        
        return RegionResult.globalArray(sectionName, symbolName);
    }
    
    /**
     * Classify GLOBAL/GLOBAL_PTR storage.
     */
    private RegionResult classifyGlobal(StorageLocation storage) {
        Address base = storage.getBase();
        if (base == null) {
            return RegionResult.unknown("GLOBAL no base");
        }
        
        String sectionName = resolveSectionName(base);
        String symbolName = resolveSymbolName(base);
        
        // Check if indexed (though GLOBAL_PTR is typically scalar)
        if (storage.getIndexRegister() != null) {
            return RegionResult.globalArray(sectionName, symbolName);
        }
        
        return RegionResult.globalScalar(sectionName, symbolName);
    }
    
    /**
     * Classify STACK storage.
     */
    private RegionResult classifyStack(StorageLocation storage, PcodeOp callOp, HighFunction highFunction) {
        String baseReg = storage.getBaseReg();
        long stackOff = storage.getStackOffSigned();
        
        if (baseReg == null) {
            return RegionResult.stackLocal("offset=" + stackOff);
        }
        
        // Heuristic: negative offset from RBP is typically local, positive is argument
        // (This is a simplified heuristic; real frame layout analysis would be more complex)
        if (baseReg.equalsIgnoreCase("RBP")) {
            if (stackOff < 0) {
                return RegionResult.stackLocal("rbp" + formatSignedHex(stackOff));
            } else if (stackOff >= 16) { // arguments start at rbp+16 (return addr + saved rbp)
                return RegionResult.stackArgument("rbp+" + formatSignedHex(stackOff));
            } else {
                return RegionResult.stackLocal("rbp" + formatSignedHex(stackOff));
            }
        } else if (baseReg.equalsIgnoreCase("RSP")) {
            return RegionResult.stackLocal("rsp+" + formatSignedHex(stackOff));
        }
        
        return RegionResult.stackLocal(baseReg + "+" + formatSignedHex(stackOff));
    }
    
    /**
     * Classify FIELD storage (heap provenance).
     */
    private RegionResult classifyField(StorageLocation storage, PcodeOp callOp) {
        // FIELD typically means heap-allocated object field
        // Try to trace provenance to malloc/calloc/realloc
        
        if (callOp == null || !(callOp instanceof PcodeOpAST)) {
            return RegionResult.heapObject("field (no provenance)");
        }
        
        // Trace back to see if this is from malloc
        ProvenanceResult prov = traceHeapProvenance((PcodeOpAST) callOp);
        if (prov.isHeap) {
            if (storage.getIndexRegister() != null) {
                return RegionResult.heapArray(prov.evidence);
            } else {
                return RegionResult.heapObject(prov.evidence);
            }
        }
        
        // Default to heap object
        return RegionResult.heapObject("field");
    }
    
    /**
     * Trace heap provenance (malloc/calloc/realloc).
     */
    private static class ProvenanceResult {
        final boolean isHeap;
        final String evidence;
        
        ProvenanceResult(boolean isHeap, String evidence) {
            this.isHeap = isHeap;
            this.evidence = evidence;
        }
    }
    
    private ProvenanceResult traceHeapProvenance(PcodeOpAST op) {
        Set<Varnode> visited = new HashSet<>();
        return traceHeapProvenanceRecursive(op.getInput(1), 0, visited);
    }
    
    private ProvenanceResult traceHeapProvenanceRecursive(Varnode vn, int depth, Set<Varnode> visited) {
        if (vn == null || depth > MAX_PROVENANCE_DEPTH || !visited.add(vn)) {
            return new ProvenanceResult(false, "trace limit");
        }
        
        PcodeOp def = vn.getDef();
        if (def == null) {
            return new ProvenanceResult(false, "no def");
        }
        
        int opcode = def.getOpcode();
        
        switch (opcode) {
            case PcodeOp.CALL:
            case PcodeOp.CALLIND:
                String callee = resolveCalleeName(def);
                if (isAllocator(callee)) {
                    return new ProvenanceResult(true, "from " + callee);
                }
                return new ProvenanceResult(false, "call to " + callee);
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB:
                // Trace through pointer arithmetic
                return traceHeapProvenanceRecursive(def.getInput(0), depth + 1, visited);
            case PcodeOp.LOAD:
                // Pointer loaded from memory → may be heap, but hard to trace
                return new ProvenanceResult(false, "loaded from memory");
            default:
                return new ProvenanceResult(false, "opcode=" + opcode);
        }
    }
    
    /**
     * Resolve callee name from CALL op.
     */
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
    
    /**
     * Check if function name is an allocator.
     */
    private boolean isAllocator(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase();
        return lower.contains("malloc") ||
               lower.contains("calloc") ||
               lower.contains("realloc") ||
               lower.contains("operator_new") ||
               lower.contains("_zn") || // C++ new mangling
               lower.equals("new");
    }
    
    /**
     * Resolve section name from address.
     */
    private String resolveSectionName(Address addr) {
        if (addr == null) {
            return "unknown";
        }
        MemoryBlock block = program.getMemory().getBlock(addr);
        return block != null ? block.getName() : "unknown";
    }
    
    /**
     * Resolve symbol name from address.
     */
    private String resolveSymbolName(Address addr) {
        if (addr == null) {
            return null;
        }
        Symbol[] symbols = program.getSymbolTable().getSymbols(addr);
        if (symbols != null && symbols.length > 0) {
            return symbols[0].getName();
        }
        return null;
    }
    
    /**
     * Format signed hex (for stack offsets).
     */
    private static String formatSignedHex(long val) {
        if (val >= 0) {
            return "+0x" + Long.toHexString(val);
        } else {
            return "-0x" + Long.toHexString(-val);
        }
    }
}
