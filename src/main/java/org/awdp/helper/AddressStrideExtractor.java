package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.util.HashSet;
import java.util.Set;

/**
 * AddressStrideExtractor: FACT-level stride inference from Pcode/address expressions.
 * 
 * <p>This component is part of the Dangling Pointer Nullification upgrade (P4).
 * It analyzes Pcode address expressions to extract stride (scale) information,
 * supporting arbitrary positive integer strides, not just {1,2,4,8}.
 * 
 * <p><strong>FACT Layer Contract:</strong>
 * <ul>
 *   <li>Pure inference: no patch decisions, no "should" logic</li>
 *   <li>Non-constant stride → downgrade but preserve full evidence</li>
 *   <li>Evidence must be serializable (no Ghidra object retention)</li>
 *   <li>Does NOT rely on address range guessing or magic numbers</li>
 * </ul>
 * 
 * <p><strong>Output:</strong>
 * A {@link StrideResult} containing:
 * <ul>
 *   <li>resolved stride value (if constant)</li>
 *   <li>derivation source (IMUL/SHL/LEA/CONSTANT/NON_CONSTANT)</li>
 *   <li>evidence chain for audit/explain</li>
 * </ul>
 */
public final class AddressStrideExtractor {
    private static final int MAX_TRACE_DEPTH = 16;

    public AddressStrideExtractor(ghidra.program.model.listing.Program program) {
    }
    
    /**
     * Result of stride extraction (FACT).
     */
    public static final class StrideResult {
        public enum Derivation {
            /** stride is a compile-time constant (e.g., scale=8 in lea) */
            CONSTANT,
            /** stride derived from IMUL (integer multiply) */
            IMUL,
            /** stride derived from SHL (shift-left) */
            SHL,
            /** stride derived from LEA (load effective address) with scale */
            LEA,
            /** stride is not a constant (expression/register) */
            NON_CONSTANT,
            /** stride could not be determined */
            UNKNOWN
        }
        
        /** The resolved stride value (positive integer), or -1 if non-constant/unknown */
        public final long stride;
        
        /** How the stride was derived */
        public final Derivation derivation;
        
        /** Whether stride is a constant (can be used for patch) */
        public final boolean isConstant;
        
        /** Evidence: instruction address where stride was derived (ELF vaddr, or -1) */
        public final long derivationAddress;
        
        /** Evidence: textual description of derivation source */
        public final String derivationNote;
        
        private StrideResult(long stride, Derivation derivation, boolean isConstant, 
                           long derivationAddress, String derivationNote) {
            this.stride = stride;
            this.derivation = derivation;
            this.isConstant = isConstant;
            this.derivationAddress = derivationAddress;
            this.derivationNote = derivationNote;
        }
        
        public static StrideResult constant(long stride, Derivation derivation, 
                                           long address, String note) {
            if (stride <= 0) {
                return unknown("invalid stride: " + stride);
            }
            return new StrideResult(stride, derivation, true, address, note);
        }
        
        public static StrideResult nonConstant(long address, String note) {
            return new StrideResult(-1, Derivation.NON_CONSTANT, false, address, note);
        }
        
        public static StrideResult unknown(String note) {
            return new StrideResult(-1, Derivation.UNKNOWN, false, -1, note);
        }
        
        @Override
        public String toString() {
            if (isConstant) {
                return "StrideResult{stride=" + stride + ", derivation=" + derivation + 
                       ", addr=0x" + Long.toHexString(derivationAddress) + "}";
            } else {
                return "StrideResult{NON_CONSTANT/UNKNOWN, derivation=" + derivation + 
                       ", note=" + derivationNote + "}";
            }
        }
    }
    
    /**
     * Extract stride from a storage location's index register.
     * 
     * <p>This method traces back from the given storage location to find how the
     * index register was computed, attempting to extract a constant stride.
     * 
     * @param storage The storage location (must have indexRegister)
     * @param callOp The call operation context (for backward tracing)
     * @return StrideResult (never null)
     */
    public StrideResult extractStride(StorageLocation storage, PcodeOp callOp) {
        if (storage == null) {
            return StrideResult.unknown("null storage");
        }
        
        // If storage already has a scale, use it (existing behavior)
        long existingScale = storage.getScale();
        if (existingScale > 1) {
            return StrideResult.constant(existingScale, StrideResult.Derivation.CONSTANT,
                    -1, "from storage.scale");
        }
        
        Register indexReg = storage.getIndexRegister();
        if (indexReg == null) {
            // No index register → stride is implicitly 1 (scalar)
            return StrideResult.constant(1, StrideResult.Derivation.CONSTANT,
                    -1, "no index (scalar)");
        }
        
        if (callOp == null || !(callOp instanceof PcodeOpAST)) {
            return StrideResult.unknown("no pcode context");
        }
        
        // Trace back to find how indexReg was computed
        return traceIndexRegister(indexReg, (PcodeOpAST) callOp);
    }
    
    /**
     * Trace backward from callOp to find the definition of indexReg.
     */
    private StrideResult traceIndexRegister(Register indexReg, PcodeOpAST callOp) {
        Set<Varnode> visited = new HashSet<>();
        
        // Find the varnode for indexReg at callOp
        Varnode indexVn = findRegisterVarnode(indexReg, callOp);
        if (indexVn == null) {
            return StrideResult.unknown("index register varnode not found");
        }
        
        return traceVarnode(indexVn, 0, visited);
    }
    
    /**
     * Trace a varnode backward to find stride.
     */
    private StrideResult traceVarnode(Varnode vn, int depth, Set<Varnode> visited) {
        if (vn == null || depth > MAX_TRACE_DEPTH || !visited.add(vn)) {
            return StrideResult.unknown("trace limit/cycle");
        }
        
        PcodeOp def = vn.getDef();
        if (def == null) {
            return StrideResult.unknown("no definition");
        }
        
        int opcode = def.getOpcode();
        long addr = getInstructionAddress(def);
        
        switch (opcode) {
            case PcodeOp.INT_MULT:
                return handleMult(def, addr, depth, visited);
            case PcodeOp.INT_LEFT:
                return handleShift(def, addr, depth, visited);
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                // Pass-through: trace input
                return traceVarnode(def.getInput(0), depth + 1, visited);
            case PcodeOp.LOAD:
                // Index loaded from memory → likely non-constant
                return StrideResult.nonConstant(addr, "index from LOAD");
            case PcodeOp.CALL:
            case PcodeOp.CALLIND:
                // Index from function call → non-constant
                return StrideResult.nonConstant(addr, "index from CALL");
            default:
                // Unknown operation
                return StrideResult.unknown("opcode=" + opcode);
        }
    }
    
    /**
     * Handle INT_MULT: try to extract constant multiplier as stride.
     */
    private StrideResult handleMult(PcodeOp mult, long addr, int depth, Set<Varnode> visited) {
        if (mult.getNumInputs() < 2) {
            return StrideResult.unknown("MULT insufficient inputs");
        }
        
        Varnode in0 = mult.getInput(0);
        Varnode in1 = mult.getInput(1);
        
        // Try both operands as potential constant stride
        if (in0.isConstant()) {
            long stride = in0.getOffset();
            if (stride > 0) {
                return StrideResult.constant(stride, StrideResult.Derivation.IMUL, addr, 
                        "idx * " + stride);
            }
        }
        
        if (in1.isConstant()) {
            long stride = in1.getOffset();
            if (stride > 0) {
                return StrideResult.constant(stride, StrideResult.Derivation.IMUL, addr,
                        stride + " * idx");
            }
        }
        
        // Both operands are non-constant
        return StrideResult.nonConstant(addr, "MULT both non-constant");
    }
    
    /**
     * Handle INT_LEFT (shift left): 1 << shift_amount = stride.
     */
    private StrideResult handleShift(PcodeOp shift, long addr, int depth, Set<Varnode> visited) {
        if (shift.getNumInputs() < 2) {
            return StrideResult.unknown("SHL insufficient inputs");
        }
        
        Varnode shiftAmount = shift.getInput(1);
        if (!shiftAmount.isConstant()) {
            return StrideResult.nonConstant(addr, "SHL non-constant amount");
        }
        
        long amount = shiftAmount.getOffset();
        if (amount < 0 || amount > 63) {
            return StrideResult.unknown("SHL invalid amount: " + amount);
        }
        
        long stride = 1L << amount;
        return StrideResult.constant(stride, StrideResult.Derivation.SHL, addr,
                "idx << " + amount + " = stride " + stride);
    }
    
    /**
     * Find the varnode representing the given register at the given operation.
     */
    private Varnode findRegisterVarnode(Register reg, PcodeOpAST op) {
        if (reg == null || op == null) {
            return null;
        }
        
        // Search inputs for matching register address
        for (int i = 0; i < op.getNumInputs(); i++) {
            Varnode vn = op.getInput(i);
            if (vn != null && vn.getAddress().equals(reg.getAddress())) {
                return vn;
            }
        }
        
        return null;
    }
    
    /**
     * Get instruction address from PcodeOp (for evidence).
     */
    private long getInstructionAddress(PcodeOp op) {
        if (op == null) {
            return -1;
        }
        if (op instanceof PcodeOpAST) {
            PcodeOpAST ast = (PcodeOpAST) op;
            if (ast.getSeqnum() != null && ast.getSeqnum().getTarget() != null) {
                return ast.getSeqnum().getTarget().getOffset();
            }
        }
        return -1;
    }
}
