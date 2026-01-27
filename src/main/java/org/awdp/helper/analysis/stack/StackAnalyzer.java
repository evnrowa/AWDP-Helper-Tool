package org.awdp.helper.analysis.stack;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;

/**
 * Facts-only stack analysis utilities.
 *
 * <p>Iron rules: this class must not depend on patching, UI, report/JSON, or decision layers.
 */
public final class StackAnalyzer {
    private static final long PTR_SIZE_BYTES = 8; // ELF64 x86-64 v1 scope

    private StackAnalyzer() {
    }

    // ----------------------------
    // Stack reference facts (P-code)
    // ----------------------------

    public static Optional<StackRef> tryFastStackRef(Program program, Varnode addrVn) {
        if (program == null || addrVn == null) {
            return Optional.empty();
        }

        Address direct = addrVn.getAddress();
        if (direct != null && direct.getAddressSpace() != null && direct.getAddressSpace().isStackSpace()) {
            return Optional.of(new StackRef(direct.getOffset(), 0L, 0, "stack_space", null));
        }

        PcodeOp def = addrVn.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return Optional.empty();
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_ADD && opc != PcodeOp.INT_SUB) {
            return Optional.empty();
        }

        Varnode baseVn = def.getInput(0);
        Varnode offVn = def.getInput(1);
        if (baseVn == null || offVn == null || !baseVn.isRegister() || !offVn.isConstant()) {
            return Optional.empty();
        }

        Register baseReg = program.getRegister(baseVn);
        if (baseReg == null || !isStackBaseRegisterName(baseReg.getName())) {
            return Optional.empty();
        }

        StackRef ref = stackRefFromConst(opc, offVn,
                opc == PcodeOp.INT_SUB ? "intsub_stackbase" : "ptrsub_stackbase",
                baseReg.getName());
        return Optional.ofNullable(ref);
    }

    /**
     * Like {@link #tryFastStackRef(Program, Varnode)} but only matches stackbase+const patterns.
     * This intentionally does not treat direct stack-space addresses as a match.
     */
    public static Optional<StackRef> tryStackBasePlusConstRef(Program program, Varnode addrVn) {
        if (program == null || addrVn == null) {
            return Optional.empty();
        }
        PcodeOp def = addrVn.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return Optional.empty();
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_ADD && opc != PcodeOp.INT_SUB) {
            return Optional.empty();
        }
        Varnode baseVn = def.getInput(0);
        Varnode offVn = def.getInput(1);
        if (baseVn == null || offVn == null || !baseVn.isRegister() || !offVn.isConstant()) {
            return Optional.empty();
        }
        Register baseReg = program.getRegister(baseVn);
        if (baseReg == null || !isStackBaseRegisterName(baseReg.getName())) {
            return Optional.empty();
        }
        return Optional.ofNullable(stackRefFromConst(opc, offVn,
                opc == PcodeOp.INT_SUB ? "intsub_stackbase" : "ptrsub_stackbase",
                baseReg.getName()));
    }

    private static StackRef stackRefFromConst(int opc, Varnode offVn, String proof, String baseReg) {
        long raw = offVn != null ? offVn.getOffset() : 0;
        int sizeBytes = offVn != null ? offVn.getSize() : 0;
        long signed = signExtendConst(offVn);
        long stackOffSigned = opc == PcodeOp.INT_SUB ? -signed : signed;
        return new StackRef(stackOffSigned, raw, sizeBytes, proof, baseReg);
    }

    public static boolean isStackBaseRegisterName(String regName) {
        if (regName == null) {
            return false;
        }
        String n = regName.trim().toUpperCase();
        return "RSP".equals(n) || "ESP".equals(n) || "SP".equals(n) ||
                "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) ||
                n.contains("SPACEBASE") || n.contains("STACK");
    }

    /**
     * vn.getOffset() is raw bits; it must be sign-extended to get the real displacement.
     */
    public static long signExtendConst(Varnode c) {
        if (c == null) {
            return 0;
        }
        return signExtendRaw(c.getOffset(), c.getSize());
    }

    public static long signExtendRaw(long raw, int sizeBytes) {
        int bits = sizeBytes * 8;
        if (bits <= 0 || bits >= 64) {
            return raw;
        }
        long signBit = 1L << (bits - 1);
        long mask = (1L << bits) - 1L;
        long v = raw & mask;
        return (v ^ signBit) - signBit;
    }

    // ----------------------------
    // Stack frame facts
    // ----------------------------

    public static StackFrameFacts analyzeStackFrameFacts(Program program, Function function) {
        if (program == null || function == null) {
            return new StackFrameFacts(0, 0, 0, false, false);
        }

        FramePointerProbe fp = probeFramePointerInternal(program, function);
        long prologue = resolvePrologueSubRsp(program, function);
        long ghidraModel = resolveGhidraFrameModel(function);
        long allocation = prologue > 0 ? prologue : ghidraModel;

        return new StackFrameFacts(allocation, prologue, ghidraModel, fp.hasFramePointer, fp.pushRbp);
    }

    public static long normalizeStackOffToRbpOff(StackFrameFacts frame, long stackOff) {
        if (frame == null || !frame.hasFramePointer()) {
            return stackOff;
        }
        // For canonical frame-pointer prologues (push rbp; mov rbp,rsp), RBP equals entry RSP - 8.
        return stackOff + PTR_SIZE_BYTES;
    }

    public static long maxPossibleCapacityBytes(StackFrameFacts frame, long stackOff) {
        if (frame == null || frame.allocationBytes() <= 0) {
            return 0;
        }
        if (frame.hasFramePointer()) {
            long rbpOff = normalizeStackOffToRbpOff(frame, stackOff);
            if (rbpOff >= 0) {
                return 0;
            }
            long max = -rbpOff;
            if (max <= 0) {
                return 0;
            }
            if (max > frame.allocationBytes()) {
                return 0;
            }
            return max;
        }
        long abs = Math.abs(stackOff);
        if (abs <= 0 || abs > frame.allocationBytes()) {
            return 0;
        }
        long max = frame.allocationBytes() - abs;
        return max > 0 ? max : 0;
    }

    private static long resolveGhidraFrameModel(Function function) {
        try {
            int fs = function.getStackFrame().getFrameSize();
            return fs > 0 ? fs : 0;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static long resolvePrologueSubRsp(Program program, Function function) {
        try {
            Listing listing = program.getListing();
            Instruction ins = listing.getInstructionAt(function.getEntryPoint());
            if (ins == null) {
                return 0;
            }

            int limit = 24;
            while (ins != null && limit-- > 0) {
                String m = ins.getMnemonicString();
                if (m != null) {
                    m = m.toUpperCase();
                }
                if ("SUB".equals(m) || "ADD".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    Object[] o1 = ins.getOpObjects(1);
                    Object op0 = o0.length > 0 ? o0[0] : null;
                    Object op1 = o1.length > 0 ? o1[0] : null;
                    if (op0 instanceof Register &&
                            "RSP".equalsIgnoreCase(((Register) op0).getName()) &&
                            op1 instanceof Scalar) {
                        long imm = ((Scalar) op1).getSignedValue();
                        long size;
                        if ("SUB".equals(m)) {
                            size = imm;
                        } else {
                            // add rsp, -imm allocates stack
                            size = -imm;
                        }
                        if (size > 0 && size < (1L << 20)) {
                            return size;
                        }
                    }
                }
                ins = ins.getNext();
            }
            return 0;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static final class FramePointerProbe {
        final boolean hasFramePointer;
        final boolean pushRbp;

        FramePointerProbe(boolean hasFramePointer, boolean pushRbp) {
            this.hasFramePointer = hasFramePointer;
            this.pushRbp = pushRbp;
        }
    }

    private static FramePointerProbe probeFramePointerInternal(Program program, Function function) {
        try {
            Listing listing = program.getListing();
            Instruction ins = listing.getInstructionAt(function.getEntryPoint());
            boolean sawPushRbp = false;
            boolean sawMovRbpRsp = false;
            int limit = 12;
            while (ins != null && limit-- > 0) {
                String m = ins.getMnemonicString();
                if (m != null) {
                    m = m.toUpperCase();
                }
                if ("PUSH".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    if (o0.length > 0 && o0[0] instanceof Register) {
                        if ("RBP".equalsIgnoreCase(((Register) o0[0]).getName())) {
                            sawPushRbp = true;
                        }
                    }
                } else if ("MOV".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    Object[] o1 = ins.getOpObjects(1);
                    Object d = o0.length > 0 ? o0[0] : null;
                    Object s = o1.length > 0 ? o1[0] : null;
                    if (d instanceof Register && s instanceof Register) {
                        Register dr = (Register) d;
                        Register sr = (Register) s;
                        if ("RBP".equalsIgnoreCase(dr.getName()) && "RSP".equalsIgnoreCase(sr.getName())) {
                            sawMovRbpRsp = true;
                        }
                    }
                }
                if (sawMovRbpRsp) {
                    break;
                }
                ins = ins.getNext();
            }
            boolean hasFp = sawPushRbp && sawMovRbpRsp;
            return new FramePointerProbe(hasFp, sawPushRbp);
        } catch (Exception ignored) {
            return new FramePointerProbe(false, false);
        }
    }

    // ----------------------------
    // Stack locals/layout facts
    // ----------------------------

    public static StackRegionFacts analyzeStackRegionFacts(Program program, Function function, HighFunction highFunction) {
        if (function == null) {
            return new StackRegionFacts(Collections.emptyList(), false, false, 0, Collections.emptyList());
        }

        List<StackObjectFacts> objs = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        boolean hasLocalSymbols = false;
        boolean hasStackFrame = false;
        int ptrSize = resolvePointerSize(program);

        if (highFunction != null) {
            LocalSymbolMap map = highFunction.getLocalSymbolMap();
            if (map != null) {
                hasLocalSymbols = true;
                Iterator<HighSymbol> it = map.getSymbols();
                while (it != null && it.hasNext()) {
                    HighSymbol sym = it.next();
                    if (sym == null) {
                        continue;
                    }
                    VariableStorage storage = sym.getStorage();
                    if (storage == null || !storage.isStackStorage()) {
                        continue;
                    }
                    DataType dt = sym.getDataType();
                    int size = dt != null ? dt.getLength() : -1;
                    if (size <= 0) {
                        size = storage.size();
                    }
                    if (size <= 0) {
                        continue;
                    }

                    if (dt != null && !(dt instanceof Array)) {
                        int elemLen = dt.getLength();
                        int storageSize = storage.size();
                        if (elemLen > 0 && storageSize > elemLen && storageSize % elemLen == 0) {
                            int count = storageSize / elemLen;
                            try {
                                dt = new ArrayDataType(dt, count, elemLen);
                            } catch (Throwable ignored) {
                                // Best-effort only; keep original dt.
                            }
                        }
                    }

                    long off = storage.getStackOffset();
                    if (!isLocalStackOffset(off, ptrSize)) {
                        continue;
                    }
                    size = clampToLocals(off, size, ptrSize);
                    if (size <= 0) {
                        continue;
                    }
                    String name = sym.getName() != null ? sym.getName() : ("local_" + Long.toHexString(off));
                    addUnique(objs, seen, new StackObjectFacts(name, off, size, dt, false, storage.toString()));
                }
            }
        }

        try {
            hasStackFrame = function.getStackFrame() != null;
            if (hasStackFrame) {
                Variable[] vars = function.getStackFrame().getStackVariables();
                if (vars != null) {
                    for (Variable v : vars) {
                        if (v == null) {
                            continue;
                        }
                        long off = v.getStackOffset();
                        if (!isLocalStackOffset(off, ptrSize)) {
                            continue;
                        }
                        DataType dt = v.getDataType();
                        int size = v.getLength();
                        if (size <= 0 && dt != null) {
                            size = dt.getLength();
                        }
                        if (size <= 0) {
                            continue;
                        }
                        size = clampToLocals(off, size, ptrSize);
                        if (size <= 0) {
                            continue;
                        }
                        String name = v.getName() != null ? v.getName() : ("stackvar_" + Long.toHexString(off));
                        addUnique(objs, seen, new StackObjectFacts(name, off, size, dt, false, "listing_stack_var"));
                    }
                }
            }
        } catch (Exception ignored) {
            // Best-effort only.
        }

        return new StackRegionFacts(objs, hasLocalSymbols, hasStackFrame, ptrSize, Collections.emptyList());
    }

    public static List<Long> normalizeObservedStackBases(Set<Long> bases, int pointerSize) {
        List<Long> list = new ArrayList<>();
        if (bases != null) {
            for (Long v : bases) {
                if (v == null) {
                    continue;
                }
                long off = v;
                if (!isLocalStackOffset(off, pointerSize)) {
                    continue;
                }
                list.add(off);
            }
        }
        Collections.sort(list);
        return list;
    }

    public static List<StackObjectFacts> inferFallbackObjects(List<Long> observedStackBases, int pointerSize) {
        if (observedStackBases == null || observedStackBases.isEmpty()) {
            return Collections.emptyList();
        }
        List<StackObjectFacts> inferred = new ArrayList<>();
        for (int i = 0; i < observedStackBases.size(); i++) {
            long base = observedStackBases.get(i);
            long end = (i + 1 < observedStackBases.size())
                    ? observedStackBases.get(i + 1)
                    : -pointerSize;
            if (end <= base) {
                continue;
            }
            int size = (int) Math.min(Integer.MAX_VALUE, end - base);
            size = clampToLocals(base, size, pointerSize);
            if (size <= 0) {
                continue;
            }
            String name = "stack_obj_" + Long.toHexString(base);
            inferred.add(new StackObjectFacts(name, base, size, null, true, null));
        }
        return inferred;
    }

    public static StackObjectFacts findContainingIn(List<StackObjectFacts> list, long writeStart) {
        StackObjectFacts bestExactStart = null;
        StackObjectFacts bestContaining = null;
        for (StackObjectFacts obj : list) {
            if (obj == null || !obj.containsOffset(writeStart)) {
                continue;
            }
            if (obj.stackOffset() == writeStart) {
                if (bestExactStart == null || obj.sizeBytes() > bestExactStart.sizeBytes()) {
                    bestExactStart = obj;
                } else if (obj.sizeBytes() == bestExactStart.sizeBytes()) {
                    if (precisionScore(obj) > precisionScore(bestExactStart)) {
                        bestExactStart = obj;
                    }
                }
                continue;
            }

            if (bestContaining == null || obj.sizeBytes() < bestContaining.sizeBytes()) {
                bestContaining = obj;
            } else if (obj.sizeBytes() == bestContaining.sizeBytes()) {
                if (precisionScore(obj) > precisionScore(bestContaining)) {
                    bestContaining = obj;
                }
            }
        }
        return bestExactStart != null ? bestExactStart : bestContaining;
    }

    public static StackObjectFacts findOverlapping(List<StackObjectFacts> list, long writeStart, long writeEndExclusive) {
        StackObjectFacts best = null;
        for (StackObjectFacts obj : list) {
            if (obj == null) {
                continue;
            }
            if (!rangesOverlap(writeStart, writeEndExclusive, obj.stackOffset(), obj.endOffsetExclusive())) {
                continue;
            }
            if (best == null || obj.sizeBytes() < best.sizeBytes()) {
                best = obj;
            } else if (obj.sizeBytes() == best.sizeBytes()) {
                if (precisionScore(obj) > precisionScore(best)) {
                    best = obj;
                }
            }
        }
        return best;
    }

    public static boolean isLocalStackOffset(long off, int ptrSize) {
        if (off >= 0) {
            return false;
        }
        if (ptrSize <= 0) {
            return true;
        }
        return off < -ptrSize;
    }

    public static int clampToLocals(long off, int size, int ptrSize) {
        if (ptrSize <= 0) {
            return size;
        }
        long localEnd = -ptrSize;
        long end = off + (long) size;
        if (end <= localEnd) {
            return size;
        }
        long clamped = localEnd - off;
        return clamped > 0 && clamped <= Integer.MAX_VALUE ? (int) clamped : 0;
    }

    public static int resolvePointerSize(Program program) {
        if (program == null) {
            return 0;
        }
        try {
            int size = program.getDefaultPointerSize();
            return size > 0 ? size : 0;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static boolean rangesOverlap(long aStart, long aEnd, long bStart, long bEnd) {
        long a0 = Math.min(aStart, aEnd);
        long a1 = Math.max(aStart, aEnd);
        return a1 > bStart && bEnd > a0;
    }

    private static int precisionScore(StackObjectFacts obj) {
        int score = 0;
        if (obj.dataType() != null) {
            score += 1;
        }
        if (isArrayType(obj.dataType())) {
            score += 4;
        }
        if (obj.storage() != null && obj.storage().startsWith("listing_")) {
            score += 2;
        }
        return score;
    }

    private static boolean isArrayType(DataType dt) {
        DataType cur = dt;
        int depth = 0;
        while (cur instanceof TypeDef && depth++ < 8) {
            try {
                DataType next = ((TypeDef) cur).getDataType();
                if (next == null || next == cur) {
                    break;
                }
                cur = next;
            } catch (Exception ignored) {
                break;
            }
        }
        return cur instanceof Array;
    }

    private static void addUnique(List<StackObjectFacts> objs, Set<String> seen, StackObjectFacts obj) {
        if (obj == null) {
            return;
        }
        String key = obj.stackOffset() + ":" + obj.sizeBytes() + ":" + obj.name();
        if (seen.add(key)) {
            objs.add(obj);
        }
    }
}
