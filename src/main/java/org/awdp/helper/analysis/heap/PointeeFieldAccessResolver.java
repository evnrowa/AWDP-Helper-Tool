package org.awdp.helper.analysis.heap;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.GlobalIndexedAccess;
import org.awdp.helper.HeapRegistry;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Lightweight resolver for PTR_ARRAY -> pointee field accesses.
 */
public final class PointeeFieldAccessResolver {

    public static final class ResolvedFieldAccess {
        public final long fieldOffset;
        public final List<Long> offsetChain;
        public final Varnode fieldExpr;
        public final Varnode idxExpr;

        ResolvedFieldAccess(long fieldOffset, List<Long> offsetChain, Varnode fieldExpr, Varnode idxExpr) {
            this.fieldOffset = fieldOffset;
            this.offsetChain = offsetChain != null ? List.copyOf(offsetChain) : List.of();
            this.fieldExpr = fieldExpr;
            this.idxExpr = idxExpr;
        }
    }

    private final Program program;

    public PointeeFieldAccessResolver(Program program) {
        this.program = program;
    }

    public ResolvedFieldAccess resolvePtrField(Function fn, HeapRegistry reg, Varnode expr) {
        return resolveFieldLoad(fn, reg, expr, false, new HashSet<>(), 0);
    }

    public ResolvedFieldAccess resolveSizeField(Function fn, HeapRegistry reg, Varnode expr) {
        return resolveFieldLoad(fn, reg, expr, true, new HashSet<>(), 0);
    }

    public ResolvedFieldAccess resolveFieldStoreAddress(Function fn, HeapRegistry reg, Varnode addrExpr) {
        return parseFieldAddress(fn, reg, addrExpr, null);
    }

    private ResolvedFieldAccess resolveFieldLoad(Function fn,
                                                 HeapRegistry reg,
                                                 Varnode value,
                                                 boolean allowDerivedLen,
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
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.INDIRECT) {
            return resolveFieldLoad(fn, reg, def.getInput(0), allowDerivedLen, seen, depth + 1);
        }
        if (allowDerivedLen) {
            Varnode derivedInput = derivedLenFieldOperand(def);
            if (derivedInput != null) {
                return resolveFieldLoad(fn, reg, derivedInput, false, seen, depth + 1);
            }
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                ResolvedFieldAccess branch = resolveFieldLoad(fn, reg, def.getInput(i), allowDerivedLen, seen, depth + 1);
                if (branch != null) {
                    return branch;
                }
            }
            return null;
        }
        if (opc != PcodeOp.LOAD || def.getNumInputs() < 2) {
            return null;
        }
        return parseFieldAddress(fn, reg, def.getInput(1), cur);
    }

    private ResolvedFieldAccess parseFieldAddress(Function fn,
                                                  HeapRegistry reg,
                                                  Varnode addr,
                                                  Varnode fieldExpr) {
        if (addr == null || reg == null) {
            return null;
        }
        LocalParsedAddress la = LocalParsedAddress.parse(addr, 10);
        if (la == null || la.baseExpr == null) {
            return null;
        }
        ResolvedRegistryBase base = resolveRegistryPointeeBase(fn, reg, la.baseExpr, new HashSet<>(), 0);
        if (base == null) {
            return null;
        }
        List<Long> chain = la.offsetChain.isEmpty() ? List.of(la.offset) : la.offsetChain;
        return new ResolvedFieldAccess(la.offset, chain, fieldExpr, base.idxExpr);
    }

    private ResolvedRegistryBase resolveRegistryPointeeBase(Function fn,
                                                            HeapRegistry reg,
                                                            Varnode baseExpr,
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
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.INDIRECT) {
            return resolveRegistryPointeeBase(fn, reg, def.getInput(0), seen, depth + 1);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                ResolvedRegistryBase branch = resolveRegistryPointeeBase(fn, reg, def.getInput(i), seen, depth + 1);
                if (branch != null) {
                    return branch;
                }
            }
            return null;
        }
        if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
            ParsedRegistryAccess pa = ParsedRegistryAccess.parse(program, fn, def.getInput(1), reg);
            return pa != null && pa.offsetWithinEntry == 0 ? new ResolvedRegistryBase(pa.idxExpr) : null;
        }
        if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB || opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 1) {
            ResolvedRegistryBase left = resolveRegistryPointeeBase(fn, reg, def.getInput(0), seen, depth + 1);
            if (left != null) {
                return left;
            }
            return def.getNumInputs() > 1
                    ? resolveRegistryPointeeBase(fn, reg, def.getInput(1), seen, depth + 1)
                    : null;
        }
        return null;
    }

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
        if (opc == PcodeOp.INT_ADD && in0 != null && in1 != null && (in0.isConstant() ^ in1.isConstant())) {
            return in0.isConstant() ? in1 : in0;
        }
        return null;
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

    private static final class ResolvedRegistryBase {
        final Varnode idxExpr;

        ResolvedRegistryBase(Varnode idxExpr) {
            this.idxExpr = idxExpr;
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
}
