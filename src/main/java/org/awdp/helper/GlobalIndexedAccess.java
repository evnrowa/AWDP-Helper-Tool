package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

/**
 * Minimal address-expression parser for global indexed accesses.
 *
 * <p>Supports patterns used by heap registries and sidecar tables:
 * <ul>
 *   <li>PTRADD(base, idx, stride)</li>
 *   <li>INT_ADD(base, INT_MULT(idx, stride))</li>
 *   <li>INT_ADD(base, INT_LEFT(idx, sh))</li>
 * </ul>
 *
 * <p>Base resolution:
 * <ul>
 *   <li>STATIC_GLOBAL: resolves to a global address constant</li>
 *   <li>DYNAMIC_GLOBAL_PTR: resolves to a global pointer symbol (address of the pointer variable)</li>
 * </ul>
 */
public final class GlobalIndexedAccess {

    public static final class Parsed {
        public final boolean isIndexed;
        public final long stride;
        public final HeapRegistry.BaseKind baseKind;
        public final Address baseAddress;
        public final String baseName;
        public final Varnode idxExpr;
        public final long displacement;

        Parsed(boolean isIndexed,
               long stride,
               HeapRegistry.BaseKind baseKind,
               Address baseAddress,
               String baseName,
               Varnode idxExpr,
               long displacement) {
            this.isIndexed = isIndexed;
            this.stride = stride;
            this.baseKind = baseKind;
            this.baseAddress = baseAddress;
            this.baseName = baseName;
            this.idxExpr = idxExpr;
            this.displacement = displacement;
        }

        @Override
        public String toString() {
            return "Parsed{" +
                    "isIndexed=" + isIndexed +
                    ", stride=" + stride +
                    ", baseKind=" + baseKind +
                    ", baseAddress=" + baseAddress +
                    ", baseName='" + baseName + '\'' +
                    ", idxExpr=" + idxExpr +
                    ", displacement=" + displacement +
                    '}';
        }
    }

    private static final class IndexedExpr {
        final Varnode baseExpr;
        final Varnode idxExpr;
        final long stride;
        final long displacement;

        IndexedExpr(Varnode baseExpr, Varnode idxExpr, long stride, long displacement) {
            this.baseExpr = baseExpr;
            this.idxExpr = idxExpr;
            this.stride = stride;
            this.displacement = displacement;
        }

        IndexedExpr withDisplacement(long extra) {
            return new IndexedExpr(baseExpr, idxExpr, stride, displacement + extra);
        }
    }

    private static final class ScaledIndex {
        final Varnode index;
        final long stride;

        ScaledIndex(Varnode index, long stride) {
            this.index = index;
            this.stride = stride;
        }
    }

    public static Parsed parse(Program program, Varnode addrVn) {
        if (program == null || addrVn == null) {
            return null;
        }
        IndexedExpr ie = parseIndexedExpr(addrVn, 12);
        if (ie == null || ie.stride <= 0 || ie.baseExpr == null || ie.idxExpr == null) {
            return null;
        }
        GlobalBase gb = resolveGlobalBase(program, ie.baseExpr);
        if (gb == null) {
            return null;
        }
        return new Parsed(true, ie.stride, gb.kind, gb.addr, gb.name, ie.idxExpr, ie.displacement);
    }

    private static IndexedExpr parseIndexedExpr(Varnode addrVn, int maxDepth) {
        if (addrVn == null || maxDepth <= 0) {
            return null;
        }
        Varnode cur = unwrapTransparent(addrVn, 12);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();

        if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
            Varnode base = unwrapTransparent(def.getInput(0), 10);
            Varnode idx = unwrapTransparent(def.getInput(1), 10);
            Varnode elemSizeVn = unwrapTransparent(def.getInput(2), 10);
            long stride = elemSizeVn != null && elemSizeVn.isConstant() ? elemSizeVn.getOffset() : -1;
            if (stride <= 0) {
                return null;
            }
            if (stride == 1 && idx != null) {
                ScaledIndex scaled = extractScaledIndex(idx);
                if (scaled != null && scaled.stride > 1 && scaled.index != null) {
                    return new IndexedExpr(base, scaled.index, scaled.stride, 0);
                }
            }
            return new IndexedExpr(base, idx, stride, 0);
        }

        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = unwrapTransparent(def.getInput(0), 10);
            Varnode b = unwrapTransparent(def.getInput(1), 10);
            if (a != null && a.isConstant() && b != null) {
                IndexedExpr inner = parseIndexedExpr(b, maxDepth - 1);
                return inner != null ? inner.withDisplacement(a.getOffset()) : null;
            }
            if (b != null && b.isConstant() && a != null) {
                IndexedExpr inner = parseIndexedExpr(a, maxDepth - 1);
                return inner != null ? inner.withDisplacement(b.getOffset()) : null;
            }

            ScaledIndex scaledA = extractScaledIndex(a);
            ScaledIndex scaledB = extractScaledIndex(b);
            if (scaledA != null) {
                return new IndexedExpr(b, scaledA.index, scaledA.stride, 0);
            }
            if (scaledB != null) {
                return new IndexedExpr(a, scaledB.index, scaledB.stride, 0);
            }
        }

        if (opc == PcodeOp.PTRSUB && def.getNumInputs() >= 2) {
            Varnode base = unwrapTransparent(def.getInput(0), 10);
            Varnode off = unwrapTransparent(def.getInput(1), 10);
            if (off != null && off.isConstant()) {
                IndexedExpr inner = parseIndexedExpr(base, maxDepth - 1);
                return inner != null ? inner.withDisplacement(off.getOffset()) : null;
            }
        }

        return null;
    }

    private static ScaledIndex extractScaledIndex(Varnode vn) {
        Varnode cur = unwrapTransparent(vn, 10);
        if (cur == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int op = def.getOpcode();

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

    private static final class GlobalBase {
        final HeapRegistry.BaseKind kind;
        final Address addr;
        final String name;

        GlobalBase(HeapRegistry.BaseKind kind, Address addr, String name) {
            this.kind = kind;
            this.addr = addr;
            this.name = name;
        }

        static GlobalBase staticBase(Address addr, String name) {
            return new GlobalBase(HeapRegistry.BaseKind.STATIC_GLOBAL, addr, name);
        }

        static GlobalBase dynamicPtr(Address symAddr, String name) {
            return new GlobalBase(HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR, symAddr, name);
        }
    }

    private static GlobalBase resolveGlobalBase(Program program, Varnode baseVn) {
        if (program == null || baseVn == null) {
            return null;
        }

        Varnode normalized = unwrapTransparent(baseVn, 12);
        Varnode start = normalized != null ? normalized : baseVn;

        Address staticAddr = resolveStaticAddress(program, start, 12);
        if (staticAddr != null) {
            String sym = resolveSymbolName(program, staticAddr);
            return GlobalBase.staticBase(staticAddr, sym);
        }

        Address directGlobalPtrSym = resolveGlobalPointerSymbolAddress(program, start, 8);
        if (directGlobalPtrSym != null) {
            String name = resolveSymbolName(program, directGlobalPtrSym);
            return GlobalBase.dynamicPtr(directGlobalPtrSym, name);
        }

        // base computed by LOAD from a global pointer symbol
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
                        return GlobalBase.dynamicPtr(a, name);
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
                        symAddr = resolveGlobalPointerSymbolAddress(program, addrVn, 6);
                    }
                    if (symAddr != null) {
                        String name = resolveSymbolName(program, symAddr);
                        return GlobalBase.dynamicPtr(symAddr, name);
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
                    if (a != null && b != null && (a.isConstant() ^ b.isConstant())) {
                        Varnode offV = a.isConstant() ? a : b;
                        Varnode baseV = a.isConstant() ? b : a;
                        Address base = resolveStaticAddress(program, baseV, maxDepth - depth);
                        return base != null ? base.add(offV.getOffset()) : null;
                    }
                    return null;
                }
                case PcodeOp.PTRSUB: {
                    if (def.getNumInputs() < 2) {
                        return null;
                    }
                    Varnode baseV = unwrapTransparent(def.getInput(0), 10);
                    Varnode offV = unwrapTransparent(def.getInput(1), 10);
                    if (baseV == null || offV == null || !offV.isConstant()) {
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

    private GlobalIndexedAccess() {
    }
}
