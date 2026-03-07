package org.awdp.helper;
import org.awdp.helper.analysis.format.PointerObjectIdentity;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

import org.awdp.helper.analysis.stack.StackAnalyzer;
import org.awdp.helper.analysis.stack.StackRef;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

/**
 * Minimal backward slicer to determine which storage location produced the
 * pointer argument passed to free(). It follows P-code definitions until it
 * finds a memory backed varnode (stack/global/field).
 */
public class PointerSliceAnalyzer {
    public static final class ParentSlotRef {
        private final StorageLocation slot;
        private final boolean viaFieldDeref;

        public ParentSlotRef(StorageLocation slot, boolean viaFieldDeref) {
            this.slot = slot != null ? slot : StorageLocation.unknown();
            this.viaFieldDeref = viaFieldDeref;
        }

        public StorageLocation getSlot() {
            return slot;
        }

        public boolean isViaFieldDeref() {
            return viaFieldDeref;
        }
    }

    private static final boolean DEBUG = false;
    // NOTE: These traces are intentionally default-OFF to avoid polluting stdout during
    // normal analysis/harness runs. Enable explicitly with JVM properties.
    private static final boolean TRACE_STORE = Boolean.parseBoolean(System.getProperty("dangling.trace.store", "false"));
    private static final boolean TRACE_LOAD = Boolean.parseBoolean(System.getProperty("dangling.trace.load", "false"));
    private static final boolean TRACE_CALL = Boolean.parseBoolean(System.getProperty("dangling.trace.call", "false"));
    private static final boolean TRACE_ARG = Boolean.parseBoolean(System.getProperty("dangling.trace.arg", "false"));
    private static final boolean TRACE_PTR = Boolean.parseBoolean(System.getProperty("dangling.trace.ptr", "false"));
    private final Program program;
    private final boolean imageRelativeDisplay;
    private final long imageBaseOffset;

    public PointerSliceAnalyzer(Program program) {
        this(program, false);
    }

    public PointerSliceAnalyzer(Program program, boolean imageRelativeDisplay) {
        this.program = program;
        this.imageRelativeDisplay = resolveImageRelativeDisplay(program, imageRelativeDisplay);
        this.imageBaseOffset = program != null && program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
    }

    private boolean resolveImageRelativeDisplay(Program program, boolean autoPie) {
        // Overrides:
        // -Ddangling.display.absolute=true  => always absolute
        // -Ddangling.display.imageRelative=true => always image-relative
        if (Boolean.parseBoolean(System.getProperty("dangling.display.absolute", "false"))) {
            return false;
        }
        if (Boolean.parseBoolean(System.getProperty("dangling.display.imageRelative", "false"))) {
            return true;
        }
        return autoPie;
    }

    private StorageLocation applyDisplay(StorageLocation loc) {
        if (!imageRelativeDisplay || loc == null) {
            return loc;
        }
        StorageLocation.Kind kind = loc.getKind();
        if (kind != StorageLocation.Kind.GLOBAL &&
                kind != StorageLocation.Kind.GLOBAL_PTR &&
                kind != StorageLocation.Kind.GLOBAL_ARRAY &&
                kind != StorageLocation.Kind.FIELD) {
            return loc;
        }
        Address base = loc.getBase();
        if (base == null) {
            return loc;
        }
        long abs = base.getOffset();
        if (abs < imageBaseOffset) {
            return loc;
        }
        long rel = abs - imageBaseOffset;
        return loc.withDisplayBaseOffset(rel);
    }

    public StorageLocation findStorageForArgument(PcodeOpAST callOp) {
        if (callOp.getNumInputs() < 2) {
            return StorageLocation.unknown();
        }
        Varnode arg = callOp.getInput(1);
        StorageLocation loc = resolveStorage(arg, callOp);
        ParentSlotRef parent = findParentPersistentSlot(arg, new HashSet<>());
        loc = reclassifyAsFieldFromParent(loc, parent);
        if (TRACE_ARG || DEBUG) {
            System.out.println("[dangling][CALL arg] op=" + callOp);
            System.out.println("  argVn=" + formatVarnode(arg));
            System.out.println("  expr=" + describeExpr(arg, new HashSet<>()));
            System.out.println("  resolved=" + loc);
        }
        return loc;
    }

    private StorageLocation reclassifyAsFieldFromParent(StorageLocation loc, ParentSlotRef parent) {
        if (loc == null || parent == null || !parent.isViaFieldDeref()) {
            return loc;
        }
        StorageLocation slot = parent.getSlot();
        if (slot == null || !isPersistentParentSlot(slot) || loc.getBase() == null || slot.getBase() == null) {
            return loc;
        }
        if (!loc.getBase().equals(slot.getBase())) {
            return loc;
        }
        if (loc.getKind() != StorageLocation.Kind.GLOBAL_ARRAY && loc.getKind() != StorageLocation.Kind.GLOBAL) {
            return loc;
        }

        long parentDisp = slot.getKind() == StorageLocation.Kind.GLOBAL_ARRAY ? slot.getDisplacement() : slot.getOffset();
        long childDisp = loc.getKind() == StorageLocation.Kind.GLOBAL_ARRAY ? loc.getDisplacement() : loc.getOffset();
        if (childDisp < parentDisp) {
            return loc;
        }
        long fieldOff = childDisp - parentDisp;
        if (fieldOff == 0) {
            return loc;
        }
        return new StorageLocation(
                StorageLocation.Kind.FIELD,
                slot.getBase(),
                fieldOff,
                slot.getIndexRegister(),
                slot.getScale(),
                parentDisp);
    }

    public ParentSlotRef findParentPersistentSlotForArgument(PcodeOpAST callOp) {
        if (callOp == null || callOp.getNumInputs() < 2) {
            return null;
        }
        return findParentPersistentSlot(callOp.getInput(1), new HashSet<>());
    }

    public PointerObjectIdentity resolvePointerIdentity(HighFunction hf, Varnode varnode, PcodeOpAST contextOp) {
        return resolvePointerIdentity(hf, varnode, contextOp, new HashSet<>(), 0);
    }

    /**
     * Resolves any varnode into a StorageLocation by following its definition.
     */
    public StorageLocation resolveStorage(Varnode varnode) {
        return applyDisplay(walkDef(varnode, new HashSet<>()));
    }

    public StorageLocation resolveStorage(Varnode varnode, PcodeOp contextOp) {
        AddressResolutionTrace trace = shouldTrace(contextOp) ? new AddressResolutionTrace(contextOp, varnode) : null;
        StorageLocation loc = applyDisplay(walkDef(varnode, new HashSet<>(), trace));
        if (trace != null) {
            trace.log(loc);
        }
        return loc;
    }

    /**
     * Gets a StorageLocation from a store address varnode (used in forward scan).
     */
    public StorageLocation identifyLocationFromAddress(Varnode addrVn) {
        return identifyLocationFromAddress(addrVn, (PcodeOp) null);
    }

    /**
     * Identifies the storage location for a P-code address operand. When a context
     * op is provided, extra debug logging is emitted to highlight how addresses
     * are classified (STORE vs LOAD symmetry).
     */
    public StorageLocation identifyLocationFromAddress(Varnode addrVn, PcodeOp contextOp) {
        AddressResolutionTrace trace = shouldTrace(contextOp) ? new AddressResolutionTrace(contextOp, addrVn) : null;
        StorageLocation loc = applyDisplay(identifyLocationFromAddress(addrVn, new HashSet<>(), trace));
        if (trace != null) {
            trace.log(loc);
        }
        return loc;
    }

    private boolean shouldTrace(PcodeOp op) {
        if (DEBUG) {
            return true;
        }
        if (op == null) {
            return false;
        }
        int opc = op.getOpcode();
        if (opc == PcodeOp.STORE && TRACE_STORE) {
            return true;
        }
        if (opc == PcodeOp.LOAD && TRACE_LOAD) {
            return true;
        }
        if ((opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) && TRACE_CALL) {
            return true;
        }
        return false;
    }

    private StorageLocation identifyLocationFromAddress(Varnode addrVn, Set<Varnode> seen, AddressResolutionTrace trace) {
        if (trace != null) {
            trace.setAddressVarnode(addrVn);
        }
        if (addrVn == null) {
            return StorageLocation.unknown();
        }
        // Strip trivial wrappers so we can analyze the underlying expression.
        Varnode cursor = addrVn;
        while (cursor.getDef() != null &&
                (cursor.getDef().getOpcode() == PcodeOp.COPY || cursor.getDef().getOpcode() == PcodeOp.CAST)) {
            cursor = cursor.getDef().getInput(0);
        }

        java.util.Optional<StackAddr> fast = tryFastStackAddr(cursor);
        if (fast.isPresent()) {
            return buildStackLocation(fast.get());
        }

        // IMPORTANT: do not let indexed-global probing poison `seen` for fallback analysis.
        StorageLocation indexed = detectIndexedGlobalAddress(cursor, trace, new HashSet<>(seen));
        if (indexed.getKind() != StorageLocation.Kind.UNKNOWN) {
            return indexed;
        }
        Address address = cursor.getAddress();
        if (address != null) {
            AddressSpace space = address.getAddressSpace();
            if (space.isStackSpace()) {
                return buildStackLocationFromOffset(address.getOffset(), "stack_space");
            }
            if (isGlobalSpace(space)) {
                return new StorageLocation(StorageLocation.Kind.GLOBAL, address, 0);
            }
        }

        // Try to chase computed addresses (ptradd/sub) to resolve fields/globals.
        StorageLocation fallback = walkDef(cursor, seen, trace);
        if (trace != null && fallback.getKind() == StorageLocation.Kind.UNKNOWN && trace.failureReason == null) {
            trace.fail("walkDef fallback");
        }
        if (fallback.getKind() == StorageLocation.Kind.UNKNOWN && DEBUG) {
            System.out.println("[dangling] address classification fell back to UNKNOWN for expr: "
                    + describeExpr(cursor, new HashSet<>()));
        }
        return fallback;
    }

    private StorageLocation walkDef(Varnode varnode, Set<Varnode> seen) {
        return walkDef(varnode, seen, null);
    }

    private StorageLocation walkDef(Varnode varnode, Set<Varnode> seen, AddressResolutionTrace trace) {
        if (varnode == null) {
            return StorageLocation.unknown();
        }
        if (seen.contains(varnode)) {
            return StorageLocation.unknown();
        }
        seen.add(varnode);

        Address addr = varnode.getAddress();
        if (addr != null) {
            AddressSpace space = addr.getAddressSpace();
            if (space.isStackSpace()) {
                return buildStackLocationFromOffset(addr.getOffset(), "stack_space");
            }
            if (isGlobalSpace(space)) {
                return new StorageLocation(StorageLocation.Kind.GLOBAL, addr, 0);
            }
        }

        PcodeOp def = varnode.getDef();
        if (def == null) {
            return StorageLocation.unknown();
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
                return walkDef(def.getInput(def.getNumInputs() - 1), seen);
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB:
                // Preserve the full address expression so address analysis can see base+index+scale.
                return identifyLocationFromAddress(varnode, seen, trace);
            case PcodeOp.LOAD:
                // LOAD space, addr -> we care about the address input, not the loaded value
                StorageLocation addrLoc = identifyLocationFromAddress(def.getInput(1), seen, trace);
                // If the freed pointer came from a direct global variable load (e.g. free(*global_ptr)),
                // classify it as GLOBAL_PTR rather than a generic GLOBAL address.
                if (addrLoc.getKind() == StorageLocation.Kind.GLOBAL && addrLoc.getBase() != null && addrLoc.getOffset() == 0) {
                    return StorageLocation.globalPtr(addrLoc.getBase());
                }
                return addrLoc;
            default:
                return StorageLocation.unknown();
        }
    }

    private PointerObjectIdentity resolvePointerIdentity(HighFunction hf,
                                                         Varnode varnode,
                                                         PcodeOpAST contextOp,
                                                         Set<Varnode> seen,
                                                         int depth) {
        if (varnode == null || depth > 48 || !seen.add(varnode)) {
            return PointerObjectIdentity.unknown();
        }

        PcodeOp def = varnode.getDef();
        if (def == null) {
            PointerObjectIdentity regIdentity = resolveRegisterIdentity(hf, varnode, contextOp, seen, depth + 1);
            if (!regIdentity.isUnknown()) {
                return regIdentity;
            }
            StorageLocation loc = applyDisplay(walkDef(varnode, new HashSet<>(), null));
            return PointerObjectIdentity.storageSlot(loc);
        }

        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INDIRECT:
                return resolvePointerIdentity(hf, def.getInput(0), contextOpFrom(def, contextOp), seen, depth + 1);
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB: {
                PointerObjectIdentity base = resolvePointerIdentity(hf, def.getInput(0), contextOpFrom(def, contextOp), seen, depth + 1);
                if (!base.isUnknown()) {
                    return base;
                }
                if (def.getNumInputs() > 1) {
                    return resolvePointerIdentity(hf, def.getInput(1), contextOpFrom(def, contextOp), seen, depth + 1);
                }
                return PointerObjectIdentity.unknown();
            }
            case PcodeOp.LOAD: {
                StorageLocation slot = applyDisplay(identifyLocationFromAddress(def.getInput(1), (PcodeOp) null));
                if (slot.getKind() == StorageLocation.Kind.UNKNOWN) {
                    return PointerObjectIdentity.unknown();
                }
                PointerObjectIdentity stored = resolveStoredIdentityForSlot(hf, slot, contextOpFrom(def, contextOp), seen, depth + 1);
                if (!stored.isUnknown()) {
                    return stored;
                }
                return PointerObjectIdentity.storageSlot(slot);
            }
            case PcodeOp.CALL:
            case PcodeOp.CALLIND:
                return isAllocatorCall(def) ? PointerObjectIdentity.heapAlloc(def.getSeqnum() != null ? def.getSeqnum().getTarget() : null)
                        : PointerObjectIdentity.unknown();
            default:
                return PointerObjectIdentity.unknown();
        }
    }

    private PointerObjectIdentity resolveRegisterIdentity(HighFunction hf,
                                                          Varnode varnode,
                                                          PcodeOpAST contextOp,
                                                          Set<Varnode> seen,
                                                          int depth) {
        if (hf == null || contextOp == null || varnode == null || !varnode.isRegister()) {
            return PointerObjectIdentity.unknown();
        }
        Register reg = resolveRegister(varnode);
        if (reg == null) {
            return PointerObjectIdentity.unknown();
        }
        PcodeOpAST priorDef = findLastRegisterDefinition(hf, reg, contextOp);
        if (priorDef == null || priorDef.getOutput() == null) {
            return PointerObjectIdentity.unknown();
        }
        return resolvePointerIdentity(hf, priorDef.getOutput(), priorDef, seen, depth + 1);
    }

    private PointerObjectIdentity resolveStoredIdentityForSlot(HighFunction hf,
                                                               StorageLocation slot,
                                                               PcodeOpAST contextOp,
                                                               Set<Varnode> seen,
                                                               int depth) {
        if (hf == null || contextOp == null || slot == null || slot.getKind() == StorageLocation.Kind.UNKNOWN) {
            return PointerObjectIdentity.unknown();
        }
        PcodeOpAST lastStore = findLastStoreToSlot(hf, slot, contextOp);
        if (lastStore == null || lastStore.getNumInputs() < 3) {
            return PointerObjectIdentity.unknown();
        }
        return resolvePointerIdentity(hf, lastStore.getInput(2), lastStore, seen, depth + 1);
    }

    private PcodeOpAST findLastRegisterDefinition(HighFunction hf, Register reg, PcodeOpAST beforeOp) {
        if (hf == null || reg == null || beforeOp == null) {
            return null;
        }
        PcodeOpAST last = null;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == beforeOp) {
                break;
            }
            Varnode out = op.getOutput();
            if (out == null) {
                continue;
            }
            Register outReg = resolveRegister(out);
            if (outReg != null && outReg.getName().equals(reg.getName())) {
                last = op;
            }
        }
        return last;
    }

    private PcodeOpAST findLastStoreToSlot(HighFunction hf, StorageLocation slot, PcodeOpAST beforeOp) {
        if (hf == null || slot == null || beforeOp == null) {
            return null;
        }
        PcodeOpAST last = null;
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == beforeOp) {
                break;
            }
            if (op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
                continue;
            }
            StorageLocation target = applyDisplay(identifyLocationFromAddress(op.getInput(1), (PcodeOp) null));
            if (slot.equals(target)) {
                last = op;
            }
        }
        return last;
    }

    private PcodeOpAST contextOpFrom(PcodeOp def, PcodeOpAST fallback) {
        return def instanceof PcodeOpAST ast ? ast : fallback;
    }

    private boolean isAllocatorCall(PcodeOp op) {
        if (program == null || op == null || op.getNumInputs() < 1) {
            return false;
        }
        Address target = op.getInput(0) != null ? op.getInput(0).getAddress() : null;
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

    private ParentSlotRef findParentPersistentSlot(Varnode varnode, Set<Varnode> seen) {
        if (varnode == null || !seen.add(varnode)) {
            return null;
        }
        PcodeOp def = varnode.getDef();
        if (def == null) {
            return null;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INDIRECT:
                return findParentPersistentSlot(def.getInput(0), seen);
            case PcodeOp.LOAD: {
                if (def.getNumInputs() < 2) {
                    return null;
                }
                StorageLocation direct = applyDisplay(identifyLocationFromAddress(def.getInput(1), (PcodeOp) null));
                if (isPersistentParentSlot(direct)) {
                    return new ParentSlotRef(direct, false);
                }
                ParentSlotRef nested = findParentPersistentSlotInAddress(def.getInput(1), seen);
                if (nested != null && isPersistentParentSlot(nested.getSlot())) {
                    return new ParentSlotRef(nested.getSlot(), true);
                }
                return null;
            }
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB: {
                ParentSlotRef left = findParentPersistentSlot(def.getInput(0), seen);
                if (left != null) {
                    return left;
                }
                if (def.getNumInputs() > 1) {
                    return findParentPersistentSlot(def.getInput(1), seen);
                }
                return null;
            }
            default:
                return null;
        }
    }

    private ParentSlotRef findParentPersistentSlotInAddress(Varnode addrVn, Set<Varnode> seen) {
        if (addrVn == null || !seen.add(addrVn)) {
            return null;
        }
        PcodeOp def = addrVn.getDef();
        if (def == null) {
            return null;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INDIRECT:
                return findParentPersistentSlotInAddress(def.getInput(0), seen);
            case PcodeOp.LOAD: {
                if (def.getNumInputs() < 2) {
                    return null;
                }
                StorageLocation slot = applyDisplay(identifyLocationFromAddress(def.getInput(1), (PcodeOp) null));
                if (isPersistentParentSlot(slot)) {
                    return new ParentSlotRef(slot, true);
                }
                return findParentPersistentSlotInAddress(def.getInput(1), seen);
            }
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB: {
                ParentSlotRef left = findParentPersistentSlotInAddress(def.getInput(0), seen);
                if (left != null) {
                    return left;
                }
                if (def.getNumInputs() > 1) {
                    return findParentPersistentSlotInAddress(def.getInput(1), seen);
                }
                return null;
            }
            default:
                return null;
        }
    }

    private boolean isPersistentParentSlot(StorageLocation loc) {
        if (loc == null) {
            return false;
        }
        StorageLocation.Kind kind = loc.getKind();
        if (kind == StorageLocation.Kind.GLOBAL_PTR) {
            return loc.getOffset() == 0;
        }
        if (kind == StorageLocation.Kind.GLOBAL_ARRAY) {
            return loc.getDisplacement() == 0;
        }
        return false;
    }

    /**
     * Attempts to recognize MEM[base + idx*scale + disp] addressing that points at a
     * global array slot. This keeps nullification tracking precise for indexed globals.
     */
    private StorageLocation detectIndexedGlobalAddress(Varnode addrVn, AddressResolutionTrace trace, Set<Varnode> seen) {
        IndexedAddressParts parts = new IndexedAddressParts();
        collectAddressTerms(addrVn, seen != null ? seen : new HashSet<>(), parts);
        if (parts.invalid) {
            if (trace != null) {
                trace.fail(parts.failureReason != null ? parts.failureReason : "invalid parts");
                trace.recordParts(parts, parts);
            }
            debugFail(addrVn, "invalid parts");
            return StorageLocation.unknown();
        }
        IndexedAddressParts rawSnapshot = parts.snapshot();
        normalizeDisplacement(parts);
        if (parts.base == null) {
            if (trace != null) {
                trace.fail("missing base");
                trace.recordParts(parts, rawSnapshot);
            }
            debugFail(addrVn, "missing base");
            return StorageLocation.unknown();
        }
        if (parts.indexRegister == null) {
            StorageLocation loc = new StorageLocation(StorageLocation.Kind.GLOBAL, parts.base, parts.displacement);
            if (trace != null) {
                trace.recordParts(parts, rawSnapshot);
            }
            return loc;
        }
        StorageLocation loc = StorageLocation.indexedGlobal(parts.base, parts.indexRegister, parts.scale, parts.displacement);
        if (trace != null) {
            trace.recordParts(parts, rawSnapshot);
        }
        return loc;
    }

    private void collectAddressTerms(Varnode term, Set<Varnode> seen, IndexedAddressParts parts) {
        if (term == null || parts.invalid) {
            return;
        }
        // Fast-path terminal stack addresses (e.g., PTRSUB(RSP, -0x48), INT_ADD(RBP, -0x40)).
        // IMPORTANT: do not recurse into the base register's definition. That can create cycles,
        // but the address semantics are already fully determined by (stackbase + const).
        // FACT MIGRATION (v1/2.1): stackbase+const recognition lives in StackAnalyzer.
        java.util.Optional<StackRef> stackRef = StackAnalyzer.tryStackBasePlusConstRef(program, term);
        if (stackRef.isPresent()) {
            long stackOff = stackRef.get().stackOffSigned();
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[addr] terminal STACK address: " + stackRef.get().baseReg() + " " + formatSignedHex(stackOff));
            }
            // For indexed-global parsing, treat stack offsets as displacement only when no global base is known.
            if (parts.base == null) {
                parts.displacement += stackOff;
            }
            return;
        }

        // Cycle handling: prevent infinite recursion, but do not automatically invalidate.
        if (seen.contains(term)) {
            if (DebugFlags.PATCH_DEBUG) {
                PcodeOp def = term.getDef();
                String op = def != null ? def.getMnemonic() : "null";
                String baseReg = "unknown";
                if (def != null && def.getNumInputs() > 0) {
                    Varnode in0 = def.getInput(0);
                    Register r = resolveRegister(in0);
                    if (r != null) {
                        baseReg = r.getName();
                    }
                }
                System.err.println("[dangling][ADDR_COLLECT][CYCLE] op=" + op + " baseReg=" + baseReg + " term=" + term);
            }
            return;
        }
        seen.add(term);

        if (term.isConstant()) {
            long off = term.getOffset();
            Address constAddr = off != 0 ? toGlobalAddressFromConst(off) : null;
            long imageOff = getImageBaseOffset();
            if (constAddr != null && isGlobalMemoryBase(constAddr)) {
                if (parts.base == null && off >= imageOff) {
                    parts.base = constAddr;
                    parts.displacement = 0;
                    parts.baseFromConstant = true;
                    return;
                }
                if (parts.base != null && isImageBase(parts.base) && off >= imageOff) {
                    parts.base = constAddr;
                    parts.displacement = 0;
                    parts.baseFromConstant = true;
                    return;
                }
            }
            parts.displacement += off;
            return;
        }
        if (isNullBase(term)) {
            return;
        }

        PcodeOp def = term.getDef();
        if (def != null) {
            switch (def.getOpcode()) {
                case PcodeOp.INT_ADD:
                    collectAddressTerms(def.getInput(0), seen, parts);
                    collectAddressTerms(def.getInput(1), seen, parts);
                    return;
                case PcodeOp.PTRADD:
                    handlePtrAdd(def, seen, parts);
                    return;
                case PcodeOp.PTRSUB:
                    // PTRSUB(base, off) is used by Ghidra to form an address from a base pointer plus byte offset.
                    // Common pattern for absolute addresses: PTRSUB(0, CONST_ADDR).
                    Varnode base = def.getInput(0);
                    Varnode off = def.getInput(1);
                    if (isNullBase(base) && off != null && off.isConstant()) {
                        long constOff = off.getOffset();
                        Address addr = toGlobalAddressFromConst(constOff);
                        if (addr != null && isGlobalMemoryBase(addr)) {
                            if (DebugFlags.PATCH_DEBUG) {
                                System.err.println("[addr] PTRSUB(null, 0x" + Long.toHexString(constOff) + ") -> GLOBAL 0x" +
                                        Long.toHexString(addr.getOffset()));
                            }
                            parts.base = addr;
                            parts.displacement = 0;
                            parts.baseFromConstant = true;
                            return;
                        }
                        parts.displacement += constOff;
                        return;
                    }
                    collectAddressTerms(base, seen, parts);
                    if (off != null && off.isConstant()) {
                        parts.displacement += off.getOffset();
                    } else {
                        collectAddressTerms(off, seen, parts);
                    }
                    return;
                case PcodeOp.INT_MULT:
                    handleIndexMultiply(def, seen, parts);
                    return;
                case PcodeOp.INT_LEFT:
                    handleIndexShift(def, seen, parts);
                    return;
                case PcodeOp.LOAD:
                    // Follow the address input of the load; space input is ignored.
                    if (def.getNumInputs() > 1) {
                        collectAddressTerms(def.getInput(1), seen, parts);
                    }
                    return;
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_SEXT:
                case PcodeOp.INT_ZEXT:
                    collectAddressTerms(def.getInput(0), seen, parts);
                    return;
                case PcodeOp.INDIRECT:
                    // Follow through INDIRECT wrapper to the underlying value.
                    collectAddressTerms(def.getInput(0), seen, parts);
                    return;
                default:
                    break;
            }
        }

        // Fallback: see if the term itself resolves to a global base, otherwise treat
        // a bare register as the index component.
        StorageLocation loc = walkDef(term, seen, null);
        if ((loc.getKind() == StorageLocation.Kind.GLOBAL || loc.getKind() == StorageLocation.Kind.GLOBAL_PTR) && loc.getBase() != null) {
            parts.setBase(loc.getBase(), loc.getOffset());
            return;
        }
        if (loc.getKind() == StorageLocation.Kind.STACK) {
            // Only treat stack offsets as displacement when no global base is set; otherwise ignore.
            if (parts.base == null) {
                parts.displacement += loc.getOffset();
                return;
            }
        }
        Register reg = resolveRegister(term);
        if (reg != null) {
            parts.setIndex(reg, 1);
            return;
        }
        Address directAddr = term.getAddress();
        if (directAddr != null && directAddr.getAddressSpace().isStackSpace()) {
            if (parts.base == null) {
                parts.displacement += directAddr.getOffset();
                return;
            }
        }
        parts.invalidate("unrecognized address term: " + term);
    }

    private static boolean isStackBaseRegisterName(String regName) {
        // FACT MIGRATION (v1/2.1): stack base register name recognition lives in StackAnalyzer.
        return StackAnalyzer.isStackBaseRegisterName(regName);
    }

    @SuppressWarnings("unused")
    private static boolean legacyIsStackBaseRegisterName(String regName) {
        if (regName == null) {
            return false;
        }
        String n = regName.trim().toUpperCase();
        return "RSP".equals(n) || "ESP".equals(n) || "SP".equals(n) ||
                "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) ||
                n.contains("SPACEBASE") || n.contains("STACK");
    }

    // vn.getOffset() is raw bits; it must be sign-extended to get the real stack displacement.
    private static long signExtendConst(Varnode c) {
        // FACT MIGRATION (v1/2.1): sign-extension normalization lives in StackAnalyzer.
        return StackAnalyzer.signExtendConst(c);
    }

    @SuppressWarnings("unused")
    private static long legacySignExtendConst(Varnode c) {
        if (c == null) {
            return 0;
        }
        long v = c.getOffset();
        int bits = c.getSize() * 8;
        if (bits <= 0 || bits >= 64) {
            return v;
        }
        long signBit = 1L << (bits - 1);
        long mask = (1L << bits) - 1L;
        v &= mask;
        return (v ^ signBit) - signBit;
    }

    private java.util.Optional<StackAddr> tryFastStackAddr(Varnode addrVn) {
        // FACT MIGRATION (v1/2.1): stack fast-path resolution lives in StackAnalyzer.
        return StackAnalyzer.tryFastStackRef(program, addrVn)
                .map(ref -> new StackAddr(ref.stackOffSigned(), ref.rawConstBits(), ref.constSizeBytes(), ref.proof(), ref.baseReg()));
    }

    @SuppressWarnings("unused")
    private java.util.Optional<StackAddr> legacyTryFastStackAddr(Varnode addrVn) {
        if (program == null || addrVn == null) {
            return java.util.Optional.empty();
        }
        Address direct = addrVn.getAddress();
        if (direct != null && direct.getAddressSpace() != null && direct.getAddressSpace().isStackSpace()) {
            StackAddr addr = new StackAddr(direct.getOffset(), 0L, 0, "stack_space", null);
            return java.util.Optional.of(addr);
        }
        PcodeOp def = addrVn.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return java.util.Optional.empty();
        }
        int opc = def.getOpcode();
        if (opc != PcodeOp.PTRSUB && opc != PcodeOp.INT_ADD && opc != PcodeOp.INT_SUB) {
            return java.util.Optional.empty();
        }
        Varnode baseVn = def.getInput(0);
        Varnode offVn = def.getInput(1);
        if (baseVn == null || offVn == null || !baseVn.isRegister() || !offVn.isConstant()) {
            return java.util.Optional.empty();
        }
        Register baseReg = resolveRegister(baseVn);
        if (baseReg == null || !legacyIsStackBaseRegisterName(baseReg.getName())) {
            return java.util.Optional.empty();
        }
        StackAddr addr = stackAddrFromConst(opc, offVn,
                opc == PcodeOp.INT_SUB ? "intsub_stackbase" : "ptrsub_stackbase",
                baseReg.getName());
        if (addr == null) {
            return java.util.Optional.empty();
        }
        return java.util.Optional.of(addr);
    }

    private StackAddr stackAddrFromConst(int opc, Varnode offVn, String proof, String baseReg) {
        long raw = offVn != null ? offVn.getOffset() : 0;
        int sizeBytes = offVn != null ? offVn.getSize() : 0;
        long signed = signExtendConst(offVn);
        long stackOffSigned = opc == PcodeOp.INT_SUB ? -signed : signed;
        if (DebugFlags.PATCH_DEBUG && sizeBytes > 0) {
            System.err.println("[stack-offset/v2] raw=0x" + Long.toHexString(raw) +
                    " size=" + sizeBytes + " signed=" + formatSignedHex(stackOffSigned));
        }
        return new StackAddr(stackOffSigned, raw, sizeBytes, proof, baseReg);
    }

    private StorageLocation buildStackLocation(StackAddr addr) {
        Address base = stackBaseAddress0();
        if (base == null) {
            return StorageLocation.unknown();
        }
        if (DebugFlags.PATCH_DEBUG) {
            String raw = addr.constSizeBytes > 0 && addr.rawConstBits != null ? ("0x" + Long.toHexString(addr.rawConstBits)) : "na";
            System.err.println("[stack-resolve/v2] isStack=true raw=" + raw +
                    " signed=" + formatSignedHex(addr.stackOffSigned) + " proof=" + addr.proof);
        }
        return StorageLocation.stack(base, addr.stackOffSigned,
                addr.rawConstBits != null ? addr.rawConstBits : 0L,
                addr.constSizeBytes,
                addr.baseReg);
    }

    private StorageLocation buildStackLocationFromOffset(long stackOffSigned, String proof) {
        Address base = stackBaseAddress0();
        if (base == null) {
            return StorageLocation.unknown();
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stack-resolve/v2] isStack=true raw=na signed=" +
                    formatSignedHex(stackOffSigned) + " proof=" + proof);
        }
        return StorageLocation.stack(base, stackOffSigned, 0L, 0, null);
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "+0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }

    private Address stackBaseAddress0() {
        if (program == null) {
            return null;
        }
        try {
            AddressSpace stack = program.getAddressFactory().getStackSpace();
            return stack != null ? stack.getAddress(0) : null;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private void maybeSetBaseFromVarnode(Varnode vn, Set<Varnode> seen, IndexedAddressParts parts) {
        if (vn == null || parts.base != null) {
            return;
        }
        if (vn.isConstant()) {
            long off = vn.getOffset();
            if (off == 0) {
                return; // avoid treating image base constants as the array base
            }
            Address constAddr = toGlobalAddressFromConst(off);
            if (constAddr != null && isGlobalMemoryBase(constAddr)) {
                if (parts.base == null ||
                        (parts.baseFromConstant && isImageBase(parts.base) && !isImageBase(constAddr))) {
                    parts.base = constAddr;
                    parts.displacement = 0;
                } else {
                    parts.setBase(constAddr, 0);
                }
                parts.baseFromConstant = true;
            }
            return;
        }
        StorageLocation loc = walkDef(vn, new HashSet<>(seen), null);
        if ((loc.getKind() == StorageLocation.Kind.GLOBAL || loc.getKind() == StorageLocation.Kind.GLOBAL_PTR) && loc.getBase() != null) {
            parts.setBase(loc.getBase(), loc.getOffset());
        }
    }

    private void handlePtrAdd(PcodeOp def, Set<Varnode> seen, IndexedAddressParts parts) {
        // In decompiler P-code, PTRADD is normally: base + index * size (3 inputs).
        // But in some cases it appears with 4 inputs (e.g. base, off, index, meta/size).
        // IMPORTANT: the final input is not part of the address expression and must not be treated as a base.
        int n = def.getNumInputs();
        if (n <= 0) {
            parts.invalidate("PTRADD missing inputs");
            return;
        }

        Varnode last = n > 1 ? def.getInput(n - 1) : null;
        if ((DEBUG || TRACE_PTR) && program != null) {
            System.out.println("[dangling][PTRADD] def=" + def +
                    " inputs=" + n +
                    " last=" + (last != null ? last.toString() : "null") +
                    " imageBase=" + formatAddress(program.getImageBase()));
        }

        int addrInputs = n;
        if (n >= 3) {
            // Always ignore the trailing element-size/meta constant.
            addrInputs = n - 1;
        }

        // Collect address terms from all relevant inputs (excluding the trailing meta/size).
        for (int i = 0; i < addrInputs; i++) {
            collectAddressTerms(def.getInput(i), seen, parts);
        }

        // Standard 3-input form: apply size scaling.
        if (n == 3 && last != null && last.isConstant() && parts.indexRegister != null) {
            long size = last.getOffset();
            if (size != 0 && size != 1) {
                parts.scale *= size;
            }
        }
    }

    private Address forceAddress(long offset) {
        if (program == null) {
            return null;
        }
        try {
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private long getImageBaseOffset() {
        if (program == null || program.getImageBase() == null) {
            return 0;
        }
        return program.getImageBase().getOffset();
    }

    private void handleIndexMultiply(PcodeOp def, Set<Varnode> seen, IndexedAddressParts parts) {
        Varnode a = def.getInput(0);
        Varnode b = def.getInput(1);
        Register reg = resolveRegisterOrCast(a, new HashSet<>(seen));
        Varnode scaleVn = b;
        if (reg == null) {
            reg = resolveRegisterOrCast(b, new HashSet<>(seen));
            scaleVn = a;
        }
        if (reg == null || !scaleVn.isConstant()) {
            // Not a simple reg*const; recurse into both sides to salvage base/displacement.
            collectAddressTerms(a, seen, parts);
            collectAddressTerms(b, seen, parts);
            return;
        }
        parts.setIndex(reg, scaleVn.getOffset());
    }

    private void handleIndexShift(PcodeOp def, Set<Varnode> seen, IndexedAddressParts parts) {
        Varnode value = def.getInput(0);
        Varnode shift = def.getInput(1);
        Register reg = resolveRegisterOrCast(value, new HashSet<>(seen));
        if (reg == null || !shift.isConstant()) {
            parts.invalidate("INT_LEFT missing reg or shift");
            return;
        }
        long amount = shift.getOffset();
        if (amount < 0 || amount >= Long.SIZE) {
            parts.invalidate("INT_LEFT shift out of range");
            return;
        }
        long scale = 1L << amount;
        parts.setIndex(reg, scale);
    }

    private Register resolveRegister(Varnode vn) {
        if (vn == null || program == null) {
            return null;
        }
        if (!vn.isRegister()) {
            return null;
        }
        return program.getRegister(vn);
    }

    private Register resolveRegisterOrCast(Varnode vn, Set<Varnode> seen) {
        Varnode cursor = vn;
        while (cursor != null && seen.add(cursor)) {
            Register reg = resolveRegister(cursor);
            if (reg != null) {
                return reg;
            }
            PcodeOp def = cursor.getDef();
            if (def == null) {
                break;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INT_ZEXT) {
                cursor = def.getInput(0);
                continue;
            }
            break;
        }
        return null;
    }

    private Address toAddress(long offset) {
        if (program == null) {
            return null;
        }
        AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
        Address addr = defaultSpace.getAddress(offset);
        if (addr != null && program.getMemory().getBlock(addr) != null) {
            return addr;
        }
        // Some binaries use image-relative constants; try rebasing using image base.
        Address imageBase = program.getImageBase();
        if (imageBase != null) {
            try {
                Address rebased = imageBase.add(offset);
                if (program.getMemory().getBlock(rebased) != null) {
                    return rebased;
                }
            } catch (RuntimeException ignored) {
                // ignore and fall through
            }
        }
        return addr;
    }

    private Address toGlobalAddressFromConst(long offset) {
        if (program == null) {
            return null;
        }
        Address abs = toAddress(offset);
        if (abs != null && program.getMemory().getBlock(abs) != null) {
            return abs;
        }
        Address imageBase = program.getImageBase();
        if (imageBase != null) {
            try {
                Address rel = imageBase.add(offset);
                if (program.getMemory().getBlock(rel) != null) {
                    return rel;
                }
            } catch (RuntimeException ignored) {
                // fall through
            }
        }
        return abs;
    }

    private boolean isGlobalMemoryBase(Address addr) {
        if (program == null || addr == null) {
            return false;
        }
        AddressSpace space = addr.getAddressSpace();
        if (space.isStackSpace() || space.isRegisterSpace() || space.isUniqueSpace()) {
            return false;
        }
        if (space.getType() != AddressSpace.TYPE_RAM &&
                space.getType() != AddressSpace.TYPE_CODE &&
                !"ram".equalsIgnoreCase(space.getName())) {
            return false;
        }
        // Accept addresses in RAM space even if no explicit block (e.g., stripped PIE/bss).
        return true;
    }

    private void debugFail(Varnode expr, String reason) {
        if (!DEBUG) {
            return;
        }
        System.out.println("[dangling] failed to classify indexed global (" + reason + "): " + describeExpr(expr, new HashSet<>()));
    }

    private String describeExpr(Varnode vn, Set<Varnode> seen) {
        if (vn == null) {
            return "null";
        }
        if (!seen.add(vn)) {
            return "<cycle>";
        }
        if (vn.isConstant()) {
            return "0x" + Long.toHexString(vn.getOffset());
        }
        Register reg = resolveRegister(vn);
        if (reg != null) {
            return reg.getName();
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return vn.toString();
        }
        switch (def.getOpcode()) {
            case PcodeOp.INT_ADD:
                return "(" + describeExpr(def.getInput(0), seen) + " + " + describeExpr(def.getInput(1), seen) + ")";
            case PcodeOp.INT_MULT:
                return "(" + describeExpr(def.getInput(0), seen) + " * " + describeExpr(def.getInput(1), seen) + ")";
            case PcodeOp.PTRADD:
                return "PTRADD(" + describeExpr(def.getInput(0), seen) + ", " + describeExpr(def.getInput(1), seen) +
                        (def.getNumInputs() > 2 ? ", " + describeExpr(def.getInput(2), seen) : "") + ")";
            case PcodeOp.COPY:
            case PcodeOp.CAST:
                return describeExpr(def.getInput(0), seen);
            default:
                return def.toString();
        }
    }

    private boolean isGlobalSpace(AddressSpace space) {
        int type = space.getType();
        return type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE ||
                "ram".equalsIgnoreCase(space.getName());
    }

    private boolean isImageBase(Address addr) {
        if (program == null || addr == null) {
            return false;
        }
        Address imageBase = program.getImageBase();
        return imageBase != null && imageBase.equals(addr);
    }

    private boolean isNullBase(Varnode vn) {
        Varnode cursor = vn;
        Set<Varnode> seen = new HashSet<>();
        while (cursor != null && seen.add(cursor)) {
            if (cursor.isConstant() && cursor.getOffset() == 0) {
                return true;
            }
            PcodeOp def = cursor.getDef();
            if (def == null) {
                break;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.PTRSUB) {
                Varnode in0 = def.getInput(0);
                Varnode in1 = def.getInput(1);
                if (in0 != null && in0.isConstant() && in0.getOffset() == 0) {
                    // PTRSUB(0, 0) is a null base placeholder.
                    // PTRSUB(0, nonzero-const) represents an absolute address and must NOT be treated as null.
                    if (in1 != null && in1.isConstant() && in1.getOffset() != 0) {
                        return false;
                    }
                    if (in1 != null && !in1.isConstant()) {
                        return false;
                    }
                    return true;
                }
                cursor = in0;
                continue;
            }
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST) {
                cursor = def.getInput(0);
                continue;
            }
            break;
        }
        return false;
    }

    /**
     * If base+displacement lands in a valid memory block, collapse the offset into
     * the base to avoid huge negative displacements caused by earlier stack offsets.
     */
    private void normalizeDisplacement(IndexedAddressParts parts) {
        if (program == null || parts.base == null) {
            return;
        }
        if (parts.displacement == 0) {
            return;
        }
        // Preserve explicit constant global bases; collapsing them can hide the real symbol.
        if (parts.baseFromConstant && !isImageBase(parts.base)) {
            return;
        }
        if (parts.baseFromConstant && Math.abs(parts.displacement) > 0x100000) {
            parts.displacement = 0;
            return;
        }
        try {
            Address candidate = parts.base.addNoWrap(parts.displacement);
            if (parts.baseFromConstant && candidate.getOffset() < parts.base.getOffset()) {
                return;
            }
            if (program.getMemory().getBlock(candidate) != null) {
                parts.base = candidate;
                parts.displacement = 0;
            }
        } catch (AddressOverflowException | AddressOutOfBoundsException ignored) {
            // leave as-is
        }
    }

    private class AddressResolutionTrace {
        private final PcodeOp contextOp;
        private Varnode addressVn;
        private IndexedAddressParts parts;
        private IndexedAddressParts rawParts;
        private String failureReason;

        AddressResolutionTrace(PcodeOp contextOp, Varnode addressVn) {
            this.contextOp = contextOp;
            this.addressVn = addressVn;
        }

        void recordParts(IndexedAddressParts parts, IndexedAddressParts raw) {
            this.parts = parts != null ? parts.snapshot() : null;
            this.rawParts = raw != null ? raw.snapshot() : null;
        }

        void fail(String reason) {
            if (this.failureReason == null) {
                this.failureReason = reason;
            }
        }

        void log(StorageLocation loc) {
            if (contextOp == null || !shouldTrace(contextOp)) {
                return;
            }
            String mnemonic = contextOp.getMnemonic();
            System.out.println("[dangling][" + mnemonic + "] op=" + contextOp);
            System.out.println("  addrVn=" + formatVarnode(addressVn));
            PcodeOp addrDef = addressVn != null ? addressVn.getDef() : null;
            if (addrDef != null) {
                System.out.println("  addrDef=" + addrDef);
                System.out.print("  inputs=");
                for (int i = 0; i < addrDef.getNumInputs(); i++) {
                    System.out.print(" [" + i + "]=" + formatVarnode(addrDef.getInput(i)));
                }
                System.out.println();
            }
            System.out.println("  expr=" + describeExpr(addressVn, new HashSet<>()));
            if (parts != null) {
                System.out.println("  base=" + formatAddress(parts.base));
                System.out.println("  index=" + (parts.indexRegister != null ? parts.indexRegister.getName() : "null"));
                System.out.println("  scale=" + parts.scale);
                System.out.println("  displacement=" + parts.displacement);
                if (rawParts != null) {
                    System.out.println("  rawBase=" + formatAddress(rawParts.base));
                    System.out.println("  rawIndex=" + (rawParts.indexRegister != null ? rawParts.indexRegister.getName() : "null"));
                    System.out.println("  rawScale=" + rawParts.scale);
                    System.out.println("  rawDisp=" + rawParts.displacement);
                }
            }
            System.out.println("  location=" + loc);
            if (loc.getKind() == StorageLocation.Kind.UNKNOWN) {
                String reason = failureReason != null ? failureReason : (parts != null && parts.invalid ? "invalid address parts" : "unresolved address");
                System.out.println("  reason=" + reason);
            }
        }

        void setAddressVarnode(Varnode vn) {
            this.addressVn = vn;
        }
    }

    private String formatVarnode(Varnode vn) {
        if (vn == null) {
            return "null";
        }
        Address addr = vn.getAddress();
        String addrStr = addr != null ? formatAddress(addr) : "null";
        return vn.toString() + " @" + addrStr;
    }

    private String formatAddress(Address addr) {
        if (addr == null) {
            return "null";
        }
        return "0x" + Long.toHexString(addr.getOffset());
    }

    private static class IndexedAddressParts {
        Address base;
        Register indexRegister;
        long scale = 1;
        long displacement;
        boolean invalid;
        boolean baseFromConstant;
        String failureReason;

        IndexedAddressParts snapshot() {
            IndexedAddressParts snap = new IndexedAddressParts();
            snap.base = base;
            snap.indexRegister = indexRegister;
            snap.scale = scale;
            snap.displacement = displacement;
            snap.invalid = invalid;
            snap.baseFromConstant = baseFromConstant;
            snap.failureReason = failureReason;
            return snap;
        }

        void setBase(Address base, long offset) {
            if (this.base != null && !this.base.equals(base)) {
                invalidate("conflicting base addresses");
                return;
            }
            this.base = base;
            this.displacement += offset;
        }

        void setIndex(Register reg, long scale) {
            if (indexRegister != null) {
                if (!indexRegister.equals(reg) || this.scale != scale) {
                    invalidate("conflicting index registers");
                    return;
                }
            } else {
                indexRegister = reg;
                this.scale = scale;
            }
        }

        void invalidate(String reason) {
            invalid = true;
            if (failureReason == null) {
                failureReason = reason;
            }
        }
    }
}
