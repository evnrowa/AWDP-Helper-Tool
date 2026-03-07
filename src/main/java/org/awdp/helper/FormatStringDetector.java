package org.awdp.helper;
import org.awdp.helper.analysis.format.PointerObjectIdentity;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.scalar.Scalar;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Detects printf-family format-string vulnerabilities.
 *
 * <p>v1 scope:
 * - printf / __printf_chk (SysV x86_64)
 * - report when a non-literal format pointer resolves to writable memory
 * - for unknown pointers, emit a "SUSPECT" finding (no patch)
 */
public final class FormatStringDetector {
    private static final int MAX_TRACKED_FORMAT_BYTES = 256;

    private enum ContentState {
        NONE,
        CONST_SAFE,
        TAINTED,
        UNKNOWN
    }

    private static final class FormatContentFact {
        final ContentState state;
        final String reason;

        private FormatContentFact(ContentState state, String reason) {
            this.state = state != null ? state : ContentState.NONE;
            this.reason = reason != null ? reason : "";
        }

        static FormatContentFact none() {
            return new FormatContentFact(ContentState.NONE, "");
        }

        static FormatContentFact safe(String reason) {
            return new FormatContentFact(ContentState.CONST_SAFE, reason);
        }

        static FormatContentFact tainted(String reason) {
            return new FormatContentFact(ContentState.TAINTED, reason);
        }

        static FormatContentFact unknown(String reason) {
            return new FormatContentFact(ContentState.UNKNOWN, reason);
        }

        boolean provenSafe() {
            return state == ContentState.CONST_SAFE;
        }
    }

    private static final class DirectWriteCapture {
        final int offset;
        final byte[] bytes;
        final String reason;

        private DirectWriteCapture(int offset, byte[] bytes, String reason) {
            this.offset = offset;
            this.bytes = bytes != null ? bytes : new byte[0];
            this.reason = reason != null ? reason : "direct write";
        }
    }

    private static final class ConstantBufferTracker {
        private final byte[] bytes = new byte[MAX_TRACKED_FORMAT_BYTES];
        private final boolean[] known = new boolean[MAX_TRACKED_FORMAT_BYTES];

        void write(int offset, byte[] data) {
            if (data == null || data.length == 0 || offset < 0 || offset >= MAX_TRACKED_FORMAT_BYTES) {
                return;
            }
            int limit = Math.min(data.length, MAX_TRACKED_FORMAT_BYTES - offset);
            System.arraycopy(data, 0, bytes, offset, limit);
            Arrays.fill(known, offset, offset + limit, true);
        }

        boolean hasKnownCStringWithoutFormat() {
            boolean sawTerminator = false;
            for (int i = 0; i < MAX_TRACKED_FORMAT_BYTES; i++) {
                if (!known[i]) {
                    return false;
                }
                int b = bytes[i] & 0xff;
                if (b == 0) {
                    sawTerminator = true;
                    break;
                }
                if (b == '%') {
                    return false;
                }
                if (!isPlausibleCStringByte(b)) {
                    return false;
                }
            }
            return sawTerminator;
        }

        private static boolean isPlausibleCStringByte(int b) {
            return b == '\t' || b == '\n' || b == '\r' || (b >= 0x20 && b <= 0x7e);
        }
    }

    private static final class PointerAlias {
        final int offset;

        private PointerAlias(int offset) {
            this.offset = offset;
        }
    }

    private static final class StackSlotAlias {
        final long stackOffset;

        private StackSlotAlias(long stackOffset) {
            this.stackOffset = stackOffset;
        }
    }

    private static final class VarnodeKey {
        final long offset;
        final int size;
        final boolean register;
        final boolean unique;

        private VarnodeKey(Varnode vn) {
            this.offset = vn != null ? vn.getOffset() : Long.MIN_VALUE;
            this.size = vn != null ? vn.getSize() : 0;
            this.register = vn != null && vn.isRegister();
            this.unique = vn != null && vn.isUnique();
        }

        static VarnodeKey of(Varnode vn) {
            return vn != null ? new VarnodeKey(vn) : null;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof VarnodeKey other)) {
                return false;
            }
            return offset == other.offset && size == other.size &&
                    register == other.register && unique == other.unique;
        }

        @Override
        public int hashCode() {
            int result = Long.hashCode(offset);
            result = 31 * result + size;
            result = 31 * result + (register ? 1 : 0);
            result = 31 * result + (unique ? 1 : 0);
            return result;
        }
    }

    private static final class RawObjectFlowTracker {
        private final Program program;
        private final PointerSliceAnalyzer sliceAnalyzer;
        private final PointerObjectIdentity targetIdentity;
        private final Address allocSite;
        private final VarnodeKey allocOutputKey;
        private final ConstantBufferTracker bufferTracker = new ConstantBufferTracker();
        private final Map<VarnodeKey, PointerAlias> persistentPointers = new HashMap<>();
        private final Map<VarnodeKey, PointerAlias> tempPointers = new HashMap<>();
        private final Map<VarnodeKey, StorageLocation> persistentSlots = new HashMap<>();
        private final Map<VarnodeKey, StorageLocation> tempSlots = new HashMap<>();
        private final Map<VarnodeKey, byte[]> persistentConsts = new HashMap<>();
        private final Map<VarnodeKey, byte[]> tempConsts = new HashMap<>();
        private final Map<StorageLocation, PointerAlias> slotPointers = new HashMap<>();
        private FormatContentFact state = FormatContentFact.none();

        private RawObjectFlowTracker(Program program,
                                     PointerSliceAnalyzer sliceAnalyzer,
                                     PointerObjectIdentity targetIdentity,
                                     VarnodeKey allocOutputKey) {
            this.program = program;
            this.sliceAnalyzer = sliceAnalyzer;
            this.targetIdentity = targetIdentity;
            this.allocSite = targetIdentity != null ? targetIdentity.getAllocSite() : null;
            this.allocOutputKey = allocOutputKey;
        }

        void beginInstruction() {
            tempPointers.clear();
            tempSlots.clear();
            tempConsts.clear();
        }

        void apply(Address insAddr, PcodeOp op) {
            if (op == null || state.state == ContentState.TAINTED) {
                return;
            }
            Varnode out = op.getOutput();
            if (out != null) {
                clearValue(out);
            }
            switch (op.getOpcode()) {
                case PcodeOp.CALL:
                case PcodeOp.CALLIND:
                    if (allocSite != null && insAddr != null && insAddr.equals(allocSite) && allocOutputKey != null) {
                        persistentPointers.put(allocOutputKey, new PointerAlias(0));
                    }
                    return;
                case PcodeOp.COPY:
                case PcodeOp.CAST:
                case PcodeOp.INT_SEXT:
                case PcodeOp.INT_ZEXT:
                    propagateCopy(out, op.getInput(0));
                    return;
                case PcodeOp.INT_ADD:
                case PcodeOp.INT_SUB:
                case PcodeOp.PTRADD:
                case PcodeOp.PTRSUB:
                    propagatePointerArithmetic(out, op);
                    return;
                case PcodeOp.LOAD:
                    propagateLoad(out, op);
                    return;
                case PcodeOp.STORE:
                    handleStore(op);
                    return;
                default:
                    return;
            }
        }

        FormatContentFact result() {
            return state;
        }

        private void propagateCopy(Varnode out, Varnode in) {
            if (out == null || in == null) {
                return;
            }
            PointerAlias ptr = lookupPointer(in);
            if (ptr != null) {
                setPointer(out, ptr);
                return;
            }
            StorageLocation slot = lookupSlot(in);
            if (slot != null) {
                setSlot(out, slot);
                return;
            }
            byte[] c = lookupConst(in);
            if (c != null) {
                setConst(out, c);
            }
        }

        private void propagatePointerArithmetic(Varnode out, PcodeOp op) {
            if (out == null || op == null) {
                return;
            }
            for (int i = 0; i < op.getNumInputs(); i++) {
                PointerAlias base = lookupPointer(op.getInput(i));
                if (base == null) {
                    StorageLocation slot = lookupSlot(op.getInput(i));
                    if (slot != null) {
                        long delta = constantDeltaForPointerExpr(op, i);
                        if (delta == Long.MIN_VALUE) {
                            return;
                        }
                        StorageLocation shifted = shiftSlot(slot, delta);
                        if (shifted != null) {
                            setSlot(out, shifted);
                        }
                        return;
                    }
                    continue;
                }
                long delta = constantDeltaForPointerExpr(op, i);
                if (delta == Long.MIN_VALUE) {
                    return;
                }
                long merged = (long) base.offset + delta;
                if (merged < 0 || merged > Integer.MAX_VALUE) {
                    return;
                }
                setPointer(out, new PointerAlias((int) merged));
                return;
            }
            if (out != null) {
                StorageLocation direct = sliceAnalyzer.identifyLocationFromAddress(out, op);
                if (direct != null && direct.getKind() != StorageLocation.Kind.UNKNOWN) {
                    setSlot(out, direct);
                }
            }
        }

        private void propagateLoad(Varnode out, PcodeOp op) {
            if (out == null || op == null || op.getNumInputs() < 2) {
                return;
            }
            StorageLocation slot = lookupSlot(op.getInput(1));
            if (slot == null) {
                slot = sliceAnalyzer.identifyLocationFromAddress(op.getInput(1), op);
            }
            PointerAlias ptr = slot != null ? slotPointers.get(slot) : null;
            if (ptr != null) {
                setPointer(out, ptr);
            }
        }

        private void handleStore(PcodeOp op) {
            if (op == null || op.getNumInputs() < 3) {
                return;
            }
            PointerAlias target = lookupPointer(op.getInput(1));
            if (target != null) {
                byte[] bytes = lookupConst(op.getInput(2));
                if (bytes != null && bytes.length > 0) {
                    bufferTracker.write(target.offset, bytes);
                    if (bufferTracker.hasKnownCStringWithoutFormat()) {
                        state = FormatContentFact.safe("printf format content is initialized from direct constant write without format token");
                    }
                } else {
                    state = FormatContentFact.unknown("printf format content is overwritten by direct memory store");
                }
                return;
            }
            StorageLocation slot = sliceAnalyzer.identifyLocationFromAddress(op.getInput(1), op);
            if (slot == null || slot.getKind() == StorageLocation.Kind.UNKNOWN) {
                slot = lookupSlot(op.getInput(1));
            }
            if (slot == null || slot.getKind() == StorageLocation.Kind.UNKNOWN) {
                return;
            }
            PointerAlias valuePtr = lookupPointer(op.getInput(2));
            if (valuePtr != null) {
                slotPointers.put(slot, valuePtr);
            } else {
                slotPointers.remove(slot);
            }
        }

        private PointerAlias lookupPointer(Varnode vn) {
            if (vn == null) {
                return null;
            }
            VarnodeKey key = VarnodeKey.of(vn);
            if (key == null) {
                return null;
            }
            PointerAlias tmp = tempPointers.get(key);
            if (tmp != null) {
                return tmp;
            }
            return persistentPointers.get(key);
        }

        private StorageLocation lookupSlot(Varnode vn) {
            if (vn == null) {
                return null;
            }
            VarnodeKey key = VarnodeKey.of(vn);
            if (key == null) {
                return null;
            }
            StorageLocation tmp = tempSlots.get(key);
            if (tmp != null) {
                return tmp;
            }
            return persistentSlots.get(key);
        }

        private byte[] lookupConst(Varnode vn) {
            if (vn == null) {
                return null;
            }
            if (vn.isConstant()) {
                return littleEndianBytes(vn.getOffset(), vn.getSize());
            }
            VarnodeKey key = VarnodeKey.of(vn);
            if (key == null) {
                return null;
            }
            byte[] tmp = tempConsts.get(key);
            if (tmp != null) {
                return tmp;
            }
            return persistentConsts.get(key);
        }

        private void setPointer(Varnode out, PointerAlias ptr) {
            VarnodeKey key = VarnodeKey.of(out);
            if (key == null || ptr == null) {
                return;
            }
            if (key.unique) {
                tempPointers.put(key, ptr);
            } else {
                persistentPointers.put(key, ptr);
            }
        }

        private void setConst(Varnode out, byte[] bytes) {
            VarnodeKey key = VarnodeKey.of(out);
            if (key == null || bytes == null) {
                return;
            }
            if (key.unique) {
                tempConsts.put(key, bytes);
            } else {
                persistentConsts.put(key, bytes);
            }
        }

        private void setSlot(Varnode out, StorageLocation slot) {
            VarnodeKey key = VarnodeKey.of(out);
            if (key == null || slot == null || slot.getKind() == StorageLocation.Kind.UNKNOWN) {
                return;
            }
            if (key.unique) {
                tempSlots.put(key, slot);
            } else {
                persistentSlots.put(key, slot);
            }
        }

        private void clearValue(Varnode out) {
            VarnodeKey key = VarnodeKey.of(out);
            if (key == null) {
                return;
            }
            tempPointers.remove(key);
            persistentPointers.remove(key);
            tempSlots.remove(key);
            persistentSlots.remove(key);
            tempConsts.remove(key);
            persistentConsts.remove(key);
        }

        private StorageLocation shiftSlot(StorageLocation slot, long delta) {
            if (slot == null) {
                return null;
            }
            long merged = slot.getOffset() + delta;
            return switch (slot.getKind()) {
                case STACK -> StorageLocation.stack(slot.getBase(), slot.getStackOffSigned() + delta, 0L, 0, slot.getBaseReg());
                case GLOBAL, GLOBAL_PTR, FIELD -> new StorageLocation(slot.getKind(), slot.getBase(), merged);
                default -> null;
            };
        }
    }

    public enum CalleeKind {
        PRINTF,
        PRINTF_CHK
    }

    public static final class Assessment {
        public final CalleeKind calleeKind;
        public final String calleeName;
        public final int formatArgIndex; // CALL inputs: [0]=target, [1..]=args
        public final Varnode formatVarnode;
        public final boolean nonLiteral;
        public final boolean writable;
        public final boolean definite;
        public final boolean suspect;
        public final Address formatAddress; // if resolved
        public final String memBlockName;
        public final String memPerms;
        public final String formatLocationKind; // GLOBAL / STACK / HEAP / UNKNOWN
        public final String reason;
        public final StorageLocation formatStorage;

        private Assessment(CalleeKind calleeKind,
                           String calleeName,
                           int formatArgIndex,
                           Varnode formatVarnode,
                           boolean nonLiteral,
                           boolean writable,
                           boolean definite,
                           boolean suspect,
                           Address formatAddress,
                           String memBlockName,
                           String memPerms,
                           String formatLocationKind,
                           String reason,
                           StorageLocation formatStorage) {
            this.calleeKind = calleeKind;
            this.calleeName = calleeName;
            this.formatArgIndex = formatArgIndex;
            this.formatVarnode = formatVarnode;
            this.nonLiteral = nonLiteral;
            this.writable = writable;
            this.definite = definite;
            this.suspect = suspect;
            this.formatAddress = formatAddress;
            this.memBlockName = memBlockName;
            this.memPerms = memPerms;
            this.formatLocationKind = formatLocationKind;
            this.reason = reason;
            this.formatStorage = formatStorage != null ? formatStorage : StorageLocation.unknown();
        }
    }

    public Assessment analyze(Program program,
                              PointerSliceAnalyzer sliceAnalyzer,
                              PrintfCallLocator.PrintfCallSite site) {
        if (program == null || sliceAnalyzer == null || site == null || site.callOp == null) {
            return null;
        }
        PcodeOpAST callOp = site.callOp;
        if (callOp.getOpcode() != PcodeOp.CALL) {
            return null;
        }
        Address callAddr = site.getAddress();
        CalleeInfo callee = resolveCallee(program, callOp);
        if (callee == null) {
            return null;
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[fmt] call=" + fmt(callAddr) + " target=" + callee.calleeName);
        }
        if (callOp.getNumInputs() <= callee.formatArgIndex) {
            return null;
        }
        Varnode fmtVn = callOp.getInput(callee.formatArgIndex);
        if (fmtVn == null) {
            return null;
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[fmt] call=" + fmt(callAddr) + " format_vn=" + fmtVn);
        }

        // Fast-path (patch eligibility): printf(buf) where the "format" arg is a non-constant C-string pointer.
        // We intentionally do NOT require stack/global/base/index resolution; any pointer-typed varnode qualifies.
        PrintfAutoPatcher.ConstCStringCheck constFmt = PrintfAutoPatcher.isProvenConstCString(program, fmtVn);
        boolean fmtIsPointerTyped = isLikelyPointer(program, fmtVn);
        StorageLocation storage = sliceAnalyzer.resolveStorage(fmtVn, callOp);
        PointerObjectIdentity identity = sliceAnalyzer.resolvePointerIdentity(site.highFunction, fmtVn, callOp);
        FormatContentFact contentFact = analyzeFormatContent(program, sliceAnalyzer, site, fmtVn, storage, identity);
        boolean simpleRewriteEligible = (callee.kind == CalleeKind.PRINTF) &&
                fmtIsPointerTyped &&
                !constFmt.ok &&
                !contentFact.provenSafe();
        ResolvedAddress ra = resolvePrintfFormatAddress(program, fmtVn);
        Address resolvedAddr = ra.address;
        String proof = ra.proof != null ? ra.proof : (resolvedAddr != null ? "pcode" : "unknown");
        if (resolvedAddr == null) {
            Address fallback = operandReferenceFallback(program, fmtVn);
            if (fallback != null) {
                resolvedAddr = fallback;
                proof = "operand_reference_fallback";
            }
        }

        boolean writable = false;
        boolean definite = false;
        boolean suspect = false;
        String reason;
        String blockName = null;
        String memPerms = null;
        String locKind = "UNKNOWN";

        if (contentFact.provenSafe()) {
            locKind = inferFormatLocationKind(storage, identity, resolvedAddr);
            writable = false;
            definite = false;
            suspect = false;
            reason = contentFact.reason;
        } else
        // If eligible, mark as definite+writable so the existing pipeline will produce a patch plan.
        // This is safe because the rewrite replaces attacker-controlled format parsing with "%s".
        if (simpleRewriteEligible) {
            writable = true;
            definite = true;
            locKind = inferFormatLocationKind(storage, identity, resolvedAddr);
            reason = "printf format is non-constant pointer; eligible for safe %s rewrite";
        } else {

        if (storage != null && storage.getKind() == StorageLocation.Kind.STACK) {
            writable = true;
            definite = true;
            blockName = "STACK";
            memPerms = "RW";
            locKind = "STACK";
            reason = "printf format string is writable";
        } else if (resolvedAddr != null) {
            Memory mem = program.getMemory();
            if (mem != null && mem.contains(resolvedAddr)) {
                MemoryBlock block = mem.getBlock(resolvedAddr);
                blockName = block != null ? safeName(block.getName()) : null;
                memPerms = block != null ? perms(block) : null;
                definite = true;
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[fmt] call=" + fmt(callAddr) + " format_loc=GLOBAL addr=" + fmt(resolvedAddr) + " proof=" + proof);
                    System.out.println("[fmt] call=" + fmt(callAddr) + " block=" + (blockName != null ? blockName : "unknown") +
                            " perms=" + (memPerms != null ? memPerms : "unknown"));
                }
                if (block != null && block.isWrite()) {
                    writable = true;
                    locKind = "GLOBAL";
                    reason = "printf format string is writable";
                } else {
                    writable = false;
                    locKind = "GLOBAL";
                    reason = "printf format string is not writable";
                }
            } else {
                suspect = true;
                definite = false;
                reason = "printf format pointer is non-literal but address is outside program memory (SUSPECT)";
            }
        } else {
            suspect = true;
            definite = false;
            if (storage != null && storage.getKind() == StorageLocation.Kind.GLOBAL_PTR) {
                locKind = "HEAP";
            }
            reason = "printf format pointer is non-literal but unresolved (SUSPECT)";
        }

        }

        if (DebugFlags.PATCH_DEBUG) {
            if (storage != null && storage.getKind() == StorageLocation.Kind.STACK) {
                System.out.println("[fmt] call=" + fmt(callAddr) + " format_loc=STACK addr=UNKNOWN proof=pcode");
            } else if (resolvedAddr == null) {
                System.out.println("[fmt] call=" + fmt(callAddr) + " format_loc=UNKNOWN addr=UNKNOWN proof=unknown");
            }
            if (writable && definite) {
                System.out.println("[fmt] call=" + fmt(callAddr) + " RESULT=FORMAT_STRING");
            } else {
                System.out.println("[fmt] call=" + fmt(callAddr) + " RESULT=NO_ISSUE reason=" + (reason != null ? reason : "unknown"));
            }
        }

        return new Assessment(
                callee.kind,
                callee.calleeName,
                callee.formatArgIndex,
                fmtVn,
                true,
                writable,
                definite,
                suspect,
                resolvedAddr,
                blockName,
                memPerms,
                locKind,
                reason,
                storage);
    }

    private static boolean isLikelyPointer(Program program, Varnode vn) {
        if (program == null || vn == null) {
            return false;
        }
        int ptrSize = program.getDefaultPointerSize();
        if (ptrSize <= 0) {
            ptrSize = 8;
        }
        // Register/unique/indirect all show up as varnodes; size match is our fast, architecture-stable proxy.
        return vn.getSize() == ptrSize;
    }

    private static FormatContentFact analyzeFormatContent(Program program,
                                                          PointerSliceAnalyzer sliceAnalyzer,
                                                          PrintfCallLocator.PrintfCallSite site,
                                                          Varnode fmtVn,
                                                          StorageLocation fmtStorage,
                                                          PointerObjectIdentity fmtIdentity) {
        if (program == null || sliceAnalyzer == null || site == null || site.highFunction == null || fmtVn == null) {
            return FormatContentFact.none();
        }
        boolean storageUnknown = fmtStorage == null || fmtStorage.getKind() == StorageLocation.Kind.UNKNOWN;
        if (storageUnknown && (fmtIdentity == null || fmtIdentity.isUnknown())) {
            return FormatContentFact.none();
        }

        FormatContentFact state = FormatContentFact.none();
        ConstantBufferTracker tracker = new ConstantBufferTracker();
        SequenceNumber targetSeq = site.callOp != null ? site.callOp.getSeqnum() : null;
        var iter = site.highFunction.getPcodeOps();
        while (iter.hasNext()) {
            PcodeOpAST op = iter.next();
            if (sameInstruction(targetSeq, op != null ? op.getSeqnum() : null)) {
                break;
            }
            if (op == null) {
                continue;
            }
            FormatContentFact direct = classifyDirectWriteEffect(program, sliceAnalyzer, site.highFunction, op,
                    fmtStorage, fmtIdentity, tracker);
            if (direct.state != ContentState.NONE) {
                state = direct;
            }
            if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) {
                continue;
            }
            String calleeLower = normalizeCallName(resolveCallName(program, op));
            if (calleeLower == null) {
                continue;
            }
            FormatContentFact next = classifyWriteEffect(program, sliceAnalyzer, site.highFunction, op,
                    fmtStorage, fmtIdentity, calleeLower);
            if (next.state != ContentState.NONE) {
                state = next;
            }
        }
        if (!state.provenSafe()) {
            FormatContentFact rawFact = analyzeRawInstructionContent(program, sliceAnalyzer, site, fmtVn, fmtIdentity);
            if (rawFact.state != ContentState.NONE) {
                state = rawFact;
            }
        }
        if (!state.provenSafe()) {
            FormatContentFact movFact = analyzeRecentImmediateStorePattern(program, site, fmtVn);
            if (movFact.state != ContentState.NONE) {
                state = movFact;
            }
        }
        return state;
    }

    private static FormatContentFact analyzeRecentImmediateStorePattern(Program program,
                                                                       PrintfCallLocator.PrintfCallSite site,
                                                                       Varnode fmtVn) {
        if (program == null || site == null || site.callOp == null) {
            return FormatContentFact.none();
        }
        Address callAddr = site.callOp.getSeqnum() != null ? site.callOp.getSeqnum().getTarget() : null;
        Listing listing = program.getListing();
        Instruction callIns = listing != null && callAddr != null ? listing.getInstructionAt(callAddr) : null;
        if (listing == null || callIns == null) {
            return FormatContentFact.none();
        }
        Address allocSite = findNearestMallocSite(program, callIns, 64);
        if (allocSite == null) {
            return FormatContentFact.none();
        }
        Instruction start = listing.getInstructionAt(allocSite);
        if (start == null) {
            return FormatContentFact.none();
        }
        for (int i = 0; i < 4 && start.getPrevious() != null; i++) {
            start = start.getPrevious();
        }
        Map<String, PointerAlias> regPtrs = new HashMap<>();
        Map<String, StackSlotAlias> regSlots = new HashMap<>();
        Map<Long, PointerAlias> stackSlotValues = new HashMap<>();
        Map<String, byte[]> constRegs = new HashMap<>();
        ConstantBufferTracker tracker = new ConstantBufferTracker();

        for (Instruction cursor = start; cursor != null && cursor.getAddress() != null &&
                cursor.getAddress().compareTo(callAddr) < 0; cursor = cursor.getNext()) {
            String mnemonic = cursor.getMnemonicString();
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[fmt.mov] ins=" + cursor.getAddress() + " " + cursor);
            }
            if (cursor.getAddress().equals(allocSite)) {
                regPtrs.put("RAX", new PointerAlias(0));
                constRegs.remove("RAX");
                regSlots.remove("RAX");
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[fmt.mov] seed RAX = HEAP@0");
                }
            }
            if ("LEA".equalsIgnoreCase(mnemonic) && cursor.getNumOperands() >= 2) {
                Register dst = soleRegister(cursor.getOpObjects(0));
                Long stackOff = stackAddressOffset(cursor.getOpObjects(1));
                if (dst != null && stackOff != null) {
                    regSlots.put(dst.getName(), new StackSlotAlias(stackOff));
                    regPtrs.remove(dst.getName());
                    constRegs.remove(dst.getName());
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[fmt.mov] " + dst.getName() + " = STACK@" + stackOff);
                    }
                }
                continue;
            }
            if (("ADD".equalsIgnoreCase(mnemonic) || "SUB".equalsIgnoreCase(mnemonic)) && cursor.getNumOperands() >= 2) {
                Register dst = soleRegister(cursor.getOpObjects(0));
                Scalar imm = soleScalar(cursor.getOpObjects(1));
                if (dst != null && imm != null) {
                    long delta = "SUB".equalsIgnoreCase(mnemonic) ? -imm.getSignedValue() : imm.getSignedValue();
                    StackSlotAlias slot = regSlots.get(dst.getName());
                    if (slot != null) {
                        regSlots.put(dst.getName(), new StackSlotAlias(slot.stackOffset + delta));
                        if (DebugFlags.PATCH_DEBUG) {
                            System.out.println("[fmt.mov] " + dst.getName() + " = STACK@" + (slot.stackOffset + delta));
                        }
                    }
                    PointerAlias ptr = regPtrs.get(dst.getName());
                    if (ptr != null) {
                        long merged = (long) ptr.offset + delta;
                        if (merged >= 0 && merged <= Integer.MAX_VALUE) {
                            regPtrs.put(dst.getName(), new PointerAlias((int) merged));
                            if (DebugFlags.PATCH_DEBUG) {
                                System.out.println("[fmt.mov] " + dst.getName() + " = HEAP@" + merged);
                            }
                        } else {
                            regPtrs.remove(dst.getName());
                        }
                    }
                    constRegs.remove(dst.getName());
                }
                continue;
            }
            if (!"MOV".equalsIgnoreCase(mnemonic) || cursor.getNumOperands() < 2) {
                continue;
            }
            Object[] dst = cursor.getOpObjects(0);
            Object[] src = cursor.getOpObjects(1);
            boolean dstMem = operandLooksLikeMemory(cursor, 0);
            boolean srcMem = operandLooksLikeMemory(cursor, 1);
            Register dstReg = soleRegister(dst);
            Scalar srcImm = soleScalar(src);
            if (!dstMem && dstReg != null && srcImm != null) {
                int width = Math.max(1, dstReg.getBitLength() / 8);
                constRegs.put(dstReg.getName(), littleEndianBytes(srcImm.getUnsignedValue(), width));
                regPtrs.remove(dstReg.getName());
                regSlots.remove(dstReg.getName());
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[fmt.mov] " + dstReg.getName() + " = IMM 0x" + Long.toHexString(srcImm.getUnsignedValue()));
                }
                continue;
            }
            if (!dstMem && !srcMem && dstReg != null) {
                Register srcReg = soleRegister(src);
                if (srcReg != null) {
                    copyAliasState(dstReg.getName(), srcReg.getName(), regPtrs, regSlots, constRegs);
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[fmt.mov] " + dstReg.getName() + " <- " + srcReg.getName());
                    }
                } else {
                    clearAliasState(dstReg.getName(), regPtrs, regSlots, constRegs);
                }
                continue;
            }
            if (!dstMem && srcMem && dstReg != null) {
                Register baseReg = memoryBaseRegister(src);
                Integer disp = memoryDisplacementForBase(src);
                if (baseReg == null || disp == null) {
                    clearAliasState(dstReg.getName(), regPtrs, regSlots, constRegs);
                    continue;
                }
                StackSlotAlias slotBase = regSlots.get(baseReg.getName());
                if (slotBase != null) {
                    PointerAlias reloaded = stackSlotValues.get(slotBase.stackOffset + disp.longValue());
                    if (reloaded != null) {
                        regPtrs.put(dstReg.getName(), new PointerAlias(reloaded.offset));
                        regSlots.remove(dstReg.getName());
                        constRegs.remove(dstReg.getName());
                        if (DebugFlags.PATCH_DEBUG) {
                            System.out.println("[fmt.mov] " + dstReg.getName() + " = LOAD STACK@" + (slotBase.stackOffset + disp.longValue()) + " -> HEAP@" + reloaded.offset);
                        }
                        continue;
                    }
                }
                clearAliasState(dstReg.getName(), regPtrs, regSlots, constRegs);
                continue;
            }
            if (dstMem) {
                Register baseReg = memoryBaseRegister(dst);
                Integer disp = memoryDisplacementForBase(dst);
                if (baseReg == null || disp == null) {
                    continue;
                }
                StackSlotAlias slotBase = regSlots.get(baseReg.getName());
                if (slotBase != null) {
                    Register srcReg = soleRegister(src);
                    PointerAlias storedPtr = srcReg != null ? regPtrs.get(srcReg.getName()) : null;
                    if (storedPtr != null) {
                        stackSlotValues.put(slotBase.stackOffset + disp.longValue(), new PointerAlias(storedPtr.offset));
                        if (DebugFlags.PATCH_DEBUG) {
                            System.out.println("[fmt.mov] STORE STACK@" + (slotBase.stackOffset + disp.longValue()) + " = HEAP@" + storedPtr.offset);
                        }
                    }
                    continue;
                }
                PointerAlias heapBase = regPtrs.get(baseReg.getName());
                if (heapBase == null) {
                    continue;
                }
                byte[] bytes = null;
                Register srcReg = soleRegister(src);
                if (srcReg != null) {
                    bytes = constRegs.get(srcReg.getName());
                } else if (srcImm != null) {
                    bytes = littleEndianBytes(srcImm.getUnsignedValue(), Math.max(1, srcImm.bitLength() / 8));
                }
                if (bytes == null) {
                    return FormatContentFact.unknown("printf format content is overwritten by register-backed memory store");
                }
                int writeOff = heapBase.offset + disp;
                tracker.write(writeOff, bytes);
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[fmt.mov] STORE HEAP@" + writeOff + " bytes=" + bytes.length);
                }
                if (tracker.hasKnownCStringWithoutFormat()) {
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[fmt.mov] SAFE direct const init");
                    }
                    return FormatContentFact.safe("printf format content is initialized from direct constant register stores without format token");
                }
            }
        }
        return FormatContentFact.none();
    }

    private static Address findNearestMallocSite(Program program, Instruction beforeCall, int maxBacktrack) {
        if (program == null || beforeCall == null) {
            return null;
        }
        for (Instruction cursor = beforeCall.getPrevious(), i = cursor; cursor != null && maxBacktrack-- > 0; cursor = cursor.getPrevious()) {
            String mnemonic = cursor.getMnemonicString();
            if (!"CALL".equalsIgnoreCase(mnemonic)) {
                continue;
            }
            Address target = directCallTarget(cursor);
            if (target == null) {
                continue;
            }
            Function fn = program.getFunctionManager().getFunctionAt(target);
            String name = fn != null ? fn.getName() : null;
            if (name != null) {
                String lower = name.toLowerCase();
                if (lower.contains("malloc") || lower.contains("calloc") || lower.contains("realloc")) {
                    return cursor.getAddress();
                }
            }
        }
        return null;
    }

    private static Address directCallTarget(Instruction ins) {
        if (ins == null || ins.getNumOperands() < 1) {
            return null;
        }
        Object[] objs = ins.getOpObjects(0);
        for (Object obj : objs) {
            if (obj instanceof Address addr) {
                return addr;
            }
        }
        return null;
    }

    private static void copyAliasState(String dstReg,
                                       String srcReg,
                                       Map<String, PointerAlias> regPtrs,
                                       Map<String, StackSlotAlias> regSlots,
                                       Map<String, byte[]> constRegs) {
        if (dstReg == null || srcReg == null) {
            return;
        }
        PointerAlias ptr = regPtrs.get(srcReg);
        if (ptr != null) {
            regPtrs.put(dstReg, new PointerAlias(ptr.offset));
        } else {
            regPtrs.remove(dstReg);
        }
        StackSlotAlias slot = regSlots.get(srcReg);
        if (slot != null) {
            regSlots.put(dstReg, new StackSlotAlias(slot.stackOffset));
        } else {
            regSlots.remove(dstReg);
        }
        byte[] bytes = constRegs.get(srcReg);
        if (bytes != null) {
            constRegs.put(dstReg, Arrays.copyOf(bytes, bytes.length));
        } else {
            constRegs.remove(dstReg);
        }
    }

    private static void clearAliasState(String reg,
                                        Map<String, PointerAlias> regPtrs,
                                        Map<String, StackSlotAlias> regSlots,
                                        Map<String, byte[]> constRegs) {
        if (reg == null) {
            return;
        }
        regPtrs.remove(reg);
        regSlots.remove(reg);
        constRegs.remove(reg);
    }

    private static FormatContentFact analyzeRawInstructionContent(Program program,
                                                                 PointerSliceAnalyzer sliceAnalyzer,
                                                                 PrintfCallLocator.PrintfCallSite site,
                                                                 Varnode fmtVn,
                                                                 PointerObjectIdentity fmtIdentity) {
        if (program == null || sliceAnalyzer == null || site == null || site.callOp == null ||
                fmtIdentity == null || fmtIdentity.getKind() != PointerObjectIdentity.Kind.HEAP_ALLOC ||
                fmtIdentity.getAllocSite() == null) {
            return FormatContentFact.none();
        }
        Listing listing = program.getListing();
        Address callAddr = site.callOp.getSeqnum() != null ? site.callOp.getSeqnum().getTarget() : null;
        VarnodeKey formatKey = fmtVn != null && fmtVn.isRegister() ? VarnodeKey.of(fmtVn) : null;
        Address startAddr = findRawTrackingStart(listing, site, callAddr, formatKey, fmtIdentity.getAllocSite());
        Instruction ins = listing != null && startAddr != null ? listing.getInstructionAt(startAddr) : null;
        if (listing == null || ins == null || callAddr == null) {
            return FormatContentFact.none();
        }
        VarnodeKey allocOutputKey = findHighPcodeAllocOutputKey(site.highFunction, fmtIdentity.getAllocSite());
        RawObjectFlowTracker tracker = new RawObjectFlowTracker(program, sliceAnalyzer, fmtIdentity, allocOutputKey);
        if (formatKey != null) {
            tracker.persistentPointers.put(formatKey, new PointerAlias(0));
        }
        for (Instruction cursor = ins; cursor != null && cursor.getAddress() != null &&
                cursor.getAddress().compareTo(callAddr) < 0; cursor = cursor.getNext()) {
            tracker.beginInstruction();
            for (PcodeOp raw : cursor.getPcode()) {
                tracker.apply(cursor.getAddress(), raw);
            }
        }
        return tracker.result();
    }

    private static Address findRawTrackingStart(Listing listing,
                                                PrintfCallLocator.PrintfCallSite site,
                                                Address callAddr,
                                                VarnodeKey formatKey,
                                                Address fallback) {
        if (listing == null || callAddr == null) {
            return fallback;
        }
        if (formatKey == null || site == null || site.highFunction == null || site.highFunction.getFunction() == null) {
            return fallback;
        }
        Instruction entry = listing.getInstructionAt(site.highFunction.getFunction().getEntryPoint());
        if (entry == null) {
            return fallback;
        }
        Instruction firstStore = null;
        for (Instruction cursor = entry; cursor != null && cursor.getAddress() != null &&
                cursor.getAddress().compareTo(callAddr) < 0; cursor = cursor.getNext()) {
            for (PcodeOp raw : cursor.getPcode()) {
                if (raw.getOpcode() == PcodeOp.STORE && rawAddressUsesRegister(raw.getInput(1), formatKey, new HashSet<>())) {
                    firstStore = cursor;
                    break;
                }
            }
            if (firstStore != null) {
                break;
            }
        }
        if (firstStore == null) {
            return fallback;
        }
        Instruction start = firstStore;
        for (int i = 0; i < 2 && start.getPrevious() != null; i++) {
            start = start.getPrevious();
        }
        return start.getAddress();
    }

    private static boolean rawAddressUsesRegister(Varnode vn, VarnodeKey key, Set<Varnode> seen) {
        if (vn == null || key == null || !seen.add(vn)) {
            return false;
        }
        if (key.equals(VarnodeKey.of(vn))) {
            return true;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INDIRECT:
                return rawAddressUsesRegister(def.getInput(0), key, seen);
            case PcodeOp.INT_ADD:
            case PcodeOp.INT_SUB:
            case PcodeOp.PTRADD:
            case PcodeOp.PTRSUB:
                for (int i = 0; i < def.getNumInputs(); i++) {
                    if (rawAddressUsesRegister(def.getInput(i), key, seen)) {
                        return true;
                    }
                }
                return false;
            default:
                return false;
        }
    }

    private static VarnodeKey findHighPcodeAllocOutputKey(HighFunction highFunction, Address allocSite) {
        if (highFunction == null || allocSite == null) {
            return null;
        }
        var it = highFunction.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null || op.getOpcode() != PcodeOp.CALL || op.getOutput() == null || op.getSeqnum() == null) {
                continue;
            }
            if (allocSite.equals(op.getSeqnum().getTarget())) {
                return VarnodeKey.of(op.getOutput());
            }
        }
        return null;
    }

    private static FormatContentFact classifyDirectWriteEffect(Program program,
                                                               PointerSliceAnalyzer sliceAnalyzer,
                                                               HighFunction highFunction,
                                                               PcodeOpAST op,
                                                               StorageLocation fmtStorage,
                                                               PointerObjectIdentity fmtIdentity,
                                                               ConstantBufferTracker tracker) {
        if (op == null || tracker == null) {
            return FormatContentFact.none();
        }
        DirectWriteCapture capture = switch (op.getOpcode()) {
            case PcodeOp.STORE -> captureStoreWrite(program, sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity);
            case PcodeOp.CALLOTHER -> captureCallOtherWrite(program, sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity);
            default -> null;
        };
        if (capture == null) {
            return FormatContentFact.none();
        }
        if (capture.bytes.length > 0) {
            tracker.write(capture.offset, capture.bytes);
            if (tracker.hasKnownCStringWithoutFormat()) {
                return FormatContentFact.safe("printf format content is initialized from direct constant write without format token");
            }
            return FormatContentFact.none();
        }
        return FormatContentFact.unknown("printf format content is overwritten by " + capture.reason);
    }

    private static FormatContentFact classifyWriteEffect(Program program,
                                                         PointerSliceAnalyzer sliceAnalyzer,
                                                         HighFunction highFunction,
                                                         PcodeOpAST op,
                                                         StorageLocation fmtStorage,
                                                         PointerObjectIdentity fmtIdentity,
                                                         String calleeLower) {
        if (writesConstantStringIntoTarget(program, sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, calleeLower)) {
            return FormatContentFact.safe("printf format content is initialized from constant string without format token");
        }
        if (isInputWriteToTarget(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, calleeLower)) {
            return FormatContentFact.tainted("printf format content is user-controlled");
        }
        if (isWriteLikeCallToTarget(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, calleeLower)) {
            return FormatContentFact.unknown("printf format content is overwritten by " + calleeLower);
        }
        return FormatContentFact.none();
    }

    private static boolean writesConstantStringIntoTarget(Program program,
                                                          PointerSliceAnalyzer sliceAnalyzer,
                                                          HighFunction highFunction,
                                                          PcodeOpAST op,
                                                          StorageLocation fmtStorage,
                                                          PointerObjectIdentity fmtIdentity,
                                                          String calleeLower) {
        if (!matchesTargetArg(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, 1)) {
            return false;
        }
        if (isStrcpyFamily(calleeLower)) {
            return op.getNumInputs() > 2 && isConstStringWithoutFormat(program, op.getInput(2));
        }
        if (isMemcpyFamily(calleeLower)) {
            if (op.getNumInputs() <= 3) {
                return false;
            }
            String src = readConstCString(program, op.getInput(2));
            if (src == null || containsFormatToken(src)) {
                return false;
            }
            Long n = constantUnsignedValue(op.getInput(3));
            return n != null && n >= (long) src.length() + 1L;
        }
        return false;
    }

    private static boolean isInputWriteToTarget(PointerSliceAnalyzer sliceAnalyzer,
                                                HighFunction highFunction,
                                                PcodeOpAST op,
                                                StorageLocation fmtStorage,
                                                PointerObjectIdentity fmtIdentity,
                                                String calleeLower) {
        for (Integer idx : InputSourceUtil.inputBufferArgIndices(op, calleeLower)) {
            if (matchesTargetArg(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, idx)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isWriteLikeCallToTarget(PointerSliceAnalyzer sliceAnalyzer,
                                                   HighFunction highFunction,
                                                   PcodeOpAST op,
                                                   StorageLocation fmtStorage,
                                                   PointerObjectIdentity fmtIdentity,
                                                   String calleeLower) {
        if (matchesTargetArg(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, 1) && isKnownMutableBufferCall(calleeLower)) {
            return true;
        }
        if (isScanfFamily(calleeLower)) {
            for (int i = 2; i < op.getNumInputs(); i++) {
                if (matchesTargetArg(sliceAnalyzer, highFunction, op, fmtStorage, fmtIdentity, i)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesTargetArg(PointerSliceAnalyzer sliceAnalyzer,
                                            HighFunction highFunction,
                                            PcodeOpAST op,
                                            StorageLocation expectedStorage,
                                            PointerObjectIdentity expectedIdentity,
                                            int argIndex) {
        if (sliceAnalyzer == null || op == null || argIndex <= 0 || argIndex >= op.getNumInputs()) {
            return false;
        }
        Varnode actualArg = op.getInput(argIndex);
        if (actualArg == null) {
            return false;
        }
        if (expectedIdentity != null && !expectedIdentity.isUnknown()) {
            PointerObjectIdentity actualIdentity = sliceAnalyzer.resolvePointerIdentity(highFunction, actualArg, op);
            if (expectedIdentity.sameObject(actualIdentity)) {
                return true;
            }
        }
        if (expectedStorage == null || expectedStorage.getKind() == StorageLocation.Kind.UNKNOWN) {
            return false;
        }
        StorageLocation actualStorage = sliceAnalyzer.resolveStorage(actualArg, op);
        return expectedStorage.equals(actualStorage);
    }

    private static DirectWriteCapture captureStoreWrite(Program program,
                                                        PointerSliceAnalyzer sliceAnalyzer,
                                                        HighFunction highFunction,
                                                        PcodeOpAST op,
                                                        StorageLocation expectedStorage,
                                                        PointerObjectIdentity expectedIdentity) {
        if (op == null || op.getNumInputs() < 3) {
            return null;
        }
        Integer offset = resolveTargetOffset(sliceAnalyzer, highFunction, op.getInput(1), expectedStorage, expectedIdentity, op);
        if (offset == null) {
            return null;
        }
        byte[] bytes = resolveConstantBytes(program, op.getInput(2), op.getInput(2) != null ? op.getInput(2).getSize() : 0,
                new HashSet<>(), 0);
        return new DirectWriteCapture(offset, bytes, "direct memory store");
    }

    private static DirectWriteCapture captureCallOtherWrite(Program program,
                                                            PointerSliceAnalyzer sliceAnalyzer,
                                                            HighFunction highFunction,
                                                            PcodeOpAST op,
                                                            StorageLocation expectedStorage,
                                                            PointerObjectIdentity expectedIdentity) {
        if (op == null || op.getNumInputs() < 4) {
            return null;
        }
        Integer offset = resolveTargetOffset(sliceAnalyzer, highFunction, op.getInput(1), expectedStorage, expectedIdentity, op);
        if (offset == null) {
            return null;
        }
        Long size = constantUnsignedValue(op.getInput(op.getNumInputs() - 1));
        int copySize = size != null && size > 0 && size <= MAX_TRACKED_FORMAT_BYTES ? size.intValue() : 0;
        byte[] bytes = copySize > 0
                ? resolveConstantBytes(program, op.getInput(2), copySize, new HashSet<>(), 0)
                : null;
        return new DirectWriteCapture(offset, bytes, "direct memory copy");
    }

    private static Integer resolveTargetOffset(PointerSliceAnalyzer sliceAnalyzer,
                                               HighFunction highFunction,
                                               Varnode ptrExpr,
                                               StorageLocation expectedStorage,
                                               PointerObjectIdentity expectedIdentity,
                                               PcodeOpAST contextOp) {
        if (sliceAnalyzer == null || ptrExpr == null || highFunction == null) {
            return null;
        }
        if (expectedIdentity != null && !expectedIdentity.isUnknown()) {
            Integer idOffset = resolveObjectOffset(sliceAnalyzer, highFunction, ptrExpr, expectedIdentity, contextOp, new HashSet<>(), 0);
            if (idOffset != null) {
                return idOffset;
            }
        }
        if (expectedStorage != null && expectedStorage.getKind() != StorageLocation.Kind.UNKNOWN) {
            StorageLocation actualStorage = sliceAnalyzer.resolveStorage(ptrExpr, contextOp);
            if (expectedStorage.equals(actualStorage)) {
                return 0;
            }
        }
        return null;
    }

    private static Integer resolveObjectOffset(PointerSliceAnalyzer sliceAnalyzer,
                                               HighFunction highFunction,
                                               Varnode ptrExpr,
                                               PointerObjectIdentity expectedIdentity,
                                               PcodeOpAST contextOp,
                                               Set<Varnode> seen,
                                               int depth) {
        if (sliceAnalyzer == null || highFunction == null || ptrExpr == null || expectedIdentity == null ||
                expectedIdentity.isUnknown() || depth > 32 || !seen.add(ptrExpr)) {
            return null;
        }
        PointerObjectIdentity current = sliceAnalyzer.resolvePointerIdentity(highFunction, ptrExpr, contextOp);
        if (expectedIdentity.sameObject(current)) {
            return 0;
        }
        PcodeOp def = ptrExpr.getDef();
        if (def == null) {
            return null;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_SEXT:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INDIRECT:
                return resolveObjectOffset(sliceAnalyzer, highFunction, def.getInput(0), expectedIdentity,
                        contextOpFrom(def, contextOp), seen, depth + 1);
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRSUB:
            case PcodeOp.PTRADD:
            case PcodeOp.INT_SUB: {
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Varnode in = def.getInput(i);
                    Integer base = resolveObjectOffset(sliceAnalyzer, highFunction, in, expectedIdentity,
                            contextOpFrom(def, contextOp), seen, depth + 1);
                    if (base == null) {
                        continue;
                    }
                    long delta = constantDeltaForPointerExpr(def, i);
                    if (delta == Long.MIN_VALUE) {
                        return null;
                    }
                    long merged = base + delta;
                    if (merged < 0 || merged > Integer.MAX_VALUE) {
                        return null;
                    }
                    return (int) merged;
                }
                return null;
            }
            default:
                return null;
        }
    }

    private static long constantDeltaForPointerExpr(PcodeOp def, int matchedInput) {
        if (def == null) {
            return Long.MIN_VALUE;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_SEXT, PcodeOp.INT_ZEXT, PcodeOp.INDIRECT -> 0L;
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> {
                Varnode other = def.getNumInputs() > 1 ? def.getInput(matchedInput == 0 ? 1 : 0) : null;
                Long c = other != null ? constantUnsignedValue(other) : null;
                yield c != null ? c : Long.MIN_VALUE;
            }
            case PcodeOp.INT_SUB -> {
                if (matchedInput != 0 || def.getNumInputs() < 2) {
                    yield Long.MIN_VALUE;
                }
                Long c = constantUnsignedValue(def.getInput(1));
                yield c != null ? -c : Long.MIN_VALUE;
            }
            case PcodeOp.PTRADD -> {
                if (matchedInput != 0 || def.getNumInputs() < 3) {
                    yield Long.MIN_VALUE;
                }
                Long idx = constantUnsignedValue(def.getInput(1));
                Long scale = constantUnsignedValue(def.getInput(2));
                yield idx != null && scale != null ? idx * scale : Long.MIN_VALUE;
            }
            default -> Long.MIN_VALUE;
        };
    }

    private static byte[] resolveConstantBytes(Program program,
                                               Varnode vn,
                                               int width,
                                               Set<Varnode> seen,
                                               int depth) {
        if (vn == null || width <= 0 || width > MAX_TRACKED_FORMAT_BYTES || depth > 32 || !seen.add(vn)) {
            return null;
        }
        if (vn.isConstant()) {
            return littleEndianBytes(vn.getOffset(), Math.min(width, vn.getSize() > 0 ? vn.getSize() : width));
        }
        String cstr = readConstCString(program, vn);
        if (cstr != null) {
            byte[] ascii = (cstr + "\0").getBytes(StandardCharsets.US_ASCII);
            return Arrays.copyOf(ascii, Math.min(width, ascii.length));
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        return switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_SEXT, PcodeOp.INT_ZEXT, PcodeOp.INDIRECT ->
                    resolveConstantBytes(program, def.getInput(0), width, seen, depth + 1);
            case PcodeOp.SUBPIECE -> resolveSubpieceBytes(program, def, width, seen, depth + 1);
            case PcodeOp.PIECE -> resolvePieceBytes(program, def, width, seen, depth + 1);
            default -> null;
        };
    }

    private static byte[] resolveSubpieceBytes(Program program,
                                               PcodeOp def,
                                               int width,
                                               Set<Varnode> seen,
                                               int depth) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        byte[] whole = resolveConstantBytes(program, def.getInput(0), MAX_TRACKED_FORMAT_BYTES, seen, depth + 1);
        Long skip = constantUnsignedValue(def.getInput(1));
        if (whole == null || skip == null || skip < 0 || skip >= whole.length) {
            return null;
        }
        int off = skip.intValue();
        int take = Math.min(width, whole.length - off);
        return take > 0 ? Arrays.copyOfRange(whole, off, off + take) : null;
    }

    private static byte[] resolvePieceBytes(Program program,
                                            PcodeOp def,
                                            int width,
                                            Set<Varnode> seen,
                                            int depth) {
        if (def == null || def.getNumInputs() < 2) {
            return null;
        }
        byte[] hi = resolveConstantBytes(program, def.getInput(0), def.getInput(0).getSize(), seen, depth + 1);
        byte[] lo = resolveConstantBytes(program, def.getInput(1), def.getInput(1).getSize(), seen, depth + 1);
        if (hi == null || lo == null) {
            return null;
        }
        byte[] merged = new byte[Math.min(width, hi.length + lo.length)];
        int pos = 0;
        for (int i = lo.length - 1; i >= 0 && pos < merged.length; i--) {
            merged[pos++] = lo[i];
        }
        for (int i = hi.length - 1; i >= 0 && pos < merged.length; i--) {
            merged[pos++] = hi[i];
        }
        return pos == merged.length ? merged : Arrays.copyOf(merged, pos);
    }

    private static byte[] littleEndianBytes(long value, int width) {
        if (width <= 0 || width > MAX_TRACKED_FORMAT_BYTES) {
            return null;
        }
        byte[] out = new byte[width];
        for (int i = 0; i < width; i++) {
            out[i] = (byte) ((value >>> (8 * i)) & 0xff);
        }
        return out;
    }

    private static Register resolveRegister(Program program, Varnode vn) {
        if (program == null || vn == null || !vn.isRegister() || vn.getAddress() == null) {
            return null;
        }
        Register reg = program.getRegister(vn.getAddress(), vn.getSize());
        if (reg != null) {
            return reg;
        }
        if (program.getLanguage() != null) {
            reg = program.getLanguage().getRegister(vn.getAddress(), vn.getSize());
            if (reg != null) {
                return reg;
            }
        }
        return program.getRegister(vn.getAddress());
    }

    private static Register soleRegister(Object[] objs) {
        if (objs == null || objs.length != 1 || !(objs[0] instanceof Register reg)) {
            return null;
        }
        return reg;
    }

    private static Register memoryBaseRegister(Object[] objs) {
        if (objs == null || objs.length == 0) {
            return null;
        }
        Register base = null;
        for (Object obj : objs) {
            if (!(obj instanceof Register reg)) {
                continue;
            }
            if (base != null && !base.getName().equals(reg.getName())) {
                return null;
            }
            base = reg;
        }
        return base;
    }

    private static Scalar soleScalar(Object[] objs) {
        if (objs == null || objs.length != 1 || !(objs[0] instanceof Scalar scalar)) {
            return null;
        }
        return scalar;
    }

    private static Integer memoryDisplacementForBase(Object[] objs, Register base) {
        if (objs == null || objs.length == 0 || base == null) {
            return null;
        }
        Register seenBase = null;
        long disp = 0;
        for (Object obj : objs) {
            if (obj instanceof Register reg) {
                seenBase = reg;
            } else if (obj instanceof Scalar scalar) {
                disp += scalar.getSignedValue();
            }
        }
        if (seenBase == null || !base.getName().equals(seenBase.getName())) {
            return null;
        }
        if (disp < 0 || disp > Integer.MAX_VALUE) {
            return null;
        }
        return (int) disp;
    }

    private static Integer memoryDisplacementForBase(Object[] objs) {
        if (objs == null || objs.length == 0) {
            return null;
        }
        long disp = 0;
        boolean sawAny = false;
        for (Object obj : objs) {
            if (obj instanceof Scalar scalar) {
                disp += scalar.getSignedValue();
                sawAny = true;
            } else if (obj instanceof Register) {
                sawAny = true;
            }
        }
        if (!sawAny || disp < Integer.MIN_VALUE || disp > Integer.MAX_VALUE) {
            return null;
        }
        return (int) disp;
    }

    private static Long stackAddressOffset(Object[] objs) {
        if (objs == null || objs.length == 0) {
            return null;
        }
        Register base = null;
        long disp = 0;
        for (Object obj : objs) {
            if (obj instanceof Register reg) {
                String name = reg.getName();
                if ("RSP".equalsIgnoreCase(name) || "ESP".equalsIgnoreCase(name) ||
                        "RBP".equalsIgnoreCase(name) || "EBP".equalsIgnoreCase(name)) {
                    base = reg;
                }
            } else if (obj instanceof Scalar scalar) {
                disp += scalar.getSignedValue();
            }
        }
        return base != null ? disp : null;
    }

    private static boolean operandLooksLikeMemory(Instruction ins, int operandIndex) {
        if (ins == null || operandIndex < 0 || operandIndex >= ins.getNumOperands()) {
            return false;
        }
        String rep = ins.getDefaultOperandRepresentation(operandIndex);
        if (rep != null && rep.indexOf('[') >= 0) {
            return true;
        }
        Object[] objs = ins.getOpObjects(operandIndex);
        if (objs != null && objs.length > 1 && memoryBaseRegister(objs) != null && memoryDisplacementForBase(objs) != null) {
            return true;
        }
        String[] rendered = renderedOperands(ins);
        return operandIndex < rendered.length && rendered[operandIndex].indexOf('[') >= 0;
    }

    private static String[] renderedOperands(Instruction ins) {
        if (ins == null) {
            return new String[0];
        }
        String text = ins.toString();
        String mnemonic = ins.getMnemonicString();
        if (text == null || mnemonic == null || mnemonic.isBlank()) {
            return new String[0];
        }
        int mnemonicAt = text.indexOf(mnemonic);
        if (mnemonicAt < 0) {
            return new String[0];
        }
        String ops = text.substring(mnemonicAt + mnemonic.length()).trim();
        if (ops.isEmpty()) {
            return new String[0];
        }
        return ops.split("\\s*,\\s*");
    }

    private static PcodeOpAST contextOpFrom(PcodeOp def, PcodeOpAST fallback) {
        return def instanceof PcodeOpAST ast ? ast : fallback;
    }

    private static String inferFormatLocationKind(StorageLocation storage,
                                                  PointerObjectIdentity identity,
                                                  Address resolvedAddr) {
        if (storage != null) {
            if (storage.getKind() == StorageLocation.Kind.STACK) {
                return "STACK";
            }
            if (storage.getKind() == StorageLocation.Kind.GLOBAL || storage.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
                return "GLOBAL";
            }
            if (storage.getKind() == StorageLocation.Kind.GLOBAL_PTR || storage.getKind() == StorageLocation.Kind.FIELD) {
                return "HEAP";
            }
        }
        if (identity != null) {
            if (identity.getKind() == PointerObjectIdentity.Kind.HEAP_ALLOC) {
                return "HEAP";
            }
            if (identity.getKind() == PointerObjectIdentity.Kind.STORAGE_SLOT) {
                StorageLocation slot = identity.getSlot();
                if (slot != null) {
                    if (slot.getKind() == StorageLocation.Kind.STACK) {
                        return "STACK";
                    }
                    if (slot.getKind() == StorageLocation.Kind.GLOBAL || slot.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
                        return "GLOBAL";
                    }
                    if (slot.getKind() == StorageLocation.Kind.GLOBAL_PTR || slot.getKind() == StorageLocation.Kind.FIELD) {
                        return "HEAP";
                    }
                }
            }
        }
        return resolvedAddr != null ? "GLOBAL" : "UNKNOWN";
    }

    private static boolean isConstStringWithoutFormat(Program program, Varnode vn) {
        String s = readConstCString(program, vn);
        return s != null && !containsFormatToken(s);
    }

    private static String readConstCString(Program program, Varnode vn) {
        PrintfAutoPatcher.ConstCStringCheck c = PrintfAutoPatcher.isProvenConstCString(program, vn);
        if (c == null || !c.ok || c.address == null) {
            return null;
        }
        return readCString(program, c.address, 256);
    }

    private static String readCString(Program program, Address addr, int max) {
        if (program == null || addr == null || max <= 0) {
            return null;
        }
        try {
            byte[] b = new byte[max];
            int n = program.getMemory().getBytes(addr, b);
            if (n <= 0) {
                return null;
            }
            int end = -1;
            for (int i = 0; i < n; i++) {
                if (b[i] == 0) {
                    end = i;
                    break;
                }
            }
            if (end < 0) {
                return null;
            }
            return new String(b, 0, end, StandardCharsets.US_ASCII);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean containsFormatToken(String s) {
        return s != null && s.indexOf('%') >= 0;
    }

    private static Long constantUnsignedValue(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        return vn.getOffset();
    }

    private static boolean isStrcpyFamily(String calleeLower) {
        return startsWithBaseName(calleeLower, "strcpy") || startsWithBaseName(calleeLower, "strncpy");
    }

    private static boolean isMemcpyFamily(String calleeLower) {
        return startsWithBaseName(calleeLower, "memcpy") || startsWithBaseName(calleeLower, "memmove");
    }

    private static boolean isScanfFamily(String calleeLower) {
        return startsWithBaseName(calleeLower, "scanf") ||
                startsWithBaseName(calleeLower, "fscanf") ||
                startsWithBaseName(calleeLower, "sscanf");
    }

    private static boolean isKnownMutableBufferCall(String calleeLower) {
        return isStrcpyFamily(calleeLower) ||
                isMemcpyFamily(calleeLower) ||
                startsWithBaseName(calleeLower, "strcat") ||
                startsWithBaseName(calleeLower, "strncat") ||
                startsWithBaseName(calleeLower, "memset") ||
                startsWithBaseName(calleeLower, "sprintf") ||
                startsWithBaseName(calleeLower, "snprintf") ||
                startsWithBaseName(calleeLower, "vsprintf") ||
                startsWithBaseName(calleeLower, "vsnprintf") ||
                startsWithBaseName(calleeLower, "gets") ||
                startsWithBaseName(calleeLower, "fgets") ||
                startsWithBaseName(calleeLower, "read") ||
                startsWithBaseName(calleeLower, "recv") ||
                isScanfFamily(calleeLower);
    }

    private static boolean startsWithBaseName(String calleeLower, String base) {
        if (calleeLower == null || base == null) {
            return false;
        }
        return calleeLower.equals(base) ||
                calleeLower.equals(base + "@plt") ||
                calleeLower.startsWith(base + "@") ||
                calleeLower.startsWith(base + "@@");
    }

    private static String normalizeCallName(String name) {
        if (name == null) {
            return null;
        }
        String n = name.toLowerCase();
        while (n.startsWith("__")) {
            n = n.substring(1);
        }
        if (n.startsWith("_")) {
            n = n.substring(1);
        }
        if (n.startsWith("isoc99_")) {
            n = n.substring("isoc99_".length());
        }
        if (n.startsWith("isoc23_")) {
            n = n.substring("isoc23_".length());
        }
        return n;
    }

    private static String resolveCallName(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        return callee != null ? callee.getName() : null;
    }

    private static boolean sameInstruction(SequenceNumber a, SequenceNumber b) {
        if (a == null || b == null) {
            return false;
        }
        Address at = a.getTarget();
        Address bt = b.getTarget();
        return at != null && at.equals(bt);
    }

    private static final class ResolvedAddress {
        final Address address;
        final String proof;

        ResolvedAddress(Address address, String proof) {
            this.address = address;
            this.proof = proof;
        }
    }

    /**
     * PRINTF-only rule: treat {@code PTRSUB(0, const C)} as an absolute/global address.
     * This is common in Ghidra pcode for RIP-relative/global references.
     */
    private static ResolvedAddress resolvePrintfFormatAddress(Program program, Varnode fmtVn) {
        if (program == null || fmtVn == null) {
            return new ResolvedAddress(null, null);
        }
        PcodeOp def = fmtVn.getDef();
        if (def != null && def.getOpcode() == PcodeOp.PTRSUB && def.getNumInputs() >= 2) {
            Varnode in0 = def.getInput(0);
            Varnode in1 = def.getInput(1);
            if (in0 != null && in0.isConstant() && in0.getOffset() == 0 &&
                    in1 != null && in1.isConstant()) {
                long c = in1.getOffset();
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[fmt] format_def = PTRSUB(0, 0x" + Long.toHexString(c) + ")");
                }
                Address abs = program.getAddressFactory().getDefaultAddressSpace().getAddress(c);
                if (abs != null && program.getMemory() != null && program.getMemory().getBlock(abs) != null) {
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[fmt] applying abs-ptrsub rule -> GLOBAL " + fmt(abs));
                    }
                    return new ResolvedAddress(abs, "ptrsub_abs_addr");
                }
                Address imageBase = program.getImageBase();
                if (imageBase != null) {
                    try {
                        Address rebased = imageBase.add(c);
                        if (program.getMemory() != null && program.getMemory().getBlock(rebased) != null) {
                            if (DebugFlags.PATCH_DEBUG) {
                                System.out.println("[fmt] applying abs-ptrsub rule -> GLOBAL " + fmt(rebased));
                            }
                            return new ResolvedAddress(rebased, "ptrsub_abs_addr");
                        }
                    } catch (RuntimeException ignored) {
                        // fall through
                    }
                }
                Address fallback = resolveConstAddress(program, fmtVn, 0, new HashSet<>());
                if (fallback != null) {
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[fmt] applying abs-ptrsub rule -> GLOBAL " + fmt(fallback));
                    }
                    return new ResolvedAddress(fallback, "ptrsub_abs_addr");
                }
            }
        }
        Address a = resolveConstAddress(program, fmtVn, 0, new HashSet<>());
        return new ResolvedAddress(a, a != null ? "pcode" : null);
    }

    private static final class CalleeInfo {
        final CalleeKind kind;
        final String calleeName;
        final int formatArgIndex;

        CalleeInfo(CalleeKind kind, String calleeName, int formatArgIndex) {
            this.kind = kind;
            this.calleeName = calleeName;
            this.formatArgIndex = formatArgIndex;
        }
    }

    private static CalleeInfo resolveCallee(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Address target = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (target == null) {
            return null;
        }
        Function callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null) {
            return null;
        }
        String name = callee.getName();
        if (name == null) {
            return null;
        }
        String n = name.toLowerCase();
        if (isPrintfChkName(n)) {
            // __printf_chk(int flag, const char *format, ...)
            return new CalleeInfo(CalleeKind.PRINTF_CHK, name, 2);
        }
        if (isPrintfName(n)) {
            // printf(const char *format, ...)
            return new CalleeInfo(CalleeKind.PRINTF, name, 1);
        }
        return null;
    }

    private static boolean isPrintfName(String lowerName) {
        if (lowerName == null) {
            return false;
        }
        if ("printf".equals(lowerName) || "_printf".equals(lowerName)) {
            return true;
        }
        if (lowerName.startsWith("printf@") || lowerName.startsWith("printf@@") ||
                lowerName.startsWith("_printf@") || lowerName.startsWith("_printf@@")) {
            return true;
        }
        return lowerName.contains("printf@plt") || lowerName.contains("_printf@plt");
    }

    private static boolean isPrintfChkName(String lowerName) {
        if (lowerName == null) {
            return false;
        }
        if ("__printf_chk".equals(lowerName) || "___printf_chk".equals(lowerName)) {
            return true;
        }
        if (lowerName.startsWith("__printf_chk@") || lowerName.startsWith("__printf_chk@@") ||
                lowerName.startsWith("___printf_chk@") || lowerName.startsWith("___printf_chk@@")) {
            return true;
        }
        return lowerName.contains("__printf_chk@plt") || lowerName.contains("___printf_chk@plt");
    }

    private static Address operandReferenceFallback(Program program, Varnode fmtVn) {
        if (program == null || fmtVn == null) {
            return null;
        }
        PcodeOpAST def = (fmtVn.getDef() instanceof PcodeOpAST) ? (PcodeOpAST) fmtVn.getDef() : null;
        Address at = def != null && def.getSeqnum() != null ? def.getSeqnum().getTarget() : null;
        if (at == null) {
            return null;
        }
        Listing listing = program.getListing();
        Instruction ins = listing != null ? listing.getInstructionAt(at) : null;
        if (ins == null) {
            return null;
        }
        Set<Address> addrs = new LinkedHashSet<>();
        int nOps = ins.getNumOperands();
        for (int i = 0; i < nOps; i++) {
            Reference[] refs;
            try {
                refs = ins.getOperandReferences(i);
            } catch (Throwable ignored) {
                continue;
            }
            if (refs == null) {
                continue;
            }
            for (Reference r : refs) {
                if (r == null) {
                    continue;
                }
                RefType rt = r.getReferenceType();
                Address to = r.getToAddress();
                if (to == null || to.getAddressSpace() == null) {
                    continue;
                }
                if (!to.getAddressSpace().isMemorySpace() || to.getAddressSpace().isStackSpace()) {
                    continue;
                }
                // Be permissive: different loaders/architectures tag LEA/MOV-immediate references differently.
                if (rt != null && (rt.isData() || rt.isRead() || rt.isWrite() || rt.isIndirect())) {
                    addrs.add(to);
                    continue;
                }
                addrs.add(to);
            }
        }
        if (addrs.size() == 1) {
            return addrs.iterator().next();
        }
        return null;
    }

    private static String fmt(Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }

    private static Address resolveConstAddress(Program program, Varnode vn, int depth, Set<Varnode> seen) {
        if (program == null || vn == null || depth > 24 || !seen.add(vn)) {
            return null;
        }
        Address direct = vn.getAddress();
        if (direct != null && direct.getAddressSpace() != null && direct.getAddressSpace().isMemorySpace()) {
            return direct;
        }
        if (vn.isConstant()) {
            long off = vn.getOffset();
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
        }
        if (vn.getDef() == null) {
            return null;
        }
        int opc = vn.getDef().getOpcode();
        switch (opc) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                return resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRSUB: {
                Address base = resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
                Varnode add = vn.getDef().getNumInputs() > 1 ? vn.getDef().getInput(1) : null;
                if (base == null || add == null || !add.isConstant()) {
                    return null;
                }
                long next = base.getOffset() + add.getOffset();
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(next);
            }
            case PcodeOp.PTRADD: {
                if (vn.getDef().getNumInputs() < 3) {
                    return null;
                }
                Address base = resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
                Varnode idx = vn.getDef().getInput(1);
                Varnode size = vn.getDef().getInput(2);
                if (base == null || idx == null || size == null || !idx.isConstant() || !size.isConstant()) {
                    return null;
                }
                long next = base.getOffset() + idx.getOffset() * size.getOffset();
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(next);
            }
            default:
                return null;
        }
    }

    private static String safeName(String s) {
        return s == null ? "unknown" : s;
    }

    private static String blockName(Program program, Address a) {
        if (program == null || a == null) {
            return null;
        }
        Memory mem = program.getMemory();
        if (mem == null || !mem.contains(a)) {
            return null;
        }
        MemoryBlock block = mem.getBlock(a);
        return block != null ? safeName(block.getName()) : null;
    }

    private static String perms(Program program, Address a) {
        if (program == null || a == null) {
            return null;
        }
        Memory mem = program.getMemory();
        if (mem == null || !mem.contains(a)) {
            return null;
        }
        MemoryBlock block = mem.getBlock(a);
        return block != null ? perms(block) : null;
    }

    private static String perms(MemoryBlock block) {
        StringBuilder sb = new StringBuilder();
        sb.append(block.isRead() ? "R" : "-");
        sb.append(block.isWrite() ? "W" : "-");
        sb.append(block.isExecute() ? "X" : "-");
        return sb.toString();
    }
}
