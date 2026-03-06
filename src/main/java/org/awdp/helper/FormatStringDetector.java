package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

import java.util.HashSet;
import java.util.LinkedHashSet;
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
        boolean simpleRewriteEligible = (callee.kind == CalleeKind.PRINTF) && fmtIsPointerTyped && !constFmt.ok;

        StorageLocation storage = sliceAnalyzer.resolveStorage(fmtVn, callOp);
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

        // If eligible, mark as definite+writable so the existing pipeline will produce a patch plan.
        // This is safe because the rewrite replaces attacker-controlled format parsing with "%s".
        if (simpleRewriteEligible) {
            writable = true;
            definite = true;
            if (storage != null) {
                if (storage.getKind() == StorageLocation.Kind.STACK) {
                    locKind = "STACK";
                } else if (storage.getKind() == StorageLocation.Kind.GLOBAL_PTR) {
                    locKind = "HEAP";
                }
            }
            if (resolvedAddr != null) {
                locKind = "GLOBAL";
            }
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
