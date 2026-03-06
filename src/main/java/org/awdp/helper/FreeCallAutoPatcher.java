package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.Msg;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * Builds and applies an ELF patch that:
 * - redirects a call-site to injected shellcode inside .eh_frame
 * - calls free(ptr)
 * - clears the originating global array slot (slot = 0)
 * - resumes original control flow
 *
 * <p>All patching is conservative and aborts on any ambiguity:
 * - only ELF64 little-endian x86-64 is supported
 * - .eh_frame must exist and contain enough verified zero-padding after the final record
 * - the jmp/call rel32 ranges must be in-range
 * - the slot index must be in a physical 64-bit register
 */
public final class FreeCallAutoPatcher {
    private static final int MAX_BACKWARD_INSNS = Integer.parseInt(System.getProperty("dangling.patch.window", "20"));

    /**
     * Attempts to build a PatchPlan for a given free() call site and resolved storage.
     * Returns null when the call site is unpatchable per the strict rules.
     */
    public PatchPlan buildPatchPlan(Program program, File originalElf, FreeCallLocator.FreeCallSite site, StorageLocation storage) {
        return buildPatchAttempt(program, originalElf, site, storage).plan;
    }

    public PatchAttemptResult buildPatchResult(Program program,
                                               File originalElf,
                                               FreeCallLocator.FreeCallSite site,
                                               StorageLocation storage) {
        PatchAttempt attempt = buildPatchAttempt(program, originalElf, site, storage);
        return attempt != null ? PatchAttemptResult.of(attempt.plan, attempt.reason) : PatchAttemptResult.of(null, "patch_attempt_null");
    }
    static ArenaCostEstimate estimateArenaBytes(File currentElf,
                                               ElfBinary elf,
                                               ElfBinary.Section ehFrame,
                                               EhFramePatchArena.ArenaBounds bounds,
                                               PatchPlan plan) {
        if (currentElf == null || elf == null || ehFrame == null || plan == null) {
            return null;
        }
        // Only arena-consuming plans.
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM) {
            return new ArenaCostEstimate(0, 0, 0, 0, 0, true, true, true, 0, 0);
        }
        // Special-case: merged GLOBAL_PTR clear-after-free plans are applied as a single arena entry
        // containing multiple independent stubs (one per original candidate).
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR && plan.clearWidthBytes == 8) {
            int payloadSize;
            try {
                payloadSize = dryRunMergedGlobalPtrPayloadSize(plan);
            } catch (Exception ex) {
                return null;
            }
            if (payloadSize <= 0) {
                return null;
            }
            return estimateSingleEntryArenaBytes(currentElf, ehFrame, bounds, payloadSize);
        }

        int bodySize;
        try {
            bodySize = dryRunShellcodeSize(plan);
        } catch (Exception ex) {
            return null;
        }
        if (bodySize <= 0) {
            return null;
        }
        long instanceId = PatchChainManager.patchInstanceId(plan);
        return PatchChainManager.estimateChainedArenaBytes(currentElf, elf, ehFrame, bounds,
                plan.hookElfVaddr, plan.resumeElfVaddr, instanceId, bodySize);
    }

    private static ArenaCostEstimate estimateSingleEntryArenaBytes(File currentElf,
                                                                   ElfBinary.Section ehFrame,
                                                                   EhFramePatchArena.ArenaBounds bounds,
                                                                   int payloadSize) {
        if (currentElf == null || ehFrame == null || payloadSize <= 0) {
            return null;
        }
        try (FileChannel ch = FileChannel.open(currentElf.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.ArenaInspection ins = EhFramePatchArena.inspect(ch, ehFrame, bounds);
            if (ins.corrupt) {
                return null;
            }
            int start = ins.headerPresent ? ins.patchSize : 8;
            int entryOff = (start + 15) & ~15;
            int alignWaste = Math.max(0, entryOff - start);
            long endL = (long) entryOff + 16L + (long) payloadSize;
            if (endL > Integer.MAX_VALUE) {
                return null;
            }
            int end = (int) endL;
            int total = end - start;
            // Represent this as "bodyBytes" (single entry) with no dispatcher/node.
            return new ArenaCostEstimate(total, 0, total, 0, alignWaste,
                    true, false, true, start, end);
        } catch (Exception ex) {
            return null;
        }
    }

    private static int dryRunMergedGlobalPtrPayloadSize(PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        // Merged plan uses multiple independent "global ptr" stubs inside a single entry.
        PatchPlan[] cands = plan.mergedCandidates;
        int n = (cands != null && cands.length > 0) ? cands.length : 1;
        int stubLen = X64Shellcode.buildGlobalPtr(0, 0, 0, 0).length;
        return stubLen * n;
    }
    private static int dryRunShellcodeSize(PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        long shellVaddr = 0;
        long freeVaddr = plan.freeElfVaddr;
        if (plan.mode == PatchPlan.StoreClearMode.BY_BASE_OFFSET) {
            if (plan.storeBaseRegister == null) {
                throw new IOException("missing storeBaseRegister");
            }
            int storeBaseNum = X64.regNumber(plan.storeBaseRegister.getName());
            if (storeBaseNum < 0 || storeBaseNum == X64.RSP) {
                throw new IOException("unsupported storeBaseRegister");
            }
            if (storeBaseNum == X64Shellcode.SCRATCH_R11) {
                throw new IOException("storeBaseRegister conflicts with r11 scratch");
            }
            return X64Shellcode.buildBaseOffsetChained(shellVaddr, freeVaddr, storeBaseNum, plan.storeSymbolElfVaddr).length;
        }
        if (plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            if (plan.clearWidthBytes != 8) {
                throw new IOException("unsupported clearWidthBytes");
            }
            // Non-chained stub (single entry) is used for budgeting/merge optimization.
            return X64Shellcode.buildGlobalPtr(shellVaddr, freeVaddr, plan.resumeElfVaddr, plan.globalPtrElfVaddr).length;
        }
        if (plan.mode == PatchPlan.StoreClearMode.BY_STACK_INDEX) {
            if (plan.idxWidthBits != 32) {
                throw new IOException("unsupported idxWidthBits");
            }
            return X64Shellcode.buildStackIndexChained(shellVaddr, freeVaddr, plan.rbpDisp, plan.scale, plan.baseSymbolElfVaddr).length;
        }

        if (plan.idxLiveRegister == null) {
            throw new IOException("missing idxLiveRegister");
        }
        int idxRegNum = X64.regNumber(plan.idxLiveRegister.getName());
        if (idxRegNum < 0 || idxRegNum == X64.RSP) {
            throw new IOException("unsupported idxLiveRegister");
        }
        ScratchChoice scratch = X64Shellcode.chooseScratchForIndex(idxRegNum);
        if (!scratch.ok) {
            throw new IOException("cannot select scratch register");
        }
        return X64Shellcode.buildIndexChained(shellVaddr, freeVaddr, plan.globalBaseAddress,
                idxRegNum, plan.scale, scratch.regNum).length;
    }

    // ---- UI/debug preview helpers (package-private) ----

    static int previewChainedBodySizeBytes(PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        if (plan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR) {
            throw new IOException("unsupported kind for chained preview");
        }
        if (plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            throw new IOException("BY_GLOBAL_PTR is not a chained body");
        }
        return dryRunShellcodeSize(plan);
    }

    static byte[] previewChainedBodyBytes(PatchPlan plan, long shellVaddr) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        if (plan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR) {
            throw new IOException("unsupported kind for chained preview");
        }
        long freeVaddr = plan.freeElfVaddr;

        if (plan.mode == PatchPlan.StoreClearMode.BY_BASE_OFFSET) {
            if (plan.storeBaseRegister == null) {
                throw new IOException("missing storeBaseRegister");
            }
            int storeBaseNum = X64.regNumber(plan.storeBaseRegister.getName());
            if (storeBaseNum < 0 || storeBaseNum == X64.RSP) {
                throw new IOException("unsupported storeBaseRegister");
            }
            if (storeBaseNum == X64Shellcode.SCRATCH_R11) {
                throw new IOException("storeBaseRegister conflicts with r11 scratch");
            }
            return X64Shellcode.buildBaseOffsetChained(shellVaddr, freeVaddr, storeBaseNum, plan.storeSymbolElfVaddr);
        }
        if (plan.mode == PatchPlan.StoreClearMode.BY_STACK_INDEX) {
            if (plan.idxWidthBits != 32) {
                throw new IOException("unsupported idxWidthBits");
            }
            return X64Shellcode.buildStackIndexChained(shellVaddr, freeVaddr, plan.rbpDisp, plan.scale, plan.baseSymbolElfVaddr);
        }
        if (plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            throw new IOException("BY_GLOBAL_PTR is not a chained body");
        }

        if (plan.idxLiveRegister == null) {
            throw new IOException("missing idxLiveRegister");
        }
        int idxRegNum = X64.regNumber(plan.idxLiveRegister.getName());
        if (idxRegNum < 0 || idxRegNum == X64.RSP) {
            throw new IOException("unsupported idxLiveRegister");
        }
        ScratchChoice scratch = X64Shellcode.chooseScratchForIndex(idxRegNum);
        if (!scratch.ok) {
            throw new IOException("cannot select scratch register");
        }
        return X64Shellcode.buildIndexChained(shellVaddr, freeVaddr, plan.globalBaseAddress,
                idxRegNum, plan.scale, scratch.regNum);
    }

    static int previewGlobalPtrBodySizeBytes(PatchPlan plan) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        if (plan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR || plan.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            throw new IOException("unsupported kind/mode for GLOBAL_PTR preview");
        }
        if (plan.clearWidthBytes != 8) {
            throw new IOException("unsupported clearWidthBytes");
        }
        PatchPlan[] cands = plan.mergedCandidates;
        int n = (cands != null && cands.length >= 2) ? cands.length : 1;
        int stubLen = X64Shellcode.buildGlobalPtr(0, 0, 0, 0).length;
        return stubLen * n;
    }

    static byte[] previewGlobalPtrBodyBytes(PatchPlan plan, long shellVaddr) throws IOException {
        if (plan == null) {
            throw new IOException("missing plan");
        }
        if (plan.kind != PatchPlan.Kind.FREE_SLOT_CLEAR || plan.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            throw new IOException("unsupported kind/mode for GLOBAL_PTR preview");
        }
        if (plan.clearWidthBytes != 8) {
            throw new IOException("unsupported clearWidthBytes");
        }
        long freeVaddr = plan.freeElfVaddr;
        PatchPlan[] cands = plan.mergedCandidates;
        if (cands != null && cands.length >= 2) {
            int payloadSize = previewGlobalPtrBodySizeBytes(plan);
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(payloadSize);
            for (int i = 0; i < cands.length; i++) {
                PatchPlan p = cands[i];
                long stubVaddr = shellVaddr + out.size();
                byte[] stub = X64Shellcode.buildGlobalPtr(stubVaddr, freeVaddr, p.resumeElfVaddr, p.globalPtrElfVaddr);
                out.write(stub);
            }
            return out.toByteArray();
        }
        return X64Shellcode.buildGlobalPtr(shellVaddr, freeVaddr, plan.resumeElfVaddr, plan.globalPtrElfVaddr);
    }

    public PatchAttempt buildPatchAttempt(Program program, File originalElf, FreeCallLocator.FreeCallSite site, StorageLocation storage) {
        Address callAddressForSummary = site != null ? site.getAddress() : null;
        PatchAttempt early = null;
        if (program == null || originalElf == null || site == null || storage == null) {
            early = PatchAttempt.fail("missing input");
            return debugDecision(callAddressForSummary, storage, early);
        }
        if (storage.getKind() != StorageLocation.Kind.GLOBAL_ARRAY &&
                storage.getKind() != StorageLocation.Kind.GLOBAL &&
                storage.getKind() != StorageLocation.Kind.GLOBAL_PTR) {
            early = PatchAttempt.fail("storage_is_not_patchable_kind");
            return debugDecision(callAddressForSummary, storage, early);
        }
        Address hookAddress = site.getAddress();
        if (hookAddress == null) {
            early = PatchAttempt.fail("missing hook address");
            return debugDecision(callAddressForSummary, storage, early);
        }
        Address freeTarget = site.callOp.getInput(0) != null ? site.callOp.getInput(0).getAddress() : null;
        if (freeTarget == null) {
            early = PatchAttempt.fail("missing free target");
            return debugDecision(callAddressForSummary, storage, early);
        }

        // GLOBAL_PTR does not require any idx register/scale; GLOBAL_ARRAY does.
        Register idxExprRegisterRaw = null;
        Register idxExprRegister64 = null;
        int idxExprRegNum = -1;
        int scale = 1;
        long globalBaseAddressProg = 0;
        long globalPtrAddressProg = 0;
        if (storage.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
            // Preserve the original index-expression register identity for diagnostics (e.g., EAX vs RAX).
            // We still normalize to a 64-bit base register for encoding/comparisons, but we never overwrite
            // idxExpressionRegister diagnostics with the normalized 64-bit name.
            idxExprRegisterRaw = storage.getIndexRegister();
            if (idxExprRegisterRaw == null || program.getRegister(idxExprRegisterRaw.getName()) == null) {
                early = PatchAttempt.fail("idxExpressionRegister is not a physical register");
                return debugDecision(callAddressForSummary, storage, early);
            }
            idxExprRegister64 = normalizeTo64(program, idxExprRegisterRaw);
            if (idxExprRegister64 == null) {
                early = PatchAttempt.fail("idxExpressionRegister is not a physical 64-bit register");
                return debugDecision(callAddressForSummary, storage, early);
            }
            idxExprRegNum = X64.regNumber(idxExprRegister64.getName());
            if (idxExprRegNum < 0 || idxExprRegNum == X64.RSP) {
                early = PatchAttempt.fail("unsupported idxExpressionRegister");
                return debugDecision(callAddressForSummary, storage, early);
            }

            long base = storage.getBase() != null ? storage.getBase().getOffset() : 0;
            long disp = storage.getDisplacement();
            try {
                globalBaseAddressProg = Math.addExact(base, disp);
            } catch (ArithmeticException ex) {
                early = PatchAttempt.fail("globalBaseAddress overflow");
                return debugDecision(callAddressForSummary, storage, early);
            }
            long scaleLong = storage.getScale();
            if (scaleLong <= 0) {
                early = PatchAttempt.fail("invalid scale");
                return debugDecision(callAddressForSummary, storage, early);
            }
            if (scaleLong > Integer.MAX_VALUE) {
                early = PatchAttempt.fail("scale too large");
                return debugDecision(callAddressForSummary, storage, early);
            }
            scale = (int) scaleLong;
        } else {
            Address base = storage.getBase();
            if (base == null) {
                early = PatchAttempt.fail("missing globalPtr base");
                return debugDecision(callAddressForSummary, storage, early);
            }
            try {
                globalPtrAddressProg = Math.addExact(base.getOffset(), storage.getOffset());
            } catch (ArithmeticException ex) {
                early = PatchAttempt.fail("globalPtrAddress overflow");
                return debugDecision(callAddressForSummary, storage, early);
            }
        }

        Address resumeAddress = resolveResumeAddress(program, hookAddress);
        if (resumeAddress == null) {
            early = PatchAttempt.fail("missing resume address");
            return debugDecision(callAddressForSummary, storage, early);
        }
        int hookLen = resolveInstructionLength(program, hookAddress);
        if (hookLen < 5) {
            early = PatchAttempt.fail("hook instruction shorter than 5 bytes");
            return debugDecision(callAddressForSummary, storage, early);
        }

        ElfBinary elf;
        try {
            elf = ElfBinary.parse(originalElf.toPath());
        } catch (IOException ex) {
            early = PatchAttempt.fail("ELF parse failed: " + ex.getMessage());
            return debugDecision(callAddressForSummary, storage, early);
        }
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null || ehFrame.size <= 0 || ehFrame.size > Integer.MAX_VALUE) {
            early = PatchAttempt.fail("missing/invalid .eh_frame");
            return debugDecision(callAddressForSummary, storage, early);
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            early = PatchAttempt.fail("missing PT_LOAD containing .eh_frame");
            return debugDecision(callAddressForSummary, storage, early);
        }

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][EH_FRAME]");
            System.out.println("  offset=0x" + Long.toHexString(ehFrame.offset) +
                    " vaddr=0x" + Long.toHexString(ehFrame.addr) +
                    " size=0x" + Long.toHexString(ehFrame.size));
            System.out.println("  injectPolicy=PATCH_ARENA_APPEND");
        }

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            early = PatchAttempt.fail("addressDelta overflow");
            return debugDecision(callAddressForSummary, storage, early);
        }
        long hookElfVaddr = hookAddress.getOffset() - addressDelta;
        long resumeElfVaddr = resumeAddress.getOffset() - addressDelta;
        long freeElfVaddr = freeTarget.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || freeElfVaddr < 0) {
            early = PatchAttempt.fail("address normalization produced negative vaddr");
            return debugDecision(callAddressForSummary, storage, early);
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][ADDR_NORM]");
            System.out.println("  imageBase=0x" + Long.toHexString(imageBase));
            System.out.println("  elfType=" + (elf.isEtDyn() ? "ET_DYN" : (elf.isEtExec() ? "ET_EXEC" : ("ET_" + elf.eType))));
            System.out.println("  elfMinLoadVaddr=0x" + Long.toHexString(elfMinVaddr));
            System.out.println("  addressDelta=0x" + Long.toHexString(addressDelta));
            System.out.println("  hook=" + formatAddress(hookAddress) + " -> elfHook=0x" + Long.toHexString(hookElfVaddr));
            System.out.println("  resume=" + formatAddress(resumeAddress) + " -> elfResume=0x" + Long.toHexString(resumeElfVaddr));
            System.out.println("  free=" + formatAddress(freeTarget) + " -> elfFree=0x" + Long.toHexString(freeElfVaddr));
        }

        java.util.ArrayList<PcodeOpAST> ops = collectOps(site.highFunction);
        int callIndex = indexOfOp(ops, site.callOp);
        if (callIndex < 0) {
            early = PatchAttempt.fail("call pcode op not found in HighFunction");
            return debugDecision(callAddressForSummary, storage, early);
        }

        // DANGLING_POINTER mitigation: clear revisitable pointer slots after free().
        // For GLOBAL/GLOBAL_PTR storage, we treat the storage address as the slot to nullify (RIP-relative in shellcode).
        if (storage.getKind() == StorageLocation.Kind.GLOBAL || storage.getKind() == StorageLocation.Kind.GLOBAL_PTR) {
            long globalPtrElfVaddr = globalPtrAddressProg - addressDelta;
            if (globalPtrElfVaddr < 0) {
                early = PatchAttempt.fail("globalPtr normalization produced negative vaddr");
                return debugDecision(callAddressForSummary, storage, early);
            }

            int shellSize = X64Shellcode.sizeGlobalPtrChained();

            PatchPlan tmp = new PatchPlan(
                    PatchPlan.Kind.FREE_SLOT_CLEAR,
                    hookAddress,
                    resumeAddress,
                    hookLen,
                    imageBase,
                    addressDelta,
                    hookElfVaddr,
                    resumeElfVaddr,
                    freeElfVaddr,
                    0,
                    shellSize,
                    null,
                    null,
                    PatchPlan.StoreClearMode.BY_GLOBAL_PTR,
                    null,
                    0,
                    0,
                    0,
                    0,
                    globalPtrElfVaddr,
                    8,
                    0,
                    1,
                    null,
                    load,
                    freeTarget,
                    0,
                    0,
                    null,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0);
            long instanceId = PatchChainManager.patchInstanceId(tmp);
            long dispatcherInstanceId = PatchChainManager.dispatcherInstanceId(hookElfVaddr, resumeElfVaddr);
            long shellElfVaddr;
            try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
                EhFramePatchArena.setDebugElfPath(originalElf.getAbsolutePath());
                EhFramePatchArena.PreviewSession ps = EhFramePatchArena.openPreviewSession(ch, ehFrame, arenaBounds);
                EhFramePatchArena.AllocResult dispPrev = ps.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
                if (!X64.fitsRel32(hookElfVaddr, dispPrev.codeVa, 5)) {
                    early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range");
                    return debugDecision(callAddressForSummary, storage, early);
                }

                EhFramePatchArena.AllocResult bodyPrev = ps.reserve(shellSize, instanceId);
                int callOff = X64Shellcode.callSiteOffsetGlobalPtrChained();
                if (callOff < 0 || !X64.fitsRel32(bodyPrev.codeVa + callOff, freeElfVaddr, 5)) {
                    early = PatchAttempt.fail("call rel32 out of range");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                ps.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE,
                        PatchChainManager.chainNodeInstanceId(hookElfVaddr, instanceId));
                shellElfVaddr = bodyPrev.codeVa;
                EhFramePatchArena.clearDebugElfPath();
            } catch (IOException ex) {
                EhFramePatchArena.clearDebugElfPath();
                long hardMax = arenaBounds != null ? (long) arenaBounds.hardMax : Math.min(0xffffL, ehFrame.size);
                long minPayloadVa = ehFrame.addr + ((8L + 15L) & ~15L) + 16L;
                long dispMinVa = minPayloadVa;
                long dispMaxVa = (ehFrame.addr + hardMax - (16L + (long) PatchChainManager.DISPATCHER_SIZE)) & ~15L;
                long bodyMinVa = minPayloadVa;
                long bodyMaxVa = (ehFrame.addr + hardMax - (16L + (long) shellSize)) & ~15L;
                if (DebugFlags.PATCH_DEBUG || Boolean.getBoolean("awdp.arena.debug")) {
                    System.err.println("[arena][warn] preview failed during analysis; degrading checks. reason='" + ex.getMessage() + "'");
                }
                boolean okDisp = X64.fitsRel32(hookElfVaddr, dispMinVa, 5) && X64.fitsRel32(hookElfVaddr, dispMaxVa, 5);
                int callOff = X64Shellcode.callSiteOffsetGlobalPtrChained();
                boolean okBody = callOff >= 0 &&
                        X64.fitsRel32(bodyMinVa + (long) callOff, freeElfVaddr, 5) &&
                        X64.fitsRel32(bodyMaxVa + (long) callOff, freeElfVaddr, 5);
                if (!okDisp) {
                    early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range (degraded)");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                if (!okBody) {
                    early = PatchAttempt.fail("call rel32 out of range (degraded)");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                shellElfVaddr = bodyMinVa;
            }
            Address ehShell = toProgramAddress(program, addressDelta, shellElfVaddr);
            if (DebugFlags.PATCH_DEBUG) {
                int ripDisp32 = -1;
                try {
                    ripDisp32 = X64Shellcode.computeRipDisp32ForGlobalPtr(shellElfVaddr, globalPtrElfVaddr);
                } catch (IllegalArgumentException ignored) {
                }
                System.out.println("[dangling][STORE_CLEAR]");
                System.out.println("  mode=BY_GLOBAL_PTR");
                System.out.println("  globalPtrElfVaddr=0x" + Long.toHexString(globalPtrElfVaddr));
                if (ripDisp32 != -1) {
                    System.out.println("  ripDisp32=0x" + Integer.toHexString(ripDisp32));
                }
            }

	            PatchPlan plan = new PatchPlan(
	                    PatchPlan.Kind.FREE_SLOT_CLEAR,
	                    hookAddress,
	                    resumeAddress,
	                    hookLen,
	                    imageBase,
	                    addressDelta,
	                    hookElfVaddr,
	                    resumeElfVaddr,
	                    freeElfVaddr,
	                    shellElfVaddr,
	                    shellSize,
	                    null,
	                    null,
	                    PatchPlan.StoreClearMode.BY_GLOBAL_PTR,
	                    null,
	                    0,
	                    0,
	                    0,
	                    0,
	                    globalPtrElfVaddr,
	                    8,
	                    0,
	                    1,
	                    ehShell,
	                    load,
	                    freeTarget,
	                    0,
	                    0,
	                    null,
	                    0,
	                    0,
	                    0,
	                    0,
	                    0,
	                    0);
            PatchAttempt ok = PatchAttempt.ok(plan, "GLOBAL_NULLIFY_AFTER_FREE");
            return debugDecision(callAddressForSummary, storage, ok);
        }

        // Hard rule: if the free() argument is produced by a LOAD that writes back into the index-expression
        // register (e.g. "mov rax, [base + rax*8]"), then that register is clobbered and must NOT be treated
        // as holding the index at the call site.
        boolean idxDeadAtCallPcode = isIndexClobberedByArgLoad(program, site.callOp, idxExprRegister64);
        boolean idxDeadAtCallListing = isIndexClobberedByListing(program, hookAddress, idxExprRegisterRaw, scale, globalBaseAddressProg);
        boolean idxDeadAtCall = idxDeadAtCallPcode || idxDeadAtCallListing;
        if (idxDeadAtCall && DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][IDX_LIVENESS]");
            System.out.println("  idxExpr=" + idxExprRegisterRaw.getName());
            System.out.println("  rejected=true");
            System.out.println("  reason=" + (idxDeadAtCallListing ? "clobbered_by_mem_load_listing" : "clobbered_by_mem_load"));
        }

        // Preferred mode: clear slot via [storeBaseReg + &globalSymbol] using RIP-relative materialization in shellcode.
        long globalBaseAddressElf = globalBaseAddressProg - addressDelta;
        if (globalBaseAddressElf < 0) {
            early = PatchAttempt.fail("globalBase normalization produced negative vaddr");
            return debugDecision(callAddressForSummary, storage, early);
        }
        StoreClearBaseOffsetResult baseOffsetRes =
                tryDeriveBaseOffsetFromLoadAddr(program, hookAddress, site.callOp, idxExprRegister64, scale, globalBaseAddressElf, addressDelta, ops, callIndex);
        if (baseOffsetRes.candidate != null) {
            BaseOffsetCandidate baseOffset = baseOffsetRes.candidate;
            Register storeBase = baseOffset.baseRegister;
            if (storeBase != null) {
                // If the index-expression register is clobbered by the LOAD, reject using it as storeBaseReg even if it
                // appears in the address expression. This prevents clearing with a heap pointer value (crash/overwrite).
                if (idxDeadAtCall && storeBase.equals(idxExprRegister64)) {
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[dangling][STORE_CLEAR][BY_BASE_OFFSET][REJECT]");
                        System.out.println("  reason=store_base_is_clobbered_idx_expr_reg");
                        System.out.println("  storeBaseReg=" + storeBase.getName());
                    }
                    // Fall through to BY_STACK_INDEX / BY_INDEX logic.
                    baseOffsetRes = StoreClearBaseOffsetResult.reject("store_base_is_clobbered_idx_expr_reg");
                } else {
                int storeBaseNum = X64.regNumber(storeBase.getName());
                if (storeBaseNum < 0 || storeBaseNum == X64.RSP) {
                    early = PatchAttempt.fail("storeBaseRegister unsupported");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                if (storeBaseNum == X64Shellcode.SCRATCH_R11) {
                    early = PatchAttempt.fail("storeBaseRegister conflicts with r11 scratch");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                PcodeOp loadOp = chaseToLoad(site.callOp.getInput(1), new java.util.HashSet<>());
                Address loadInsn = loadOp != null && loadOp.getSeqnum() != null ? loadOp.getSeqnum().getTarget() : null;
                if (loadInsn == null) {
                    early = PatchAttempt.fail("cannot locate LOAD instruction for free argument");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                int loadIndex = indexOfOp(ops, loadOp);
                if (loadIndex < 0 || loadIndex >= callIndex) {
                    early = PatchAttempt.fail("cannot relate LOAD to CALL in HighFunction");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                if (isRegisterClobberedBetween(program, ops, loadIndex, callIndex, storeBase)) {
                    early = PatchAttempt.fail("storeBaseRegister clobbered between LOAD and CALL");
                    return debugDecision(callAddressForSummary, storage, early);
                }

                int shellSize = X64Shellcode.sizeBaseOffsetChained(storeBaseNum);

                PatchPlan tmp = new PatchPlan(
                        PatchPlan.Kind.FREE_SLOT_CLEAR,
                        hookAddress,
                        resumeAddress,
                        hookLen,
                        imageBase,
                        addressDelta,
                        hookElfVaddr,
                        resumeElfVaddr,
                        freeElfVaddr,
                        0,
                        shellSize,
                        idxExprRegisterRaw,
                        null,
                        PatchPlan.StoreClearMode.BY_BASE_OFFSET,
                        storeBase,
                        baseOffset.storeSymbolElfVaddr,
                        0,
                        0,
                        0,
                        0,
                        0,
                        globalBaseAddressElf,
                        scale,
                        null,
                        load,
                        freeTarget,
                        0,
                        0,
                        null,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0);
                long instanceId = PatchChainManager.patchInstanceId(tmp);
                long dispatcherInstanceId = PatchChainManager.dispatcherInstanceId(hookElfVaddr, resumeElfVaddr);
                long shellElfVaddr;
                boolean degradedPreview = false;
                long bodyMaxVa = 0;
                try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
                    EhFramePatchArena.setDebugElfPath(originalElf.getAbsolutePath());
                    EhFramePatchArena.PreviewSession ps = EhFramePatchArena.openPreviewSession(ch, ehFrame, arenaBounds);
                    EhFramePatchArena.AllocResult dispPrev = ps.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
                    if (!X64.fitsRel32(hookElfVaddr, dispPrev.codeVa, 5)) {
                        early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range");
                        return debugDecision(callAddressForSummary, storage, early);
                    }

                    EhFramePatchArena.AllocResult bodyPrev = ps.reserve(shellSize, instanceId);
                    int callOff = X64Shellcode.callSiteOffsetBaseOffsetChained(storeBaseNum);
                    if (callOff < 0 || !X64.fitsRel32(bodyPrev.codeVa + callOff, freeElfVaddr, 5)) {
                        early = PatchAttempt.fail("call rel32 out of range");
                        return debugDecision(callAddressForSummary, storage, early);
                    }
                    ps.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE,
                            PatchChainManager.chainNodeInstanceId(hookElfVaddr, instanceId));
                    shellElfVaddr = bodyPrev.codeVa;
                    EhFramePatchArena.clearDebugElfPath();
                } catch (IOException ex) {
                    EhFramePatchArena.clearDebugElfPath();
                    degradedPreview = true;
                    long hardMax = arenaBounds != null ? (long) arenaBounds.hardMax : Math.min(0xffffL, ehFrame.size);
                    long minPayloadVa = ehFrame.addr + ((8L + 15L) & ~15L) + 16L;
                    long dispMinVa = minPayloadVa;
                    long dispMaxVa = (ehFrame.addr + hardMax - (16L + (long) PatchChainManager.DISPATCHER_SIZE)) & ~15L;
                    long bodyMinVa = minPayloadVa;
                    bodyMaxVa = (ehFrame.addr + hardMax - (16L + (long) shellSize)) & ~15L;
                    if (DebugFlags.PATCH_DEBUG || Boolean.getBoolean("awdp.arena.debug")) {
                        System.err.println("[arena][warn] preview failed during analysis; degrading checks. reason='" + ex.getMessage() + "'");
                    }
                    boolean okDisp = X64.fitsRel32(hookElfVaddr, dispMinVa, 5) && X64.fitsRel32(hookElfVaddr, dispMaxVa, 5);
                    int callOff = X64Shellcode.callSiteOffsetBaseOffsetChained(storeBaseNum);
                    boolean okBody = callOff >= 0 &&
                            X64.fitsRel32(bodyMinVa + (long) callOff, freeElfVaddr, 5) &&
                            X64.fitsRel32(bodyMaxVa + (long) callOff, freeElfVaddr, 5);
                    if (!okDisp) {
                        early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range (degraded)");
                        return debugDecision(callAddressForSummary, storage, early);
                    }
                    if (!okBody) {
                        early = PatchAttempt.fail("call rel32 out of range (degraded)");
                        return debugDecision(callAddressForSummary, storage, early);
                    }
                    shellElfVaddr = bodyMinVa;
                }
                Address ehShell = toProgramAddress(program, addressDelta, shellElfVaddr);

                int ripDisp32;
                try {
                    ripDisp32 = X64Shellcode.computeRipDisp32ForBaseSymbol(shellElfVaddr, baseOffset.storeSymbolElfVaddr, storeBaseNum);
                    if (degradedPreview) {
                        X64Shellcode.computeRipDisp32ForBaseSymbol(bodyMaxVa, baseOffset.storeSymbolElfVaddr, storeBaseNum);
                    }
                } catch (IllegalArgumentException ex) {
                    early = PatchAttempt.fail("base symbol rip disp32 out of range");
                    return debugDecision(callAddressForSummary, storage, early);
                }
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[dangling][STORE_CLEAR]");
                    System.out.println("  mode=BY_BASE_OFFSET");
                    System.out.println("  storeBaseReg=" + storeBase.getName());
                    System.out.println("  storeSymbolElfVaddr=0x" + Long.toHexString(baseOffset.storeSymbolElfVaddr));
                    System.out.println("  ripDisp32=0x" + Integer.toHexString(ripDisp32));
                    System.out.println("  addrVn=" + baseOffset.addrExpr);
                    System.out.println("  proof=" + baseOffset.proof);
                }

                PatchPlan plan = new PatchPlan(
                        PatchPlan.Kind.FREE_SLOT_CLEAR,
                        hookAddress,
                        resumeAddress,
                        hookLen,
                        imageBase,
                        addressDelta,
                        hookElfVaddr,
                        resumeElfVaddr,
                        freeElfVaddr,
                        shellElfVaddr,
                        shellSize,
                        idxExprRegisterRaw,
                        null,
                        PatchPlan.StoreClearMode.BY_BASE_OFFSET,
                        storeBase,
                        baseOffset.storeSymbolElfVaddr,
                        0,
                        0,
                        0,
                        0,
                        0,
                        globalBaseAddressElf,
                        scale,
                        ehShell,
                        load,
                        freeTarget,
                        0,
                        0,
                        null,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0);
                return debugDecision(callAddressForSummary, storage, PatchAttempt.ok(plan, "BY_BASE_OFFSET"));
                }
            }
        } else {
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][STORE_CLEAR][BY_BASE_OFFSET][REJECT]");
                System.out.println("  reason=" + baseOffsetRes.rejectReason);
            }
        }

        // Fallback mode: clear slot via [globalBase + idxLive*scale] (requires idx live at call).
        Register idxLiveRegister = findIdxLiveRegister(program, site, idxExprRegister64);
        boolean idxExprIsSubregister = idxExprRegisterRaw.getBitLength() > 0 && idxExprRegisterRaw.getBitLength() < 64;
        // Hard rule: do not accept "idxLive == normalize64(idxExpr)" for subregister idxExpr (e.g. EAX->RAX)
        // unless we have independent proof it is live at the call. Our Pcode-based scan can be fooled when the
        // clobbering load's output is a UNIQUE varnode (no register write observed), so defaulting to the base
        // register is unsafe.
        if (idxLiveRegister != null && idxLiveRegister.equals(idxExprRegister64) && idxExprIsSubregister && !idxDeadAtCall) {
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][IDX_LIVENESS]");
                System.out.println("  idxExpr=" + idxExprRegisterRaw.getName());
                System.out.println("  candidate=" + idxExprRegister64.getName());
                System.out.println("  rejected=true");
                System.out.println("  reason=not_provably_live_at_call");
            }
            idxLiveRegister = null;
        }
        if (idxDeadAtCall && idxLiveRegister != null && idxLiveRegister.equals(idxExprRegister64)) {
            idxLiveRegister = null;
        }
        if (idxLiveRegister == null) {
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][STORE_CLEAR]");
                System.out.println("  mode=BY_INDEX");
                System.out.println("  idxExpr=" + idxExprRegisterRaw.getName());
                System.out.println("  idxLive=null");
                System.out.println("  scale=" + scale);
            }
            // Prefer BY_STACK_INDEX whenever idx is dead OR idxLive cannot be proven (common with subregister idxExpr).
            if (idxDeadAtCall || idxExprIsSubregister) {
                StackIndexInfo stackIdx = tryDeriveStackIndex(program, hookAddress, idxExprRegister64, scale, globalBaseAddressElf, addressDelta);
                if (stackIdx != null) {
                    int shellSize = X64Shellcode.sizeStackIndexChained(scale, stackIdx.rbpDisp);
                    if (DebugFlags.PATCH_DEBUG) {
                        System.out.println("[dangling][STORE_CLEAR]");
                        System.out.println("  mode=BY_STACK_INDEX");
                        System.out.println("  rbpDisp=" + stackIdx.rbpDisp);
                        System.out.println("  idxWidth=32");
                        System.out.println("  scale=" + scale);
                        System.out.println("  baseSymbolElfVaddr=0x" + Long.toHexString(globalBaseAddressElf));
                        System.out.println("  reason=" + (idxDeadAtCall ? "index_clobbered_by_load" : "idx_live_not_proven"));
                    }
                    PatchPlan tmp = new PatchPlan(
                            PatchPlan.Kind.FREE_SLOT_CLEAR,
                            hookAddress,
                            resumeAddress,
                            hookLen,
                            imageBase,
                            addressDelta,
                            hookElfVaddr,
                            resumeElfVaddr,
                            freeElfVaddr,
                            0,
                            shellSize,
                            idxExprRegisterRaw,
                            null,
                            PatchPlan.StoreClearMode.BY_STACK_INDEX,
                            null,
                            0,
                            stackIdx.rbpDisp,
                            32,
                            globalBaseAddressElf,
                            0,
                            0,
                            globalBaseAddressElf,
                            scale,
                            null,
                            load,
                            freeTarget,
                            0,
                            0,
                            null,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0);
                    long instanceId = PatchChainManager.patchInstanceId(tmp);
                    long dispatcherInstanceId = PatchChainManager.dispatcherInstanceId(hookElfVaddr, resumeElfVaddr);
                    long shellElfVaddr;
                    boolean degradedPreview = false;
                    long bodyMaxVa = 0;
                    try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
                        EhFramePatchArena.setDebugElfPath(originalElf.getAbsolutePath());
                        EhFramePatchArena.PreviewSession ps = EhFramePatchArena.openPreviewSession(ch, ehFrame, arenaBounds);
                        EhFramePatchArena.AllocResult dispPrev = ps.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
                        if (!X64.fitsRel32(hookElfVaddr, dispPrev.codeVa, 5)) {
                            early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range");
                            return debugDecision(callAddressForSummary, storage, early);
                        }

                        EhFramePatchArena.AllocResult bodyPrev = ps.reserve(shellSize, instanceId);
                        int callOff = X64Shellcode.callSiteOffsetStackIndexChained(scale, stackIdx.rbpDisp);
                        if (callOff < 0 || !X64.fitsRel32(bodyPrev.codeVa + callOff, freeElfVaddr, 5)) {
                            early = PatchAttempt.fail("call rel32 out of range");
                            return debugDecision(callAddressForSummary, storage, early);
                        }
                        ps.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE,
                                PatchChainManager.chainNodeInstanceId(hookElfVaddr, instanceId));
                        shellElfVaddr = bodyPrev.codeVa;
                        EhFramePatchArena.clearDebugElfPath();
                    } catch (IOException ex) {
                        EhFramePatchArena.clearDebugElfPath();
                        degradedPreview = true;
                        long hardMax = arenaBounds != null ? (long) arenaBounds.hardMax : Math.min(0xffffL, ehFrame.size);
                        long minPayloadVa = ehFrame.addr + ((8L + 15L) & ~15L) + 16L;
                        long dispMinVa = minPayloadVa;
                        long dispMaxVa = (ehFrame.addr + hardMax - (16L + (long) PatchChainManager.DISPATCHER_SIZE)) & ~15L;
                        long bodyMinVa = minPayloadVa;
                        bodyMaxVa = (ehFrame.addr + hardMax - (16L + (long) shellSize)) & ~15L;
                        if (DebugFlags.PATCH_DEBUG || Boolean.getBoolean("awdp.arena.debug")) {
                            System.err.println("[arena][warn] preview failed during analysis; degrading checks. reason='" + ex.getMessage() + "'");
                        }
                        boolean okDisp = X64.fitsRel32(hookElfVaddr, dispMinVa, 5) && X64.fitsRel32(hookElfVaddr, dispMaxVa, 5);
                        int callOff = X64Shellcode.callSiteOffsetStackIndexChained(scale, stackIdx.rbpDisp);
                        boolean okBody = callOff >= 0 &&
                                X64.fitsRel32(bodyMinVa + (long) callOff, freeElfVaddr, 5) &&
                                X64.fitsRel32(bodyMaxVa + (long) callOff, freeElfVaddr, 5);
                        if (!okDisp) {
                            early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range (degraded)");
                            return debugDecision(callAddressForSummary, storage, early);
                        }
                        if (!okBody) {
                            early = PatchAttempt.fail("call rel32 out of range (degraded)");
                            return debugDecision(callAddressForSummary, storage, early);
                        }
                        shellElfVaddr = bodyMinVa;
                    }
                    Address ehShell = toProgramAddress(program, addressDelta, shellElfVaddr);
                    try {
                        X64Shellcode.computeRipDisp32ForStackIndexBase(shellElfVaddr, globalBaseAddressElf, scale, stackIdx.rbpDisp);
                        if (degradedPreview) {
                            X64Shellcode.computeRipDisp32ForStackIndexBase(bodyMaxVa, globalBaseAddressElf, scale, stackIdx.rbpDisp);
                        }
                    } catch (IllegalArgumentException ex) {
                        early = PatchAttempt.fail("base symbol rip disp32 out of range");
                        return debugDecision(callAddressForSummary, storage, early);
                    }
                    PatchPlan plan = new PatchPlan(
                            PatchPlan.Kind.FREE_SLOT_CLEAR,
                            hookAddress,
                            resumeAddress,
                            hookLen,
                            imageBase,
                            addressDelta,
                            hookElfVaddr,
                            resumeElfVaddr,
                            freeElfVaddr,
                            shellElfVaddr,
                            shellSize,
                            idxExprRegisterRaw,
                            null,
                            PatchPlan.StoreClearMode.BY_STACK_INDEX,
                            null,
                            0,
                            stackIdx.rbpDisp,
                            32,
                            globalBaseAddressElf,
                            0,
                            0,
                            globalBaseAddressElf,
                            scale,
                            ehShell,
                            load,
                            freeTarget,
                            0,
                            0,
                            null,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0);
                    return debugDecision(callAddressForSummary, storage, PatchAttempt.ok(plan, "BY_STACK_INDEX"));
                }
            }

            early = PatchAttempt.fail("cannot prove idxLiveRegister or storeBaseRegister");
            return debugDecision(callAddressForSummary, storage, early);
        }
        int idxLiveRegNum = X64.regNumber(idxLiveRegister.getName());
        if (idxLiveRegNum < 0 || idxLiveRegNum == X64.RSP) {
            early = PatchAttempt.fail("unsupported idxLiveRegister");
            return debugDecision(callAddressForSummary, storage, early);
        }
        ScratchChoice scratch = X64Shellcode.chooseScratchForIndex(idxLiveRegNum);
        if (!scratch.ok) {
            early = PatchAttempt.fail("cannot select scratch register");
            return debugDecision(callAddressForSummary, storage, early);
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][STORE_CLEAR]");
            System.out.println("  mode=BY_INDEX");
            System.out.println("  idxExpr=" + idxExprRegisterRaw.getName());
            System.out.println("  idxLive=" + idxLiveRegister.getName());
            System.out.println("  scale=" + scale);
        }
        if (DebugFlags.PATCH_DEBUG && !idxLiveRegister.equals(idxExprRegister64)) {
            Msg.info(this, "[dangling][patch] idxLiveRegister differs: expr=" + idxExprRegisterRaw.getName() +
                    " live=" + idxLiveRegister.getName() + " at call @" + formatAddress(site.getAddress()));
        }

        int shellSize = X64Shellcode.sizeIndexChained(idxLiveRegNum, scale, scratch.regNum);
        PatchPlan tmp = new PatchPlan(
                PatchPlan.Kind.FREE_SLOT_CLEAR,
                hookAddress,
                resumeAddress,
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                resumeElfVaddr,
                freeElfVaddr,
                0,
                shellSize,
                idxExprRegisterRaw,
                idxLiveRegister,
                PatchPlan.StoreClearMode.BY_INDEX,
                null,
                0,
                0,
                0,
                0,
                0,
                0,
                globalBaseAddressElf,
                scale,
                null,
                load,
                freeTarget,
                0,
                0,
                null,
                0,
                0,
                0,
                0,
                0,
                0);
        long instanceId = PatchChainManager.patchInstanceId(tmp);
        long dispatcherInstanceId = PatchChainManager.dispatcherInstanceId(hookElfVaddr, resumeElfVaddr);
        long shellElfVaddr;
        try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.setDebugElfPath(originalElf.getAbsolutePath());
            EhFramePatchArena.PreviewSession ps = EhFramePatchArena.openPreviewSession(ch, ehFrame, arenaBounds);
            EhFramePatchArena.AllocResult dispPrev = ps.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
            if (!X64.fitsRel32(hookElfVaddr, dispPrev.codeVa, 5)) {
                early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range");
                return debugDecision(callAddressForSummary, storage, early);
            }
            EhFramePatchArena.AllocResult bodyPrev = ps.reserve(shellSize, instanceId);
            int callOff = X64Shellcode.callSiteOffsetIndexChained(idxLiveRegNum, scale, scratch.regNum);
            if (callOff < 0 || !X64.fitsRel32(bodyPrev.codeVa + callOff, freeElfVaddr, 5)) {
                early = PatchAttempt.fail("call rel32 out of range");
                return debugDecision(callAddressForSummary, storage, early);
            }
            ps.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE,
                    PatchChainManager.chainNodeInstanceId(hookElfVaddr, instanceId));
            shellElfVaddr = bodyPrev.codeVa;
            EhFramePatchArena.clearDebugElfPath();
        } catch (IOException ex) {
            EhFramePatchArena.clearDebugElfPath();
            long hardMax = arenaBounds != null ? (long) arenaBounds.hardMax : Math.min(0xffffL, ehFrame.size);
            long minPayloadVa = ehFrame.addr + ((8L + 15L) & ~15L) + 16L;
            long dispMinVa = minPayloadVa;
            long dispMaxVa = (ehFrame.addr + hardMax - (16L + (long) PatchChainManager.DISPATCHER_SIZE)) & ~15L;
            long bodyMinVa = minPayloadVa;
            long bodyMaxVa = (ehFrame.addr + hardMax - (16L + (long) shellSize)) & ~15L;
            if (DebugFlags.PATCH_DEBUG || Boolean.getBoolean("awdp.arena.debug")) {
                System.err.println("[arena][warn] preview failed during analysis; degrading checks. reason='" + ex.getMessage() + "'");
            }
            boolean okDisp = X64.fitsRel32(hookElfVaddr, dispMinVa, 5) && X64.fitsRel32(hookElfVaddr, dispMaxVa, 5);
            int callOff = X64Shellcode.callSiteOffsetIndexChained(idxLiveRegNum, scale, scratch.regNum);
            boolean okBody = callOff >= 0 &&
                    X64.fitsRel32(bodyMinVa + (long) callOff, freeElfVaddr, 5) &&
                    X64.fitsRel32(bodyMaxVa + (long) callOff, freeElfVaddr, 5);
            if (!okDisp) {
                early = PatchAttempt.fail("hook->dispatcher jmp rel32 out of range (degraded)");
                return debugDecision(callAddressForSummary, storage, early);
            }
            if (!okBody) {
                early = PatchAttempt.fail("call rel32 out of range (degraded)");
                return debugDecision(callAddressForSummary, storage, early);
            }
            shellElfVaddr = bodyMinVa;
        }
        Address ehShell = toProgramAddress(program, addressDelta, shellElfVaddr);

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.FREE_SLOT_CLEAR,
                hookAddress,
                resumeAddress,
                hookLen,
                imageBase,
                addressDelta,
                hookElfVaddr,
                resumeElfVaddr,
                freeElfVaddr,
                shellElfVaddr,
                shellSize,
                idxExprRegisterRaw,
                idxLiveRegister,
                PatchPlan.StoreClearMode.BY_INDEX,
                null,
                0,
                0,
                0,
                0,
                0,
                0,
                globalBaseAddressElf,
                scale,
                ehShell,
                load,
                freeTarget,
                0,
                0,
                null,
                0,
                0,
                0,
                0,
                0,
                0);
        return debugDecision(callAddressForSummary, storage, PatchAttempt.ok(plan, "BY_INDEX"));
    }

    private static boolean isIndexClobberedByArgLoad(Program program, PcodeOpAST callOp, Register idxExprReg64) {
        if (program == null || callOp == null || idxExprReg64 == null || callOp.getNumInputs() < 2) {
            return false;
        }
        PcodeOp load = chaseToLoad(callOp.getInput(1), new java.util.HashSet<>());
        if (load == null || load.getOpcode() != PcodeOp.LOAD) {
            return false;
        }
        Varnode out = load.getOutput();
        if (out == null || !out.isRegister()) {
            return false;
        }
        Register outReg = normalizeTo64(program, program.getRegister(out));
        if (outReg == null || !outReg.equals(idxExprReg64)) {
            return false;
        }
        Varnode addrExpr = load.getNumInputs() > 1 ? load.getInput(1) : null;
        return containsRegister(program, addrExpr, idxExprReg64);
    }

    private static StackIndexInfo tryDeriveStackIndex(Program program,
                                                      Address callAddr,
                                                      Register idxExprReg64,
                                                      int scale,
                                                      long baseSymbolElfVaddr,
                                                      long addressDelta) {
        if (program == null || callAddr == null || idxExprReg64 == null) {
            return null;
        }
        Listing listing = program.getListing();
        if (listing == null) {
            return null;
        }
        Instruction callIns = listing.getInstructionAt(callAddr);
        if (callIns == null) {
            return null;
        }
        Register rbp = normalizeTo64(program, program.getRegister("RBP"));
        if (rbp == null) {
            return null;
        }
        Instruction cur = callIns.getPrevious();
        int steps = 0;
        while (cur != null && steps++ < 120) {
            if (isBlockBoundary(cur)) {
                break;
            }
            Register dst = getDestRegRaw(program, cur);
            if (dst == null) {
                cur = cur.getPrevious();
                continue;
            }
            Register dstBase = dst.getBaseRegister() != null ? dst.getBaseRegister() : dst;
            if (!dstBase.getName().equalsIgnoreCase(idxExprReg64.getName())) {
                cur = cur.getPrevious();
                continue;
            }
            // Only accept 32-bit loads into EAX-like (idxWidthBits=32).
            if (dst.getBitLength() != 32) {
                cur = cur.getPrevious();
                continue;
            }
            StackMem mem = parseStackMemSource(program, cur, rbp);
            if (mem == null) {
                cur = cur.getPrevious();
                continue;
            }
            // Ensure RBP isn't clobbered before call.
            if (isRegisterClobberedBetweenInstructions(program, cur, callIns, rbp)) {
                return null;
            }
            return new StackIndexInfo(mem.rbpDisp);
        }
        return null;
    }

    private static Register getDestRegRaw(Program program, Instruction ins) {
        if (program == null || ins == null || ins.getNumOperands() < 1) {
            return null;
        }
        int t = ins.getOperandType(0);
        if ((t & OperandType.REGISTER) == 0) {
            return null;
        }
        Object[] objs = ins.getOpObjects(0);
        if (objs == null) {
            return null;
        }
        for (Object o : objs) {
            if (o instanceof Register) {
                return (Register) o;
            }
        }
        return null;
    }

    private static StackMem parseStackMemSource(Program program, Instruction ins, Register rbp64) {
        if (program == null || ins == null || rbp64 == null || ins.getNumOperands() < 2) {
            return null;
        }
        String rep = ins.getDefaultOperandRepresentation(1);
        if (rep == null || !rep.contains("[")) {
            return null;
        }
        Object[] objs = ins.getOpObjects(1);
        Register base = null;
        Integer disp = null;
        if (objs != null) {
            for (Object o : objs) {
                if (o instanceof Register) {
                    Register r = normalizeTo64(program, (Register) o);
                    if (r != null) {
                        base = r;
                    }
                } else if (o instanceof ghidra.program.model.scalar.Scalar) {
                    long v = ((ghidra.program.model.scalar.Scalar) o).getSignedValue();
                    if (v >= Integer.MIN_VALUE && v <= Integer.MAX_VALUE) {
                        disp = (int) v;
                    }
                }
            }
        }
        if (base == null || !base.equals(rbp64) || disp == null) {
            return null;
        }
        return new StackMem(disp);
    }

    private static final class StackMem {
        final int rbpDisp;

        StackMem(int rbpDisp) {
            this.rbpDisp = rbpDisp;
        }
    }

    private static final class StackIndexInfo {
        final int rbpDisp;

        StackIndexInfo(int rbpDisp) {
            this.rbpDisp = rbpDisp;
        }
    }

    private static Address toProgramAddress(Program program, long addressDelta, long elfVaddr) {
        if (program == null) {
            return null;
        }
        long progOff = elfVaddr + addressDelta;
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(progOff);
    }

    /**
     * Applies a previously built plan by writing a patched ELF copy to
     * {@code <original_filename>_patch} in the same directory.
     */
    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing input");
        }
        Path src = originalElf.toPath();
        Path dst = src.resolveSibling(originalElf.getName() + "_patch");
        Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);

        ElfBinary elf = ElfBinary.parse(dst);
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            throw new IOException("missing .eh_frame section");
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            throw new IOException("missing PT_LOAD for .eh_frame");
        }
        if (load.index != plan.loadSegment.index) {
            // Be conservative: if headers changed unexpectedly, abort instead of guessing.
            throw new IOException("PT_LOAD mismatch for .eh_frame");
        }

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        long hookVaddr = plan.hookElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        long freeVaddr = plan.freeElfVaddr;

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }

        // Patch-stage merge: multiple GLOBAL_PTR clear-after-free candidates can be applied as a
        // single arena entry with multiple independent stubs.
        boolean mergedGlobalPtr = plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR &&
                plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR &&
                plan.clearWidthBytes == 8 &&
                plan.mergedCandidates != null && plan.mergedCandidates.length >= 2;

        long instanceId = PatchChainManager.patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            // Ensure .eh_frame PT_LOAD is RX (PF_R | PF_X, no PF_W).
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            if (mergedGlobalPtr) {
                applyMergedGlobalPtrClear(ch, elf, ehFrame, arenaBounds, load, freeVaddr, plan);
            } else if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
                // Direct single-entry stub (no chain) for GLOBAL_PTR clears.
                EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                        new EhFramePatchArena.PayloadBuilder() {
                            @Override
                            public int size() {
                                return X64Shellcode.buildGlobalPtr(0, 0, 0, 0).length;
                            }

                            @Override
                            public byte[] build(long shellVaddr) throws IOException {
                                return X64Shellcode.buildGlobalPtr(shellVaddr, freeVaddr, resumeVaddr, plan.globalPtrElfVaddr);
                            }
                        });

                patchHookToJmp(ch, elf, hookVaddr, plan.hookInstructionLength, body.codeVa);
            } else {
                PatchChainManager mgr = PatchChainManager.forPath(dst);
                PatchChainManager.ChainState chain = mgr.ensureChain(ch, elf, ehFrame, load, hookVaddr, resumeVaddr,
                        plan.hookInstructionLength);

                EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                        new EhFramePatchArena.PayloadBuilder() {
                            @Override
                            public int size() {
                                return plan.shellcodeSizeBytes;
                            }

                            @Override
                            public byte[] build(long shellVaddr) throws IOException {
                                if (plan.mode == PatchPlan.StoreClearMode.BY_BASE_OFFSET) {
                                    if (plan.storeBaseRegister == null) {
                                        throw new IOException("missing storeBaseRegister");
                                    }
                                    int storeBaseNum = X64.regNumber(plan.storeBaseRegister.getName());
                                    if (storeBaseNum < 0 || storeBaseNum == X64.RSP) {
                                        throw new IOException("unsupported storeBaseRegister");
                                    }
                                    if (storeBaseNum == X64Shellcode.SCRATCH_R11) {
                                        throw new IOException("storeBaseRegister conflicts with r11 scratch");
                                    }
                                    return X64Shellcode.buildBaseOffsetChained(shellVaddr, freeVaddr, storeBaseNum,
                                            plan.storeSymbolElfVaddr);
                                }
                                if (plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
                                    if (plan.clearWidthBytes != 8) {
                                        throw new IOException("unsupported clearWidthBytes");
                                    }
                                    return X64Shellcode.buildGlobalPtrChained(shellVaddr, freeVaddr, plan.globalPtrElfVaddr);
                                }
                                if (plan.mode == PatchPlan.StoreClearMode.BY_STACK_INDEX) {
                                    if (plan.idxWidthBits != 32) {
                                        throw new IOException("unsupported idxWidthBits");
                                    }
                                    return X64Shellcode.buildStackIndexChained(shellVaddr, freeVaddr, plan.rbpDisp,
                                            plan.scale, plan.baseSymbolElfVaddr);
                                }

                                if (plan.idxLiveRegister == null) {
                                    throw new IOException("missing idxLiveRegister");
                                }
                                int idxRegNum = X64.regNumber(plan.idxLiveRegister.getName());
                                if (idxRegNum < 0 || idxRegNum == X64.RSP) {
                                    throw new IOException("unsupported idxLiveRegister");
                                }
                                ScratchChoice scratch = X64Shellcode.chooseScratchForIndex(idxRegNum);
                                if (!scratch.ok) {
                                    throw new IOException("cannot select scratch register");
                                }
                                return X64Shellcode.buildIndexChained(shellVaddr, freeVaddr, plan.globalBaseAddress,
                                        idxRegNum, plan.scale, scratch.regNum);
                            }
                        });

                mgr.appendPatch(ch, elf, ehFrame, chain, instanceId, body.codeVa, body.codeSize);
            }
        }

        return dst.toFile();
    }

    private static void applyMergedGlobalPtrClear(FileChannel ch,
                                                  ElfBinary elf,
                                                  ElfBinary.Section ehFrame,
                                                  EhFramePatchArena.ArenaBounds bounds,
                                                  ProgramHeader ehFrameLoad,
                                                  long freeVaddr,
                                                  PatchPlan mergedPlan) throws IOException {
        PatchPlan[] cands = mergedPlan.mergedCandidates;
        if (cands == null || cands.length < 2) {
            throw new IOException("missing mergedCandidates");
        }

        // Validate all candidates up-front (fail-closed).
        for (PatchPlan p : cands) {
            if (p == null) {
                throw new IOException("null merged candidate");
            }
            if (p.kind != PatchPlan.Kind.FREE_SLOT_CLEAR || p.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR || p.clearWidthBytes != 8) {
                throw new IOException("unsupported merged candidate");
            }
            if (p.freeElfVaddr != mergedPlan.freeElfVaddr) {
                throw new IOException("merged free target mismatch");
            }
            if (p.hookInstructionLength < 5) {
                throw new IOException("hook instruction too short");
            }
        }

        final int stubLen = X64Shellcode.buildGlobalPtr(0, 0, 0, 0).length;
        final int payloadSize = stubLen * cands.length;

        long instanceId = PatchChainManager.patchInstanceId(mergedPlan);
        EhFramePatchArena.AllocResult entry = EhFramePatchArena.append(ch, ehFrame, bounds, instanceId,
                new EhFramePatchArena.PayloadBuilder() {
                    @Override
                    public int size() {
                        return payloadSize;
                    }

                    @Override
                    public byte[] build(long shellVaddr) throws IOException {
                        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(payloadSize);
                        for (int i = 0; i < cands.length; i++) {
                            PatchPlan p = cands[i];
                            long stubVaddr = shellVaddr + out.size();
                            byte[] stub = X64Shellcode.buildGlobalPtr(stubVaddr, freeVaddr, p.resumeElfVaddr, p.globalPtrElfVaddr);
                            out.write(stub);
                        }
                        return out.toByteArray();
                    }
                });

        // Patch each hook to jump to its stub entry point within the merged payload.
        for (int i = 0; i < cands.length; i++) {
            PatchPlan p = cands[i];
            long target = entry.codeVa + (long) i * (long) stubLen;
            patchHookToJmp(ch, elf, p.hookElfVaddr, p.hookInstructionLength, target);
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[apply][merge] mergedCandidates=" + cands.length +
                    " entryVa=0x" + Long.toHexString(entry.codeVa) +
                    " payloadSize=" + payloadSize);
        }
    }

    private static void patchHookToJmp(FileChannel ch,
                                       ElfBinary elf,
                                       long hookElfVaddr,
                                       int hookLen,
                                       long targetElfVaddr) throws IOException {
        if (hookLen < 5) {
            throw new IOException("hook instruction too short");
        }
        long hookOff = mapVaddrToFileOffset(elf, hookElfVaddr);
        byte[] jmp = PatchChainManager.jmpRel32(hookElfVaddr, targetElfVaddr);
        ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
        patchBuf.put(jmp);
        for (int i = 5; i < hookLen; i++) {
            patchBuf.put((byte) 0x90);
        }
        patchBuf.flip();
        ch.write(patchBuf, hookOff);
    }

    private static long mapVaddrToFileOffset(ElfBinary elf, long vaddr) throws IOException {
        ProgramHeader seg = elf.findLoadSegmentContainingVaddr(vaddr);
        if (seg == null) {
            throw new IOException("missing PT_LOAD for vaddr");
        }
        return seg.mapVaddrToFileOffset(vaddr);
    }

    /**
     * Finds a physical 64-bit register that is proven (conservatively) to still hold the
     * index value at the call-site instruction.
     *
     * <p>Rationale: in optimized binaries the expression index register is frequently reused
     * as the destination for the loaded pointer value (e.g. {@code rax = [base + rax*8]}),
     * so we must discover which register still represents the index variable at the hook.
     *
     * <p>Strategy (conservative):
     * <ol>
     *   <li>Derive the index {@link HighVariable} from the LOAD address expression that produces the free() argument.</li>
     *   <li>Scan backward from the CALL within a small instruction window, tracking register clobbers.</li>
     *   <li>Select the closest non-clobbered register varnode whose {@code getHigh()} matches the index variable.</li>
     * </ol>
     *
     * <p>If multiple candidates appear at the same closest point, or if we cannot identify the index
     * high variable, return null (unpatchable). False negatives are acceptable; false positives are not.
     */
    private static Register findIdxLiveRegister(Program program, FreeCallLocator.FreeCallSite site, Register idxExpr64) {
        if (program == null || site == null || idxExpr64 == null || site.highFunction == null || site.callOp == null) {
            return null;
        }
        HighFunction hf = site.highFunction;
        HighVariable idxHigh = deriveIndexHighVariable(program, site.callOp, idxExpr64);
        if (idxHigh == null) {
            if (DebugFlags.PATCH_DEBUG) {
                Msg.info(FreeCallAutoPatcher.class, "[dangling][patch] cannot derive index HighVariable at call @" +
                        formatAddress(site.getAddress()) + " (exprReg=" + idxExpr64.getName() + ")");
            }
            return null;
        }

        // Collect PcodeOps in order so we can scan backward from the CALL.
        java.util.ArrayList<PcodeOpAST> ops = new java.util.ArrayList<>();
        java.util.Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) {
            ops.add(it.next());
        }
        int callIndex = -1;
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) == site.callOp) {
                callIndex = i;
                break;
            }
        }
        if (callIndex < 0) {
            return null;
        }

        java.util.HashSet<Register> clobbered = new java.util.HashSet<>();
        Register chosen = null;
        Address hook = site.getAddress();

        // Limit scan to a small instruction window (by Pcode SequenceNumber target address changes).
        int distinctInsns = 0;
        Address lastInsn = null;
        for (int i = callIndex - 1; i >= 0; i--) {
            PcodeOpAST op = ops.get(i);
            Address insn = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (insn != null && (lastInsn == null || !lastInsn.equals(insn))) {
                distinctInsns++;
                lastInsn = insn;
                if (distinctInsns > MAX_BACKWARD_INSNS) {
                    break;
                }
            }
            // Stay within the same basic neighborhood as the call-site; if addresses jump far, stop.
            if (hook != null && insn != null) {
                long d = Math.abs(hook.getOffset() - insn.getOffset());
                if (d > 0x400) { // conservative cutoff to avoid scanning across far control-flow regions
                    break;
                }
            }

            RegisterMatch match = findRegisterWithHigh(program, op, idxHigh, clobbered);
            if (match.ambiguous) {
                if (DebugFlags.PATCH_DEBUG) {
                    Msg.info(FreeCallAutoPatcher.class,
                            "[dangling][patch] ambiguous idxLiveRegister within single op at call @" + formatAddress(hook));
                }
                return null;
            }
            Register candidate = match.register;
            if (candidate == null) {
                // Track register clobbers (any write to a register invalidates it for earlier candidates).
                Register outReg = resolveWrittenRegister(program, op);
                if (outReg != null) {
                    clobbered.add(outReg);
                }
                continue;
            }
            if (chosen == null) {
                chosen = candidate;
            } else if (!chosen.equals(candidate)) {
                if (DebugFlags.PATCH_DEBUG) {
                    Msg.info(FreeCallAutoPatcher.class, "[dangling][patch] ambiguous idxLiveRegister candidates at call @" +
                            formatAddress(hook) + ": " + chosen.getName() + " vs " + candidate.getName());
                }
                return null;
            }
            // First hit in backward scan is the closest. If it is unambiguous within this op, accept.
            return chosen;
        }
        return null;
    }

    private static HighVariable deriveIndexHighVariable(Program program, PcodeOpAST callOp, Register idxExpr64) {
        if (program == null || callOp == null || idxExpr64 == null) {
            return null;
        }
        if (callOp.getNumInputs() < 2) {
            return null;
        }
        Varnode arg = callOp.getInput(1);
        PcodeOp load = chaseToLoad(arg, new java.util.HashSet<>());
        if (load == null || load.getOpcode() != PcodeOp.LOAD || load.getNumInputs() < 2) {
            return null;
        }
        Varnode addrExpr = load.getInput(1);
        java.util.ArrayList<Varnode> matches = new java.util.ArrayList<>();
        collectRegisterMatches(program, addrExpr, idxExpr64, new java.util.HashSet<>(), matches);
        if (matches.isEmpty()) {
            return null;
        }
        HighVariable hv = matches.get(0).getHigh();
        if (hv == null) {
            return null;
        }
        // Require all matches to agree on the HighVariable (avoid false positives in complex expressions).
        for (Varnode vn : matches) {
            if (vn.getHigh() != hv) {
                return null;
            }
        }
        return hv;
    }

    private static PcodeOp chaseToLoad(Varnode vn, java.util.Set<Varnode> seen) {
        if (vn == null || !seen.add(vn)) {
            return null;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.LOAD) {
            return def;
        }
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            return chaseToLoad(def.getInput(0), seen);
        }
        return null;
    }

    private static void collectRegisterMatches(Program program,
                                               Varnode expr,
                                               Register targetBase64,
                                               java.util.Set<Varnode> seen,
                                               java.util.List<Varnode> out) {
        if (expr == null || program == null || targetBase64 == null || !seen.add(expr)) {
            return;
        }
        if (expr.isRegister()) {
            Register r = program.getRegister(expr);
            if (r != null && r.getBaseRegister() != null) {
                r = r.getBaseRegister();
            }
            if (r != null && r.equals(targetBase64)) {
                out.add(expr);
                return;
            }
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            collectRegisterMatches(program, def.getInput(0), targetBase64, seen, out);
            return;
        }
        if (opc == PcodeOp.PTRADD) {
            int n = def.getNumInputs();
            int addrInputs = n >= 3 ? n - 1 : n;
            for (int i = 0; i < addrInputs; i++) {
                collectRegisterMatches(program, def.getInput(i), targetBase64, seen, out);
            }
            return;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_MULT || opc == PcodeOp.INT_LEFT) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                collectRegisterMatches(program, def.getInput(i), targetBase64, seen, out);
            }
        }
    }

    private static Register resolveWrittenRegister(Program program, PcodeOpAST op) {
        if (program == null || op == null) {
            return null;
        }
        Varnode out = op.getOutput();
        if (out == null || !out.isRegister()) {
            return null;
        }
        Register r = program.getRegister(out);
        return normalizeTo64(program, r);
    }

    private static RegisterMatch findRegisterWithHigh(Program program, PcodeOpAST op, HighVariable hv, java.util.Set<Register> clobbered) {
        if (program == null || op == null || hv == null) {
            return RegisterMatch.none();
        }
        Register candidate = null;
        boolean ambiguous = false;
        // Consider output and inputs; the closest match may be a defining write or a read.
        Varnode out = op.getOutput();
        Register candOut = candidateFromVarnode(program, out, hv, clobbered);
        if (candOut != null) {
            candidate = candOut;
        }
        for (int i = 0; i < op.getNumInputs(); i++) {
            Register candIn = candidateFromVarnode(program, op.getInput(i), hv, clobbered);
            if (candIn == null) {
                continue;
            }
            if (candidate == null) {
                candidate = candIn;
                continue;
            }
            if (!candidate.equals(candIn)) {
                ambiguous = true;
            }
        }
        return new RegisterMatch(candidate, ambiguous);
    }

    private static Register candidateFromVarnode(Program program, Varnode vn, HighVariable hv, java.util.Set<Register> clobbered) {
        if (vn == null || !vn.isRegister()) {
            return null;
        }
        if (vn.getHigh() != hv) {
            return null;
        }
        Register reg = normalizeTo64(program, program.getRegister(vn));
        if (reg == null) {
            return null;
        }
        int num = X64.regNumber(reg.getName());
        if (num < 0 || num == X64.RSP) {
            return null;
        }
        if (clobbered != null && clobbered.contains(reg)) {
            return null;
        }
        return reg;
    }

    private static String formatAddress(Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }

    private static java.util.ArrayList<PcodeOpAST> collectOps(HighFunction hf) {
        java.util.ArrayList<PcodeOpAST> ops = new java.util.ArrayList<>();
        if (hf == null) {
            return ops;
        }
        java.util.Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) {
            ops.add(it.next());
        }
        return ops;
    }

    private static int indexOfOp(java.util.List<PcodeOpAST> ops, PcodeOp needle) {
        if (ops == null || needle == null) {
            return -1;
        }
        for (int i = 0; i < ops.size(); i++) {
            if (ops.get(i) == needle) {
                return i;
            }
        }
        return -1;
    }

    private static boolean isRegisterClobberedBetween(Program program,
                                                     java.util.List<PcodeOpAST> ops,
                                                     int fromIndexInclusive,
                                                     int toIndexExclusive,
                                                     Register reg64) {
        if (program == null || ops == null || reg64 == null) {
            return true;
        }
        if (fromIndexInclusive < 0 || toIndexExclusive > ops.size() || fromIndexInclusive >= toIndexExclusive) {
            return true;
        }
        for (int i = fromIndexInclusive; i < toIndexExclusive; i++) {
            Register out = resolveWrittenRegister(program, ops.get(i));
            if (out != null && out.equals(reg64)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Attempts to derive a "base register + constant offset" representation of the slot address.
     * This can be used to clear the slot even if the original index register was clobbered.
     *
     * <p>Conservative: only accepts address expressions that simplify to {@code reg + const},
     * and requires {@code const == expectedGlobalBaseAddress} to avoid clearing the wrong slot.
     */
    @SuppressWarnings("unused")
    private static BaseOffsetCandidate deriveStoreBaseOffset(Program program,
                                                             PcodeOpAST callOp,
                                                             Register idxExprRegister,
                                                             int scale,
                                                             long expectedGlobalBaseAddress) {
        if (program == null || callOp == null || callOp.getNumInputs() < 2) {
            return null;
        }
        Varnode arg = callOp.getInput(1);
        PcodeOp load = chaseToLoad(arg, new java.util.HashSet<>());
        if (load == null || load.getOpcode() != PcodeOp.LOAD || load.getNumInputs() < 2) {
            return null;
        }
        Varnode addrExpr = load.getInput(1);
        BaseOffsetCandidate candidate = extractBaseOffsetFromAddrExpr(program, addrExpr, expectedGlobalBaseAddress);
        if (candidate == null) {
            return null;
        }
        Register baseReg = normalizeTo64(program, candidate.baseRegister);
        if (baseReg == null) {
            return null;
        }
        int n = X64.regNumber(baseReg.getName());
        if (n < 0 || n == X64.RSP) {
            return null;
        }
        // Optional provenance check: ensure baseReg is derived as idxExpr*scale when scale != 1.
        if (!proveScaledIndexIntoRegister(program, baseReg, idxExprRegister, scale, addrExpr)) {
            return null;
        }
        if (DebugFlags.PATCH_DEBUG) {
            Msg.info(FreeCallAutoPatcher.class, "[dangling][patch] derived storeBaseOffset: reg=" + baseReg.getName() +
                    " const=0x" + Long.toHexString(candidate.storeSymbolElfVaddr) +
                    " (idxExpr64=" + idxExprRegister.getName() + " scale=" + scale + ") addrVn=" + addrExpr);
        }
        return new BaseOffsetCandidate(baseReg, candidate.storeSymbolElfVaddr, addrExpr != null ? addrExpr.toString() : "null", "addrExpr_scaled_from_idxExpr");
    }

    private static boolean proveScaledIndexIntoRegister(Program program,
                                                       Register storeBaseReg64,
                                                       Register idxExprReg64,
                                                       int scale,
                                                       Varnode addrExpr) {
        if (program == null || storeBaseReg64 == null || idxExprReg64 == null) {
            return false;
        }
        // If scale is 1, we accept storeBaseReg == idxExprReg as a trivial "scaled" case.
        if (scale == 1) {
            return storeBaseReg64.equals(idxExprReg64);
        }
        // We want to accept patterns like:
        //   storeBaseReg := INT_MULT(idxExpr, scale)
        //   storeBaseReg := INT_LEFT(idxExpr, log2(scale))
        // as well as wrappers (COPY/CAST/ZEXT/SEXT).
        // We intentionally do not accept arbitrary arithmetic; correctness over patchability.
        Varnode storeVn = findRegisterVarnodeInExpr(program, addrExpr, storeBaseReg64);
        if (storeVn == null) {
            return false;
        }
        return chaseScaledFromIdx(program, storeVn, idxExprReg64, scale, new java.util.HashSet<>());
    }

    private static boolean chaseScaledFromIdx(Program program,
                                              Varnode vn,
                                              Register idxExprReg64,
                                              int scale,
                                              java.util.Set<Varnode> seen) {
        if (vn == null || !seen.add(vn)) {
            return false;
        }
        if (vn.isRegister()) {
            Register r = normalizeTo64(program, program.getRegister(vn));
            // If the base register itself is the idx reg, accept only when scale==1 (handled earlier).
            if (r != null && r.equals(idxExprReg64)) {
                return false;
            }
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            return chaseScaledFromIdx(program, def.getInput(0), idxExprReg64, scale, seen);
        }
        if (opc == PcodeOp.INT_MULT) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            Varnode regSide = null;
            Varnode constSide = null;
            if (a != null && a.isConstant()) {
                constSide = a;
                regSide = b;
            } else if (b != null && b.isConstant()) {
                constSide = b;
                regSide = a;
            }
            if (constSide == null || regSide == null) {
                return false;
            }
            long c = constSide.getOffset();
            if (c != scale) {
                return false;
            }
            return isDerivedFromIdxRegister(program, regSide, idxExprReg64, new java.util.HashSet<>());
        }
        if (opc == PcodeOp.INT_LEFT) {
            Varnode val = def.getInput(0);
            Varnode sh = def.getInput(1);
            if (sh == null || !sh.isConstant()) {
                return false;
            }
            long amt = sh.getOffset();
            if (amt < 0 || amt >= 63) {
                return false;
            }
            long c = 1L << amt;
            if (c != scale) {
                return false;
            }
            return isDerivedFromIdxRegister(program, val, idxExprReg64, new java.util.HashSet<>());
        }
        return false;
    }

    private static boolean isDerivedFromIdxRegister(Program program, Varnode vn, Register idxExprReg64, java.util.Set<Varnode> seen) {
        if (vn == null || program == null || !seen.add(vn)) {
            return false;
        }
        if (vn.isRegister()) {
            Register r = normalizeTo64(program, program.getRegister(vn));
            return r != null && r.equals(idxExprReg64);
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            return isDerivedFromIdxRegister(program, def.getInput(0), idxExprReg64, seen);
        }
        return false;
    }

    private static Varnode findRegisterVarnodeInExpr(Program program, Varnode expr, Register targetReg64) {
        if (program == null || expr == null || targetReg64 == null) {
            return null;
        }
        java.util.ArrayDeque<Varnode> work = new java.util.ArrayDeque<>();
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        work.add(expr);
        while (!work.isEmpty()) {
            Varnode cur = work.removeFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            if (cur.isRegister()) {
                Register r = normalizeTo64(program, program.getRegister(cur));
                if (r != null && r.equals(targetReg64)) {
                    return cur;
                }
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            for (int i = 0; i < def.getNumInputs(); i++) {
                work.add(def.getInput(i));
            }
        }
        return null;
    }

    private static BaseOffsetCandidate extractBaseOffsetFromAddrExpr(Program program, Varnode addrExpr, long expectedGlobalBaseAddress) {
        if (program == null || addrExpr == null) {
            return null;
        }
        // Collect up to two register terms + a summed constant term.
        AddressTerms terms = new AddressTerms();
        collectAddrTerms(program, addrExpr, new java.util.HashSet<>(), terms);
        if (!terms.ok) {
            return null;
        }
        // Strong safety check: we only accept when the constant equals the resolved global base (+disp).
        if (terms.constant != expectedGlobalBaseAddress) {
            // Special case: two registers and no explicit constant term; allow when one register resolves to the base constant.
            if (terms.constant == 0 && terms.regs.size() == 2) {
                Varnode a = terms.regs.get(0);
                Varnode b = terms.regs.get(1);
                if (resolvesToConstant(a, expectedGlobalBaseAddress, new java.util.HashSet<>())) {
                    Register storeBase = normalizeTo64(program, program.getRegister(b));
                    if (storeBase == null) {
                        return null;
                    }
                    return new BaseOffsetCandidate(storeBase, expectedGlobalBaseAddress, addrExpr.toString(), "addrExpr_reg_plus_base");
                }
                if (resolvesToConstant(b, expectedGlobalBaseAddress, new java.util.HashSet<>())) {
                    Register storeBase = normalizeTo64(program, program.getRegister(a));
                    if (storeBase == null) {
                        return null;
                    }
                    return new BaseOffsetCandidate(storeBase, expectedGlobalBaseAddress, addrExpr.toString(), "addrExpr_reg_plus_base");
                }
            }
            return null;
        }
        if (terms.regs.size() != 1) {
            return null;
        }
        Register reg = normalizeTo64(program, program.getRegister(terms.regs.get(0)));
        if (reg == null) {
            return null;
        }
        return new BaseOffsetCandidate(reg, expectedGlobalBaseAddress, addrExpr.toString(), "addrExpr_reg_plus_const");
    }

    private static boolean resolvesToConstant(Varnode vn, long expected, java.util.Set<Varnode> seen) {
        if (vn == null || !seen.add(vn)) {
            return false;
        }
        if (vn.isConstant()) {
            return vn.getOffset() == expected;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            return resolvesToConstant(def.getInput(0), expected, seen);
        }
        if (opc == PcodeOp.PTRSUB) {
            Varnode base = def.getInput(0);
            Varnode off = def.getInput(1);
            if (isNullBase(base) && off != null && off.isConstant()) {
                return off.getOffset() == expected;
            }
        }
        return false;
    }

    private static void collectAddrTerms(Program program, Varnode vn, java.util.Set<Varnode> seen, AddressTerms out) {
        if (vn == null || !seen.add(vn) || !out.ok) {
            return;
        }
        if (vn.isConstant()) {
            try {
                out.constant = Math.addExact(out.constant, vn.getOffset());
            } catch (ArithmeticException ex) {
                out.ok = false;
            }
            return;
        }
        if (vn.isRegister()) {
            out.regs.add(vn);
            if (out.regs.size() > 2) {
                out.ok = false;
            }
            return;
        }
        PcodeOp def = vn.getDef();
        if (def == null) {
            return;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
            collectAddrTerms(program, def.getInput(0), seen, out);
            return;
        }
        if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                collectAddrTerms(program, def.getInput(i), seen, out);
            }
            return;
        }
        if (opc == PcodeOp.PTRADD) {
            int n = def.getNumInputs();
            if (n < 2) {
                out.ok = false;
                return;
            }
            // Only accept PTRADD as pure addition when meta/size is present and equals 1.
            if (n >= 3) {
                Varnode last = def.getInput(n - 1);
                if (last == null || !last.isConstant() || last.getOffset() != 1) {
                    out.ok = false;
                    return;
                }
                n -= 1;
            }
            for (int i = 0; i < n; i++) {
                collectAddrTerms(program, def.getInput(i), seen, out);
            }
            return;
        }
        // Unknown arithmetic => reject.
        out.ok = false;
    }

    private static final class AddressTerms {
        boolean ok = true;
        long constant = 0;
        java.util.ArrayList<Varnode> regs = new java.util.ArrayList<>(2);
    }

    @SuppressWarnings("unused")
    private static RegPlusConst parseRegPlusConst(Program program, Varnode vn, java.util.Set<Varnode> seen) {
        if (vn == null || program == null || !seen.add(vn)) {
            return RegPlusConst.fail();
        }
        Varnode cur = vn;
        while (cur != null && cur.getDef() != null) {
            int opc = cur.getDef().getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.INDIRECT) {
                cur = cur.getDef().getInput(0);
                if (cur == null || !seen.add(cur)) {
                    return RegPlusConst.fail();
                }
                continue;
            }
            break;
        }

        if (cur == null) {
            return RegPlusConst.fail();
        }
        if (cur.isConstant()) {
            return RegPlusConst.constOnly(cur.getOffset());
        }
        if (cur.isRegister()) {
            Register r = program.getRegister(cur);
            if (r == null) {
                return RegPlusConst.fail();
            }
            return RegPlusConst.regOnly(r);
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return RegPlusConst.fail();
        }
        switch (def.getOpcode()) {
            case PcodeOp.INT_ADD: {
                RegPlusConst a = parseRegPlusConst(program, def.getInput(0), seen);
                RegPlusConst b = parseRegPlusConst(program, def.getInput(1), seen);
                return RegPlusConst.combineAdd(a, b);
            }
            case PcodeOp.PTRSUB: {
                // PTRSUB(base, off) is base + off; accept only when 'off' is constant.
                Varnode base = def.getInput(0);
                Varnode off = def.getInput(1);
                if (isNullBase(base) && off != null && off.isConstant()) {
                    return RegPlusConst.constOnly(off.getOffset());
                }
                RegPlusConst a = parseRegPlusConst(program, base, seen);
                if (off != null && off.isConstant()) {
                    return RegPlusConst.combineAdd(a, RegPlusConst.constOnly(off.getOffset()));
                }
                return RegPlusConst.fail();
            }
            case PcodeOp.PTRADD: {
                // Treat PTRADD as additive only when the trailing size/meta is 1.
                int n = def.getNumInputs();
                if (n < 2) {
                    return RegPlusConst.fail();
                }
                Varnode last = def.getInput(n - 1);
                boolean hasMeta = n >= 3;
                if (hasMeta) {
                    if (last == null || !last.isConstant() || last.getOffset() != 1) {
                        return RegPlusConst.fail();
                    }
                }
                int addrInputs = hasMeta ? n - 1 : n;
                RegPlusConst acc = RegPlusConst.constOnly(0);
                for (int i = 0; i < addrInputs; i++) {
                    acc = RegPlusConst.combineAdd(acc, parseRegPlusConst(program, def.getInput(i), seen));
                    if (!acc.ok) {
                        return acc;
                    }
                }
                return acc;
            }
            default:
                return RegPlusConst.fail();
        }
    }

    private static boolean isNullBase(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0;
    }

    private static final class BaseOffsetCandidate {
        final Register baseRegister;
        final long storeSymbolElfVaddr;
        final String addrExpr;
        final String proof;

        BaseOffsetCandidate(Register baseRegister, long storeSymbolElfVaddr, String addrExpr, String proof) {
            this.baseRegister = baseRegister;
            this.storeSymbolElfVaddr = storeSymbolElfVaddr;
            this.addrExpr = addrExpr;
            this.proof = proof;
        }
    }

    /**
     * Derives BY_BASE_OFFSET store clearing for patterns where the scaled addend is materialized
     * into a separate register (e.g. {@code rdx = rax*8}) and the load uses {@code [base + rdx]}.
     *
     * <p>This is intentionally conservative and limited to within a small backward window that is
     * treated as "same basic block" for our purposes (stops on pcode branches/returns/calls).
     */
    private static StoreClearBaseOffsetResult tryDeriveBaseOffsetFromLoadAddr(Program program,
                                                                              Address callAddr,
                                                                              PcodeOpAST callOp,
                                                                              Register idxExprReg64,
                                                                              int scale,
                                                                              long expectedGlobalBaseElfVaddr,
                                                                              long addressDelta,
                                                                              java.util.List<PcodeOpAST> ops,
                                                                              int callIndex) {
        if (program == null || callOp == null || idxExprReg64 == null || ops == null || callIndex < 0) {
            return StoreClearBaseOffsetResult.reject("invalid_input");
        }
        if (callOp.getNumInputs() < 2) {
            return StoreClearBaseOffsetResult.reject("call_has_no_arg");
        }
        PcodeOp load = chaseToLoad(callOp.getInput(1), new java.util.HashSet<>());
        if (load == null || load.getOpcode() != PcodeOp.LOAD || load.getNumInputs() < 2) {
            return StoreClearBaseOffsetResult.reject("arg_not_from_LOAD");
        }
        Varnode addrExpr = load.getInput(1);

        // 1) Confirm the base constant is present (either constant term or register that resolves to it).
        AddendAndBase parts = findAddendAndBase(program, addrExpr, expectedGlobalBaseElfVaddr + addressDelta);
        if (!parts.baseOk) {
            return StoreClearBaseOffsetResult.reject("base_constant_not_provable");
        }
        if (parts.addendRegister == null) {
            return StoreClearBaseOffsetResult.reject("no_addend_register_in_addr");
        }

        // 2) If the addend is already a non-idx register, prefer it (e.g. RDX in [RDX+RAX]).
        if (!parts.addendRegister.equals(idxExprReg64)) {
            if (!proveScaledIndexIntoRegister(program, parts.addendRegister, idxExprReg64, scale, addrExpr)) {
                // If the expression doesn't carry the derivation, try to prove via nearby pcode defs.
                ScaledAddendProof proof = scanBackwardForScaledAddend(program, ops, callIndex, idxExprReg64, scale, parts.addendRegister);
                if (!proof.ok) {
                    return StoreClearBaseOffsetResult.reject("addend_reg_not_proven_scaled_from_idxExpr");
                }
                return StoreClearBaseOffsetResult.ok(new BaseOffsetCandidate(parts.addendRegister,
                        expectedGlobalBaseElfVaddr,
                        addrExpr != null ? addrExpr.toString() : "null",
                        proof.proof));
            }
            ScaledAddendProof proof = scanBackwardForScaledAddend(program, ops, callIndex, idxExprReg64, scale, parts.addendRegister);
            String proofStr = proof.ok ? proof.proof : "addend_reg_in_addrExpr";
            return StoreClearBaseOffsetResult.ok(new BaseOffsetCandidate(parts.addendRegister,
                    expectedGlobalBaseElfVaddr,
                    addrExpr != null ? addrExpr.toString() : "null",
                    proofStr));
        }

        // 3) Address expression uses idxExpr directly (common in decompiler), but machine code may have
        // materialized scale into a different reg. Find the closest live scaled addend register.
        if (!containsRegister(program, addrExpr, idxExprReg64)) {
            return StoreClearBaseOffsetResult.reject("idxExpr_not_present_in_addrExpr");
        }
        ScaledAddendProof scaled = scanBackwardForScaledAddend(program, ops, callIndex, idxExprReg64, scale, null);
        if (!scaled.ok || scaled.reg == null) {
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][STORE_CLEAR][BY_BASE_OFFSET][PCODE_DUMP]");
                dumpPcodeWindow(ops, callIndex, 30);
            }
            // Fallback to instruction-level recovery for cases where Ghidra materializes idx*scale into UNIQUE varnodes.
            StoreClearBaseOffsetResult listing = tryDeriveBaseOffsetFromListing(program, callAddr, expectedGlobalBaseElfVaddr, addressDelta, scale);
            if (listing.candidate != null) {
                if (DebugFlags.PATCH_DEBUG) {
                    System.out.println("[dangling][STORE_CLEAR]");
                    System.out.println("  mode=BY_BASE_OFFSET");
                    System.out.println("  idxExpr64=" + idxExprReg64.getName() + " scale=" + scale);
                    System.out.println("  storeBaseReg=" + listing.candidate.baseRegister.getName());
                    System.out.println("  storeSymbolElfVaddr=0x" + Long.toHexString(listing.candidate.storeSymbolElfVaddr));
                    System.out.println("  proof=" + listing.candidate.proof);
                }
                return listing;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][STORE_CLEAR][BY_BASE_OFFSET][FALLBACK_LISTING][REJECT]");
                System.out.println("  reason=" + listing.rejectReason);
            }
            return StoreClearBaseOffsetResult.reject("no_live_scaled_addend_reg_found");
        }
        return StoreClearBaseOffsetResult.ok(new BaseOffsetCandidate(scaled.reg,
                expectedGlobalBaseElfVaddr,
                addrExpr != null ? addrExpr.toString() : "null",
                scaled.proof));
    }

    private static StoreClearBaseOffsetResult tryDeriveBaseOffsetFromListing(Program program,
                                                                             Address callAddr,
                                                                             long expectedGlobalBaseElfVaddr,
                                                                             long addressDelta,
                                                                             int scale) {
        if (program == null || callAddr == null) {
            return StoreClearBaseOffsetResult.reject("invalid_input");
        }
        Listing listing = program.getListing();
        if (listing == null) {
            return StoreClearBaseOffsetResult.reject("no_listing");
        }
        Instruction callIns = listing.getInstructionAt(callAddr);
        if (callIns == null) {
            return StoreClearBaseOffsetResult.reject("no_call_instruction");
        }

        Register rdi = normalizeTo64(program, program.getRegister("RDI"));
        if (rdi == null) {
            return StoreClearBaseOffsetResult.reject("no_rdi_register");
        }

        // 1) Find nearest instruction that assigns to RDI: mov/lea rdi, <reg>
        Instruction rdiFrom = null;
        Register ptrReg = null;
        Instruction cur = callIns.getPrevious();
        int steps = 0;
        while (cur != null && steps++ < 80) {
            if (isBlockBoundary(cur)) {
                break;
            }
            Register dst = getDestReg64(program, cur);
            if (dst != null && dst.equals(rdi)) {
                Register src = getSrcReg64(program, cur);
                if (src != null) {
                    rdiFrom = cur;
                    ptrReg = src;
                    break;
                }
            }
            cur = cur.getPrevious();
        }
        if (rdiFrom == null || ptrReg == null) {
            return StoreClearBaseOffsetResult.reject("cannot_find_rdi_assignment");
        }

        // 2) Find nearest instruction that assigns ptrReg from memory: mov ptrReg, [mem]
        Instruction ptrLoad = null;
        MemOp mem = null;
        cur = rdiFrom.getPrevious();
        steps = 0;
        while (cur != null && steps++ < 80) {
            if (isBlockBoundary(cur)) {
                break;
            }
            Register dst = getDestReg64(program, cur);
            if (dst != null && dst.equals(ptrReg)) {
                MemOp m = parseMemorySource(program, cur);
                if (m != null) {
                    ptrLoad = cur;
                    mem = m;
                    break;
                }
            }
            cur = cur.getPrevious();
        }
        if (ptrLoad == null || mem == null) {
            return StoreClearBaseOffsetResult.reject("cannot_find_ptrReg_load");
        }

        // 3) Establish the global base:
        // - either via a LEA that loads the expected base constant into a register used by the mem operand, OR
        // - via an absolute base constant in the mem operand itself (e.g., [0x602060 + rax*8] in ET_EXEC).
        long expectedBaseProg = expectedGlobalBaseElfVaddr + addressDelta;
        Instruction baseLea = null;
        Register baseReg = null;
        if (mem.absoluteBaseProg != null && mem.absoluteBaseProg == expectedBaseProg) {
            // Absolute base is already in the mem operand; no LEA needed.
            baseLea = null;
            baseReg = null;
        } else {
            cur = ptrLoad.getPrevious();
            steps = 0;
            while (cur != null && steps++ < 120) {
                if (isBlockBoundary(cur)) {
                    break;
                }
                if (!"LEA".equalsIgnoreCase(cur.getMnemonicString())) {
                    cur = cur.getPrevious();
                    continue;
                }
                Register dst = getDestReg64(program, cur);
                if (dst == null) {
                    cur = cur.getPrevious();
                    continue;
                }
                if (!dst.equals(mem.baseReg) && !dst.equals(mem.indexReg)) {
                    cur = cur.getPrevious();
                    continue;
                }
                if (loadsAbsoluteAddress(cur, expectedBaseProg)) {
                    baseLea = cur;
                    baseReg = dst;
                    break;
                }
                cur = cur.getPrevious();
            }
        }
        if (mem.absoluteBaseProg == null && (baseLea == null || baseReg == null)) {
            return StoreClearBaseOffsetResult.reject("cannot_find_base_lea");
        }

        // 4) Choose storeBaseReg.
        // Interpretation rule (x86): if the memory operand contains an index register, that register is a valid
        // storeBaseReg candidate, even if Ghidra prints it as index*scale. The scale does NOT invalidate BY_BASE_OFFSET.
        Register addend;
        if (mem.absoluteBaseProg != null) {
            // Absolute base => the register term is the addend.
            addend = mem.indexReg;
        } else if (mem.hasScale) {
            Register indexReg = chooseIndexRegisterFromMemRepr(program, mem);
            if (indexReg == null) {
                return StoreClearBaseOffsetResult.reject("mem_index_reg_ambiguous");
            }
            // If the base constant is loaded into the index reg, fall back to the other reg.
            if (indexReg.equals(baseReg)) {
                addend = mem.baseReg != null && mem.baseReg.equals(baseReg) ? mem.indexReg
                        : mem.indexReg != null && mem.indexReg.equals(baseReg) ? mem.baseReg
                        : null;
            } else {
                addend = indexReg;
            }
        } else {
            // No explicit scale token: treat the non-base register as the addend.
            addend = mem.baseReg != null && mem.baseReg.equals(baseReg) ? mem.indexReg
                    : mem.indexReg != null && mem.indexReg.equals(baseReg) ? mem.baseReg
                    : null;
        }
        if (addend == null) {
            return StoreClearBaseOffsetResult.reject("cannot_select_addend_reg");
        }
        int addNum = X64.regNumber(addend.getName());
        if (addNum < 0 || addNum == X64.RSP) {
            return StoreClearBaseOffsetResult.reject("addend_not_supported");
        }
        // If the addend register is the same as the pointer destination register, it is clobbered by the
        // load itself (index on both sides), so it cannot be used to clear the slot at the call site.
        if (addend.equals(ptrReg)) {
            return StoreClearBaseOffsetResult.reject("addend_clobbered_by_ptr_load");
        }

        // Require addend be live at call (no redefinition between ptrLoad and callIns).
        if (isRegisterClobberedBetweenInstructions(program, ptrLoad, callIns, addend)) {
            return StoreClearBaseOffsetResult.reject("addend_clobbered_before_call");
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][STORE_CLEAR][BY_BASE_OFFSET][FALLBACK_LISTING]");
            System.out.println("  call@" + formatAddress(callAddr));
            System.out.println("  rdi_from=" + rdiFrom);
            System.out.println("  ptr_load=" + ptrLoad);
            System.out.println("  base_lea=" + baseLea);
            if (mem.absoluteBaseProg != null) {
                System.out.println("  base_abs=" + "0x" + Long.toHexString(mem.absoluteBaseProg));
            }
            System.out.println("  storeBaseReg=" + addend.getName());
            System.out.println("  storeSymbolElfVaddr=0x" + Long.toHexString(expectedGlobalBaseElfVaddr));
        }

        String proof = mem.hasScale ? "fallback_mem_index_reg" : "fallback_mem_addend_reg";
        return StoreClearBaseOffsetResult.ok(new BaseOffsetCandidate(addend, expectedGlobalBaseElfVaddr, mem.repr, proof));
    }

    private static boolean isIndexClobberedByListing(Program program,
                                                     Address callAddr,
                                                     Register idxExprRaw,
                                                     int expectedScale,
                                                     long expectedGlobalBaseProg) {
        if (program == null || callAddr == null || idxExprRaw == null) {
            return false;
        }
        Register idxExpr64 = normalizeTo64(program, idxExprRaw);
        if (idxExpr64 == null) {
            return false;
        }
        Listing listing = program.getListing();
        if (listing == null) {
            return false;
        }
        Instruction callIns = listing.getInstructionAt(callAddr);
        if (callIns == null) {
            return false;
        }

        Register rdi = normalizeTo64(program, program.getRegister("RDI"));
        if (rdi == null) {
            return false;
        }

        // Find nearest "mov rdi, <ptrReg>".
        Instruction rdiFrom = null;
        Register ptrReg = null;
        Instruction cur = callIns.getPrevious();
        int steps = 0;
        while (cur != null && steps++ < 80) {
            if (isBlockBoundary(cur)) {
                break;
            }
            Register dst = getDestReg64(program, cur);
            if (dst != null && dst.equals(rdi)) {
                Register src = getSrcReg64(program, cur);
                if (src != null) {
                    rdiFrom = cur;
                    ptrReg = src;
                    break;
                }
            }
            cur = cur.getPrevious();
        }
        Instruction ptrLoad = null;
        MemOp mem = null;
        if (rdiFrom != null && ptrReg != null) {
            // Find nearest "mov <ptrReg>, [mem]" that defines ptrReg.
            cur = rdiFrom.getPrevious();
            steps = 0;
            while (cur != null && steps++ < 120) {
                if (isBlockBoundary(cur)) {
                    break;
                }
                Register dst = getDestReg64(program, cur);
                if (dst != null && dst.equals(ptrReg)) {
                    MemOp m = parseMemorySource(program, cur);
                    if (m != null) {
                        ptrLoad = cur;
                        mem = m;
                        break;
                    }
                }
                cur = cur.getPrevious();
            }
        }

        // If we couldn't link through RDI, fall back to scanning for a direct clobbering load into idxExpr64.
        if (ptrLoad == null || mem == null) {
            cur = callIns.getPrevious();
            steps = 0;
            while (cur != null && steps++ < 160) {
                if (isBlockBoundary(cur)) {
                    break;
                }
                Register dst = getDestReg64(program, cur);
                if (dst != null && dst.equals(idxExpr64)) {
                    MemOp m = parseMemorySource(program, cur);
                    if (m != null) {
                        ptrLoad = cur;
                        mem = m;
                        ptrReg = idxExpr64;
                        break;
                    }
                }
                cur = cur.getPrevious();
            }
        }
        if (ptrLoad == null || mem == null) {
            return false;
        }

        // Strict evidence of clobbering:
        //   mov idxReg64, [globalBase + idxReg64*scale]  => idxReg64 is overwritten by the loaded pointer.
        if (ptrReg == null || !ptrReg.equals(idxExpr64)) {
            return false;
        }
        if (mem.indexReg == null || !mem.indexReg.equals(idxExpr64)) {
            return false;
        }
        if (mem.indexScale != null && expectedScale > 0 && mem.indexScale != expectedScale) {
            return false;
        }
        // Require the base of the load to match the resolved global base when we can observe it.
        if (mem.absoluteBaseProg != null) {
            if (mem.absoluteBaseProg != expectedGlobalBaseProg) {
                return false;
            }
        }
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][IDX_LIVENESS]");
            System.out.println("  idxExpr=" + idxExprRaw.getName());
            System.out.println("  rejected=true");
            System.out.println("  reason=clobbered_by_mem_load_listing");
            System.out.println("  ptrLoad=" + ptrLoad);
        }
        return true;
    }

    private static boolean isRegisterClobberedBetweenInstructions(Program program, Instruction from, Instruction to, Register reg64) {
        if (program == null || from == null || to == null || reg64 == null) {
            return true;
        }
        Instruction cur = from.getNext();
        int steps = 0;
        while (cur != null && steps++ < 200) {
            if (cur.getAddress().equals(to.getAddress())) {
                break;
            }
            Register dst = getDestReg64(program, cur);
            if (dst != null && dst.equals(reg64)) {
                return true;
            }
            cur = cur.getNext();
        }
        return false;
    }

    private static boolean isBlockBoundary(Instruction ins) {
        if (ins == null) {
            return true;
        }
        if (ins.getFlowType() != null && (ins.getFlowType().isJump() || ins.getFlowType().isTerminal() || ins.getFlowType().isCall())) {
            return true;
        }
        return false;
    }

    private static Register getDestReg64(Program program, Instruction ins) {
        if (program == null || ins == null || ins.getNumOperands() < 1) {
            return null;
        }
        int t = ins.getOperandType(0);
        if ((t & OperandType.REGISTER) == 0) {
            return null;
        }
        Object[] objs = ins.getOpObjects(0);
        if (objs == null || objs.length == 0) {
            return null;
        }
        for (Object o : objs) {
            if (o instanceof Register) {
                return normalizeTo64(program, (Register) o);
            }
        }
        return null;
    }

    private static Register getSrcReg64(Program program, Instruction ins) {
        if (program == null || ins == null || ins.getNumOperands() < 2) {
            return null;
        }
        int t = ins.getOperandType(1);
        if ((t & OperandType.REGISTER) == 0) {
            return null;
        }
        Object[] objs = ins.getOpObjects(1);
        if (objs == null || objs.length == 0) {
            return null;
        }
        for (Object o : objs) {
            if (o instanceof Register) {
                return normalizeTo64(program, (Register) o);
            }
        }
        return null;
    }

    private static boolean loadsAbsoluteAddress(Instruction lea, long expectedAddressProg) {
        if (lea == null || lea.getNumOperands() < 2) {
            return false;
        }
        Object[] objs = lea.getOpObjects(1);
        if (objs != null) {
            for (Object o : objs) {
                if (o instanceof ghidra.program.model.address.Address) {
                    return ((ghidra.program.model.address.Address) o).getOffset() == expectedAddressProg;
                }
            }
        }
        String rep = lea.getDefaultOperandRepresentation(1);
        return rep != null && rep.toLowerCase().contains("0x" + Long.toHexString(expectedAddressProg));
    }

    private static MemOp parseMemorySource(Program program, Instruction ins) {
        if (program == null || ins == null || ins.getNumOperands() < 2) {
            return null;
        }
        int t = ins.getOperandType(1);
        boolean looksMem = (t & OperandType.ADDRESS) != 0 || (t & OperandType.DYNAMIC) != 0 || (t & OperandType.DATA) != 0;
        if (!looksMem) {
            // still may be memory, so fall back to textual brackets check
            String rep = ins.getDefaultOperandRepresentation(1);
            if (rep == null || !rep.contains("[")) {
                return null;
            }
        }
        String rep = ins.getDefaultOperandRepresentation(1);
        if (rep == null || !rep.contains("[")) {
            return null;
        }
        boolean hasScale = rep.contains("*");
        Object[] objs = ins.getOpObjects(1);
        Register base = null;
        Register index = null;
        Long absoluteBaseProg = null;
        Integer indexScale = null;
        if (objs != null) {
            for (Object o : objs) {
                if (o instanceof Register) {
                    Register r = normalizeTo64(program, (Register) o);
                    if (r == null) {
                        continue;
                    }
                    // Ignore segment registers if present.
                    String n = r.getName().toLowerCase();
                    if (n.equals("cs") || n.equals("ds") || n.equals("es") || n.equals("fs") || n.equals("gs") || n.equals("ss")) {
                        continue;
                    }
                    if (base == null) {
                        base = r;
                    } else if (index == null && !base.equals(r)) {
                        index = r;
                    } else if (index != null && !index.equals(r) && !base.equals(r)) {
                        return null;
                    }
                } else if (o instanceof ghidra.program.model.address.Address) {
                    // Covers absolute base addressing like [0x602060 + rax*8].
                    absoluteBaseProg = ((ghidra.program.model.address.Address) o).getOffset();
                }
            }
        }
        // If we only found a single register and an absolute base, treat the register as the index/addend.
        if (index == null && base != null && absoluteBaseProg != null) {
            index = base;
            base = null;
        }
        if (hasScale) {
            indexScale = parseIndexScaleFromRepr(program, rep, base, index);
        }
        if (index == null || (base == null && absoluteBaseProg == null)) {
            return null;
        }
        return new MemOp(base, index, hasScale, indexScale, absoluteBaseProg, rep);
    }

    private static Integer parseIndexScaleFromRepr(Program program, String rep, Register base, Register index) {
        if (program == null || rep == null || index == null) {
            return null;
        }
        String r = rep.toLowerCase();
        String idx = index.getName().toLowerCase();
        int pos = r.indexOf(idx);
        while (pos >= 0) {
            int after = pos + idx.length();
            // Ensure token boundary.
            boolean leftOk = pos == 0 || !Character.isLetterOrDigit(r.charAt(pos - 1));
            boolean rightOk = after >= r.length() || !Character.isLetterOrDigit(r.charAt(after));
            if (leftOk && rightOk) {
                int j = after;
                while (j < r.length() && Character.isWhitespace(r.charAt(j))) {
                    j++;
                }
                if (j < r.length() && r.charAt(j) == '*') {
                    j++;
                    while (j < r.length() && Character.isWhitespace(r.charAt(j))) {
                        j++;
                    }
                    int k = j;
                    while (k < r.length() && Character.isDigit(r.charAt(k))) {
                        k++;
                    }
                    if (k > j) {
                        try {
                            int scale = Integer.parseInt(r.substring(j, k));
                            if (scale == 1 || scale == 2 || scale == 4 || scale == 8) {
                                return scale;
                            }
                        } catch (NumberFormatException ignored) {
                            return null;
                        }
                    }
                }
            }
            pos = r.indexOf(idx, pos + 1);
        }
        return null;
    }

    private static Register chooseIndexRegisterFromMemRepr(Program program, MemOp mem) {
        if (program == null || mem == null || mem.repr == null) {
            return null;
        }
        String rep = mem.repr;
        Register a = mem.baseReg;
        Register b = mem.indexReg;
        if (a == null || b == null) {
            return null;
        }
        boolean aScaled = containsScaledToken(rep, a.getName());
        boolean bScaled = containsScaledToken(rep, b.getName());
        if (aScaled == bScaled) {
            return null;
        }
        return aScaled ? a : b;
    }

    private static boolean containsScaledToken(String rep, String regName) {
        if (rep == null || regName == null) {
            return false;
        }
        String r = rep.toLowerCase();
        String n = regName.toLowerCase();
        // Match "<reg>*" with optional whitespace between. Avoid regex for determinism/perf.
        int idx = r.indexOf(n);
        while (idx >= 0) {
            boolean leftOk = idx == 0 || !Character.isLetterOrDigit(r.charAt(idx - 1));
            int after = idx + n.length();
            boolean rightOk = after >= r.length() || !Character.isLetterOrDigit(r.charAt(after));
            if (leftOk && rightOk) {
                int j = after;
                while (j < r.length() && Character.isWhitespace(r.charAt(j))) {
                    j++;
                }
                if (j < r.length() && r.charAt(j) == '*') {
                    return true;
                }
            }
            idx = r.indexOf(n, idx + 1);
        }
        return false;
    }

    private static final class MemOp {
        final Register baseReg;
        final Register indexReg;
        final boolean hasScale;
        final Integer indexScale;
        final Long absoluteBaseProg;
        final String repr;

        MemOp(Register baseReg, Register indexReg, boolean hasScale, Integer indexScale, Long absoluteBaseProg, String repr) {
            this.baseReg = baseReg;
            this.indexReg = indexReg;
            this.hasScale = hasScale;
            this.indexScale = indexScale;
            this.absoluteBaseProg = absoluteBaseProg;
            this.repr = repr;
        }
    }

    private static boolean containsRegister(Program program, Varnode expr, Register reg64) {
        if (program == null || expr == null || reg64 == null) {
            return false;
        }
        java.util.ArrayDeque<Varnode> work = new java.util.ArrayDeque<>();
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        work.add(expr);
        while (!work.isEmpty()) {
            Varnode cur = work.removeFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            if (cur.isRegister()) {
                Register r = normalizeTo64(program, program.getRegister(cur));
                if (r != null && r.equals(reg64)) {
                    return true;
                }
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            for (int i = 0; i < def.getNumInputs(); i++) {
                work.add(def.getInput(i));
            }
        }
        return false;
    }

    private static void dumpPcodeWindow(java.util.List<PcodeOpAST> ops, int callIndex, int maxInsns) {
        if (ops == null || callIndex < 0 || maxInsns <= 0) {
            return;
        }
        int distinct = 0;
        Address last = null;
        for (int i = callIndex; i >= 0; i--) {
            PcodeOpAST op = ops.get(i);
            if (op == null) {
                continue;
            }
            Address insn = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (insn != null && (last == null || !last.equals(insn))) {
                distinct++;
                last = insn;
                if (distinct > maxInsns) {
                    break;
                }
            }
            String m = PcodeOp.getMnemonic(op.getOpcode());
            Varnode out = op.getOutput();
            System.out.println("  insn@" + (insn != null ? formatAddress(insn) : "null") +
                    " op=" + m +
                    " out=" + (out != null ? out.toString() : "null") +
                    " in0=" + (op.getNumInputs() > 0 ? String.valueOf(op.getInput(0)) : "null") +
                    " in1=" + (op.getNumInputs() > 1 ? String.valueOf(op.getInput(1)) : "null") +
                    " in2=" + (op.getNumInputs() > 2 ? String.valueOf(op.getInput(2)) : "null"));
        }
    }

    private static AddendAndBase findAddendAndBase(Program program, Varnode addrExpr, long expectedBase) {
        AddendAndBase out = new AddendAndBase();
        if (program == null || addrExpr == null) {
            out.baseOk = false;
            return out;
        }
        // Base constant proof: either explicit constant in the expression or a register that resolves to that constant.
        out.baseOk = containsBaseConstant(program, addrExpr, expectedBase);
        if (!out.baseOk) {
            return out;
        }

        // Prefer a direct register used in the address expression that is not the base-constant register.
        Register baseReg = findBaseConstantRegister(program, addrExpr, expectedBase);
        java.util.ArrayList<Register> regTerms = collectRegisterTerms(program, addrExpr, new java.util.HashSet<>());
        Register addend = null;
        for (Register r : regTerms) {
            if (r == null) {
                continue;
            }
            if (baseReg != null && baseReg.equals(r)) {
                continue;
            }
            if (addend == null) {
                addend = r;
            } else if (!addend.equals(r)) {
                // Multiple different regs in the addr expression => too ambiguous.
                out.baseOk = false;
                out.addendRegister = null;
                return out;
            }
        }
        out.addendRegister = addend;
        return out;
    }

    private static final class AddendAndBase {
        boolean baseOk;
        Register addendRegister;
    }

    private static boolean containsBaseConstant(Program program, Varnode expr, long expectedBase) {
        if (program == null || expr == null) {
            return false;
        }
        // Check explicit constant term.
        if (containsConstant(expr, expectedBase, new java.util.HashSet<>())) {
            return true;
        }
        // Check any register that resolves to the constant.
        java.util.ArrayDeque<Varnode> work = new java.util.ArrayDeque<>();
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        work.add(expr);
        while (!work.isEmpty()) {
            Varnode cur = work.removeFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            if (cur.isRegister() && resolvesToConstant(cur, expectedBase, new java.util.HashSet<>())) {
                return true;
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            for (int i = 0; i < def.getNumInputs(); i++) {
                work.add(def.getInput(i));
            }
        }
        return false;
    }

    private static boolean containsConstant(Varnode expr, long expected, java.util.Set<Varnode> seen) {
        if (expr == null || !seen.add(expr)) {
            return false;
        }
        if (expr.isConstant() && expr.getOffset() == expected) {
            return true;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return false;
        }
        for (int i = 0; i < def.getNumInputs(); i++) {
            if (containsConstant(def.getInput(i), expected, seen)) {
                return true;
            }
        }
        return false;
    }

    private static Register findBaseConstantRegister(Program program, Varnode expr, long expectedBase) {
        if (program == null || expr == null) {
            return null;
        }
        java.util.ArrayDeque<Varnode> work = new java.util.ArrayDeque<>();
        java.util.HashSet<Varnode> seen = new java.util.HashSet<>();
        work.add(expr);
        Register found = null;
        while (!work.isEmpty()) {
            Varnode cur = work.removeFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            if (cur.isRegister() && resolvesToConstant(cur, expectedBase, new java.util.HashSet<>())) {
                Register r = normalizeTo64(program, program.getRegister(cur));
                if (r == null) {
                    continue;
                }
                if (found == null) {
                    found = r;
                } else if (!found.equals(r)) {
                    return null; // ambiguous
                }
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            for (int i = 0; i < def.getNumInputs(); i++) {
                work.add(def.getInput(i));
            }
        }
        return found;
    }

    private static java.util.ArrayList<Register> collectRegisterTerms(Program program, Varnode expr, java.util.Set<Varnode> seen) {
        java.util.ArrayList<Register> regs = new java.util.ArrayList<>();
        if (program == null || expr == null) {
            return regs;
        }
        java.util.ArrayDeque<Varnode> work = new java.util.ArrayDeque<>();
        work.add(expr);
        while (!work.isEmpty()) {
            Varnode cur = work.removeFirst();
            if (cur == null || !seen.add(cur)) {
                continue;
            }
            if (cur.isRegister()) {
                Register r = normalizeTo64(program, program.getRegister(cur));
                if (r != null) {
                    regs.add(r);
                }
            }
            PcodeOp def = cur.getDef();
            if (def == null) {
                continue;
            }
            for (int i = 0; i < def.getNumInputs(); i++) {
                work.add(def.getInput(i));
            }
        }
        return regs;
    }

    private static ScaledAddendProof scanBackwardForScaledAddend(Program program,
                                                                 java.util.List<PcodeOpAST> ops,
                                                                 int callIndex,
                                                                 Register idxExprReg64,
                                                                 int scale,
                                                                 Register requiredOutRegOrNull) {
        if (program == null || ops == null || idxExprReg64 == null || callIndex < 0) {
            return ScaledAddendProof.reject();
        }
        int distinctInsns = 0;
        Address lastInsn = null;
        Register found = null;
        String proof = null;
        int foundIndex = -1;

        for (int i = callIndex - 1; i >= 0; i--) {
            PcodeOpAST op = ops.get(i);
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc == PcodeOp.BRANCH || opc == PcodeOp.CBRANCH || opc == PcodeOp.BRANCHIND ||
                    opc == PcodeOp.RETURN || opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) {
                break; // basic-block-ish stop
            }

            Address insn = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            if (insn != null && (lastInsn == null || !lastInsn.equals(insn))) {
                distinctInsns++;
                lastInsn = insn;
                if (distinctInsns > MAX_BACKWARD_INSNS) {
                    break;
                }
            }

            Varnode outVn = op.getOutput();
            if (outVn == null || !outVn.isRegister()) {
                continue;
            }
            Register outReg = normalizeTo64(program, program.getRegister(outVn));
            if (outReg == null) {
                continue;
            }
            int outNum = X64.regNumber(outReg.getName());
            if (outNum < 0 || outNum == X64.RSP) {
                continue;
            }
            if (requiredOutRegOrNull != null && !outReg.equals(requiredOutRegOrNull)) {
                continue;
            }

            String localProof = matchScaledAddendOp(program, op, idxExprReg64, scale);
            if (localProof == null) {
                continue;
            }
            // Ensure the candidate is live until the call (no redefinition between here and call).
            if (isRegisterClobberedBetween(program, ops, i + 1, callIndex, outReg)) {
                continue;
            }
            if (found == null) {
                found = outReg;
                proof = localProof + " at=" + (insn != null ? formatAddress(insn) : "unknown");
                foundIndex = i;
            } else if (!found.equals(outReg)) {
                return ScaledAddendProof.reject();
            } else {
                // same register found again; keep closest (we're scanning backward so this one is closer)
                found = outReg;
                proof = localProof + " at=" + (insn != null ? formatAddress(insn) : "unknown");
                foundIndex = i;
            }
            // Closest match wins; break after first.
            break;
        }
        if (found == null) {
            return ScaledAddendProof.reject();
        }
        return new ScaledAddendProof(true, found, proof, foundIndex);
    }

    private static String matchScaledAddendOp(Program program, PcodeOpAST op, Register idxExprReg64, int scale) {
        if (program == null || op == null || idxExprReg64 == null) {
            return null;
        }
        int opc = op.getOpcode();
        // Handle the common LEA lowering pattern where the register assignment is a COPY from a UNIQUE
        // whose def is PTRADD/INT_MULT/INT_LEFT at the same instruction.
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            Varnode in = op.getNumInputs() > 0 ? op.getInput(0) : null;
            PcodeOp def = in != null ? in.getDef() : null;
            if (def instanceof PcodeOpAST) {
                String inner = matchScaledAddendOp(program, (PcodeOpAST) def, idxExprReg64, scale);
                if (inner != null) {
                    return "found_" + PcodeOp.getMnemonic(def.getOpcode()) + "_via_COPY";
                }
            }
        }
        if (opc == PcodeOp.INT_MULT) {
            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            Varnode regSide = null;
            Varnode constSide = null;
            if (a != null && a.isConstant()) {
                constSide = a;
                regSide = b;
            } else if (b != null && b.isConstant()) {
                constSide = b;
                regSide = a;
            }
            if (constSide == null || regSide == null) {
                return null;
            }
            if (constSide.getOffset() != scale) {
                return null;
            }
            if (!isDerivedFromIdxRegister(program, regSide, idxExprReg64, new java.util.HashSet<>())) {
                return null;
            }
            return "found_INT_MULT";
        }
        if (opc == PcodeOp.INT_LEFT) {
            Varnode val = op.getInput(0);
            Varnode sh = op.getInput(1);
            if (sh == null || !sh.isConstant()) {
                return null;
            }
            long amt = sh.getOffset();
            if (amt < 0 || amt >= 63) {
                return null;
            }
            long c = 1L << amt;
            if (c != scale) {
                return null;
            }
            if (!isDerivedFromIdxRegister(program, val, idxExprReg64, new java.util.HashSet<>())) {
                return null;
            }
            return "found_INT_LEFT";
        }
        if (opc == PcodeOp.INT_ADD) {
            // Conservative "doubling" form: INT_ADD(x, x) = x*2. Recurse to reach the desired scale.
            Varnode a = op.getInput(0);
            Varnode b = op.getInput(1);
            if (a == null || b == null || !a.equals(b)) {
                return null;
            }
            if ((scale & 1) != 0) {
                return null;
            }
            // If scale is 2 and a is derived from idx, accept.
            if (scale == 2 && isDerivedFromIdxRegister(program, a, idxExprReg64, new java.util.HashSet<>())) {
                return "found_INT_ADD_double";
            }
            // Otherwise, look for a prior op that already computed idx*(scale/2) into some temp/unique.
            // This is still conservative because it requires the exact doubling chain.
            // NOTE: we don't search the whole graph here; this primarily helps if Ghidra emits INT_ADD/INT_ADD/INT_ADD for LEA scaling.
            if (scale > 2) {
                // Try to match a as (idx * (scale/2)) via its def chain.
                if (matchMulViaDefChain(program, a, idxExprReg64, scale / 2, new java.util.HashSet<>())) {
                    return "found_INT_ADD_chain";
                }
            }
            return null;
        }
        if (opc == PcodeOp.PTRADD) {
            // Accept PTRADD(0, idx, scale) as a scaled addend.
            int n = op.getNumInputs();
            if (n == 3) {
                Varnode base = op.getInput(0);
                Varnode idx = op.getInput(1);
                Varnode sz = op.getInput(2);
                if (sz == null || !sz.isConstant()) {
                    return null;
                }
                long s = sz.getOffset();
                boolean idxOk = isDerivedFromIdxRegister(program, idx, idxExprReg64, new java.util.HashSet<>());
                boolean baseOk = isDerivedFromIdxRegister(program, base, idxExprReg64, new java.util.HashSet<>());
                // Form A: PTRADD(0, idx, scale) => idx*scale
                if (isNullBase(base) && idxOk && s == scale) {
                    return "found_PTRADD";
                }
                // Form B: PTRADD(idx, idx, scale-1) => idx + idx*(scale-1) == idx*scale
                if (baseOk && idxOk && s == (long) scale - 1L) {
                    return "found_PTRADD_base_plus_index";
                }
            }
        }
        return null;
    }

    private static boolean matchMulViaDefChain(Program program,
                                              Varnode vn,
                                              Register idxExprReg64,
                                              int scale,
                                              java.util.Set<Varnode> seen) {
        if (vn == null || program == null || idxExprReg64 == null || scale <= 0 || !seen.add(vn)) {
            return false;
        }
        if (scale == 1) {
            return isDerivedFromIdxRegister(program, vn, idxExprReg64, new java.util.HashSet<>());
        }
        PcodeOp def = vn.getDef();
        if (!(def instanceof PcodeOpAST)) {
            return false;
        }
        PcodeOpAST op = (PcodeOpAST) def;
        String proof = matchScaledAddendOp(program, op, idxExprReg64, scale);
        if (proof != null) {
            return true;
        }
        return false;
    }

    private static final class ScaledAddendProof {
        final boolean ok;
        final Register reg;
        final String proof;
        @SuppressWarnings("unused")
        final int opIndex;

        private ScaledAddendProof(boolean ok, Register reg, String proof, int opIndex) {
            this.ok = ok;
            this.reg = reg;
            this.proof = proof;
            this.opIndex = opIndex;
        }

        static ScaledAddendProof reject() {
            return new ScaledAddendProof(false, null, null, -1);
        }
    }

    private static final class StoreClearBaseOffsetResult {
        final BaseOffsetCandidate candidate;
        final String rejectReason;

        private StoreClearBaseOffsetResult(BaseOffsetCandidate candidate, String rejectReason) {
            this.candidate = candidate;
            this.rejectReason = rejectReason;
        }

        static StoreClearBaseOffsetResult ok(BaseOffsetCandidate c) {
            return new StoreClearBaseOffsetResult(c, null);
        }

        static StoreClearBaseOffsetResult reject(String reason) {
            return new StoreClearBaseOffsetResult(null, reason);
        }
    }

    private static final class RegPlusConst {
        final boolean ok;
        final Register reg;
        final long constant;

        private RegPlusConst(boolean ok, Register reg, long constant) {
            this.ok = ok;
            this.reg = reg;
            this.constant = constant;
        }

        static RegPlusConst fail() {
            return new RegPlusConst(false, null, 0);
        }

        static RegPlusConst constOnly(long c) {
            return new RegPlusConst(true, null, c);
        }

        static RegPlusConst regOnly(Register r) {
            return new RegPlusConst(true, r, 0);
        }

        static RegPlusConst combineAdd(RegPlusConst a, RegPlusConst b) {
            if (a == null || b == null || !a.ok || !b.ok) {
                return fail();
            }
            if (a.reg != null && b.reg != null && !a.reg.equals(b.reg)) {
                return fail();
            }
            Register r = a.reg != null ? a.reg : b.reg;
            long c;
            try {
                c = Math.addExact(a.constant, b.constant);
            } catch (ArithmeticException ex) {
                return fail();
            }
            return new RegPlusConst(true, r, c);
        }
    }

    public static final class PatchAttempt {
        public final PatchPlan plan;
        public final String reason;

        private PatchAttempt(PatchPlan plan, String reason) {
            this.plan = plan;
            this.reason = reason;
        }

        static PatchAttempt ok(PatchPlan plan, String reason) {
            return new PatchAttempt(plan, reason);
        }

        static PatchAttempt fail(String reason) {
            return new PatchAttempt(null, reason);
        }
    }

    private static PatchAttempt debugDecision(Address callAddr, StorageLocation storage, PatchAttempt attempt) {
        if (!DebugFlags.PATCH_DEBUG) {
            return attempt;
        }
        if (attempt != null && attempt.plan != null) {
            PatchPlan p = attempt.plan;
            System.out.println("[dangling][PATCH_DECISION] call@" + formatAddress(callAddr));
            System.out.println("  storage=" + (storage != null ? storage : "null"));
            System.out.println("  clearMode=" + (p.mode != null ? p.mode.name() : "null"));
            System.out.println("  ehframeOK=true");
        } else {
            String code = "unknown";
            if (attempt != null && attempt.reason != null) {
                if (attempt.reason.contains(".eh_frame has insufficient safe tail padding")) {
                    code = "eh_frame_padding_insufficient";
                } else {
                    code = attempt.reason.replace(' ', '_').replace('.', '_');
                    if (code.length() > 80) {
                        code = code.substring(0, 80);
                    }
                }
            }
            System.out.println("[dangling][PATCH_DECISION] call@" + formatAddress(callAddr));
            System.out.println("  rejectReason=" + code);
        }
        return attempt;
    }

    @SuppressWarnings("unused")
    private static void printEhFrameScan(EhFrameScan scan) {
        if (scan == null) {
            return;
        }
        if (scan.candidateOffset >= 0) {
            System.out.println("  tailStart=0x" + Integer.toHexString(scan.tailStart) +
                    " alignedTailStart=0x" + Integer.toHexString(scan.alignedTailStart));
            System.out.println("  shellcodeSize=0x" + Integer.toHexString(scan.needed));
            System.out.println("  maxZeroRun=0x" + Integer.toHexString(scan.maxZeroRun));
            System.out.println("  candidate=0x" + Integer.toHexString(scan.candidateOffset));
        } else {
            System.out.println("[dangling][EH_FRAME][REJECT]");
            System.out.println("  tailStart=0x" + Integer.toHexString(scan.tailStart) +
                    " alignedTailStart=0x" + Integer.toHexString(scan.alignedTailStart));
            System.out.println("  shellcodeSize=0x" + Integer.toHexString(scan.needed));
            System.out.println("  maxZeroRun=0x" + Integer.toHexString(scan.maxZeroRun));
            System.out.println("  needed=0x" + Integer.toHexString(scan.needed) +
                    " available=0x" + Integer.toHexString(scan.maxZeroRun));
            if (scan.rejectReason != null) {
                System.out.println("  reason=" + scan.rejectReason);
            }
        }
    }

    @SuppressWarnings("unused")
    private static EhFrameScan scanEhFramePaddingDebug(byte[] ehFrameBytes, int needed) {
        EhFrameScan scan = new EhFrameScan();
        scan.needed = needed;
        if (ehFrameBytes == null || needed <= 0) {
            scan.tailStart = -1;
            scan.alignedTailStart = -1;
            scan.maxZeroRun = 0;
            scan.candidateOffset = -1;
            scan.rejectReason = "invalid_input";
            return scan;
        }
        int tailStart = EhFrame.findSafeTailStart(ehFrameBytes);
        scan.tailStart = tailStart;
        if (tailStart < 0) {
            scan.alignedTailStart = -1;
            scan.maxZeroRun = 0;
            scan.candidateOffset = -1;
            scan.rejectReason = "no_safe_tail_start";
            return scan;
        }
        int aligned = alignUp(tailStart, 8);
        scan.alignedTailStart = aligned;

        // Compute maximum contiguous run of zeros after tailStart (byte-granular).
        int max = 0;
        int run = 0;
        for (int i = tailStart; i < ehFrameBytes.length; i++) {
            if (ehFrameBytes[i] == 0) {
                run++;
                if (run > max) {
                    max = run;
                }
            } else {
                run = 0;
            }
        }
        scan.maxZeroRun = max;

        int candidate = -1;
        for (int cand = aligned; cand + needed <= ehFrameBytes.length; cand += 8) {
            boolean ok = true;
            for (int i = 0; i < needed; i++) {
                if (ehFrameBytes[cand + i] != 0) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                candidate = cand;
                break;
            }
        }
        scan.candidateOffset = candidate;
        if (candidate < 0) {
            scan.rejectReason = "no_zero_run_ge_needed";
        }
        return scan;
    }

    private static final class EhFrameScan {
        int tailStart;
        int alignedTailStart;
        int needed;
        int maxZeroRun;
        int candidateOffset;
        String rejectReason;
    }

    private static final class RegisterMatch {
        final Register register;
        final boolean ambiguous;

        RegisterMatch(Register register, boolean ambiguous) {
            this.register = register;
            this.ambiguous = ambiguous;
        }

        static RegisterMatch none() {
            return new RegisterMatch(null, false);
        }
    }

    private static Address resolveResumeAddress(Program program, Address hook) {
        Listing listing = program.getListing();
        Instruction ins = listing != null ? listing.getInstructionAt(hook) : null;
        if (ins == null) {
            return null;
        }
        Address ft = ins.getFallThrough();
        return ft != null ? ft : ins.getNext() != null ? ins.getNext().getAddress() : null;
    }

    private static int resolveInstructionLength(Program program, Address at) {
        Listing listing = program.getListing();
        Instruction ins = listing != null ? listing.getInstructionAt(at) : null;
        if (ins == null) {
            return -1;
        }
        return ins.getLength();
    }

    private static Register normalizeTo64(Program program, Register reg) {
        if (program == null || reg == null) {
            return null;
        }
        Register cursor = reg;
        // Prefer the base register (e.g., EAX -> RAX) so push/pop and SIB encoding work in 64-bit mode.
        Register base = cursor.getBaseRegister();
        if (base != null) {
            cursor = base;
        }
        if (cursor.getBitLength() != 64) {
            return null;
        }
        // Ensure it's a real language register (not UNIQUE space).
        return program.getRegister(cursor.getName());
    }

    @SuppressWarnings("unused")
    private static int selectEhFramePadding(byte[] ehFrameBytes, int needed) {
        if (ehFrameBytes == null || needed <= 0) {
            return -1;
        }
        int tailStart = EhFrame.findSafeTailStart(ehFrameBytes);
        if (tailStart < 0) {
            return -1;
        }
        int start = alignUp(tailStart, 8);
        for (int cand = start; cand + needed <= ehFrameBytes.length; cand += 8) {
            boolean ok = true;
            for (int i = 0; i < needed; i++) {
                if (ehFrameBytes[cand + i] != 0) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                return cand;
            }
        }
        return -1;
    }

    private static int alignUp(int v, int align) {
        if (align <= 1) {
            return v;
        }
        int mask = align - 1;
        return (v + mask) & ~mask;
    }

    /**
     * Legacy helper retained for potential future extension.
     */
    @SuppressWarnings("unused")
    private static int readX86InstructionLength(FileChannel ch, long hookFileOff) throws IOException {
        ByteBuffer b = ByteBuffer.allocate(1);
        if (ch.read(b, hookFileOff) != 1) {
            throw new IOException("short read");
        }
        int op = Byte.toUnsignedInt(b.array()[0]);
        return (op == 0xE8 || op == 0xE9) ? 5 : 5;
    }

    private static final class EhFrame {
        static int findSafeTailStart(byte[] eh) {
            int off = 0;
            int lastEnd = -1;
            while (off + 4 <= eh.length) {
                long len = u32(eh, off);
                if (len == 0) {
                    lastEnd = off + 4; // include the terminator
                    break;
                }
                if (len == 0xffff_ffffL) {
                    // Extended-length encoding exists but is rare; reject for safety.
                    return -1;
                }
                long recSize = 4L + len;
                if (recSize < 8) {
                    return -1;
                }
                long next = (long) off + recSize;
                if (next > eh.length) {
                    return -1;
                }
                off = (int) next;
                lastEnd = off;
            }
            if (lastEnd < 0 || lastEnd > eh.length) {
                return -1;
            }
            // Only allow injection strictly after the final .eh_frame record / terminator.
            return lastEnd;
        }

        private static long u32(byte[] b, int off) {
            return ((long) b[off] & 0xff) |
                    (((long) b[off + 1] & 0xff) << 8) |
                    (((long) b[off + 2] & 0xff) << 16) |
                    (((long) b[off + 3] & 0xff) << 24);
        }
    }

    private static final class X64 {
        static final int RAX = 0;
        static final int RCX = 1;
        static final int RDX = 2;
        static final int RBX = 3;
        static final int RSP = 4;
        static final int RBP = 5;
        static final int RSI = 6;
        static final int RDI = 7;
        static final int R11 = 11;

        static int regNumber(String regName) {
            if (regName == null) {
                return -1;
            }
            String n = regName.toLowerCase();
            switch (n) {
                case "rax": return RAX;
                case "rcx": return RCX;
                case "rdx": return RDX;
                case "rbx": return RBX;
                case "rsp": return RSP;
                case "rbp": return RBP;
                case "rsi": return RSI;
                case "rdi": return RDI;
                default:
                    if (n.startsWith("r")) {
                        try {
                            int v = Integer.parseInt(n.substring(1));
                            if (v >= 8 && v <= 15) {
                                return v;
                            }
                        } catch (NumberFormatException ignored) {
                            return -1;
                        }
                    }
                    return -1;
            }
        }

        static boolean fitsRel32(long fromInsnAddr, long toAddr, int insnLen) {
            long next = fromInsnAddr + (long) insnLen;
            long delta = toAddr - next;
            return delta >= Integer.MIN_VALUE && delta <= Integer.MAX_VALUE;
        }

        @SuppressWarnings("unused")
        static byte[] jmpRel32(long fromInsnAddr, long toAddr) throws IOException {
            if (!fitsRel32(fromInsnAddr, toAddr, 5)) {
                throw new IOException("jmp rel32 out of range");
            }
            long next = fromInsnAddr + 5;
            int rel = (int) (toAddr - next);
            return new byte[] {
                    (byte) 0xE9,
                    (byte) (rel & 0xff),
                    (byte) ((rel >>> 8) & 0xff),
                    (byte) ((rel >>> 16) & 0xff),
                    (byte) ((rel >>> 24) & 0xff)
            };
        }
    }

    /**
     * Shellcode encoder for a conservative SysV x86-64 trampoline.
     *
     * <p>We avoid clobbering callee-saved registers (e.g., RBX) since the patched
     * caller may depend on them. We also do not assume the idx register survives
     * the free() call: it is saved on the stack and restored from [rsp+8] after
     * returning.
     *
     * <p>Template (conceptual):
     * <pre>
     * push idx
     * push rax            ; alignment + preserve rax
     * call free_target
     *
     * mov  idx, [rsp+8]   ; restore idx (free may clobber caller-saved regs)
    * lea  r11, [rip+disp32] ; r11 = &GLOBAL_BASE (PIE/ASLR safe)
     * mov  qword [r11 + idx*scale], 0
     *
     * pop  rax
     * pop  idx
     * jmp  resume
     * </pre>
     */
    @SuppressWarnings("unused")
    private static final class X64Shellcode {
        static int sizeIndex(int idxReg, int scale, int scratchReg) {
            return buildIndex(0, 0, 0, 0, idxReg, scale, scratchReg).length;
        }

        static int callSiteOffsetIndex(int idxReg, int scale, int scratchReg) {
            return indexOfOpcode(buildIndex(0, 0, 0, 0, idxReg, scale, scratchReg), (byte) 0xE8);
        }

        static int jmpSiteOffsetIndex(int idxReg, int scale, int scratchReg) {
            return indexOfOpcode(buildIndex(0, 0, 0, 0, idxReg, scale, scratchReg), (byte) 0xE9);
        }

        static int sizeIndexChained(int idxReg, int scale, int scratchReg) {
            return buildIndexChained(0, 0, 0, idxReg, scale, scratchReg).length;
        }

        static int callSiteOffsetIndexChained(int idxReg, int scale, int scratchReg) {
            return indexOfOpcode(buildIndexChained(0, 0, 0, idxReg, scale, scratchReg), (byte) 0xE8);
        }

        static ScratchChoice chooseScratchForIndex(int idxReg) {
            return chooseScratch(idxReg, -1);
        }

        static byte[] buildIndex(long shellVaddr,
                                 long freeTargetVaddr,
                                 long resumeVaddr,
                                 long globalBaseAddr,
                                 int idxReg,
                                 int scale,
                                 int scratchReg) {
            ByteArray out = new ByteArray(80);

            // push idx
            emitPushReg(out, idxReg);
            // push rax (alignment padding + preserve rax value)
            emitPushReg(out, X64.RAX);

            // call free_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // mov idx, [rsp+8]  (restore idx from stack without popping)
            emitMovRegFromRspDisp8(out, idxReg, 8);

            int memScale = scale;
            if (memScale != 1 && memScale != 2 && memScale != 4 && memScale != 8) {
                // x86-64 SIB scale supports only 1/2/4/8.
                // For arbitrary strides, pre-multiply the index register and then address with scale=1.
                emitImulRegImm32(out, idxReg, idxReg, memScale);
                memScale = 1;
            }

            // lea scratch, [rip+disp32] (PIE/ASLR safe)
            int leaRipOff = out.size();
            emitLeaRegRipDisp32(out, scratchReg, 0); // placeholder disp32

            // mov qword ptr [scratch + idx*scale], 0
            emitMovMemBaseIndexImm32(out, scratchReg, idxReg, memScale, 0);

            // pop rax
            emitPopReg(out, X64.RAX);
            // pop idx
            emitPopReg(out, idxReg);

            // jmp resume (rel32)
            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0); // placeholder

            // Patch relocations (if addresses are non-zero).
            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            if (shellVaddr != 0) {
                // lea scratch, [rip+disp32] uses RIP of next instruction after the disp32.
                int leaLen = 7; // rex + 8D + modrm + disp32
                long next = shellVaddr + leaRipOff + leaLen;
                long delta = globalBaseAddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaRipOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static byte[] buildIndexChained(long shellVaddr,
                                        long freeTargetVaddr,
                                        long globalBaseAddr,
                                        int idxReg,
                                        int scale,
                                        int scratchReg) {
            ByteArray out = new ByteArray(80);

            // push idx
            emitPushReg(out, idxReg);
            // push rax (alignment padding + preserve rax value)
            emitPushReg(out, X64.RAX);

            // call free_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // mov idx, [rsp+8]  (restore idx from stack without popping)
            emitMovRegFromRspDisp8(out, idxReg, 8);

            int memScale = scale;
            if (memScale != 1 && memScale != 2 && memScale != 4 && memScale != 8) {
                emitImulRegImm32(out, idxReg, idxReg, memScale);
                memScale = 1;
            }

            // lea scratch, [rip+disp32] (PIE/ASLR safe)
            int leaRipOff = out.size();
            emitLeaRegRipDisp32(out, scratchReg, 0); // placeholder disp32

            // mov qword ptr [scratch + idx*scale], 0
            emitMovMemBaseIndexImm32(out, scratchReg, idxReg, memScale, 0);

            // pop rax
            emitPopReg(out, X64.RAX);
            // pop idx
            emitPopReg(out, idxReg);

            // return to dispatcher
            out.put((byte) 0xC3);

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + leaRipOff + leaLen;
                long delta = globalBaseAddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaRipOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static final int SCRATCH_R11 = 11;

        static int sizeBaseOffset(int storeBaseReg) {
            return buildBaseOffset(0, 0, 0, storeBaseReg, 0).length;
        }

        static int callSiteOffsetBaseOffset(int storeBaseReg) {
            return indexOfOpcode(buildBaseOffset(0, 0, 0, storeBaseReg, 0), (byte) 0xE8);
        }

        static int jmpSiteOffsetBaseOffset(int storeBaseReg) {
            return indexOfOpcode(buildBaseOffset(0, 0, 0, storeBaseReg, 0), (byte) 0xE9);
        }

        static int sizeBaseOffsetChained(int storeBaseReg) {
            return buildBaseOffsetChained(0, 0, storeBaseReg, 0).length;
        }

        static int callSiteOffsetBaseOffsetChained(int storeBaseReg) {
            return indexOfOpcode(buildBaseOffsetChained(0, 0, storeBaseReg, 0), (byte) 0xE8);
        }

        static int computeRipDisp32ForBaseSymbol(long shellVaddr, long storeSymbolElfVaddr, int storeBaseReg) {
            if (storeBaseReg == SCRATCH_R11) {
                throw new IllegalArgumentException("storeBaseReg conflicts with r11");
            }
            // The LEA uses RIP of next instruction after disp32.
            int leaOff = leaRipOffsetInBaseOffset(storeBaseReg);
            if (leaOff < 0) {
                throw new IllegalArgumentException("cannot locate lea offset");
            }
            int leaLen = 7;
            long next = shellVaddr + (long) leaOff + (long) leaLen;
            long delta = storeSymbolElfVaddr - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            return (int) delta;
        }

        static byte[] buildBaseOffset(long shellVaddr,
                                      long freeTargetVaddr,
                                      long resumeVaddr,
                                      int storeBaseReg,
                                      long storeSymbolElfVaddr) {
            if (storeBaseReg == SCRATCH_R11) {
                throw new IllegalArgumentException("storeBaseReg conflicts with r11");
            }
            ByteArray out = new ByteArray(96);

            // push storeBaseReg (free may clobber caller-saved registers)
            emitPushReg(out, storeBaseReg);
            // push rax (alignment padding + preserve rax value)
            emitPushReg(out, X64.RAX);

            // call free_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // mov storeBaseReg, [rsp+8]  (restore base reg value)
            emitMovRegFromRspDisp8(out, storeBaseReg, 8);

            // lea r11, [rip+disp32]  ; r11 = &global_symbol (PIE/ASLR safe)
            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            // mov qword ptr [storeBaseReg + r11], 0
            emitMovMemBaseIndexImm32(out, storeBaseReg, SCRATCH_R11, 1, 0);

            // pop rax
            emitPopReg(out, X64.RAX);
            // pop storeBaseReg
            emitPopReg(out, storeBaseReg);

            // jmp resume (rel32)
            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0); // placeholder

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = storeSymbolElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static byte[] buildBaseOffsetChained(long shellVaddr,
                                             long freeTargetVaddr,
                                             int storeBaseReg,
                                             long storeSymbolElfVaddr) {
            if (storeBaseReg == SCRATCH_R11) {
                throw new IllegalArgumentException("storeBaseReg conflicts with r11");
            }
            ByteArray out = new ByteArray(96);

            // push storeBaseReg (free may clobber caller-saved registers)
            emitPushReg(out, storeBaseReg);
            // push rax (alignment padding + preserve rax value)
            emitPushReg(out, X64.RAX);

            // call free_target (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // mov storeBaseReg, [rsp+8]
            emitMovRegFromRspDisp8(out, storeBaseReg, 8);

            // lea r11, [rip+disp32]
            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            // mov qword ptr [storeBaseReg + r11], 0
            emitMovMemBaseIndexImm32(out, storeBaseReg, SCRATCH_R11, 1, 0);

            // pop rax
            emitPopReg(out, X64.RAX);
            // pop storeBaseReg
            emitPopReg(out, storeBaseReg);

            // return to dispatcher
            out.put((byte) 0xC3);

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = storeSymbolElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static int sizeGlobalPtr() {
            return buildGlobalPtr(0, 0, 0, 0).length;
        }

        static int callSiteOffsetGlobalPtr() {
            return indexOfOpcode(buildGlobalPtr(0, 0, 0, 0), (byte) 0xE8);
        }

        static int jmpSiteOffsetGlobalPtr() {
            return indexOfOpcode(buildGlobalPtr(0, 0, 0, 0), (byte) 0xE9);
        }

        static int sizeGlobalPtrChained() {
            return buildGlobalPtrChained(0, 0, 0).length;
        }

        static int callSiteOffsetGlobalPtrChained() {
            return indexOfOpcode(buildGlobalPtrChained(0, 0, 0), (byte) 0xE8);
        }

        static int computeRipDisp32ForGlobalPtr(long shellVaddr, long globalPtrElfVaddr) {
            int leaOff = leaRipOffsetInGlobalPtr();
            if (leaOff < 0) {
                throw new IllegalArgumentException("cannot locate lea offset");
            }
            int leaLen = 7;
            long next = shellVaddr + (long) leaOff + (long) leaLen;
            long delta = globalPtrElfVaddr - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            return (int) delta;
        }

        static byte[] buildGlobalPtr(long shellVaddr,
                                     long freeTargetVaddr,
                                     long resumeVaddr,
                                     long globalPtrElfVaddr) {
            ByteArray out = new ByteArray(64);

            // Preserve stack alignment: 16 bytes pushed prior to call.
            emitPushReg(out, SCRATCH_R11); // save r11 (also used as scratch)
            emitPushReg(out, X64.RAX);     // padding + preserve rax

            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // lea r11, [rip+disp32]  ; r11 = &global_ptr (PIE/ASLR safe)
            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            // mov qword ptr [r11], 0
            emitMovMemBaseImm32(out, SCRATCH_R11, 0);

            emitPopReg(out, X64.RAX);
            emitPopReg(out, SCRATCH_R11);

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0); // placeholder

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = globalPtrElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static byte[] buildGlobalPtrChained(long shellVaddr,
                                            long freeTargetVaddr,
                                            long globalPtrElfVaddr) {
            ByteArray out = new ByteArray(64);

            // Preserve stack alignment: 16 bytes pushed prior to call.
            emitPushReg(out, SCRATCH_R11); // save r11 (also used as scratch)
            emitPushReg(out, X64.RAX);     // padding + preserve rax

            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // lea r11, [rip+disp32]  ; r11 = &global_ptr (PIE/ASLR safe)
            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            // mov qword ptr [r11], 0
            emitMovMemBaseImm32(out, SCRATCH_R11, 0);

            emitPopReg(out, X64.RAX);
            emitPopReg(out, SCRATCH_R11);

            // return to dispatcher
            out.put((byte) 0xC3);

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = globalPtrElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        private static int leaRipOffsetInGlobalPtr() {
            byte[] b = buildGlobalPtr(0, 0, 0, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if ((b[i] & 0xF0) == 0x40 && b[i + 1] == (byte) 0x8D) {
                    return i;
                }
            }
            return -1;
        }

        private static int leaRipOffsetInBaseOffset(int storeBaseReg) {
            // Rebuild once to locate the LEA; stable across addresses.
            byte[] b = buildBaseOffset(0, 0, 0, storeBaseReg, 0);
            // Find opcode pattern for LEA (0x8D) that follows REX.W*.
            for (int i = 0; i + 2 < b.length; i++) {
                if ((b[i] & 0xF0) == 0x40 && b[i + 1] == (byte) 0x8D) {
                    return i;
                }
            }
            return -1;
        }

        private static ScratchChoice chooseScratch(int avoid1, int avoid2) {
            // Caller-saved GPRs: rax, rcx, rdx, rsi, rdi, r8-r11 (avoid rax because we preserve it via push/pop).
            int[] candidates = new int[] { 11, 10, 9, 8, X64.RCX, X64.RDX, X64.RSI, X64.RDI };
            for (int c : candidates) {
                if (c == X64.RSP) {
                    continue;
                }
                if ((c & 7) == X64.RSP) {
                    continue; // avoid SIB complications for scratch
                }
                if (c == avoid1 || c == avoid2) {
                    continue;
                }
                return new ScratchChoice(true, c);
            }
            return new ScratchChoice(false, -1);
        }

        private static void patchRel32(ByteArray out, int immOff, long insnAddr, int insnLen, long target) {
            long next = insnAddr + insnLen;
            long delta = target - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rel32 out of range");
            }
            out.patchIntLE(immOff, (int) delta);
        }

        private static int indexOfOpcode(byte[] b, byte opcode) {
            for (int i = 0; i < b.length; i++) {
                if (b[i] == opcode) {
                    return i;
                }
            }
            return -1;
        }

        private static void emitPushReg(ByteArray out, int reg) {
            if (reg >= 8) {
                out.put((byte) 0x41); // REX.B for push/pop reg
            }
            out.put((byte) (0x50 + (reg & 7)));
        }

        private static void emitPopReg(ByteArray out, int reg) {
            if (reg >= 8) {
                out.put((byte) 0x41); // REX.B
            }
            out.put((byte) (0x58 + (reg & 7)));
        }

        private static void emitMovRegFromRspDisp8(ByteArray out, int dstReg, int disp8) {
            // mov r64, [rsp + disp8]  => REX.W + 8B /r with SIB base=rsp
            byte rex = (byte) (0x48 | ((dstReg >= 8) ? 0x04 : 0x00)); // REX.R for dst
            out.put(rex);
            out.put((byte) 0x8B);
            out.put((byte) (0x44 | ((dstReg & 7) << 3))); // mod=01, rm=100 (SIB)
            out.put((byte) 0x24); // SIB: scale=0, index=none, base=rsp
            out.put((byte) (disp8 & 0xff));
        }

        private static void emitMovRegFromRipDisp32(ByteArray out, int dstReg, int disp32) {
            // mov r64, [rip+disp32] => REX.W + 8B /r, rm=101
            byte rex = (byte) (0x48 | ((dstReg >= 8) ? 0x04 : 0x00)); // REX.R
            out.put(rex);
            out.put((byte) 0x8B);
            out.put((byte) (0x05 | ((dstReg & 7) << 3)));
            out.putIntLE(disp32);
        }

        private static void emitLeaRegRipDisp32(ByteArray out, int dstReg, int disp32) {
            // lea r64, [rip+disp32] => REX.W + 8D /r, rm=101
            byte rex = (byte) (0x48 | ((dstReg >= 8) ? 0x04 : 0x00)); // REX.R
            out.put(rex);
            out.put((byte) 0x8D);
            out.put((byte) (0x05 | ((dstReg & 7) << 3)));
            out.putIntLE(disp32);
        }

        private static void emitAddRegReg(ByteArray out, int dstReg, int srcReg) {
            // add dstReg, srcReg => REX.W + 01 /r with r/m=dst, reg=src
            byte rex = 0x48; // REX.W
            if (dstReg >= 8) {
                rex |= 0x01; // REX.B
            }
            if (srcReg >= 8) {
                rex |= 0x04; // REX.R
            }
            out.put(rex);
            out.put((byte) 0x01);
            out.put((byte) (0xC0 | ((srcReg & 7) << 3) | (dstReg & 7)));
        }

        private static void emitImulRegImm32(ByteArray out, int dstReg, int srcReg, int imm32) {
            // imul r64, r/m64, imm32 => REX.W + 69 /r imm32
            if ((dstReg & 7) == X64.RSP || (srcReg & 7) == X64.RSP) {
                throw new IllegalArgumentException("rsp cannot be used in imul");
            }
            byte rex = 0x48; // REX.W
            if (dstReg >= 8) {
                rex |= 0x04; // REX.R
            }
            if (srcReg >= 8) {
                rex |= 0x01; // REX.B
            }
            out.put(rex);
            out.put((byte) 0x69);
            out.put((byte) (0xC0 | ((dstReg & 7) << 3) | (srcReg & 7)));
            out.putIntLE(imm32);
        }

        private static void emitMovMemBaseDisp32Imm32(ByteArray out, int baseReg, int disp32, int imm32) {
            // mov qword ptr [baseReg + disp32], imm32 (sign-extended) => REX.W C7 /0
            if ((baseReg & 7) == X64.RSP) {
                throw new IllegalArgumentException("rsp cannot be base");
            }
            byte rex = 0x48; // REX.W
            if (baseReg >= 8) {
                rex |= 0x01; // REX.B
            }
            out.put(rex);
            out.put((byte) 0xC7);
            if ((baseReg & 7) == 4) {
                // r12 encoding requires SIB.
                out.put((byte) 0x84); // mod=10, reg=/0, rm=100 (SIB)
                out.put((byte) (0x24 | (baseReg & 7))); // scale=0,index=none,base=baseReg
            } else {
                out.put((byte) (0x80 | (baseReg & 7))); // mod=10, reg=/0, rm=baseReg
            }
            out.putIntLE(disp32);
            out.putIntLE(imm32);
        }

        private static void emitMovMemBaseImm32(ByteArray out, int baseReg, int imm32) {
            // mov qword ptr [baseReg], imm32 (sign-extended) => REX.W C7 /0
            if ((baseReg & 7) == X64.RSP) {
                throw new IllegalArgumentException("rsp cannot be base");
            }
            byte rex = 0x48; // REX.W
            if (baseReg >= 8) {
                rex |= 0x01; // REX.B
            }
            out.put(rex);
            out.put((byte) 0xC7);
            // Base=RBP/R13 requires a displacement; base=RSP/R12 requires SIB.
            if ((baseReg & 7) == 4) {
                // SIB form with no index.
                boolean needsDisp8 = (baseReg & 7) == 5;
                out.put((byte) (needsDisp8 ? 0x44 : 0x04)); // mod=01 if disp8 else mod=00; reg=/0; rm=100
                out.put((byte) (0x24 | (baseReg & 7)));      // scale=0,index=none,base=baseReg
                if (needsDisp8) {
                    out.put((byte) 0x00);
                }
            } else if ((baseReg & 7) == 5) {
                out.put((byte) 0x45); // mod=01, reg=/0, rm=101 (rbp/r13)
                out.put((byte) 0x00); // disp8=0
            } else {
                out.put((byte) (0x00 | (baseReg & 7))); // mod=00, reg=/0, rm=baseReg
            }
            out.putIntLE(imm32);
        }

        private static void emitMovMemBaseIndexImm32(ByteArray out, int baseReg, int indexReg, int scale, int imm32) {
            int scaleBits;
            switch (scale) {
                case 1: scaleBits = 0; break;
                case 2: scaleBits = 1; break;
                case 4: scaleBits = 2; break;
                case 8: scaleBits = 3; break;
                default: throw new IllegalArgumentException("unsupported scale");
            }
            if ((indexReg & 7) == X64.RSP) {
                throw new IllegalArgumentException("rsp cannot be an index register");
            }
            byte rex = 0x48; // REX.W
            if (baseReg >= 8) {
                rex |= 0x01; // REX.B
            }
            if (indexReg >= 8) {
                rex |= 0x02; // REX.X
            }
            out.put(rex);
            out.put((byte) 0xC7); // MOV r/m64, imm32 (sign-extended)
            // Base=RBP/R13 requires an explicit displacement even if 0.
            boolean needsDisp8 = (baseReg & 7) == 5;
            out.put((byte) ((needsDisp8 ? 0x44 : 0x04))); // mod=01 if disp8 else mod=00; reg=/0; rm=100 (SIB)
            int sib = (scaleBits << 6) | ((indexReg & 7) << 3) | (baseReg & 7);
            out.put((byte) sib);
            if (needsDisp8) {
                out.put((byte) 0x00);
            }
            out.putIntLE(imm32);
        }

        static int sizeStackIndex(int scale, int rbpDisp) {
            return buildStackIndex(0, 0, 0, rbpDisp, scale, 0).length;
        }

        static int callSiteOffsetStackIndex(int scale, int rbpDisp) {
            return indexOfOpcode(buildStackIndex(0, 0, 0, rbpDisp, scale, 0), (byte) 0xE8);
        }

        static int jmpSiteOffsetStackIndex(int scale, int rbpDisp) {
            return indexOfOpcode(buildStackIndex(0, 0, 0, rbpDisp, scale, 0), (byte) 0xE9);
        }

        static int sizeStackIndexChained(int scale, int rbpDisp) {
            return buildStackIndexChained(0, 0, rbpDisp, scale, 0).length;
        }

        static int callSiteOffsetStackIndexChained(int scale, int rbpDisp) {
            return indexOfOpcode(buildStackIndexChained(0, 0, rbpDisp, scale, 0), (byte) 0xE8);
        }

        static int computeRipDisp32ForStackIndexBase(long shellVaddr, long baseSymbolElfVaddr, int scale, int rbpDisp) {
            int leaOff = leaRipOffsetInStackIndex(scale, rbpDisp);
            if (leaOff < 0) {
                throw new IllegalArgumentException("cannot locate lea offset");
            }
            int leaLen = 7;
            long next = shellVaddr + (long) leaOff + (long) leaLen;
            long delta = baseSymbolElfVaddr - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            return (int) delta;
        }

        static byte[] buildStackIndex(long shellVaddr,
                                      long freeTargetVaddr,
                                      long resumeVaddr,
                                      int rbpDisp,
                                      int scale,
                                      long baseSymbolElfVaddr) {
            ByteArray out = new ByteArray(96);

            // Preserve stack alignment: 16 bytes pushed prior to call.
            emitPushReg(out, X64.R11); // save r11 (also used as scratch)
            emitPushReg(out, X64.RAX); // padding + preserve rax

            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            // Reload idx from [rbp + disp] into eax (32-bit) and sign-extend to rax (cdqe).
            emitMovEaxFromRbpDisp(out, rbpDisp);
            emitCdqe(out);

            int memScale = scale;
            if (memScale != 1 && memScale != 2 && memScale != 4 && memScale != 8) {
                emitImulRegImm32(out, X64.RAX, X64.RAX, memScale);
                memScale = 1;
            }

            // lea r11, [rip+disp32]  ; r11 = &baseSymbol
            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            // mov qword ptr [r11 + rax*scale], 0
            emitMovMemBaseIndexImm32(out, SCRATCH_R11, X64.RAX, memScale, 0);

            emitPopReg(out, X64.RAX);
            emitPopReg(out, X64.R11);

            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0); // placeholder

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = baseSymbolElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        static byte[] buildStackIndexChained(long shellVaddr,
                                             long freeTargetVaddr,
                                             int rbpDisp,
                                             int scale,
                                             long baseSymbolElfVaddr) {
            ByteArray out = new ByteArray(96);

            // Preserve stack alignment: 16 bytes pushed prior to call.
            emitPushReg(out, X64.R11);
            emitPushReg(out, X64.RAX);

            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0); // placeholder

            emitMovEaxFromRbpDisp(out, rbpDisp);
            emitCdqe(out);

            int memScale = scale;
            if (memScale != 1 && memScale != 2 && memScale != 4 && memScale != 8) {
                emitImulRegImm32(out, X64.RAX, X64.RAX, memScale);
                memScale = 1;
            }

            int leaOff = out.size();
            emitLeaRegRipDisp32(out, SCRATCH_R11, 0); // placeholder

            emitMovMemBaseIndexImm32(out, SCRATCH_R11, X64.RAX, memScale, 0);

            emitPopReg(out, X64.RAX);
            emitPopReg(out, X64.R11);

            // return to dispatcher
            out.put((byte) 0xC3);

            if (shellVaddr != 0 && freeTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, freeTargetVaddr);
            }
            if (shellVaddr != 0) {
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long delta = baseSymbolElfVaddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("rip disp32 out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }

            return out.toByteArray();
        }

        private static int leaRipOffsetInStackIndex(int scale, int rbpDisp) {
            byte[] b = buildStackIndex(0, 0, 0, rbpDisp, scale, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if ((b[i] & 0xF0) == 0x40 && b[i + 1] == (byte) 0x8D) {
                    // This finds the first LEA, which is our baseSymbol materialization.
                    return i;
                }
            }
            return -1;
        }

        private static void emitMovEaxFromRbpDisp(ByteArray out, int disp) {
            // mov eax, [rbp + disp8/disp32]
            out.put((byte) 0x8B);
            if (disp >= -128 && disp <= 127) {
                out.put((byte) 0x45); // mod=01, reg=eax, rm=rbp
                out.put((byte) (disp & 0xff));
            } else {
                out.put((byte) 0x85); // mod=10, reg=eax, rm=rbp
                out.putIntLE(disp);
            }
        }

        private static void emitCdqe(ByteArray out) {
            // cdqe (sign extend eax -> rax): 48 98
            out.put((byte) 0x48);
            out.put((byte) 0x98);
        }
    }

    private static final class ScratchChoice {
        final boolean ok;
        final int regNum;

        ScratchChoice(boolean ok, int regNum) {
            this.ok = ok;
            this.regNum = regNum;
        }
    }

    private static final class ByteArray {
        private byte[] buf;
        private int size;

        ByteArray(int cap) {
            this.buf = new byte[Math.max(16, cap)];
        }

        int size() {
            return size;
        }

        void put(byte b) {
            ensure(1);
            buf[size++] = b;
        }

        void putIntLE(int v) {
            ensure(4);
            buf[size++] = (byte) (v & 0xff);
            buf[size++] = (byte) ((v >>> 8) & 0xff);
            buf[size++] = (byte) ((v >>> 16) & 0xff);
            buf[size++] = (byte) ((v >>> 24) & 0xff);
        }

        void patchIntLE(int off, int v) {
            buf[off] = (byte) (v & 0xff);
            buf[off + 1] = (byte) ((v >>> 8) & 0xff);
            buf[off + 2] = (byte) ((v >>> 16) & 0xff);
            buf[off + 3] = (byte) ((v >>> 24) & 0xff);
        }

        byte[] toByteArray() {
            byte[] out = new byte[size];
            System.arraycopy(buf, 0, out, 0, size);
            return out;
        }

        private void ensure(int add) {
            int need = size + add;
            if (need <= buf.length) {
                return;
            }
            int n = Math.max(buf.length * 2, need);
            byte[] next = new byte[n];
            System.arraycopy(buf, 0, next, 0, size);
            buf = next;
        }
    }

    public FreeCallAutoPatcher() {
    }
}
