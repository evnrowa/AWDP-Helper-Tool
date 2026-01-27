package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;

/**
 * Describes a single trampoline-based patch that replaces a call to free(ptr)
 * with a jump into injected shellcode inside .eh_frame.
 *
 * <p>IMPORTANT safety constraints enforced by the planner/patcher:
 * <ul>
 *   <li>Shellcode is injected by overwriting the beginning of {@code .eh_frame} (unwind info will be corrupted).</li>
 *   <li>The PT_LOAD segment that maps .eh_frame is modified to be RX (PF_R|PF_X, no PF_W).</li>
 *   <li>If .eh_frame does not have enough space for the shellcode, patching is aborted and no plan is produced.</li>
 * </ul>
 */
public class PatchPlan {
    /**
     * Pre-apply selection status. This is filled by {@code PatchPlanSelector} in the patch stage.
     * Analysis code does not need to set this.
     */
    public enum SelectionStatus {
        /** Chosen for apply. */
        SELECTED,
        /** Rejected as unstable/unpatchable in the pre-apply filter. */
        UNSTABLE,
        /** Dropped because another plan targets the same storage key. */
        DROPPED_DUPLICATE,
        /** Dropped due to arena budget constraints. */
        DROPPED_BY_BUDGET
    }

    // Filled by PatchPlanSelector (patch stage) only.
    public SelectionStatus selectionStatus;
    public String dropReason;
    /** Optional extra detail (patch stage only). Kept separate from dropReason for stable aggregation keys. */
    public String dropDetail;
    /** Estimated incremental arena cost in bytes (conservative upper bound). */
    public int estimatedCost;

    /** Storage de-duplication key components (ELF vaddr space). Filled by selector when applicable. */
    public long storageKeyBaseElfVaddr;
    public long storageKeyOffset;
    public int storageKeyIndirectionDepth;

    /**
     * Patch-stage merge metadata.
     *
     * <p>When non-null/non-zero, this plan represents a merged patch that covers multiple original
     * candidates (typically multiple FREE_SLOT_CLEAR/BY_GLOBAL_PTR plans) but applies as a single
     * arena payload.
     */
    public PatchPlan[] mergedCandidates;
    public int mergedFromCandidates;

    public enum Kind {
        FREE_SLOT_CLEAR,
        PRINTF_FORCE_STRING,
        PRINTF_REWRITE_PERCENT_S,
        READ_CLAMP_IMM,
        GETS_TO_READ,
        SCANF_S_TO_READ,
        SCANF_WIDTH_LIMIT,
        /** Clamp memcpy/memmove/strncpy immediate length (RDX) to destination buffer size. */
        MEMCPY_CLAMP_IMM,
        /** Clamp memcpy/memmove/strncpy length (RDX) to destination buffer remaining bytes. */
        MEMCPY_CLAMP_LEN,
        /**
         * Replace strcpy(dst, src) with a safe inline implementation that clamps the copy length to
         * (dst_size-1), writes a NUL terminator, clears DF (cld) before any REP string ops, and
         * returns the original dst pointer in RAX.
         */
        STRCPY_CLAMP_REPMOVSB
    }

    public enum StoreClearMode {
        BY_INDEX,
        BY_BASE_OFFSET,
        BY_STACK_INDEX,
        BY_GLOBAL_PTR
    }

    public final Kind kind;
    public final Address hookAddress;        // original call free
    public final Address resumeAddress;      // instruction after call
    public final int hookInstructionLength; // length of instruction overwritten at hookAddress
    public final long imageBase;            // Program image base used for vaddr normalization
    public final long addressDelta;         // Program address = ELF vaddr + addressDelta
    public final long hookElfVaddr;         // hookAddress normalized to ELF vaddr
    public final long resumeElfVaddr;       // resumeAddress normalized to ELF vaddr
    public final long freeElfVaddr;         // freeTarget normalized to ELF vaddr
    public final long shellcodeElfVaddr;    // injection address in ELF vaddr space
    public final int shellcodeSizeBytes;   // injected shellcode size (for presentation/tooltips)
    public final Register idxExpressionRegister; // register used in the LOAD address expression (may be clobbered before call)
    public final Register idxLiveRegister;       // register proven to hold idx at hookAddress
    public final StoreClearMode mode;
    public final Register storeBaseRegister;     // only for BY_BASE_OFFSET
    public final long storeSymbolElfVaddr;       // only for BY_BASE_OFFSET: slot_addr == storeBaseRegister + &symbol (RIP-relative)
    public final int rbpDisp;                    // only for BY_STACK_INDEX (e.g. -4)
    public final int idxWidthBits;               // only for BY_STACK_INDEX (e.g. 32)
    public final long baseSymbolElfVaddr;        // only for BY_STACK_INDEX (e.g. &chunklist)
    public final long globalPtrElfVaddr;         // only for BY_GLOBAL_PTR: &global_ptr variable (RIP-relative)
    public final int clearWidthBytes;            // only for BY_GLOBAL_PTR: currently 8
    public final long globalBaseAddress;     // base address of the indexed global array (disp folded in)
    public final int scale;                  // scale factor (1/2/4/8)
    public final Address ehFrameShellcode;   // chosen injection address
    public final ProgramHeader loadSegment;  // PT_LOAD to modify flags
    public final Address freeTarget;         // resolved free/free@plt target used by shellcode
    public final long printfElfVaddr;        // only for PRINTF_FORCE_STRING
    public final int bufSize;               // overflow mitigations: clamped size (bytes)
    public final String bufLocation;        // overflow mitigations: "STACK" or "GLOBAL"
    public final int stackDisp;             // overflow mitigations (STACK): rbp/rsp displacement
    public final long globalBufElfVaddr;    // overflow mitigations (GLOBAL): base vaddr
    public final long clampInsnElfVaddr;    // READ_CLAMP_IMM: instruction vaddr to patch
    public final int clampImmOffset;        // READ_CLAMP_IMM: immediate offset in instruction bytes
    public final int clampImmSize;          // READ_CLAMP_IMM: immediate size in bytes (4 or 8)
    public final long getsScanfBufElfVaddr; // GETS/SCANF: buffer address materialized via RIP (global) if needed (0 if stack)

    public PatchPlan(Kind kind,
                     Address hookAddress,
                     Address resumeAddress,
                     int hookInstructionLength,
                     long imageBase,
                     long addressDelta,
                     long hookElfVaddr,
                     long resumeElfVaddr,
                     long freeElfVaddr,
                     long shellcodeElfVaddr,
                     int shellcodeSizeBytes,
                     Register idxExpressionRegister,
                     Register idxLiveRegister,
                     StoreClearMode mode,
                     Register storeBaseRegister,
                     long storeSymbolElfVaddr,
                     int rbpDisp,
                     int idxWidthBits,
                     long baseSymbolElfVaddr,
                     long globalPtrElfVaddr,
                     int clearWidthBytes,
                     long globalBaseAddress,
                     int scale,
                     Address ehFrameShellcode,
                     ProgramHeader loadSegment,
                     Address freeTarget,
                     long printfElfVaddr,
                     int bufSize,
                     String bufLocation,
                     int stackDisp,
                     long globalBufElfVaddr,
                     long clampInsnElfVaddr,
                     int clampImmOffset,
                     int clampImmSize,
                     long getsScanfBufElfVaddr) {
        this.kind = kind;
        this.hookAddress = hookAddress;
        this.resumeAddress = resumeAddress;
        this.hookInstructionLength = hookInstructionLength;
        this.imageBase = imageBase;
        this.addressDelta = addressDelta;
        this.hookElfVaddr = hookElfVaddr;
        this.resumeElfVaddr = resumeElfVaddr;
        this.freeElfVaddr = freeElfVaddr;
        this.shellcodeElfVaddr = shellcodeElfVaddr;
        this.shellcodeSizeBytes = shellcodeSizeBytes;
        this.idxExpressionRegister = idxExpressionRegister;
        this.idxLiveRegister = idxLiveRegister;
        this.mode = mode;
        this.storeBaseRegister = storeBaseRegister;
        this.storeSymbolElfVaddr = storeSymbolElfVaddr;
        this.rbpDisp = rbpDisp;
        this.idxWidthBits = idxWidthBits;
        this.baseSymbolElfVaddr = baseSymbolElfVaddr;
        this.globalPtrElfVaddr = globalPtrElfVaddr;
        this.clearWidthBytes = clearWidthBytes;
        this.globalBaseAddress = globalBaseAddress;
        this.scale = scale;
        this.ehFrameShellcode = ehFrameShellcode;
        this.loadSegment = loadSegment;
        this.freeTarget = freeTarget;
        this.printfElfVaddr = printfElfVaddr;
        this.bufSize = bufSize;
        this.bufLocation = bufLocation;
        this.stackDisp = stackDisp;
        this.globalBufElfVaddr = globalBufElfVaddr;
        this.clampInsnElfVaddr = clampInsnElfVaddr;
        this.clampImmOffset = clampImmOffset;
        this.clampImmSize = clampImmSize;
        this.getsScanfBufElfVaddr = getsScanfBufElfVaddr;
    }

    PatchPlan(PatchPlan other) {
        this(other.kind,
                other.hookAddress,
                other.resumeAddress,
                other.hookInstructionLength,
                other.imageBase,
                other.addressDelta,
                other.hookElfVaddr,
                other.resumeElfVaddr,
                other.freeElfVaddr,
                other.shellcodeElfVaddr,
                other.shellcodeSizeBytes,
                other.idxExpressionRegister,
                other.idxLiveRegister,
                other.mode,
                other.storeBaseRegister,
                other.storeSymbolElfVaddr,
                other.rbpDisp,
                other.idxWidthBits,
                other.baseSymbolElfVaddr,
                other.globalPtrElfVaddr,
                other.clearWidthBytes,
                other.globalBaseAddress,
                other.scale,
                other.ehFrameShellcode,
                other.loadSegment,
                other.freeTarget,
                other.printfElfVaddr,
                other.bufSize,
                other.bufLocation,
                other.stackDisp,
                other.globalBufElfVaddr,
                other.clampInsnElfVaddr,
                other.clampImmOffset,
                other.clampImmSize,
                other.getsScanfBufElfVaddr);

        this.selectionStatus = other.selectionStatus;
        this.dropReason = other.dropReason;
        this.dropDetail = other.dropDetail;
        this.estimatedCost = other.estimatedCost;

        this.storageKeyBaseElfVaddr = other.storageKeyBaseElfVaddr;
        this.storageKeyOffset = other.storageKeyOffset;
        this.storageKeyIndirectionDepth = other.storageKeyIndirectionDepth;

        this.mergedCandidates = other.mergedCandidates;
        this.mergedFromCandidates = other.mergedFromCandidates;
    }
}
