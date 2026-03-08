package org.awdp.helper;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Best-effort preview of rejected patch bytes that would be injected into {@code .eh_frame}.
 *
 * <p>This is used for UI inspection/debugging only. It must not modify the ELF.
 */
final class RejectedPatchPreview {

    private RejectedPatchPreview() {
    }

    enum Mode {
        REJECTED_ONLY,
        SELECTED_ONLY
    }

    static String buildReport(File elfFile, List<PatchPlan> plans) {
        return buildReport(elfFile, plans, Mode.REJECTED_ONLY);
    }

    static String buildReport(File elfFile, List<PatchPlan> plans, Mode mode) {
        StringBuilder sb = new StringBuilder();
        String title = (mode == Mode.SELECTED_ONLY)
                ? "Injected patch payload preview (best-effort)"
                : "Rejected patch payload preview (best-effort)";
        sb.append(title).append("\n");
        sb.append("Note: each plan is previewed independently against the given ELF; combined application can change addresses and reuse.\n");
        sb.append("If an arena entry already exists (reused=true), payload bytes are read from the ELF.\n\n");

        if (elfFile == null || !elfFile.isFile()) {
            sb.append("error: missing ELF file\n");
            return sb.toString();
        }
        if (plans == null || plans.isEmpty()) {
            sb.append("(no plans)\n");
            return sb.toString();
        }

        List<PatchPlan> chosen = new ArrayList<>();
        for (PatchPlan p : plans) {
            if (p == null) {
                continue;
            }
            if (mode == Mode.SELECTED_ONLY) {
                if (p.selectionStatus != PatchPlan.SelectionStatus.SELECTED) {
                    continue;
                }
            } else {
                if (p.selectionStatus == PatchPlan.SelectionStatus.SELECTED) {
                    continue;
                }
            }
            chosen.add(p);
        }
        if (chosen.isEmpty()) {
            sb.append(mode == Mode.SELECTED_ONLY ? "(no selected plans in this batch)\n" : "(no rejected plans in this batch)\n");
            return sb.toString();
        }

        for (int i = 0; i < chosen.size(); i++) {
            PatchPlan plan = chosen.get(i);
            sb.append("==============================\n");
            sb.append("#").append(i + 1).append(" ");
            sb.append(formatPlanHeader(plan)).append("\n");
            if (plan.dropReason != null && !plan.dropReason.isBlank()) {
                sb.append("dropReason=").append(plan.dropReason).append("\n");
            }
            if (plan.dropDetail != null && !plan.dropDetail.isBlank()) {
                sb.append("dropDetail:\n");
                for (String line : plan.dropDetail.split("\\n")) {
                    if (line == null || line.isBlank()) {
                        continue;
                    }
                    sb.append("  ").append(line).append("\n");
                }
            }
            if (plan.selectionStatus != null) {
                sb.append("selectionStatus=").append(plan.selectionStatus).append("\n");
            }
            if (plan.estimatedCost > 0) {
                sb.append("estimatedCost=").append(plan.estimatedCost).append(" bytes\n");
            }

            sb.append("\n");
            try {
                sb.append(previewSinglePlan(elfFile, plan));
            } catch (Exception ex) {
                sb.append("preview_error: ").append(ex.getMessage()).append("\n");
            }
            sb.append("\n");
        }

        return sb.toString();
    }

    private static String previewSinglePlan(File elfFile, PatchPlan plan) throws IOException {
        if (plan == null) {
            return "(null plan)\n";
        }

        // Only arena-based patches are previewed here.
        if (!isEhFrameArenaPlan(plan)) {
            return "(no .eh_frame arena payload for this plan kind; not previewed here)\n";
        }

        ElfBinary elf = ElfBinary.parse(elfFile.toPath());
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            return "error: missing .eh_frame\n";
        }
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);

        try (FileChannel ch = FileChannel.open(elfFile.toPath(), StandardOpenOption.READ)) {
            EhFramePatchArena.PreviewSession session = EhFramePatchArena.openPreviewSession(ch, ehFrame, bounds);
            int beforeIdx = session.currentPatchIdx();
            int beforeSize = session.currentPatchSize();

            List<EntryPreview> entries = new ArrayList<>();

            if (isChainedArenaPlan(plan)) {
                // Reserve dispatcher.
                long dispId = PatchChainManager.dispatcherInstanceId(plan.hookElfVaddr, plan.resumeElfVaddr);
                entries.add(reserveAndBuildDispatcher(ch, ehFrame, session, ehFrame.addr, dispId, plan));

                // Reserve body.
                long bodyId = PatchChainManager.patchInstanceId(plan);
                entries.add(reserveAndBuildBody(ch, ehFrame, session, elf, bodyId, plan));

                // Reserve node.
                long nodeId = PatchChainManager.chainNodeInstanceId(plan.hookElfVaddr, bodyId);
                EntryPreview body = entries.get(entries.size() - 1);
                entries.add(reserveAndBuildNode(ch, ehFrame, session, ehFrame.addr, nodeId, plan, body));
            } else {
                // Single-entry arena stub.
                long instanceId = singleEntryInstanceId(plan);
                entries.add(reserveAndBuildSingleEntryBody(ch, ehFrame, session, elf, instanceId, plan));
            }

            int afterIdx = session.currentPatchIdx();
            int afterSize = session.currentPatchSize();

            StringBuilder sb = new StringBuilder();
            sb.append("arena_header_update:\n");
            sb.append("  before: patch_idx=").append(beforeIdx).append(" patch_size=0x").append(Integer.toHexString(beforeSize)).append("\n");
            sb.append("  after : patch_idx=").append(afterIdx).append(" patch_size=0x").append(Integer.toHexString(afterSize)).append("\n\n");

            for (EntryPreview e : entries) {
                sb.append(formatEntryPreview(e));
                sb.append("\n");
            }

            return sb.toString();
        }
    }

    private static boolean isEhFrameArenaPlan(PatchPlan plan) {
        if (plan == null || plan.kind == null) {
            return false;
        }
        // Only these kinds currently use EhFramePatchArena.append(...).
        return plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR ||
                plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING ||
                plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S ||
                plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
            plan.kind == PatchPlan.Kind.GETS_TO_READ ||
            plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
            plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB;
    }

    private static boolean isChainedArenaPlan(PatchPlan plan) {
        if (plan == null || plan.kind == null) {
            return false;
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return true;
        }
        // NOTE: overflow trampoline patches are applied as minimal single-entry stubs (no chain).
        if (plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            return false;
        }
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR) {
            // GLOBAL_PTR clears are emitted as direct single-entry stubs (or merged stubs).
            return plan.mode != PatchPlan.StoreClearMode.BY_GLOBAL_PTR;
        }
        return false;
    }

    private static long singleEntryInstanceId(PatchPlan plan) {
        if (plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            return PrintfAutoPatcher.previewPercentSRewriteInstanceId(plan.hookElfVaddr, plan.resumeElfVaddr);
        }
        // FREE_SLOT_CLEAR BY_GLOBAL_PTR uses PatchInstanceId for dedup.
        return PatchChainManager.patchInstanceId(plan);
    }

    private static EntryPreview reserveAndBuildDispatcher(FileChannel ch,
                                                         ElfBinary.Section ehFrame,
                                                         EhFramePatchArena.PreviewSession session,
                                                         long arenaBaseVaddr,
                                                         long dispatcherInstanceId,
                                                         PatchPlan plan) throws IOException {
        EhFramePatchArena.AllocResult alloc = session.reserve(PatchChainManager.DISPATCHER_SIZE, dispatcherInstanceId);
        byte[] payload = alloc.reused ? readPayloadBytesFromElf(ch, ehFrame, alloc) : PatchChainManager.previewDispatcherBytes(alloc.codeVa, arenaBaseVaddr, plan.hookElfVaddr, plan.resumeElfVaddr);
        return new EntryPreview("dispatcher", dispatcherInstanceId, alloc, payload);
    }

    private static EntryPreview reserveAndBuildBody(FileChannel ch,
                                                   ElfBinary.Section ehFrame,
                                                   EhFramePatchArena.PreviewSession session,
                                                   ElfBinary elf,
                                                   long instanceId,
                                                   PatchPlan plan) throws IOException {
        int size = chainedBodySize(plan);
        EhFramePatchArena.AllocResult alloc = session.reserve(size, instanceId);
        byte[] payload = alloc.reused ? readPayloadBytesFromElf(ch, ehFrame, alloc) : buildChainedBodyPayload(elf, alloc.codeVa, plan);
        return new EntryPreview("body", instanceId, alloc, payload);
    }

    private static EntryPreview reserveAndBuildSingleEntryBody(FileChannel ch,
                                                              ElfBinary.Section ehFrame,
                                                              EhFramePatchArena.PreviewSession session,
                                                              ElfBinary elf,
                                                              long instanceId,
                                                              PatchPlan plan) throws IOException {
        int size = singleEntryBodySize(plan);
        EhFramePatchArena.AllocResult alloc = session.reserve(size, instanceId);
        byte[] payload = alloc.reused ? readPayloadBytesFromElf(ch, ehFrame, alloc) : buildSingleEntryBodyPayload(elf, alloc.codeVa, plan);
        return new EntryPreview("body", instanceId, alloc, payload);
    }

    private static EntryPreview reserveAndBuildNode(FileChannel ch,
                                                   ElfBinary.Section ehFrame,
                                                   EhFramePatchArena.PreviewSession session,
                                                   long arenaBaseVaddr,
                                                   long nodeInstanceId,
                                                   PatchPlan plan,
                                                   EntryPreview body) throws IOException {
        EhFramePatchArena.AllocResult alloc = session.reserve(PatchChainManager.ARENA_NODE_PAYLOAD_SIZE, nodeInstanceId);
        byte[] payload;
        if (alloc.reused) {
            payload = readPayloadBytesFromElf(ch, ehFrame, alloc);
        } else {
            long patchBodyVaddr = (body != null && body.alloc != null) ? body.alloc.codeVa : 0;
            payload = PatchChainManager.previewArenaNodePayloadBytes(arenaBaseVaddr, plan.hookElfVaddr, patchBodyVaddr);
        }
        return new EntryPreview("node", nodeInstanceId, alloc, payload);
    }

    private static int chainedBodySize(PatchPlan plan) throws IOException {
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return PrintfAutoPatcher.previewPrintfForceStringChainedSizeBytes();
        }
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR) {
            return FreeCallAutoPatcher.previewChainedBodySizeBytes(plan);
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            return StackOverflowAutoPatcher.previewChainedBodySizeBytes(plan);
        }
        throw new IOException("unsupported chained kind: " + plan.kind);
    }

    private static int singleEntryBodySize(PatchPlan plan) throws IOException {
        if (plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            // 26 bytes by design.
            return PrintfAutoPatcher.previewPrintfPercentSRewriteSizeBytes();
        }
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            return Math.max(0, plan.shellcodeSizeBytes);
        }
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            return FreeCallAutoPatcher.previewGlobalPtrBodySizeBytes(plan);
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            return StackOverflowAutoPatcher.previewChainedBodySizeBytes(plan);
        }
        throw new IOException("unsupported single-entry kind: " + plan.kind);
    }

    private static byte[] buildChainedBodyPayload(long shellVaddr, PatchPlan plan) throws IOException {
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
            return PrintfAutoPatcher.previewPrintfForceStringChainedBytes(shellVaddr, plan.printfElfVaddr);
        }
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR) {
            return FreeCallAutoPatcher.previewChainedBodyBytes(plan, shellVaddr);
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN || plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            throw new IOException("overflow patch body requires ELF for call-target resolution");
        }
        if (plan.kind == PatchPlan.Kind.GETS_TO_READ || plan.kind == PatchPlan.Kind.SCANF_S_TO_READ) {
            return StackOverflowAutoPatcher.previewChainedBodyBytes(plan, shellVaddr, 0);
        }
        throw new IOException("unsupported chained kind: " + plan.kind);
    }

    private static byte[] buildSingleEntryBodyPayload(ElfBinary elf, long shellVaddr, PatchPlan plan) throws IOException {
        if (plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
            return FreeCallAutoPatcher.previewGlobalPtrBodyBytes(plan, shellVaddr);
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            // Re-implement the minimal decoding logic used by PrintfAutoPatcher: it needs the original call target.
            long callTargetVaddr = decodeCallRel32Target(elf, plan.hookElfVaddr);
            return PrintfAutoPatcher.previewPrintfPercentSRewriteBytes(shellVaddr, callTargetVaddr, plan.resumeElfVaddr);
        }
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            return SeccompStartupAutoPatcher.X64Shellcode.buildSeccompStartupStub(
                    shellVaddr,
                    plan.startupCallKind,
                    plan.startupCallTargetElfVaddr,
                    plan.startupCallMemorySlotElfVaddr,
                    plan.resumeElfVaddr,
                    plan.startupOverwrittenBytes,
                    plan.seccompFilterSpec);
        }
        if (plan.kind == PatchPlan.Kind.GETS_TO_READ || plan.kind == PatchPlan.Kind.SCANF_S_TO_READ) {
            return StackOverflowAutoPatcher.previewChainedBodyBytes(plan, shellVaddr, 0);
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN || plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            long target = resolveCallTargetVaddr(elf, plan);
            return StackOverflowAutoPatcher.previewChainedBodyBytes(plan, shellVaddr, target);
        }
        if (plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            long target = resolveCallTargetVaddr(elf, plan);
            return StackOverflowAutoPatcher.previewChainedBodyBytes(plan, shellVaddr, target);
        }
        throw new IOException("unsupported single-entry kind: " + plan.kind);
    }

    private static byte[] buildChainedBodyPayload(ElfBinary elf, long shellVaddr, PatchPlan plan) throws IOException {
        if (plan == null || plan.kind == null) {
            throw new IOException("missing plan");
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING || plan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR) {
            return buildChainedBodyPayload(shellVaddr, plan);
        }
        throw new IOException("unsupported chained kind: " + plan.kind);
    }

    private static long resolveCallTargetVaddr(ElfBinary elf, PatchPlan plan) throws IOException {
        long targetVaddr = plan.freeElfVaddr;
        if (targetVaddr == 0 && plan.freeTarget != null) {
            targetVaddr = plan.freeTarget.getOffset() - plan.addressDelta;
        }
        if (targetVaddr == 0) {
            // Fallback: decode from call instruction.
            targetVaddr = decodeCallRel32Target(elf, plan.hookElfVaddr);
        }
        if (targetVaddr <= 0) {
            throw new IOException("cannot resolve call target vaddr");
        }
        return targetVaddr;
    }

    private static long decodeCallRel32Target(ElfBinary elf, long hookVaddr) throws IOException {
        if (elf == null) {
            throw new IOException("missing elf");
        }
        ProgramHeader ph = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (ph == null) {
            throw new IOException("cannot map hook vaddr to file");
        }
        long hookOff = ph.offset + (hookVaddr - ph.vaddr);
        try (FileChannel ch = FileChannel.open(elf.path, StandardOpenOption.READ)) {
            byte[] callBytes = readBytes(ch, hookOff, 5);
            if ((callBytes[0] & 0xff) != 0xE8) {
                throw new IOException("unsupported hook: expected CALL rel32 at hook");
            }
            int rel = ByteBuffer.wrap(callBytes, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            return hookVaddr + 5L + (long) rel;
        }
    }

    // Percent-S rewrite stub logic and instance-id are provided by PrintfAutoPatcher preview helpers.

    private static byte[] readBytes(FileChannel ch, long offset, int size) throws IOException {
        if (size < 0) {
            throw new IOException("negative read size");
        }
        ByteBuffer buf = ByteBuffer.allocate(size);
        int n = ch.read(buf, offset);
        if (n != size) {
            throw new IOException("short read");
        }
        return buf.array();
    }

    private static byte[] readPayloadBytesFromElf(FileChannel ch, ElfBinary.Section ehFrame, EhFramePatchArena.AllocResult alloc) {
        if (ch == null || ehFrame == null || alloc == null) {
            return null;
        }
        if (alloc.codeSize <= 0) {
            return null;
        }
        try {
            long off = ehFrame.offset + alloc.codeOff;
            return readBytes(ch, off, alloc.codeSize);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String formatEntryPreview(EntryPreview e) {
        StringBuilder sb = new StringBuilder();
        sb.append(e.name).append(":\n");
        if (e.alloc == null) {
            sb.append("  error: missing alloc\n");
            return sb.toString();
        }
        sb.append("  instance_id=0x").append(Long.toHexString(e.instanceId)).append("\n");
        sb.append("  reused=").append(e.alloc.reused).append("\n");
        sb.append("  payload_vaddr=0x").append(Long.toHexString(e.alloc.codeVa)).append("\n");
        sb.append("  payload_size=").append(e.alloc.codeSize).append("\n");

        // Entry header bytes (16 bytes) that would be appended for a new entry.
        if (!e.alloc.reused) {
            byte[] hdr = buildEntryHeaderBytes(e.alloc.codeSize, e.alloc.entryIndex, e.instanceId);
            sb.append("  entry_header (16B):\n");
            sb.append(hexDump(hdr));
        }

        if (e.payloadBytes == null) {
            sb.append("  payload: (unavailable)\n");
        } else {
            sb.append("  payload:\n");
            sb.append(hexDump(e.payloadBytes));
        }
        return sb.toString();
    }

    private static byte[] buildEntryHeaderBytes(int entryTotalSize, int entryIndex, long instanceId) {
        ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        int entrySizeU16 = entryTotalSize & 0xffff;
        int entryIdxU16 = entryIndex & 0xffff;
        buf.putShort((short) entrySizeU16);
        buf.putShort((short) entryIdxU16);
        buf.putLong(instanceId);
        buf.putInt(0);
        return buf.array();
    }

    private static String hexDump(byte[] bytes) {
        if (bytes == null) {
            return "";
        }
        final int perLine = 16;
        StringBuilder sb = new StringBuilder();
        for (int off = 0; off < bytes.length; off += perLine) {
            sb.append(String.format("    %04x: ", off));
            int end = Math.min(bytes.length, off + perLine);
            for (int i = off; i < end; i++) {
                sb.append(String.format("%02x ", bytes[i] & 0xff));
            }
            sb.append("\n");
        }
        return sb.toString();
    }

    private static String formatPlanHeader(PatchPlan plan) {
        if (plan == null) {
            return "(null plan)";
        }
        String kind = plan.kind != null ? plan.kind.name() : "<null>";
        return kind + " hook=0x" + Long.toHexString(plan.hookElfVaddr) +
                " resume=0x" + Long.toHexString(plan.resumeElfVaddr);
    }

    private static final class EntryPreview {
        final String name;
        final long instanceId;
        final EhFramePatchArena.AllocResult alloc;
        final byte[] payloadBytes;

        private EntryPreview(String name, long instanceId, EhFramePatchArena.AllocResult alloc, byte[] payloadBytes) {
            this.name = name;
            this.instanceId = instanceId;
            this.alloc = alloc;
            this.payloadBytes = payloadBytes;
        }
    }
}
