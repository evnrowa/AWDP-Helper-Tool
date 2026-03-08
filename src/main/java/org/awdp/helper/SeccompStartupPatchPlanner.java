package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import org.awdp.helper.patch.startup.SeccompFilterSpec;
import org.awdp.helper.patchir.PatchRouter;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

public final class SeccompStartupPatchPlanner {

    public static final class PlanResult {
        public final PatchPlan plan;
        public final String reason;

        private PlanResult(PatchPlan plan, String reason) {
            this.plan = plan;
            this.reason = reason;
        }

        public static PlanResult ok(PatchPlan plan) {
            return new PlanResult(plan, null);
        }

        public static PlanResult fail(String reason) {
            return new PlanResult(null, reason != null ? reason : "planning failed");
        }
    }

    public PlanResult buildPlan(Program program, File originalElf, SeccompFilterSpec spec) {
        if (program == null) {
            return PlanResult.fail("missing program");
        }
        if (originalElf == null) {
            return PlanResult.fail("missing binary");
        }
        if (spec == null || spec.isEmpty()) {
            return PlanResult.fail("no blocked syscalls selected");
        }

        try {
            ElfBinary elf = ElfBinary.parse(originalElf.toPath());
            PatchRouter.RouteResult route = new PatchRouter().route(program, elf);
            if (!route.isOk()) {
                return PlanResult.fail(route.reason != null ? route.reason : "unsupported architecture");
            }

            ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
            if (ehFrame == null) {
                return PlanResult.fail("missing/invalid .eh_frame");
            }
            ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
            if (load == null) {
                return PlanResult.fail("missing PT_LOAD for .eh_frame");
            }

            HookCandidate hook = findStartupHook(program, elf, addressDeltaFor(program, elf));
            if (hook == null) {
                return PlanResult.fail("no safe startup hook found");
            }

            long imageBase = program.getImageBase().getOffset();
            long elfMinVaddr = elf.minLoadVaddr();
            long addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
            long hookElfVaddr = hook.hookAddress.getOffset() - addressDelta;
            long resumeElfVaddr = hook.resumeAddress.getOffset() - addressDelta;
            long targetElfVaddr = hook.targetAddress != null ? hook.targetAddress.getOffset() - addressDelta : 0;
            long slotElfVaddr = hook.memorySlotAddress != null ? hook.memorySlotAddress.getOffset() - addressDelta : 0;
            if (hookElfVaddr < 0 || resumeElfVaddr < 0 || targetElfVaddr < 0 || slotElfVaddr < 0) {
                return PlanResult.fail("address normalization produced negative vaddr");
            }

            int shellSize = SeccompStartupAutoPatcher.previewStubSize(
                    spec,
                    hook.callKind,
                    hook.overwrittenBytes);
            long instanceId = patchInstanceId(hookElfVaddr, resumeElfVaddr, hook.callKind, targetElfVaddr, slotElfVaddr, spec);
            long shellElfVaddr;
            try (FileChannel ch = FileChannel.open(originalElf.toPath(), StandardOpenOption.READ)) {
                EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
                EhFramePatchArena.PreviewSession session = EhFramePatchArena.openPreviewSession(ch, ehFrame, bounds);
                EhFramePatchArena.AllocResult alloc = session.reserve(shellSize, instanceId);
                shellElfVaddr = alloc.codeVa;
            }

            if (!SeccompStartupAutoPatcher.fitsHookToShellRel32(hookElfVaddr, shellElfVaddr)) {
                return PlanResult.fail("hook->seccomp trampoline jmp rel32 out of range");
            }
            String shellRangeReason = SeccompStartupAutoPatcher.checkShellRelocations(
                    shellElfVaddr,
                    hook.callKind,
                    targetElfVaddr,
                    slotElfVaddr,
                    resumeElfVaddr,
                    hook.overwrittenBytes,
                    spec);
            if (shellRangeReason != null) {
                return PlanResult.fail(shellRangeReason);
            }

            Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);
            PatchPlan plan = new PatchPlan(
                    PatchPlan.Kind.STARTUP_SECCOMP_FILTER,
                    hook.hookAddress,
                    hook.resumeAddress,
                    hook.hookLength,
                    imageBase,
                    addressDelta,
                    hookElfVaddr,
                    resumeElfVaddr,
                    0,
                    shellElfVaddr,
                    shellSize,
                    null,
                    null,
                    null,
                    null,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    1,
                    ehShell,
                    load,
                    null,
                    0,
                    0,
                    null,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    hook.callKind,
                    targetElfVaddr,
                    slotElfVaddr,
                    hook.overwrittenBytes,
                    spec);
            return PlanResult.ok(plan);
        } catch (Throwable t) {
            return PlanResult.fail(t.getMessage() != null ? t.getMessage() : t.toString());
        }
    }

    private HookCandidate findStartupHook(Program program, ElfBinary elf, long addressDelta) {
        for (String startupName : List.of("_start", "start")) {
            Function fn = findFunctionByName(program, startupName);
            if (fn == null) {
                continue;
            }
            HookCandidate handoff = findLibcStartMainCall(program, fn.getEntryPoint(), fn);
            if (handoff != null) {
                return handoff;
            }
            HookCandidate prologue = findSafePrologueHook(program, fn);
            if (prologue != null) {
                return prologue;
            }
        }
        if (elf != null && elf.entryVaddr > 0) {
            Address entryAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(elf.entryVaddr + addressDelta);
            HookCandidate handoff = findLibcStartMainCall(program, entryAddr, null);
            if (handoff != null) {
                return handoff;
            }
            HookCandidate prologue = findSafePrologueHook(program, entryAddr, null);
            if (prologue != null) {
                return prologue;
            }
        }
        return null;
    }

    private static long addressDeltaFor(Program program, ElfBinary elf) {
        long imageBase = program.getImageBase().getOffset();
        long elfMinVaddr = elf.minLoadVaddr();
        return Math.subtractExact(imageBase, elfMinVaddr);
    }

    private Function findFunctionByName(Program program, String name) {
        if (program == null || name == null || name.isBlank()) {
            return null;
        }
        for (Function fn : program.getFunctionManager().getFunctions(true)) {
            if (fn != null && name.equals(fn.getName())) {
                return fn;
            }
        }
        SymbolTable st = program.getSymbolTable();
        if (st == null) {
            return null;
        }
        Iterator<Symbol> it = st.getSymbols(name);
        while (it != null && it.hasNext()) {
            Symbol sym = it.next();
            if (sym == null || sym.getAddress() == null) {
                continue;
            }
            Function fn = program.getFunctionManager().getFunctionAt(sym.getAddress());
            if (fn != null) {
                return fn;
            }
        }
        return null;
    }

    private HookCandidate findLibcStartMainCall(Program program, Address start, Function bodyOwner) {
        Listing listing = program.getListing();
        if (listing == null || start == null) {
            return null;
        }
        Instruction ins = listing.getInstructionAt(start);
        int scanned = 0;
        boolean sawHltSoon = false;
        while (ins != null && scanned < 64) {
            scanned++;
            if (isTerminalStartupTrap(ins)) {
                sawHltSoon = true;
            }
            if (ins.getFlowType() != null && ins.getFlowType().isCall()) {
                Address[] flows = ins.getFlows();
                Address target = (flows != null && flows.length == 1) ? flows[0] : null;
                String name = resolveFunctionName(program, target);
                if ((name != null && isStartupHandoffName(name)) || looksLikeEntryHandoff(ins, sawHltSoon)) {
                    Instruction next = ins.getNext();
                    if (next == null) {
                        return null;
                    }
                    if (ins.getLength() < 5) {
                        return null;
                    }
                    CallShape callShape = classifyStartupCall(ins);
                    if (callShape == null) {
                        return null;
                    }
                    return new HookCandidate(
                            ins.getAddress(),
                            next.getAddress(),
                            ins.getLength(),
                            callShape.callKind,
                            callShape.targetAddress != null ? callShape.targetAddress : target,
                            callShape.memorySlotAddress,
                            null);
                }
            }
            ins = ins.getNext();
            if (ins != null && bodyOwner != null && !bodyOwner.getBody().contains(ins.getAddress())) {
                break;
            }
        }
        return null;
    }

    private HookCandidate findSafePrologueHook(Program program, Function fn) {
        return findSafePrologueHook(program, fn != null ? fn.getEntryPoint() : null, fn);
    }

    private HookCandidate findSafePrologueHook(Program program, Address entry, Function bodyOwner) {
        Listing listing = program.getListing();
        Instruction ins = listing.getInstructionAt(entry);
        while (ins != null && isEndbr64(ins)) {
            ins = ins.getNext();
        }
        if (ins == null) {
            return null;
        }
        List<byte[]> pieces = new ArrayList<>();
        int total = 0;
        Instruction last = null;
        Instruction cur = ins;
        int scanned = 0;
        while (cur != null && scanned < 8 && total < 5) {
            scanned++;
            if (!isSafeForReplay(cur)) {
                return null;
            }
            byte[] bytes;
            try {
                bytes = cur.getBytes();
            } catch (Exception ex) {
                return null;
            }
            if (bytes == null || bytes.length == 0) {
                return null;
            }
            pieces.add(bytes);
            total += bytes.length;
            last = cur;
            cur = cur.getNext();
            if (cur != null && bodyOwner != null && !bodyOwner.getBody().contains(cur.getAddress())) {
                break;
            }
        }
        if (last == null || total < 5 || cur == null) {
            return null;
        }
        byte[] merged = new byte[total];
        int off = 0;
        for (byte[] part : pieces) {
            System.arraycopy(part, 0, merged, off, part.length);
            off += part.length;
        }
        return new HookCandidate(
                ins.getAddress(),
                cur.getAddress(),
                total,
                PatchPlan.StartupCallKind.NONE,
                null,
                null,
                merged);
    }

    private static boolean isEndbr64(Instruction ins) {
        if (ins == null) {
            return false;
        }
        String mnemonic = ins.getMnemonicString();
        if (mnemonic != null && "ENDBR64".equalsIgnoreCase(mnemonic)) {
            return true;
        }
        try {
            byte[] bytes = ins.getBytes();
            return bytes != null &&
                    bytes.length == 4 &&
                    (bytes[0] & 0xff) == 0xF3 &&
                    (bytes[1] & 0xff) == 0x0F &&
                    (bytes[2] & 0xff) == 0x1E &&
                    (bytes[3] & 0xff) == 0xFA;
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean isSafeForReplay(Instruction ins) {
        if (ins == null) {
            return false;
        }
        if (ins.getFlowType() != null && ins.getFlowType().isFlow()) {
            return false;
        }
        int operandCount = ins.getNumOperands();
        for (int i = 0; i < operandCount; i++) {
            String rep = ins.getDefaultOperandRepresentation(i);
            if (rep == null) {
                continue;
            }
            String lower = rep.toLowerCase(Locale.ROOT);
            if (lower.contains("rip")) {
                return false;
            }
        }
        return true;
    }

    private static String resolveFunctionName(Program program, Address target) {
        if (program == null || target == null) {
            return null;
        }
        Function fn = program.getFunctionManager().getFunctionAt(target);
        if (fn != null && fn.getName() != null) {
            return fn.getName();
        }
        Symbol[] symbols = program.getSymbolTable().getSymbols(target);
        if (symbols != null) {
            for (Symbol sym : symbols) {
                if (sym != null && sym.getName() != null && !sym.getName().isBlank()) {
                    return sym.getName();
                }
            }
        }
        return null;
    }

    private static boolean isStartupHandoffName(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.contains("libc_start_main") ||
                lower.contains("start_call_main") ||
                lower.contains("uclibc_main");
    }

    private static boolean looksLikeEntryHandoff(Instruction ins, boolean sawHltSoon) {
        if (ins == null) {
            return false;
        }
        if (sawHltSoon) {
            return true;
        }
        Instruction next = ins.getNext();
        int budget = 3;
        while (next != null && budget-- > 0) {
            if (isTerminalStartupTrap(next)) {
                return true;
            }
            next = next.getNext();
        }
        return false;
    }

    private static boolean isTerminalStartupTrap(Instruction ins) {
        if (ins == null) {
            return false;
        }
        String mnemonic = ins.getMnemonicString();
        return mnemonic != null && "HLT".equalsIgnoreCase(mnemonic);
    }

    private static long patchInstanceId(long hookElfVaddr,
                                        long resumeElfVaddr,
                                        PatchPlan.StartupCallKind callKind,
                                        long targetElfVaddr,
                                        long slotElfVaddr,
                                        SeccompFilterSpec spec) {
        long z = 0x534543434f4d504cL;
        z ^= hookElfVaddr * 0x9e3779b97f4a7c15L;
        z ^= Long.rotateLeft(resumeElfVaddr * 0xbf58476d1ce4e5b9L, 17);
        z ^= Long.rotateLeft(PatchPlan.stableStartupCallKindCode(callKind) * 0x94d049bb133111ebL, 9);
        z ^= Long.rotateLeft(targetElfVaddr * 0xbf58476d1ce4e5b9L, 7);
        z ^= Long.rotateLeft(slotElfVaddr * 0x94d049bb133111ebL, 13);
        z ^= ((long) (spec != null && spec.action() == SeccompFilterSpec.Action.KILL_PROCESS ? 1 : 0)) << 48;
        if (spec != null) {
            for (Integer nr : spec.blockedSyscalls()) {
                if (nr == null) {
                    continue;
                }
                z ^= Long.rotateLeft(nr.longValue() * 0x94d049bb133111ebL, (nr & 31));
            }
        }
        z ^= (z >>> 33);
        z *= 0xff51afd7ed558ccdL;
        z ^= (z >>> 33);
        return z;
    }

    private static CallShape classifyStartupCall(Instruction ins) {
        if (ins == null) {
            return null;
        }
        try {
            byte[] bytes = ins.getBytes();
            if (bytes == null || bytes.length == 0) {
                return null;
            }
            long insAddr = ins.getAddress().getOffset();
            if ((bytes[0] & 0xff) == 0xE8 && bytes.length >= 5) {
                int disp = readIntLE(bytes, 1);
                long target = insAddr + 5L + disp;
                return new CallShape(
                        PatchPlan.StartupCallKind.DIRECT_REL32,
                        ins.getAddress().getAddressSpace().getAddress(target),
                        null);
            }
            if ((bytes[0] & 0xff) == 0xFF &&
                    bytes.length >= 6 &&
                    (bytes[1] & 0x38) == 0x10 &&
                    (bytes[1] & 0x07) == 0x05 &&
                    (bytes[1] & 0xC0) == 0x00) {
                int disp = readIntLE(bytes, 2);
                long slot = insAddr + bytes.length + (long) disp;
                return new CallShape(
                        PatchPlan.StartupCallKind.INDIRECT_RIP_SLOT,
                        null,
                        ins.getAddress().getAddressSpace().getAddress(slot));
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    private static int readIntLE(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) |
                ((bytes[offset + 1] & 0xff) << 8) |
                ((bytes[offset + 2] & 0xff) << 16) |
                ((bytes[offset + 3] & 0xff) << 24);
    }

    private static final class CallShape {
        final PatchPlan.StartupCallKind callKind;
        final Address targetAddress;
        final Address memorySlotAddress;

        private CallShape(PatchPlan.StartupCallKind callKind, Address targetAddress, Address memorySlotAddress) {
            this.callKind = callKind;
            this.targetAddress = targetAddress;
            this.memorySlotAddress = memorySlotAddress;
        }
    }

    private static final class HookCandidate {
        final Address hookAddress;
        final Address resumeAddress;
        final int hookLength;
        final PatchPlan.StartupCallKind callKind;
        final Address targetAddress;
        final Address memorySlotAddress;
        final byte[] overwrittenBytes;

        private HookCandidate(Address hookAddress,
                              Address resumeAddress,
                              int hookLength,
                              PatchPlan.StartupCallKind callKind,
                              Address targetAddress,
                              Address memorySlotAddress,
                              byte[] overwrittenBytes) {
            this.hookAddress = hookAddress;
            this.resumeAddress = resumeAddress;
            this.hookLength = hookLength;
            this.callKind = callKind != null ? callKind : PatchPlan.StartupCallKind.NONE;
            this.targetAddress = targetAddress;
            this.memorySlotAddress = memorySlotAddress;
            this.overwrittenBytes = overwrittenBytes != null ? overwrittenBytes.clone() : null;
        }
    }
}
