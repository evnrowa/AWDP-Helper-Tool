package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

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
 * Builds and applies an ELF patch that rewrites printf(buf) into printf("%s", buf)
 * by redirecting the original call-site to injected shellcode inside .eh_frame.
 *
 * <p>Strict scope (v1):
 * - ELF64 little-endian x86-64 only
 * - printf only (printf/printf@plt)
 * - only when the original call has exactly one argument and it is non-constant
 * - injection policy: overwrite the beginning of .eh_frame (unwind info is corrupted)
 */
public final class PrintfAutoPatcher {

    static final class PatchAttempt {
        final PatchPlan plan;
        final String reason;

        PatchAttempt(PatchPlan plan, String reason) {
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

    public PatchAttempt buildPatchAttempt(Program program, File originalElf, PrintfCallLocator.PrintfCallSite site) {
        Address callAddr = site != null ? site.getAddress() : null;
        if (program == null || originalElf == null || site == null || site.callOp == null) {
            return PatchAttempt.fail("missing input");
        }
        PcodeOpAST callOp = site.callOp;
        // CALL inputs: [0]=target, [1..]=args
        if (callOp.getNumInputs() != 2) {
            return PatchAttempt.fail("printf does not have exactly one argument");
        }
        Varnode fmt = callOp.getInput(1);
        if (fmt == null) {
            return PatchAttempt.fail("missing format argument");
        }
        ConstCStringCheck constStr = isProvenConstCString(program, fmt);
        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][PRINTF_DETECT] call@" + fmt(callAddr));
            System.out.println("  fmtExpr=" + fmt);
            System.out.println("  fmtConstCString=" + constStr.ok + (constStr.ok ? (" addr=" + constStr.address) : (" reason=" + constStr.reason)));
        }
        if (constStr.ok) {
            return PatchAttempt.fail("format_is_constant_string");
        }
        if (fmt.isConstant() && fmt.getOffset() == 0) {
            return PatchAttempt.fail("format argument is null");
        }

        Address hookAddress = site.getAddress();
        if (hookAddress == null) {
            return PatchAttempt.fail("missing hook address");
        }
        Address printfTarget = callOp.getInput(0) != null ? callOp.getInput(0).getAddress() : null;
        if (printfTarget == null) {
            return PatchAttempt.fail("missing printf target");
        }
        Address resumeAddress = resolveResumeAddress(program, hookAddress);
        if (resumeAddress == null) {
            return PatchAttempt.fail("missing resume address");
        }
        int hookLen = resolveInstructionLength(program, hookAddress);
        if (hookLen < 5) {
            return PatchAttempt.fail("hook instruction shorter than 5 bytes");
        }

        ElfBinary elf;
        try {
            elf = ElfBinary.parse(originalElf.toPath());
        } catch (IOException ex) {
            return PatchAttempt.fail("ELF parse failed: " + ex.getMessage());
        }
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null || ehFrame.size <= 0 || ehFrame.size > Integer.MAX_VALUE) {
            return PatchAttempt.fail("missing/invalid .eh_frame");
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            return PatchAttempt.fail("missing PT_LOAD containing .eh_frame");
        }

        long imageBase = program.getImageBase() != null ? program.getImageBase().getOffset() : 0;
        long elfMinVaddr = elf.minLoadVaddr();
        long addressDelta;
        try {
            addressDelta = Math.subtractExact(imageBase, elfMinVaddr);
        } catch (ArithmeticException ex) {
            return PatchAttempt.fail("addressDelta overflow");
        }
        long hookElfVaddr = hookAddress.getOffset() - addressDelta;
        long resumeElfVaddr = resumeAddress.getOffset() - addressDelta;
        long printfElfVaddr = printfTarget.getOffset() - addressDelta;
        if (hookElfVaddr < 0 || resumeElfVaddr < 0 || printfElfVaddr < 0) {
            return PatchAttempt.fail("address normalization produced negative vaddr");
        }

        int shellSize = X64Shellcode.sizePrintfForceString();
        int injectOffInEh = alignUp(0, 8);
        if ((long) injectOffInEh + (long) shellSize > ehFrame.size) {
            return PatchAttempt.fail(".eh_frame too small for overwrite injection");
        }
        long shellElfVaddr = ehFrame.addr + (long) injectOffInEh;
        Address ehShell = program.getAddressFactory().getDefaultAddressSpace().getAddress(shellElfVaddr + addressDelta);

        int callOff = X64Shellcode.callSiteOffsetPrintfForceString();
        int jmpOff = X64Shellcode.jmpSiteOffsetPrintfForceString();
        if (callOff < 0 || jmpOff < 0 ||
                !X64.fitsRel32(shellElfVaddr + callOff, printfElfVaddr, 5) ||
                !X64.fitsRel32(shellElfVaddr + jmpOff, resumeElfVaddr, 5) ||
                !X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5)) {
            return PatchAttempt.fail("rel32 out of range");
        }
        try {
            X64Shellcode.computeRipDisp32ForPercentS(shellElfVaddr);
        } catch (IllegalArgumentException ex) {
            return PatchAttempt.fail("literal rip disp32 out of range");
        }

        if (DebugFlags.PATCH_DEBUG) {
            System.out.println("[dangling][PRINTF_PATCH]");
            System.out.println("  call@" + fmt(callAddr));
            System.out.println("  hookElfVaddr=0x" + Long.toHexString(hookElfVaddr));
            System.out.println("  resumeElfVaddr=0x" + Long.toHexString(resumeElfVaddr));
            System.out.println("  printfElfVaddr=0x" + Long.toHexString(printfElfVaddr));
            System.out.println("  shellElfVaddr=0x" + Long.toHexString(shellElfVaddr));
            System.out.println("  shellcodeSize=0x" + Integer.toHexString(shellSize));
        }

        PatchPlan plan = new PatchPlan(
                PatchPlan.Kind.PRINTF_FORCE_STRING,
                hookAddress,
                resumeAddress,
                hookLen,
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
                printfElfVaddr,
                0,
                null,
                0,
                0,
                0,
                0,
                0,
                0);
        return PatchAttempt.ok(plan, "PRINTF_FORCE_STRING");
    }

    static ConstCStringCheck isProvenConstCString(Program program, Varnode fmtVn) {
        if (program == null || fmtVn == null) {
            return ConstCStringCheck.no("invalid_input");
        }
        Address a = resolveConstAddress(program, fmtVn, 0, new java.util.HashSet<>());
        if (a == null) {
            return ConstCStringCheck.no("non_constant_varnode");
        }
        if (!program.getMemory().contains(a)) {
            return ConstCStringCheck.no("address_not_in_memory");
        }
        ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(a);
        if (block == null || !block.isRead()) {
            return ConstCStringCheck.no("address_not_readable");
        }
        // A writable region is not a "proven constant string" for our purposes, even if it currently
        // contains printable bytes / a terminator (e.g. .bss is often all zeros at analysis time).
        if (block.isWrite()) {
            return ConstCStringCheck.no("address_is_writable");
        }
        byte[] buf = new byte[256];
        int n = 0;
        try {
            n = program.getMemory().getBytes(a, buf);
        } catch (Exception e) {
            return ConstCStringCheck.no("memory_read_failed");
        }
        if (n <= 0) {
            return ConstCStringCheck.no("memory_read_failed");
        }
        int term = -1;
        int printable = 0;
        int total = 0;
        for (int i = 0; i < n; i++) {
            int b = buf[i] & 0xff;
            if (b == 0) {
                term = i;
                break;
            }
            total++;
            if (b == 0x09 || b == 0x0a || b == 0x0d) { // \t \n \r
                printable++;
            } else if (b >= 0x20 && b <= 0x7e) {
                printable++;
            }
        }
        if (term < 0) {
            return ConstCStringCheck.no("no_terminator");
        }
        if (total == 0) {
            return ConstCStringCheck.ok(a);
        }
        double ratio = (double) printable / (double) total;
        if (ratio < 0.85) {
            return ConstCStringCheck.no("non_printable_bytes");
        }
        return ConstCStringCheck.ok(a);
    }

    private static Address resolveConstAddress(Program program, Varnode vn, int depth, java.util.Set<Varnode> seen) {
        if (program == null || vn == null || depth > 24 || !seen.add(vn)) {
            return null;
        }
        Address direct = vn.getAddress();
        if (direct != null && direct.getAddressSpace() != null && direct.getAddressSpace().isMemorySpace()) {
            return direct;
        }
        if (vn.isConstant()) {
            long off = vn.getOffset();
            Address cand = program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
            return cand;
        }
        if (vn.getDef() == null) {
            return null;
        }
        int opc = vn.getDef().getOpcode();
        switch (opc) {
            case ghidra.program.model.pcode.PcodeOp.COPY:
            case ghidra.program.model.pcode.PcodeOp.CAST:
            case ghidra.program.model.pcode.PcodeOp.INT_ZEXT:
            case ghidra.program.model.pcode.PcodeOp.INT_SEXT:
                return resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
            case ghidra.program.model.pcode.PcodeOp.INT_ADD:
            case ghidra.program.model.pcode.PcodeOp.PTRSUB: {
                Address base = resolveConstAddress(program, vn.getDef().getInput(0), depth + 1, seen);
                Varnode add = vn.getDef().getNumInputs() > 1 ? vn.getDef().getInput(1) : null;
                if (base == null || add == null || !add.isConstant()) {
                    return null;
                }
                long next = base.getOffset() + add.getOffset();
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(next);
            }
            case ghidra.program.model.pcode.PcodeOp.PTRADD: {
                // Handle common const cases: base + idx * size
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

    static final class ConstCStringCheck {
        final boolean ok;
        final Address address;
        final String reason;

        private ConstCStringCheck(boolean ok, Address address, String reason) {
            this.ok = ok;
            this.address = address;
            this.reason = reason;
        }

        static ConstCStringCheck ok(Address address) {
            return new ConstCStringCheck(true, address, null);
        }

        static ConstCStringCheck no(String reason) {
            return new ConstCStringCheck(false, null, reason);
        }
    }

    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing input");
        }
        if (plan.kind != PatchPlan.Kind.PRINTF_FORCE_STRING) {
            throw new IOException("wrong patch plan kind");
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
            throw new IOException("PT_LOAD mismatch for .eh_frame");
        }

        long hookVaddr = plan.hookElfVaddr;
        long shellVaddr = plan.shellcodeElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        long printfVaddr = plan.printfElfVaddr;

        ProgramHeader hookSeg = elf.findLoadSegmentContainingVaddr(hookVaddr);
        if (hookSeg == null) {
            throw new IOException("cannot map hook address to file");
        }
        ProgramHeader shellSeg = elf.findLoadSegmentContainingVaddr(shellVaddr);
        if (shellSeg == null || shellSeg.index != load.index) {
            throw new IOException(".eh_frame injection is not within expected PT_LOAD");
        }

        long hookFileOff = hookSeg.mapVaddrToFileOffset(hookVaddr);
        long shellFileOff = shellSeg.mapVaddrToFileOffset(shellVaddr);
        int injectOffInEh = (int) (shellVaddr - ehFrame.addr);
        if (injectOffInEh < 0) {
            throw new IOException("shellcode vaddr is before .eh_frame");
        }
        long shellFileOffBySection = ehFrame.offset + (long) injectOffInEh;
        if (shellFileOffBySection != shellFileOff) {
            throw new IOException("shellcode file offset mapping mismatch for .eh_frame");
        }

        byte[] shellcode = X64Shellcode.buildPrintfForceString(shellVaddr, printfVaddr, resumeVaddr);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            if ((long) injectOffInEh + (long) shellcode.length > ehFrame.size) {
                throw new IOException("shellcode placement out of .eh_frame bounds");
            }

            // (1) Inject shellcode into .eh_frame.
            ch.write(ByteBuffer.wrap(shellcode), shellFileOffBySection);

            // (2) Modify the PT_LOAD flags that map .eh_frame to RX (PF_R | PF_X, no PF_W).
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            // (3) Overwrite original call with a rel32 jmp to the injected shellcode.
            int hookLen = plan.hookInstructionLength;
            if (hookLen < 5) {
                throw new IOException("hook instruction too short");
            }
            byte[] jmp = X64.jmpRel32(hookVaddr, shellVaddr);
            ByteBuffer patchBuf = ByteBuffer.allocate(hookLen);
            patchBuf.put(jmp);
            for (int i = 5; i < hookLen; i++) {
                patchBuf.put((byte) 0x90);
            }
            patchBuf.flip();
            ch.write(patchBuf, hookFileOff);
        }

        return dst.toFile();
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

    private static int alignUp(int v, int align) {
        if (align <= 1) {
            return v;
        }
        int mask = align - 1;
        return (v + mask) & ~mask;
    }

    private static String fmt(Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }

    private static final class X64 {
        static boolean fitsRel32(long fromInsnAddr, long toAddr, int insnLen) {
            long next = fromInsnAddr + (long) insnLen;
            long delta = toAddr - next;
            return delta >= Integer.MIN_VALUE && delta <= Integer.MAX_VALUE;
        }

        static byte[] jmpRel32(long fromInsnAddr, long toAddr) throws IOException {
            if (!fitsRel32(fromInsnAddr, toAddr, 5)) {
                throw new IOException("jmp rel32 out of range");
            }
            long next = fromInsnAddr + 5;
            int rel = (int) (toAddr - next);
            return new byte[]{
                    (byte) 0xE9,
                    (byte) (rel & 0xff),
                    (byte) ((rel >>> 8) & 0xff),
                    (byte) ((rel >>> 16) & 0xff),
                    (byte) ((rel >>> 24) & 0xff)
            };
        }
    }

    private static final class X64Shellcode {
        static int sizePrintfForceString() {
            return buildPrintfForceString(0, 0, 0).length;
        }

        static int callSiteOffsetPrintfForceString() {
            return indexOfOpcode(buildPrintfForceString(0, 0, 0), (byte) 0xE8);
        }

        static int jmpSiteOffsetPrintfForceString() {
            return indexOfOpcode(buildPrintfForceString(0, 0, 0), (byte) 0xE9);
        }

        static int computeRipDisp32ForPercentS(long shellVaddr) {
            int leaOff = leaRipOffset();
            if (leaOff < 0) {
                throw new IllegalArgumentException("cannot locate lea offset");
            }
            int leaLen = 7;
            long next = shellVaddr + (long) leaOff + (long) leaLen;
            long lit = shellVaddr + (long) literalOffset();
            long delta = lit - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            return (int) delta;
        }

        static byte[] buildPrintfForceString(long shellVaddr, long printfTargetVaddr, long resumeVaddr) {
            ByteArray out = new ByteArray(96);

            // Preserve minimal registers. 4 pushes keep call-site alignment (rsp%16 stays 8).
            out.put((byte) 0x50); // push rax
            out.put((byte) 0x57); // push rdi
            out.put((byte) 0x56); // push rsi
            out.put((byte) 0x41); // push r11
            out.put((byte) 0x53);

            // mov rsi, rdi  (rsi = buf)
            out.put((byte) 0x48);
            out.put((byte) 0x89);
            out.put((byte) 0xFE);

            // lea rdi, [rip+disp32] (rdi = "%s")
            int leaOff = out.size();
            out.put((byte) 0x48);
            out.put((byte) 0x8D);
            out.put((byte) 0x3D);
            out.putIntLE(0); // placeholder

            // call printf (rel32)
            int callOff = out.size();
            out.put((byte) 0xE8);
            out.putIntLE(0);

            // pop r11, rsi, rdi, rax
            out.put((byte) 0x41);
            out.put((byte) 0x5B);
            out.put((byte) 0x5E);
            out.put((byte) 0x5F);
            out.put((byte) 0x58);

            // jmp resume (rel32)
            int jmpOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            int litOff = out.size();
            out.put((byte) '%');
            out.put((byte) 's');
            out.put((byte) 0x00);

            if (shellVaddr != 0) {
                // Patch lea disp32.
                int leaLen = 7;
                long next = shellVaddr + (long) leaOff + (long) leaLen;
                long litAddr = shellVaddr + (long) litOff;
                long delta = litAddr - next;
                if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("literal out of range");
                }
                out.patchIntLE(leaOff + 3, (int) delta);
            }
            if (shellVaddr != 0 && printfTargetVaddr != 0) {
                patchRel32(out, callOff + 1, shellVaddr + callOff, 5, printfTargetVaddr);
            }
            if (shellVaddr != 0 && resumeVaddr != 0) {
                patchRel32(out, jmpOff + 1, shellVaddr + jmpOff, 5, resumeVaddr);
            }
            return out.toByteArray();
        }

        private static int leaRipOffset() {
            byte[] b = buildPrintfForceString(0, 0, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if (b[i] == (byte) 0x48 && b[i + 1] == (byte) 0x8D && b[i + 2] == (byte) 0x3D) {
                    return i;
                }
            }
            return -1;
        }

        private static int literalOffset() {
            byte[] b = buildPrintfForceString(0, 0, 0);
            for (int i = 0; i + 2 < b.length; i++) {
                if (b[i] == (byte) '%' && b[i + 1] == (byte) 's' && b[i + 2] == (byte) 0x00) {
                    return i;
                }
            }
            return -1;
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
}
