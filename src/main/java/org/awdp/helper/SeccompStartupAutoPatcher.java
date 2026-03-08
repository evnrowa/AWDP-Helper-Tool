package org.awdp.helper;

import org.awdp.helper.patch.startup.SeccompFilterSpec;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public final class SeccompStartupAutoPatcher {
    /*
     * Design note:
     * - This startup seccomp patch is a CTF hardening patch, not a semantic vulnerability fix.
     * - We intentionally keep the stub compact and do not fail-closed when PR_SET_NO_NEW_PRIVS or
     *   PR_SET_SECCOMP returns an error.
     * - In this project that is a deliberate tradeoff: payload length and startup hook simplicity
     *   take priority over guaranteed process termination on seccomp install failure.
     */

    private static final int SYS_PRCTL = 157;
    private static final int PR_SET_SECCOMP = 22;
    private static final int PR_SET_NO_NEW_PRIVS = 38;
    private static final int SECCOMP_MODE_FILTER = 2;
    private static final int EPERM = 1;

    public static int previewStubSize(SeccompFilterSpec spec,
                                      PatchPlan.StartupCallKind startupCallKind,
                                      byte[] overwrittenBytes) {
        return X64Shellcode.buildSeccompStartupStub(0, startupCallKind, 0, 0, 0, overwrittenBytes, spec).length;
    }

    public static boolean fitsHookToShellRel32(long hookElfVaddr, long shellElfVaddr) {
        return X64.fitsRel32(hookElfVaddr, shellElfVaddr, 5);
    }

    public static String checkShellRelocations(long shellElfVaddr,
                                               PatchPlan.StartupCallKind startupCallKind,
                                               long startupCallTargetElfVaddr,
                                               long startupCallMemorySlotElfVaddr,
                                               long resumeElfVaddr,
                                               byte[] overwrittenBytes,
                                               SeccompFilterSpec spec) {
        try {
            X64Shellcode.buildSeccompStartupStub(
                    shellElfVaddr,
                    startupCallKind,
                    startupCallTargetElfVaddr,
                    startupCallMemorySlotElfVaddr,
                    resumeElfVaddr,
                    overwrittenBytes,
                    spec);
            return null;
        } catch (IllegalArgumentException ex) {
            return ex.getMessage();
        }
    }

    public File applyPatch(File originalElf, PatchPlan plan) throws IOException {
        if (originalElf == null || plan == null) {
            throw new IOException("missing patch input");
        }
        if (plan.kind != PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            throw new IOException("unsupported patch kind");
        }
        if (plan.seccompFilterSpec == null || plan.seccompFilterSpec.isEmpty()) {
            throw new IOException("missing seccomp filter spec");
        }

        Path src = originalElf.toPath();
        String srcName = src.getFileName().toString();
        String outName = srcName.endsWith("_patch") ? srcName : (srcName + "_patch");
        Path dst = src.resolveSibling(outName);
        java.nio.file.Files.copy(src, dst, java.nio.file.StandardCopyOption.REPLACE_EXISTING);

        ElfBinary elf = ElfBinary.parse(dst);
        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            throw new IOException("missing/invalid .eh_frame");
        }
        ProgramHeader load = elf.findLoadSegmentContainingFileRange(ehFrame.offset, ehFrame.size);
        if (load == null) {
            throw new IOException("missing PT_LOAD for .eh_frame");
        }
        if (plan.loadSegment != null && load.index != plan.loadSegment.index) {
            throw new IOException("PT_LOAD mismatch for .eh_frame");
        }

        EhFramePatchArena.ArenaBounds arenaBounds = EhFramePatchArena.computeBounds(elf, ehFrame);
        long hookVaddr = plan.hookElfVaddr;
        long resumeVaddr = plan.resumeElfVaddr;
        PatchPlan.StartupCallKind startupCallKind = plan.startupCallKind;
        long startupTargetVaddr = plan.startupCallTargetElfVaddr;
        long startupSlotVaddr = plan.startupCallMemorySlotElfVaddr;
        long instanceId = patchInstanceId(plan);

        try (FileChannel ch = FileChannel.open(dst, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            int newFlags = (load.flags | ProgramHeader.PF_R | ProgramHeader.PF_X) & ~ProgramHeader.PF_W;
            ByteBuffer flagsBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
            flagsBuf.putInt(newFlags).flip();
            ch.write(flagsBuf, load.flagsFieldFileOffset());

            EhFramePatchArena.AllocResult body = EhFramePatchArena.append(ch, ehFrame, arenaBounds, instanceId,
                    new EhFramePatchArena.PayloadBuilder() {
                        @Override
                        public int size() {
                            return plan.shellcodeSizeBytes;
                        }

                        @Override
                        public byte[] build(long shellVaddr) {
                            return X64Shellcode.buildSeccompStartupStub(
                                    shellVaddr,
                                    startupCallKind,
                                    startupTargetVaddr,
                                    startupSlotVaddr,
                                    resumeVaddr,
                                    plan.startupOverwrittenBytes,
                                    plan.seccompFilterSpec);
                        }
                    });

            patchHookToJmp(ch, elf, hookVaddr, plan.hookInstructionLength, body.codeVa);
        }

        return dst.toFile();
    }

    private static long patchInstanceId(PatchPlan plan) {
        long z = 0x5354415254534543L;
        z ^= plan.hookElfVaddr * 0x9e3779b97f4a7c15L;
        z ^= Long.rotateLeft(plan.resumeElfVaddr * 0xbf58476d1ce4e5b9L, 11);
        z ^= Long.rotateLeft(PatchPlan.stableStartupCallKindCode(plan.startupCallKind) * 0x94d049bb133111ebL, 7);
        z ^= Long.rotateLeft(plan.startupCallTargetElfVaddr * 0xbf58476d1ce4e5b9L, 5);
        z ^= Long.rotateLeft(plan.startupCallMemorySlotElfVaddr * 0x94d049bb133111ebL, 19);
        if (plan.seccompFilterSpec != null) {
            z ^= ((long) plan.seccompFilterSpec.action().ordinal()) << 56;
            for (Integer nr : plan.seccompFilterSpec.blockedSyscalls()) {
                if (nr != null) {
                    z ^= Long.rotateLeft(nr.longValue() * 0x94d049bb133111ebL, nr & 31);
                }
            }
        }
        z ^= (z >>> 33);
        z *= 0xff51afd7ed558ccdL;
        z ^= (z >>> 33);
        return z;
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
        ProgramHeader ph = elf.findLoadSegmentContainingVaddr(vaddr);
        if (ph == null) {
            throw new IOException("cannot map vaddr to file offset");
        }
        return ph.mapVaddrToFileOffset(vaddr);
    }

    static final class X64 {
        static boolean fitsRel32(long fromInsnAddr, long toAddr, int insnLen) {
            long next = fromInsnAddr + insnLen;
            long delta = toAddr - next;
            return delta >= Integer.MIN_VALUE && delta <= Integer.MAX_VALUE;
        }
    }

    static final class X64Shellcode {
        private static final int[] SAVED_REGS = {
                0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        };

        static byte[] buildSeccompStartupStub(long shellVaddr,
                                              PatchPlan.StartupCallKind startupCallKind,
                                              long startupTargetVaddr,
                                              long startupSlotVaddr,
                                              long resumeVaddr,
                                              byte[] overwrittenBytes,
                                              SeccompFilterSpec spec) {
            if (spec == null || spec.isEmpty()) {
                throw new IllegalArgumentException("missing seccomp filter spec");
            }
            ByteArray out = new ByteArray(256 + (spec.blockedSyscalls().size() * 16) + (overwrittenBytes != null ? overwrittenBytes.length : 0));

            out.put((byte) 0x9C); // pushfq
            for (int reg : SAVED_REGS) {
                emitPushReg(out, reg);
            }

            emitMovEaxImm32(out, SYS_PRCTL);
            emitMovEdiImm32(out, PR_SET_NO_NEW_PRIVS);
            emitMovEsiImm32(out, 1);
            emitXorReg32Reg32(out, 2, 2);   // edx
            emitXorReg32Reg32(out, 10, 10); // r10d
            emitXorReg32Reg32(out, 8, 8);   // r8d
            emitSyscall(out);

            emitSubRspImm8(out, 16);
            int leaFilterOff = out.size();
            emitLeaRipToReg(out, 0, 0); // rax -> filter program
            emitMovQwordPtrRspPlusImm8FromReg(out, 8, 0);
            emitMovWordPtrRspImm16(out, filterInsnCount(spec));

            emitMovEaxImm32(out, SYS_PRCTL);
            emitMovEdiImm32(out, PR_SET_SECCOMP);
            emitMovEsiImm32(out, SECCOMP_MODE_FILTER);
            emitMovRegReg64(out, 2, 4); // rdx <- rsp
            emitXorReg32Reg32(out, 10, 10);
            emitXorReg32Reg32(out, 8, 8);
            emitSyscall(out);
            emitAddRspImm8(out, 16);

            for (int i = SAVED_REGS.length - 1; i >= 0; i--) {
                emitPopReg(out, SAVED_REGS[i]);
            }
            out.put((byte) 0x9D); // popfq

            int callTargetOff = -1;
            int callSlotDispOff = -1;
            if (overwrittenBytes != null && overwrittenBytes.length > 0) {
                out.putBytes(overwrittenBytes);
            } else {
                if (startupCallKind == PatchPlan.StartupCallKind.DIRECT_REL32) {
                    callTargetOff = out.size();
                    out.put((byte) 0xE8);
                    out.putIntLE(0);
                } else if (startupCallKind == PatchPlan.StartupCallKind.INDIRECT_RIP_SLOT) {
                    callSlotDispOff = out.size() + 2;
                    emitCallRipIndirect(out, 0);
                } else {
                    throw new IllegalArgumentException("missing startup replay bytes");
                }
            }

            int jmpResumeOff = out.size();
            out.put((byte) 0xE9);
            out.putIntLE(0);

            int filterOff = out.size();
            emitFilterInsn(out, 0x20, 0, 0, 0); // load seccomp_data.nr
            int actionRet = spec.action() == SeccompFilterSpec.Action.KILL_PROCESS
                    ? 0x80000000
                    : (0x00050000 | EPERM);
            for (Integer nr : spec.blockedSyscalls()) {
                emitFilterInsn(out, 0x15, 0, 1, nr != null ? nr : 0);
                emitFilterInsn(out, 0x06, 0, 0, actionRet);
            }
            emitFilterInsn(out, 0x06, 0, 0, 0x7fff0000);

            if (shellVaddr != 0) {
                long filterVaddr = shellVaddr + filterOff;
                patchRipDisp32(out, leaFilterOff + 3, shellVaddr + leaFilterOff + 7, filterVaddr);
                if (callTargetOff >= 0 && startupTargetVaddr != 0) {
                    patchRel32(out, callTargetOff + 1, shellVaddr + callTargetOff, 5, startupTargetVaddr);
                }
                if (callSlotDispOff >= 0) {
                    if (startupSlotVaddr == 0) {
                        throw new IllegalArgumentException("missing startup indirect slot vaddr");
                    }
                    patchRipDisp32(out, callSlotDispOff, shellVaddr + callSlotDispOff + 4L, startupSlotVaddr);
                }
                if (resumeVaddr != 0) {
                    patchRel32(out, jmpResumeOff + 1, shellVaddr + jmpResumeOff, 5, resumeVaddr);
                }
            }

            return out.toByteArray();
        }

        private static int filterInsnCount(SeccompFilterSpec spec) {
            return 2 + (spec != null ? spec.blockedSyscalls().size() * 2 : 0);
        }

        private static void emitFilterInsn(ByteArray out, int code, int jt, int jf, int k) {
            out.putShortLE(code);
            out.put((byte) jt);
            out.put((byte) jf);
            out.putIntLE(k);
        }

        private static void emitSyscall(ByteArray out) {
            out.put((byte) 0x0F);
            out.put((byte) 0x05);
        }

        private static void emitMovEaxImm32(ByteArray out, int imm) {
            out.put((byte) 0xB8);
            out.putIntLE(imm);
        }

        private static void emitMovEdiImm32(ByteArray out, int imm) {
            out.put((byte) 0xBF);
            out.putIntLE(imm);
        }

        private static void emitMovEsiImm32(ByteArray out, int imm) {
            out.put((byte) 0xBE);
            out.putIntLE(imm);
        }

        private static void emitSubRspImm8(ByteArray out, int imm8) {
            out.put((byte) 0x48);
            out.put((byte) 0x83);
            out.put((byte) 0xEC);
            out.put((byte) imm8);
        }

        private static void emitAddRspImm8(ByteArray out, int imm8) {
            out.put((byte) 0x48);
            out.put((byte) 0x83);
            out.put((byte) 0xC4);
            out.put((byte) imm8);
        }

        private static void emitLeaRipToReg(ByteArray out, int reg, int disp32) {
            if (reg < 8) {
                out.put((byte) 0x48);
            } else {
                out.put((byte) 0x49);
            }
            out.put((byte) 0x8D);
            out.put((byte) (0x05 | ((reg & 7) << 3)));
            out.putIntLE(disp32);
        }

        private static void emitPushReg(ByteArray out, int reg) {
            if (reg >= 8) {
                out.put((byte) 0x41);
            }
            out.put((byte) (0x50 + (reg & 7)));
        }

        private static void emitPopReg(ByteArray out, int reg) {
            if (reg >= 8) {
                out.put((byte) 0x41);
            }
            out.put((byte) (0x58 + (reg & 7)));
        }

        private static void emitMovRegReg64(ByteArray out, int dst, int src) {
            int rex = 0x48;
            if (src >= 8) {
                rex |= 0x04;
            }
            if (dst >= 8) {
                rex |= 0x01;
            }
            out.put((byte) rex);
            out.put((byte) 0x89);
            out.put((byte) (0xC0 | ((src & 7) << 3) | (dst & 7)));
        }

        private static void emitMovQwordPtrRspPlusImm8FromReg(ByteArray out, int disp8, int srcReg) {
            int rex = 0x48;
            if (srcReg >= 8) {
                rex |= 0x04;
            }
            out.put((byte) rex);
            out.put((byte) 0x89);
            out.put((byte) (0x44 | ((srcReg & 7) << 3)));
            out.put((byte) 0x24);
            out.put((byte) disp8);
        }

        private static void emitMovWordPtrRspImm16(ByteArray out, int imm16) {
            out.put((byte) 0x66);
            out.put((byte) 0xC7);
            out.put((byte) 0x04);
            out.put((byte) 0x24);
            out.putShortLE(imm16);
        }

        private static void emitCallRipIndirect(ByteArray out, int disp32) {
            out.put((byte) 0xFF);
            out.put((byte) 0x15);
            out.putIntLE(disp32);
        }

        private static void emitXorReg32Reg32(ByteArray out, int dst, int src) {
            int rex = 0x40;
            if (src >= 8) {
                rex |= 0x04;
            }
            if (dst >= 8) {
                rex |= 0x01;
            }
            if (rex != 0x40) {
                out.put((byte) rex);
            }
            out.put((byte) 0x31);
            out.put((byte) (0xC0 | ((src & 7) << 3) | (dst & 7)));
        }

        private static void patchRel32(ByteArray out, int immOff, long insnAddr, int insnLen, long target) {
            long next = insnAddr + insnLen;
            long delta = target - next;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rel32 out of range");
            }
            out.patchIntLE(immOff, (int) delta);
        }

        private static void patchRipDisp32(ByteArray out, int immOff, long nextInsnAddr, long target) {
            long delta = target - nextInsnAddr;
            if (delta < Integer.MIN_VALUE || delta > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("rip disp32 out of range");
            }
            out.patchIntLE(immOff, (int) delta);
        }
    }

    private static final class ByteArray {
        private byte[] data;
        private int size;

        private ByteArray(int initial) {
            this.data = new byte[Math.max(64, initial)];
        }

        int size() {
            return size;
        }

        void put(byte b) {
            ensure(1);
            data[size++] = b;
        }

        void putBytes(byte[] bytes) {
            if (bytes == null || bytes.length == 0) {
                return;
            }
            ensure(bytes.length);
            System.arraycopy(bytes, 0, data, size, bytes.length);
            size += bytes.length;
        }

        void putShortLE(int v) {
            ensure(2);
            data[size++] = (byte) (v & 0xff);
            data[size++] = (byte) ((v >>> 8) & 0xff);
        }

        void putIntLE(int v) {
            ensure(4);
            data[size++] = (byte) (v & 0xff);
            data[size++] = (byte) ((v >>> 8) & 0xff);
            data[size++] = (byte) ((v >>> 16) & 0xff);
            data[size++] = (byte) ((v >>> 24) & 0xff);
        }

        void putLongLE(long v) {
            ensure(8);
            for (int i = 0; i < 8; i++) {
                data[size++] = (byte) ((v >>> (8 * i)) & 0xff);
            }
        }

        void patchIntLE(int off, int v) {
            data[off] = (byte) (v & 0xff);
            data[off + 1] = (byte) ((v >>> 8) & 0xff);
            data[off + 2] = (byte) ((v >>> 16) & 0xff);
            data[off + 3] = (byte) ((v >>> 24) & 0xff);
        }

        void patchLongLE(int off, long v) {
            for (int i = 0; i < 8; i++) {
                data[off + i] = (byte) ((v >>> (8 * i)) & 0xff);
            }
        }

        byte[] toByteArray() {
            byte[] out = new byte[size];
            System.arraycopy(data, 0, out, 0, size);
            return out;
        }

        private void ensure(int n) {
            if (size + n <= data.length) {
                return;
            }
            int next = data.length;
            while (size + n > next) {
                next *= 2;
            }
            byte[] grown = new byte[next];
            System.arraycopy(data, 0, grown, 0, size);
            data = grown;
        }
    }
}
