package org.awdp.helper.patchir;

import ghidra.program.model.listing.Program;
import org.awdp.helper.ElfBinary;

import java.util.Arrays;

public final class ArchProfile {

    public final ArchTraits traits;

    private ArchProfile(ArchTraits traits) {
        this.traits = traits;
    }

    public static final class DetectResult {
        public final ArchProfile profile;
        public final String reason;

        private DetectResult(ArchProfile profile, String reason) {
            this.profile = profile;
            this.reason = reason;
        }

        public static DetectResult ok(ArchProfile profile) {
            return new DetectResult(profile, null);
        }

        public static DetectResult fail(String reason) {
            return new DetectResult(null, reason);
        }
    }

    public static DetectResult detect(Program program, ElfBinary elf) {
        if (program == null && elf == null) {
            return DetectResult.fail("missing program/elf");
        }

        int ptrSize = 0;
        if (program != null) {
            try {
                ptrSize = program.getDefaultPointerSize();
            } catch (Exception ignored) {
                ptrSize = 0;
            }
        }
        if (ptrSize <= 0 && elf != null) {
            ptrSize = 8;
        }

        String processor = null;
        if (program != null && program.getLanguage() != null && program.getLanguage().getProcessor() != null) {
            processor = program.getLanguage().getProcessor().toString();
        }
        String proc = processor != null ? processor.toLowerCase() : "";
        boolean isX86Family = proc.contains("x86") || elf != null;
        boolean is64Bit = ptrSize == 8;
        if (!is64Bit || !isX86Family) {
            if (!is64Bit && isX86Family) {
                return DetectResult.fail("unsupported processor: " + processor + " (32-bit)");
            }
            return DetectResult.fail("unsupported processor: " + processor);
        }

        ArchTraits traits = new ArchTraits(
                ArchTraits.Arch.X86_64,
                ArchTraits.Abi.SYSV,
                ptrSize,
                16,
                ArchTraits.JumpKind.REL32,
                ArchTraits.JumpKind.REL32,
                Arrays.asList("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
                Arrays.asList("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
        );
        return DetectResult.ok(new ArchProfile(traits));
    }
}
