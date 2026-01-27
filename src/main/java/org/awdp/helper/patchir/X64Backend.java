package org.awdp.helper.patchir;

import org.awdp.helper.StackOverflowAutoPatcher;

import java.io.IOException;

public final class X64Backend implements PatchBackend {

    @Override
    public String name() {
        return "x86_64";
    }

    @Override
    public boolean supports(ArchTraits traits) {
        if (traits == null) {
            return false;
        }
        return traits.arch == ArchTraits.Arch.X86_64 && traits.abi == ArchTraits.Abi.SYSV && traits.ptrSize == 8;
    }

    @Override
    public int estimateSize(PatchIrProgram program, ArchTraits traits) {
        if (program == null || program.kind != PatchIrProgram.Kind.MEMCPY_CLAMP_LEN) {
            return 0;
        }
        return StackOverflowAutoPatcher.X64Shellcode.sizeMemcpyClampLen();
    }

    @Override
    public PatchBinary emit(PatchIrProgram program, ArchTraits traits, long shellVaddr) throws IOException {
        if (program == null) {
            throw new IOException("missing IR program");
        }
        if (program.kind != PatchIrProgram.Kind.MEMCPY_CLAMP_LEN) {
            throw new IOException("unsupported IR kind: " + program.kind);
        }
        byte[] body = StackOverflowAutoPatcher.X64Shellcode.buildMemcpyClampLen(
                shellVaddr,
                program.targetVaddr,
                program.resumeVaddr,
                program.clampSize);
        return new PatchBinary(body);
    }
}