package org.awdp.helper.patchir;

import java.util.Collections;
import java.util.List;

public final class ArchTraits {

    public enum Arch {
        X86_64
    }

    public enum Abi {
        SYSV
    }

    public enum JumpKind {
        REL32
    }

    public final Arch arch;
    public final Abi abi;
    public final int ptrSize;
    public final int stackAlign;
    public final JumpKind callReloc;
    public final JumpKind jmpReloc;
    public final List<String> argRegs;
    public final List<String> callerSaved;

    public ArchTraits(Arch arch,
                      Abi abi,
                      int ptrSize,
                      int stackAlign,
                      JumpKind callReloc,
                      JumpKind jmpReloc,
                      List<String> argRegs,
                      List<String> callerSaved) {
        this.arch = arch;
        this.abi = abi;
        this.ptrSize = ptrSize;
        this.stackAlign = stackAlign;
        this.callReloc = callReloc;
        this.jmpReloc = jmpReloc;
        this.argRegs = argRegs != null ? Collections.unmodifiableList(argRegs) : Collections.emptyList();
        this.callerSaved = callerSaved != null ? Collections.unmodifiableList(callerSaved) : Collections.emptyList();
    }

    public String summary() {
        return arch + "/" + abi + " ptrSize=" + ptrSize + " stackAlign=" + stackAlign + " call=" + callReloc + " jmp=" + jmpReloc;
    }
}