package org.awdp.helper.harness;

import org.awdp.helper.*;

import org.awdp.helper.patchir.ArchTraits;
import org.awdp.helper.patchir.PatchRouter;

import java.io.File;

/**
 * Smoke harness for PatchRouter/ArchProfile detection.
 *
 * <p>Contract:
 * - routing on an ELF64 x86_64 binary must succeed
 * - traits must report x86_64 + ptrSize=8
 */
public final class PatchIrRouteSmokeHarness {

    public static void main(String[] args) throws Exception {
        File elfFile = args != null && args.length == 1
                ? new File(args[0])
                : new File("testfile/all_holes");
        if (!elfFile.isFile()) {
            throw new IllegalStateException("missing ELF: " + elfFile.getPath());
        }

        ElfBinary elf = ElfBinary.parse(elfFile.toPath());
        PatchRouter.RouteResult route = new PatchRouter().route(null, elf);
        if (route == null || !route.isOk()) {
            throw new IllegalStateException("route failed: " + (route != null ? route.reason : "null"));
        }
        if (route.traits.arch != ArchTraits.Arch.X86_64) {
            throw new IllegalStateException("unexpected arch: " + route.traits.arch);
        }
        if (route.traits.ptrSize != 8) {
            throw new IllegalStateException("unexpected ptrSize: " + route.traits.ptrSize);
        }
    }
}
