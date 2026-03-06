package org.awdp.helper;

import ghidra.program.model.listing.Program;
import org.awdp.helper.types.AddressStyle;

import java.io.File;

 

/**
 * Stage 1: initialize environment and load a Ghidra Program.
 */
public final class ProgramLoadStage {

    public static final class LoadedProgram {
        public final ProgramLoader loader;
        public final Program program;
        public final DisplayFormatter formatter;
        public final boolean pie;

        LoadedProgram(ProgramLoader loader, Program program, DisplayFormatter formatter, boolean pie) {
            this.loader = loader;
            this.program = program;
            this.formatter = formatter;
            this.pie = pie;
        }
    }

    public LoadedProgram load(File binary, AddressStyle style) throws Exception {
        GhidraBootstrap.initializeHeadless();
        if (binary != null && binary.getName() != null && binary.getName().endsWith("_patch")) {
            System.err.println("[arena][warn] analyzing a patched ELF ('_patch'). If arena is corrupt, re-run on the original ELF.");
        }
        boolean pie = ElfUtil.isPieExecutable(binary);
        DisplayFormatter formatter = new DisplayFormatter(null, style, pie);

        ProgramLoader loader = new ProgramLoader(binary);
        Program program = loader.loadProgram();

        formatter = new DisplayFormatter(program, style, pie);

        // Preserve existing optional arena inspection behavior.
        if (Boolean.getBoolean("awdp.arena.debug")) {
            try {
                ElfBinary elf = ElfBinary.parse(binary.toPath());
                ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
                if (ehFrame != null) {
                    EhFramePatchArena.setDebugElfPath(binary.getAbsolutePath());
                    try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(binary.toPath(), java.nio.file.StandardOpenOption.READ)) {
                        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
                        EhFramePatchArena.ArenaInspection ins = EhFramePatchArena.inspect(ch, ehFrame, bounds);
                        System.err.println("[arena][inspect] headerPresent=" + ins.headerPresent +
                                (ins.headerPresent ? (" patchIdx=" + ins.patchIdx + " patchSize=0x" + Integer.toHexString(ins.patchSize)) : "") +
                                " entryCount=" + ins.entryCount +
                                " corrupt=" + ins.corrupt +
                                (ins.corrupt ? (" reason=" + ins.corruptReason) : ""));
                    } finally {
                        EhFramePatchArena.clearDebugElfPath();
                    }
                }
            } catch (Throwable t) {
                System.err.println("[arena][inspect] failed: " + t.getMessage());
            }
        }

        return new LoadedProgram(loader, program, formatter, pie);
    }
}
