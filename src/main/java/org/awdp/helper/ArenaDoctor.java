package org.awdp.helper;

import java.io.File;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;

/**
 * Standalone arena inspector.
 *
 * Usage:
 *   ./gradlew -q runArenaDoctor --args='<path-to-elf>'
 *
 * Optional:
 *   -Dawdp.arena.debug=true  (prints extra diagnostics when corruption is detected)
 */
public final class ArenaDoctor {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: ArenaDoctor <path-to-elf>");
            System.exit(2);
        }
        File elfFile = new File(args[0]);
        if (!elfFile.isFile()) {
            System.err.println("Not a file: " + elfFile.getAbsolutePath());
            System.exit(2);
        }

        ElfBinary elf;
        try {
            elf = ElfBinary.parse(elfFile.toPath());
        } catch (Exception ex) {
            System.err.println("ELF parse failed: " + ex.getMessage());
            System.exit(2);
            return;
        }

        ElfBinary.Section ehFrame = elf.findSection(".eh_frame");
        if (ehFrame == null) {
            System.out.println("arena: no .eh_frame section");
            System.exit(0);
            return;
        }

        EhFramePatchArena.setDebugElfPath(elfFile.getAbsolutePath());
        try (FileChannel ch = FileChannel.open(elfFile.toPath(), StandardOpenOption.READ)) {
        EhFramePatchArena.ArenaBounds bounds = EhFramePatchArena.computeBounds(elf, ehFrame);
        EhFramePatchArena.ArenaInspection ins = EhFramePatchArena.inspect(ch, ehFrame, bounds);
            System.out.println("arena: eh_frame(off=0x" + Long.toHexString(ehFrame.offset) +
                    ",vaddr=0x" + Long.toHexString(ehFrame.addr) +
                    ",size=0x" + Long.toHexString(ehFrame.size) + ")");
            System.out.println("arena: headerPresent=" + ins.headerPresent +
                    (ins.headerPresent ? (" patchIdx=" + ins.patchIdx + " patchSize=0x" + Integer.toHexString(ins.patchSize)) : ""));
            System.out.println("arena: entryCount=" + ins.entryCount);

            if (ins.corrupt) {
                System.out.println("arena: CORRUPT reason='" + ins.corruptReason + "'");
                if (ins.corruptEntryIndex >= 0) {
                    System.out.println("arena: badEntry i=" + ins.corruptEntryIndex +
                            " off=0x" + Long.toHexString(ins.corruptEntryOff) +
                            " size=0x" + Integer.toHexString(ins.corruptEntrySize) +
                            " end=0x" + Long.toHexString(ins.corruptEntryEnd));
                }
                System.exit(3);
            }
        } finally {
            EhFramePatchArena.clearDebugElfPath();
        }

        System.exit(0);
    }

    private ArenaDoctor() {
    }
}
