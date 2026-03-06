package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

final class CallLocatorUtils {
    private CallLocatorUtils() {
    }

    static boolean isInTextSection(Program program, Address addr) {
        if (program == null || addr == null) {
            return false;
        }
        MemoryBlock block = program.getMemory().getBlock(addr);
        if (block == null) {
            return false;
        }
        String name = block.getName();
        return ".text".equals(name);
    }

    static void debugSkipNotInText(Program program, Address addr) {
        if (!DebugFlags.PATCH_DEBUG) {
            return;
        }
        String section = "unknown";
        if (program != null && addr != null) {
            MemoryBlock block = program.getMemory().getBlock(addr);
            if (block != null && block.getName() != null) {
                section = block.getName();
            }
        }
        System.out.println("[dangling][SKIP] call@" + format(addr) + " reason=not_in_text section=" + section);
    }

    private static String format(Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }
}
