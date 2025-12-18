package org.awdp.helper;

/**
 * Minimal representation of an ELF program header entry (used for PT_LOAD flag patching).
 */
public class ProgramHeader {
    public static final int PT_LOAD = 1;

    public static final int PF_X = 0x1;
    public static final int PF_W = 0x2;
    public static final int PF_R = 0x4;

    public final int index;
    public final int type;
    public final int flags;
    public final long offset;
    public final long vaddr;
    public final long filesz;
    public final long memsz;
    public final long headerFileOffset;
    public final int headerEntSize;

    public ProgramHeader(int index,
                         int type,
                         int flags,
                         long offset,
                         long vaddr,
                         long filesz,
                         long memsz,
                         long headerFileOffset,
                         int headerEntSize) {
        this.index = index;
        this.type = type;
        this.flags = flags;
        this.offset = offset;
        this.vaddr = vaddr;
        this.filesz = filesz;
        this.memsz = memsz;
        this.headerFileOffset = headerFileOffset;
        this.headerEntSize = headerEntSize;
    }

    public long flagsFieldFileOffset() {
        // ELF64_Phdr: p_type (4) then p_flags (4) at +4
        return headerFileOffset + 4;
    }

    public boolean containsFileRange(long fileOffset, long size) {
        if (size < 0) {
            return false;
        }
        long end = safeAdd(fileOffset, size);
        long segEnd = safeAdd(offset, filesz);
        return fileOffset >= offset && end <= segEnd;
    }

    public boolean containsVaddr(long addr) {
        long segEnd = safeAdd(vaddr, memsz);
        return addr >= vaddr && addr < segEnd;
    }

    public long mapVaddrToFileOffset(long addr) {
        if (!containsVaddr(addr)) {
            throw new IllegalArgumentException("address not within segment");
        }
        long delta = addr - vaddr;
        if (delta < 0 || delta >= filesz) {
            // Only the file-backed portion is safely patchable.
            throw new IllegalArgumentException("address not within file-backed segment range");
        }
        return offset + delta;
    }

    private static long safeAdd(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException ex) {
            return Long.MAX_VALUE;
        }
    }
}
