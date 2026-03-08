package org.awdp.helper;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal ELF64 parser for patching:
 * - locates section headers by name (e.g., .eh_frame)
 * - locates PT_LOAD program headers for segment flag patching
 *
 * <p>For safety and scope control, this only supports ELF64 little-endian x86-64.
 */
public final class ElfBinary {
    private static final int EI_NIDENT = 16;
    private static final int EI_CLASS = 4;
    private static final int EI_DATA = 5;
    private static final int ELFCLASS64 = 2;
    private static final int ELFDATA2LSB = 1;

    private static final int ET_EXEC = 2;
    private static final int ET_DYN = 3;

    private static final int EM_X86_64 = 62;

    private static final int SHT_STRTAB = 3;

    public static final class Section {
        public final String name;
        public final long addr;
        public final long offset;
        public final long size;

        public Section(String name, long addr, long offset, long size) {
            this.name = name;
            this.addr = addr;
            this.offset = offset;
            this.size = size;
        }
    }

    public final Path path;
    public final int eType;
    public final long entryVaddr;
    public final long phoff;
    public final int phentsize;
    public final int phnum;
    public final long shoff;
    public final int shentsize;
    public final int shnum;
    public final int shstrndx;
    public final List<ProgramHeader> programHeaders;
    public final List<Section> sections;

    private ElfBinary(Path path,
                      int eType,
                      long entryVaddr,
                      long phoff,
                      int phentsize,
                      int phnum,
                      long shoff,
                      int shentsize,
                      int shnum,
                      int shstrndx,
                      List<ProgramHeader> programHeaders,
                      List<Section> sections) {
        this.path = path;
        this.eType = eType;
        this.entryVaddr = entryVaddr;
        this.phoff = phoff;
        this.phentsize = phentsize;
        this.phnum = phnum;
        this.shoff = shoff;
        this.shentsize = shentsize;
        this.shnum = shnum;
        this.shstrndx = shstrndx;
        this.programHeaders = programHeaders;
        this.sections = sections;
    }

    public static ElfBinary parse(Path path) throws IOException {
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            ByteBuffer ident = ByteBuffer.allocate(EI_NIDENT);
            if (ch.read(ident, 0) != EI_NIDENT) {
                throw new IOException("short ELF ident");
            }
            ident.flip();
            if (ident.get() != 0x7f || ident.get() != 'E' || ident.get() != 'L' || ident.get() != 'F') {
                throw new IOException("not an ELF file");
            }
            int elfClass = Byte.toUnsignedInt(ident.get(EI_CLASS));
            int data = Byte.toUnsignedInt(ident.get(EI_DATA));
            if (elfClass != ELFCLASS64 || data != ELFDATA2LSB) {
                throw new IOException("unsupported ELF (need ELF64 little-endian)");
            }

            ByteBuffer ehdr = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
            if (ch.read(ehdr, 0) != 64) {
                throw new IOException("short ELF header");
            }
            ehdr.flip();
            int eType = Short.toUnsignedInt(ehdr.getShort(0x10));
            int eMachine = Short.toUnsignedInt(ehdr.getShort(0x12));
            long eEntry = ehdr.getLong(0x18);
            if (eMachine != EM_X86_64) {
                throw new IOException("unsupported machine (need x86-64)");
            }

            long ePhoff = ehdr.getLong(0x20);
            long eShoff = ehdr.getLong(0x28);
            int ePhentsize = Short.toUnsignedInt(ehdr.getShort(0x36));
            int ePhnum = Short.toUnsignedInt(ehdr.getShort(0x38));
            int eShentsize = Short.toUnsignedInt(ehdr.getShort(0x3A));
            int eShnum = Short.toUnsignedInt(ehdr.getShort(0x3C));
            int eShstrndx = Short.toUnsignedInt(ehdr.getShort(0x3E));

            List<ProgramHeader> phdrs = readProgramHeaders(ch, ePhoff, ePhentsize, ePhnum);
            List<Section> sections = readSections(ch, eShoff, eShentsize, eShnum, eShstrndx);
            return new ElfBinary(path, eType, eEntry, ePhoff, ePhentsize, ePhnum, eShoff, eShentsize, eShnum, eShstrndx, phdrs, sections);
        }
    }

    public boolean isEtDyn() {
        return eType == ET_DYN;
    }

    public boolean isEtExec() {
        return eType == ET_EXEC;
    }

    public Section findSection(String name) {
        if (name == null) {
            return null;
        }
        for (Section s : sections) {
            if (name.equals(s.name)) {
                return s;
            }
        }
        return null;
    }

    /**
     * Returns the file offset (sh_offset) of the next section whose offset is strictly greater
     * than {@code fileOffset}. If none exists, returns {@link Long#MAX_VALUE}.
     */
    public long nextSectionOffsetAfter(long fileOffset) {
        long next = Long.MAX_VALUE;
        for (Section s : sections) {
            if (s == null) {
                continue;
            }
            long off = s.offset;
            if (off <= 0) {
                continue;
            }
            if (off > fileOffset && off < next) {
                next = off;
            }
        }
        return next;
    }

    public ProgramHeader findLoadSegmentContainingFileRange(long fileOffset, long size) {
        for (ProgramHeader ph : programHeaders) {
            if (ph.type == ProgramHeader.PT_LOAD && ph.containsFileRange(fileOffset, size)) {
                return ph;
            }
        }
        return null;
    }

    public ProgramHeader findLoadSegmentContainingVaddr(long vaddr) {
        for (ProgramHeader ph : programHeaders) {
            if (ph.type == ProgramHeader.PT_LOAD && ph.containsVaddr(vaddr)) {
                return ph;
            }
        }
        return null;
    }

    public long minLoadVaddr() {
        long min = Long.MAX_VALUE;
        for (ProgramHeader ph : programHeaders) {
            if (ph.type != ProgramHeader.PT_LOAD) {
                continue;
            }
            if (ph.memsz <= 0) {
                continue;
            }
            if (ph.vaddr < min) {
                min = ph.vaddr;
            }
        }
        return min == Long.MAX_VALUE ? 0 : min;
    }

    private static List<ProgramHeader> readProgramHeaders(FileChannel ch, long phoff, int phentsize, int phnum) throws IOException {
        if (phoff <= 0 || phentsize < 56 || phnum <= 0) {
            return List.of();
        }
        List<ProgramHeader> list = new ArrayList<>(phnum);
        ByteBuffer buf = ByteBuffer.allocate(phentsize).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < phnum; i++) {
            long entryOff = phoff + (long) i * (long) phentsize;
            buf.clear();
            if (ch.read(buf, entryOff) != phentsize) {
                throw new IOException("short program header");
            }
            buf.flip();
            int pType = buf.getInt(0);
            int pFlags = buf.getInt(4);
            long pOffset = buf.getLong(8);
            long pVaddr = buf.getLong(16);
            long pFilesz = buf.getLong(32);
            long pMemsz = buf.getLong(40);
            list.add(new ProgramHeader(i, pType, pFlags, pOffset, pVaddr, pFilesz, pMemsz, entryOff, phentsize));
        }
        return list;
    }

    private static List<Section> readSections(FileChannel ch, long shoff, int shentsize, int shnum, int shstrndx) throws IOException {
        if (shoff <= 0 || shentsize < 64 || shnum <= 0 || shstrndx >= shnum) {
            return List.of();
        }
        // First read the section-header string table.
        SectionHeader shstr = readSectionHeader(ch, shoff, shentsize, shstrndx);
        if (shstr.type != SHT_STRTAB || shstr.size <= 0 || shstr.size > Integer.MAX_VALUE) {
            throw new IOException("invalid shstrtab");
        }
        byte[] strtab = readBytes(ch, shstr.offset, (int) shstr.size);

        List<Section> out = new ArrayList<>(shnum);
        for (int i = 0; i < shnum; i++) {
            SectionHeader sh = readSectionHeader(ch, shoff, shentsize, i);
            String name = readStringZ(strtab, sh.nameOff);
            out.add(new Section(name, sh.addr, sh.offset, sh.size));
        }
        return out;
    }

    private static SectionHeader readSectionHeader(FileChannel ch, long shoff, int shentsize, int index) throws IOException {
        long entryOff = shoff + (long) index * (long) shentsize;
        ByteBuffer buf = ByteBuffer.allocate(shentsize).order(ByteOrder.LITTLE_ENDIAN);
        if (ch.read(buf, entryOff) != shentsize) {
            throw new IOException("short section header");
        }
        buf.flip();
        int nameOff = buf.getInt(0);
        int type = buf.getInt(4);
        long addr = buf.getLong(16);
        long offset = buf.getLong(24);
        long size = buf.getLong(32);
        return new SectionHeader(nameOff, type, addr, offset, size);
    }

    private static byte[] readBytes(FileChannel ch, long offset, int size) throws IOException {
        if (size < 0) {
            throw new IOException("negative read size");
        }
        ByteBuffer buf = ByteBuffer.allocate(size);
        if (ch.read(buf, offset) != size) {
            throw new IOException("short read");
        }
        return buf.array();
    }

    private static String readStringZ(byte[] tab, int off) {
        if (tab == null || off < 0 || off >= tab.length) {
            return "";
        }
        int end = off;
        while (end < tab.length && tab[end] != 0) {
            end++;
        }
        return new String(tab, off, end - off);
    }

    private static final class SectionHeader {
        final int nameOff;
        final int type;
        final long addr;
        final long offset;
        final long size;

        SectionHeader(int nameOff, int type, long addr, long offset, long size) {
            this.nameOff = nameOff;
            this.type = type;
            this.addr = addr;
            this.offset = offset;
            this.size = size;
        }
    }

    private ElfBinary() {
        throw new AssertionError();
    }
}
