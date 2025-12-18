package org.awdp.helper;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;

/**
 * Tiny ELF header parser used to detect PIE executables.
 *
 * PIE executables are typically ET_DYN with a PT_INTERP segment.
 */
public final class ElfUtil {
    private static final int EI_NIDENT = 16;
    private static final int EI_CLASS = 4;
    private static final int EI_DATA = 5;

    private static final int ELFCLASS32 = 1;
    private static final int ELFCLASS64 = 2;

    private static final int ELFDATA2LSB = 1;
    private static final int ELFDATA2MSB = 2;

    private static final int ET_EXEC = 2;
    private static final int ET_DYN = 3;

    private static final int PT_INTERP = 3;

    private ElfUtil() {
    }

    public static boolean isPieExecutable(File file) {
        if (file == null || !file.isFile()) {
            return false;
        }
        try {
            return isPieExecutableInternal(file);
        } catch (IOException | RuntimeException ignored) {
            return false;
        }
    }

    private static boolean isPieExecutableInternal(File file) throws IOException {
        try (FileChannel ch = FileChannel.open(file.toPath(), StandardOpenOption.READ)) {
            ByteBuffer ident = ByteBuffer.allocate(EI_NIDENT);
            if (ch.read(ident, 0) != EI_NIDENT) {
                return false;
            }
            ident.flip();
            if (ident.get() != 0x7f || ident.get() != 'E' || ident.get() != 'L' || ident.get() != 'F') {
                return false;
            }
            int elfClass = Byte.toUnsignedInt(ident.get(EI_CLASS));
            int data = Byte.toUnsignedInt(ident.get(EI_DATA));
            ByteOrder order = data == ELFDATA2LSB ? ByteOrder.LITTLE_ENDIAN : (data == ELFDATA2MSB ? ByteOrder.BIG_ENDIAN : null);
            if (order == null) {
                return false;
            }

            if (elfClass == ELFCLASS64) {
                return parse64(ch, order);
            }
            if (elfClass == ELFCLASS32) {
                return parse32(ch, order);
            }
            return false;
        }
    }

    private static boolean parse64(FileChannel ch, ByteOrder order) throws IOException {
        // ELF64_Ehdr is 64 bytes.
        ByteBuffer hdr = ByteBuffer.allocate(64).order(order);
        if (ch.read(hdr, 0) != 64) {
            return false;
        }
        hdr.flip();
        int eType = Short.toUnsignedInt(hdr.getShort(0x10));
        if (eType == ET_EXEC) {
            return false;
        }
        if (eType != ET_DYN) {
            return false;
        }

        long ePhoff = hdr.getLong(0x20);
        int ePhentsize = Short.toUnsignedInt(hdr.getShort(0x36));
        int ePhnum = Short.toUnsignedInt(hdr.getShort(0x38));
        return hasInterpSegment(ch, order, ePhoff, ePhentsize, ePhnum, true);
    }

    private static boolean parse32(FileChannel ch, ByteOrder order) throws IOException {
        // ELF32_Ehdr is 52 bytes.
        ByteBuffer hdr = ByteBuffer.allocate(52).order(order);
        if (ch.read(hdr, 0) != 52) {
            return false;
        }
        hdr.flip();
        int eType = Short.toUnsignedInt(hdr.getShort(0x10));
        if (eType == ET_EXEC) {
            return false;
        }
        if (eType != ET_DYN) {
            return false;
        }

        long ePhoff = Integer.toUnsignedLong(hdr.getInt(0x1c));
        int ePhentsize = Short.toUnsignedInt(hdr.getShort(0x2a));
        int ePhnum = Short.toUnsignedInt(hdr.getShort(0x2c));
        return hasInterpSegment(ch, order, ePhoff, ePhentsize, ePhnum, false);
    }

    private static boolean hasInterpSegment(FileChannel ch, ByteOrder order, long phoff, int phentsize, int phnum, boolean is64)
            throws IOException {
        if (phoff <= 0 || phentsize <= 0 || phnum <= 0) {
            return false;
        }
        // Read each program header; p_type is the first 4 bytes for both 32/64.
        for (int i = 0; i < phnum; i++) {
            long off = phoff + (long) i * (long) phentsize;
            ByteBuffer buf = ByteBuffer.allocate(4).order(order);
            if (ch.read(buf, off) != 4) {
                return false;
            }
            buf.flip();
            int pType = buf.getInt();
            if (pType == PT_INTERP) {
                return true;
            }
        }
        return false;
    }
}
