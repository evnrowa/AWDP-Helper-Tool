package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.util.Objects;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;

/**
 * Models where a pointer value lives. We care about the original storage location
 * that produced the freed pointer so we can later see if it gets cleared.
 */
public class StorageLocation {
    public enum Kind { GLOBAL, GLOBAL_PTR, STACK, FIELD, GLOBAL_ARRAY, UNKNOWN }

    private final Kind kind;
    private final Address base;
    private final long offset;
    private final long stackOffSigned;
    private final long rawConstBits;
    private final int constSizeBytes;
    private final String baseReg;
    private final Register indexRegister;
    private final long scale;
    private final long displacement;
    private final Long displayBaseOffset;

    public StorageLocation(Kind kind, Address base, long offset) {
        this(kind, base, offset, null, 1, offset, null);
    }

    public StorageLocation(Kind kind, Address base, long offset, Register indexRegister, long scale, long displacement) {
        this(kind, base, offset, indexRegister, scale, displacement, null);
    }

    public StorageLocation(Kind kind, Address base, long offset, Register indexRegister, long scale, long displacement, Long displayBaseOffset) {
        this(kind, base, offset, indexRegister, scale, displacement, displayBaseOffset, offset, 0, 0, null);
    }

    public StorageLocation(Kind kind,
                           Address base,
                           long offset,
                           Register indexRegister,
                           long scale,
                           long displacement,
                           Long displayBaseOffset,
                           long stackOffSigned,
                           long rawConstBits,
                           int constSizeBytes,
                           String baseReg) {
        this.kind = kind;
        this.base = base;
        this.offset = offset;
        this.stackOffSigned = stackOffSigned;
        this.rawConstBits = rawConstBits;
        this.constSizeBytes = constSizeBytes;
        this.baseReg = baseReg;
        this.indexRegister = indexRegister;
        this.scale = scale;
        this.displacement = displacement;
        this.displayBaseOffset = displayBaseOffset;
    }

    public static StorageLocation unknown() {
        return new StorageLocation(Kind.UNKNOWN, null, 0);
    }

    public static StorageLocation indexedGlobal(Address base, Register indexRegister, long scale, long displacement) {
        return new StorageLocation(Kind.GLOBAL_ARRAY, base, displacement, indexRegister, scale, displacement, null);
    }

    public static StorageLocation globalPtr(Address base) {
        return new StorageLocation(Kind.GLOBAL_PTR, base, 0);
    }

    public static StorageLocation stack(Address base,
                                        long stackOffSigned,
                                        long rawConstBits,
                                        int constSizeBytes,
                                        String baseReg) {
        if (DebugFlags.PATCH_DEBUG) {
            maybeWarnRawBitsUsedAsOffset(stackOffSigned, rawConstBits, constSizeBytes);
        }
        return new StorageLocation(Kind.STACK, base, stackOffSigned, null, 1, stackOffSigned, null,
                stackOffSigned, rawConstBits, constSizeBytes, baseReg);
    }

    public StorageLocation withDisplayBaseOffset(Long displayBaseOffset) {
        if (this.kind == Kind.UNKNOWN) {
            return this;
        }
        if (Objects.equals(this.displayBaseOffset, displayBaseOffset)) {
            return this;
        }
        return new StorageLocation(kind, base, offset, indexRegister, scale, displacement, displayBaseOffset,
                stackOffSigned, rawConstBits, constSizeBytes, baseReg);
    }

    public Kind getKind() {
        return kind;
    }

    public Address getBase() {
        return base;
    }

    /**
     * Returns a readable base string, falling back to hex offset when there is no symbol.
     */
    public String formatBase() {
        if (base == null) {
            return "null";
        }
        if (kind == Kind.STACK) {
            return "STACK";
        }
        long off = displayBaseOffset != null ? displayBaseOffset : base.getOffset();
        return "0x" + Long.toHexString(off);
    }

    public String formatOffset() {
        if (kind == Kind.STACK) {
            return formatSignedHex(stackOffSigned);
        }
        return "0x" + Long.toHexString(offset);
    }

    public long getOffset() {
        return offset;
    }

    public long getStackOffSigned() {
        return stackOffSigned;
    }

    public long getRawConstBits() {
        return rawConstBits;
    }

    public int getConstSizeBytes() {
        return constSizeBytes;
    }

    public String getBaseReg() {
        return baseReg;
    }

    private static void maybeWarnRawBitsUsedAsOffset(long stackOffSigned, long rawConstBits, int constSizeBytes) {
        if (constSizeBytes <= 0) {
            return;
        }
        long signedFromRaw = signExtendRaw(rawConstBits, constSizeBytes);
        boolean signBitSet = (rawConstBits & (1L << (constSizeBytes * 8 - 1))) != 0;
        if (signBitSet && stackOffSigned >= 0) {
            System.err.println("[stack-resolve/v1] raw_bits_used_as_offset raw=0x" + Long.toHexString(rawConstBits) +
                    " signed=" + formatSignedHex(signedFromRaw) + " caller=" + resolveCaller());
            return;
        }
        if (signedFromRaw != stackOffSigned) {
            System.err.println("[stack-resolve/v1] raw_bits_used_as_offset raw=0x" + Long.toHexString(rawConstBits) +
                    " signed=" + formatSignedHex(signedFromRaw) + " caller=" + resolveCaller());
        }
    }

    private static long signExtendRaw(long raw, int sizeBytes) {
        int bits = sizeBytes * 8;
        if (bits <= 0 || bits >= 64) {
            return raw;
        }
        long signBit = 1L << (bits - 1);
        long mask = (1L << bits) - 1L;
        long v = raw & mask;
        return (v ^ signBit) - signBit;
    }

    private static String resolveCaller() {
        StackTraceElement[] st = new Throwable().getStackTrace();
        if (st == null || st.length < 4) {
            return "unknown";
        }
        StackTraceElement e = st[3];
        return e.getClassName() + "#" + e.getMethodName();
    }


    public Register getIndexRegister() {
        return indexRegister;
    }

    public long getScale() {
        return scale;
    }

    public long getDisplacement() {
        return displacement;
    }

    @Override
    public String toString() {
        String baseStr = formatBase();
        if (kind == Kind.STACK) {
            return kind + ":" + formatSignedHex(offset);
        }
        if (kind == Kind.GLOBAL_ARRAY) {
            String idx = indexRegister != null ? indexRegister.getName() : "null";
            return kind + ":" + baseStr + "+0x" + Long.toHexString(displacement) + "[idx=" + idx + ",scale=" + scale + "]";
        }
        if (kind == Kind.GLOBAL_PTR) {
            return kind + ":" + baseStr;
        }
        return kind + ":" + baseStr + "+0x" + Long.toHexString(offset);
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }

    @Override
    public boolean equals(Object obj) {
        if (!(obj instanceof StorageLocation)) {
            return false;
        }
        StorageLocation other = (StorageLocation) obj;
        if (this.kind != other.kind) {
            return false;
        }
        if (this.kind == Kind.UNKNOWN) {
            return true;
        }
        boolean baseEq = Objects.equals(this.base, other.base);
        boolean indexEq = Objects.equals(this.indexRegister, other.indexRegister);
        return baseEq &&
                this.offset == other.offset &&
                this.scale == other.scale &&
                this.displacement == other.displacement &&
                indexEq;
    }

    @Override
    public int hashCode() {
        int h = kind.hashCode();
        if (base != null) {
            h = h * 31 + base.hashCode();
        }
        if (indexRegister != null) {
            h = h * 31 + indexRegister.hashCode();
        }
        h = h * 31 + (int) offset;
        h = h * 31 + (int) scale;
        h = h * 31 + (int) displacement;
        return h;
    }
}
