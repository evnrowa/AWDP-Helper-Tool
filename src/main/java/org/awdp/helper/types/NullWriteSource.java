package org.awdp.helper.types;

public enum NullWriteSource {
    DIRECT_ADDR,
    IDX_LOOP,
    READ_RET,
    PTR_SCAN,
    IMPLICIT_LEN,
    MEMSET_ZERO,
    UNKNOWN
}
