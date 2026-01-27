package org.awdp.helper;

public enum NullWriteSource {
    DIRECT_ADDR,
    IDX_LOOP,
    READ_RET,
    PTR_SCAN,
    IMPLICIT_LEN,
    MEMSET_ZERO,
    UNKNOWN
}
