package org.awdp.helper.types;

/**
 * Null-terminator write pattern relative to buffer length.
 */
public enum NullWriteKind {
    NONE,
    AT_LEN,
    AT_LEN_MINUS1,
    AT_LEN_PLUS1
}
