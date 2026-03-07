package org.awdp.helper;

/**
 * Canonicalized libc/glibc API identifier.
 *
 * <p>Important: {@link CallsiteFact} must only expose CanonicalApi (variant names are debug-only).
 */
public enum CanonicalApi {
    // ALLOC
    MALLOC,
    CALLOC,
    REALLOC,

    // FREE
    FREE,

    // WRITE_MEM
    READ,
    RECV,
    FREAD,
    GETLINE,
    FGETS,
    GETS,
    SCANF,
    MEMCPY,
    MEMMOVE,
    STRNCPY,
    STRCPY,

    // OUTPUT
    WRITE,
    SEND,
    FWRITE,
    PUTS,
    PRINTF,

    OTHER
}
