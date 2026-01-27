package org.awdp.helper;

/**
 * R1 execution-time dependency placeholder.
 *
 * <p>Concrete patchers currently write via {@code FileChannel}; this interface exists to
 * make the execution boundary explicit and shrink future refactors.
 */
public interface BinaryWriter {
}
