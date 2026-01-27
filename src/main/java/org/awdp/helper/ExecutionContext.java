package org.awdp.helper;

import java.util.logging.Logger;

/**
 * Execution-time dependency bundle.
 *
 * <p>R1: this carries tools needed to write bytes; it must not carry selector/budget/decision state.
 */
public final class ExecutionContext {

    public final ArenaAllocator arena;
    public final BinaryWriter writer;
    public final Logger log;

    public ExecutionContext(ArenaAllocator arena, BinaryWriter writer, Logger log) {
        this.arena = arena;
        this.writer = writer;
        this.log = log;
    }
}
