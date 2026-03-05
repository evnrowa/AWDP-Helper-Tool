package org.awdp.helper.solver.exec;

/**
 * Lightweight regression harness for execution-engine state isolation and read/store fallback semantics.
 *
 * <p>Usage:
 * <pre>
 * ./gradlew runExecRegressionHarness
 * </pre>
 */
public final class ExecRegressionHarness {

    public static void main(String[] args) {
        testExecStateCopyIsolatesMemoryModel();
        testStoreFallbackUsesLastReadLen();
    }

    private static void testExecStateCopyIsolatesMemoryModel() {
        ExecState init = new ExecState(new MemoryModel(), 8);
        SimValue first = init.memory.allocate(8, 4);
        if (!first.isPtr() || first.baseId != 1) {
            throw new IllegalStateException("unexpected first allocation in init state");
        }

        ExecState fork = init.copy();
        SimValue second = fork.memory.allocate(16, 4);
        if (!second.isPtr() || second.baseId != 2) {
            throw new IllegalStateException("unexpected second allocation in forked state");
        }
        if (fork.memory.findChunkByBaseId(2) == null) {
            throw new IllegalStateException("forked state missing newly allocated chunk");
        }
        if (init.memory.findChunkByBaseId(2) != null) {
            throw new IllegalStateException("memory model leaked across branched states");
        }
    }

    private static void testStoreFallbackUsesLastReadLen() {
        ExecState st = new ExecState(new MemoryModel(), 8);
        st.lastReadBuf = SimValue.pointer(0x100000L, 1);
        st.lastReadLen = 7;
        st.lenValue = 31;
        st.lastReadStep = 2;
        st.steps = 6;

        SimValue out = OobOracle.resolveRecentReadStoreFallback(st, SimValue.unknown(), SimValue.constant(0),
                false, null);
        if (out == null || !out.isPtr()) {
            throw new IllegalStateException("fallback must produce a concrete pointer");
        }
        long expected = st.lastReadBuf.value + st.lastReadLen;
        if (out.value != expected) {
            throw new IllegalStateException("fallback addr mismatch: got=0x"
                    + Long.toHexString(out.value) + " expected=0x" + Long.toHexString(expected));
        }
    }
}
