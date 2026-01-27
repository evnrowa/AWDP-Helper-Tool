package org.awdp.helper;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

/**
 * Resolves a destination pointer (e.g., memcpy.dst) to a concrete bounded memory object.
 *
 * This abstraction keeps memcpy-like call detection independent from the underlying
 * region type (stack today; heap later).
 */
public interface MemoryRegionResolver {

    /**
     * Returns a bounded destination object known to contain the write start.
     * Return null when the destination cannot be resolved to a concrete object.
     */
    ResolvedRegion resolveDst(Function function, HighFunction highFunction, PcodeOpAST callOp, Varnode dstPtr);

    final class ResolvedRegion {
        public final String kind;      // e.g. STACK_LOCAL (future: HEAP_CHUNK, GLOBAL, ...)
        public final String objectName;
        public final int objectSize;
        public final long objectStart; // coordinate depends on kind (STACK_LOCAL: signed stack offset)
        public final long writeStart;  // coordinate depends on kind (STACK_LOCAL: signed stack offset)

        public ResolvedRegion(String kind, String objectName, int objectSize, long objectStart, long writeStart) {
            this.kind = kind;
            this.objectName = objectName;
            this.objectSize = objectSize;
            this.objectStart = objectStart;
            this.writeStart = writeStart;
        }

        public long writeOffset() {
            return writeStart - objectStart;
        }

        public long endExclusive() {
            return objectStart + (long) objectSize;
        }

        public long remainingBytesFromWriteStart() {
            long rem = endExclusive() - writeStart;
            return Math.max(0, rem);
        }
    }

    /**
     * Stack-local resolver implementation (in-scope for this task).
     */
    final class StackLocalRegionResolver implements MemoryRegionResolver {
        private final Program program;
        private final PointerSliceAnalyzer sliceAnalyzer;

        public StackLocalRegionResolver(Program program, PointerSliceAnalyzer sliceAnalyzer) {
            this.program = program;
            this.sliceAnalyzer = sliceAnalyzer;
        }

        @Override
        public ResolvedRegion resolveDst(Function function, HighFunction highFunction, PcodeOpAST callOp, Varnode dstPtr) {
            if (program == null || function == null || highFunction == null || callOp == null || dstPtr == null || sliceAnalyzer == null) {
                return null;
            }
            StorageLocation dstLoc = sliceAnalyzer.resolveStorage(dstPtr, callOp);
            if (dstLoc == null || dstLoc.getKind() != StorageLocation.Kind.STACK) {
                return null;
            }
            long writeStart = dstLoc.getStackOffSigned();
            StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
            StackObject local = layout != null ? layout.resolveLocalByStart(writeStart) : null;
            if (local == null || local.sizeBytes <= 0) {
                return null;
            }
            return new ResolvedRegion("STACK_LOCAL", local.name, local.sizeBytes, local.stackOffset, writeStart);
        }
    }
}
