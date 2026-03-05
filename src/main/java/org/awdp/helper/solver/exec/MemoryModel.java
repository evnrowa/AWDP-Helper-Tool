package org.awdp.helper.solver.exec;

import java.util.ArrayList;
import java.util.List;

final class MemoryModel {
    private static final long HEAP_STRIDE = 0x100000L;
    private final List<HeapChunk> chunks = new ArrayList<>();
    private int nextBaseId = 1;

    MemoryModel() {
    }

    private MemoryModel(List<HeapChunk> chunks, int nextBaseId) {
        if (chunks != null && !chunks.isEmpty()) {
            this.chunks.addAll(chunks);
        }
        this.nextBaseId = Math.max(1, nextBaseId);
    }

    static final class HeapChunk {
        final int baseId;
        final long baseAddr;
        final long size;
        final int padding;

        HeapChunk(int baseId, long baseAddr, long size, int padding) {
            this.baseId = baseId;
            this.baseAddr = baseAddr;
            this.size = size;
            this.padding = padding;
        }

        boolean contains(long addr) {
            return addr >= baseAddr && addr < baseAddr + size + padding;
        }

        boolean inPadding(long addr) {
            return addr >= baseAddr + size && addr < baseAddr + size + padding;
        }
    }

    SimValue allocate(long size, int padding) {
        long baseAddr = ((long) nextBaseId) * HEAP_STRIDE;
        HeapChunk chunk = new HeapChunk(nextBaseId, baseAddr, size, padding);
        chunks.add(chunk);
        SimValue ptr = SimValue.pointer(baseAddr, nextBaseId);
        nextBaseId++;
        return ptr;
    }

    HeapChunk findChunk(long addr) {
        for (HeapChunk c : chunks) {
            if (c.contains(addr)) {
                return c;
            }
        }
        return null;
    }

    HeapChunk findChunkByBaseId(int baseId) {
        for (HeapChunk c : chunks) {
            if (c.baseId == baseId) {
                return c;
            }
        }
        return null;
    }

    MemoryModel copy() {
        return new MemoryModel(this.chunks, this.nextBaseId);
    }
}
