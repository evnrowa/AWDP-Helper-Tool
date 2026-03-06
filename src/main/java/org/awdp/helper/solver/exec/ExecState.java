package org.awdp.helper.solver.exec;

import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.Varnode;

import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Map;

import org.awdp.helper.types.NullWriteKind;

final class ExecState {
    final Map<Varnode, SimValue> vars = new IdentityHashMap<>();
    final Map<Integer, SimValue> paramValues = new HashMap<>();
    final Map<Long, SimValue> stackMem = new HashMap<>();
    final Map<Long, SimValue> globalMem = new HashMap<>();
    final MemoryModel memory;
    SimValue lastAllocPtr;
    SimValue lastReadBuf;
    long lastReadLen;
    int lastReadStep = -1;
    int remainingInput;
    long intInputValue;
    long lenValue;
    NullWriteKind nullWriteKind;
    int steps;
    int branches;
    boolean oobHit;
    long oobAddress = Long.MIN_VALUE;
    long oobStoreOp = Long.MIN_VALUE;

    ExecState(MemoryModel memory, int inputLimit) {
        this.memory = memory;
        this.remainingInput = inputLimit;
        this.nullWriteKind = NullWriteKind.NONE;
    }

    ExecState copy() {
        ExecState next = new ExecState(this.memory.copy(), this.remainingInput);
        next.vars.putAll(this.vars);
        next.paramValues.putAll(this.paramValues);
        next.stackMem.putAll(this.stackMem);
        next.globalMem.putAll(this.globalMem);
        next.steps = this.steps;
        next.branches = this.branches;
        next.oobHit = this.oobHit;
        next.oobAddress = this.oobAddress;
        next.oobStoreOp = this.oobStoreOp;
        next.intInputValue = this.intInputValue;
        next.lenValue = this.lenValue;
        next.nullWriteKind = this.nullWriteKind;
        next.lastAllocPtr = this.lastAllocPtr;
        next.lastReadBuf = this.lastReadBuf;
        next.lastReadLen = this.lastReadLen;
        next.lastReadStep = this.lastReadStep;
        return next;
    }

    void markOob(long addr, long storeOp) {
        this.oobHit = true;
        this.oobAddress = addr;
        this.oobStoreOp = storeOp;
    }

    void storeStack(Address addr, SimValue value) {
        if (addr == null) {
            return;
        }
        stackMem.put(addr.getOffset(), value);
    }

    SimValue loadStack(Address addr) {
        if (addr == null) {
            return SimValue.unknown();
        }
        return stackMem.getOrDefault(addr.getOffset(), SimValue.unknown());
    }
}
