package org.awdp.helper.evidence;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidra.program.model.address.Address;

/**
 * Collects a stable, machine-readable evidence chain.
 */
public final class EvidenceChain {
    private final ArrayList<EvidenceStep> steps;

    public EvidenceChain() {
        this.steps = new ArrayList<>();
    }

    private EvidenceChain(ArrayList<EvidenceStep> steps) {
        this.steps = steps;
    }

    public void add(EvidenceKind kind, String func, Address addr, String detail) {
        steps.add(EvidenceStep.of(kind, func, addr, detail));
    }

    public EvidenceChain fork() {
        return new EvidenceChain(new ArrayList<>(steps));
    }

    public List<EvidenceStep> steps() {
        return Collections.unmodifiableList(steps);
    }
}
