package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

import java.util.HashSet;
import java.util.Set;

/**
 * Small, depth-bounded def-use helpers (no path sensitivity, no symbolic execution).
 */
final class VarnodeFlowUtil {

    private VarnodeFlowUtil() {
    }

    static Varnode unwrapTransparent(Varnode vn, int maxSteps) {
        Varnode cur = vn;
        int steps = 0;
        Set<Varnode> seen = new HashSet<>();
        while (cur != null && steps++ < maxSteps && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null || def.getNumInputs() < 1) {
                return cur;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            if (opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
                Varnode in0 = def.getInput(0);
                int inSz = in0 != null ? in0.getSize() : -1;
                int outSz = cur.getSize();
                // Preserve narrowing casts/subpieces (they are semantically meaningful for idx truncation).
                if (inSz > 0 && outSz > 0 && outSz < inSz) {
                    return cur;
                }
                cur = in0;
                continue;
            }
            return cur;
        }
        return cur;
    }

    static boolean flowsFrom(Varnode candidate, Varnode source, int maxDepth) {
        if (candidate == null || source == null) {
            return false;
        }
        if (candidate.equals(source)) {
            return true;
        }
        Set<Varnode> seen = new HashSet<>();
        return flowsFromRec(candidate, source, maxDepth, seen);
    }

    private static boolean flowsFromRec(Varnode cur, Varnode source, int depth, Set<Varnode> seen) {
        if (cur == null || depth < 0 || !seen.add(cur)) {
            return false;
        }
        if (cur.equals(source)) {
            return true;
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
            return flowsFromRec(def.getInput(0), source, depth - 1, seen);
        }
        if (opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
            Varnode in0 = def.getNumInputs() >= 1 ? def.getInput(0) : null;
            int inSz = in0 != null ? in0.getSize() : -1;
            int outSz = cur.getSize();
            // Do not treat narrowing casts/subpieces as transparent for flow-equivalence.
            if (inSz > 0 && outSz > 0 && outSz < inSz) {
                return false;
            }
            return flowsFromRec(in0, source, depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            for (int i = 0; i < def.getNumInputs(); i++) {
                if (flowsFromRec(def.getInput(i), source, depth - 1, seen)) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }

    static IndexOrigin analyzeIndexOrigin(Varnode idxExpr, int maxDepth) {
        if (idxExpr == null) {
            return IndexOrigin.unknown();
        }
        Set<Varnode> seen = new HashSet<>();
        Integer param = analyzeIndexOriginRec(idxExpr, maxDepth, seen);
        return param != null ? IndexOrigin.param(param) : IndexOrigin.unknown();
    }

    private static Integer analyzeIndexOriginRec(Varnode cur, int depth, Set<Varnode> seen) {
        if (cur == null || depth < 0 || !seen.add(cur)) {
            return null;
        }
        HighVariable hv = cur.getHigh();
        if (hv instanceof HighParam p) {
            // Slot is stable across decompiler output (0-based).
            return p.getSlot();
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return analyzeIndexOriginRec(def.getInput(0), depth - 1, seen);
        }
        if (opc == PcodeOp.MULTIEQUAL) {
            Integer slot = null;
            for (int i = 0; i < def.getNumInputs(); i++) {
                Integer s = analyzeIndexOriginRec(def.getInput(i), depth - 1, seen);
                if (s == null) {
                    continue;
                }
                if (slot == null) {
                    slot = s;
                } else if (!slot.equals(s)) {
                    return null;
                }
            }
            return slot;
        }
        return null;
    }

    static IndexTransform analyzeIndexTransform(Varnode idxExpr, int maxDepth) {
        if (idxExpr == null) {
            return IndexTransform.of(IndexTransform.Kind.UNKNOWN);
        }
        // First, check for a direct narrowing cast producing the idxExpr.
        // This is critical for detecting truncation cases like `int i = (int)idx;`.
        PcodeOp directDef = idxExpr.getDef();
        if (directDef != null) {
            int dopc = directDef.getOpcode();
            // NOTE: COPY is intentionally excluded; it is a common value move without semantic transform.
            // Widening (ZEXT/SEXT) is also excluded; it does not create truncation/overflow risk.
            if (dopc == PcodeOp.SUBPIECE || dopc == PcodeOp.CAST) {
                Varnode in0 = directDef.getNumInputs() >= 1 ? directDef.getInput(0) : null;
                int inSz = in0 != null ? in0.getSize() : -1;
                int outSz = idxExpr.getSize();
                if (inSz > 0 && outSz > 0 && outSz < inSz) {
                    return IndexTransform.of(IndexTransform.Kind.CAST);
                }
            }
        }

        Varnode cur = unwrapTransparent(idxExpr, maxDepth);
        if (cur == null) {
            return IndexTransform.of(IndexTransform.Kind.UNKNOWN);
        }
        // After unwrapping transparent wrappers, we may land on a narrowing cast output.
        PcodeOp def = cur.getDef();
        if (def == null) {
            return IndexTransform.none();
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.SUBPIECE || opc == PcodeOp.CAST) {
            Varnode in0 = def.getNumInputs() >= 1 ? def.getInput(0) : null;
            int inSz = in0 != null ? in0.getSize() : -1;
            int outSz = cur.getSize();
            if (inSz > 0 && outSz > 0 && outSz < inSz) {
                return IndexTransform.of(IndexTransform.Kind.CAST);
            }
        }
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if ((a != null && a.isConstant()) || (b != null && b.isConstant())) {
                return IndexTransform.of(IndexTransform.Kind.ADD_CONST);
            }
            return IndexTransform.of(IndexTransform.Kind.UNKNOWN);
        }
        if (opc == PcodeOp.INT_MULT || opc == PcodeOp.INT_LEFT) {
            return IndexTransform.of(IndexTransform.Kind.MUL);
        }
        if (opc == PcodeOp.INT_AND && def.getNumInputs() >= 2) {
            Varnode a = def.getInput(0);
            Varnode b = def.getInput(1);
            if ((a != null && a.isConstant()) || (b != null && b.isConstant())) {
                return IndexTransform.of(IndexTransform.Kind.AND_MASK);
            }
            return IndexTransform.of(IndexTransform.Kind.UNKNOWN);
        }
        return IndexTransform.none();
    }

    static TraceResult traceWithHardStops(Program program, Varnode start, int maxTransparentSteps, int maxPhiInputs) {
        if (start == null) {
            return new TraceResult(null, EvidenceQuality.unresolved());
        }
        Varnode cur = start;
        int steps = 0;
        Set<Varnode> seen = new HashSet<>();
        boolean weak = false;

        while (cur != null && steps++ <= maxTransparentSteps && seen.add(cur)) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return new TraceResult(cur, weak ? EvidenceQuality.weak() : EvidenceQuality.strong());
            }

            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            if (opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
                Varnode in0 = def.getNumInputs() >= 1 ? def.getInput(0) : null;
                int inSz = in0 != null ? in0.getSize() : -1;
                int outSz = cur.getSize();
                if (inSz > 0 && outSz > 0 && outSz < inSz) {
                    // Hard stop: narrowing transform is meaningful.
                    return new TraceResult(cur, EvidenceQuality.strong());
                }
                cur = in0;
                continue;
            }

            if (opc == PcodeOp.MULTIEQUAL) {
                if (def.getNumInputs() > maxPhiInputs) {
                    return new TraceResult(cur, EvidenceQuality.unresolved());
                }
                // Best-effort: if all inputs can be traced to same root, mark WEAK.
                Varnode chosen = null;
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Varnode in = def.getInput(i);
                    if (in == null) {
                        continue;
                    }
                    chosen = in;
                    break;
                }
                if (chosen == null) {
                    return new TraceResult(cur, EvidenceQuality.unresolved());
                }
                weak = true;
                cur = chosen;
                continue;
            }

            if (opc == PcodeOp.LOAD) {
                // indirect load (unknown memory read) is a hard stop for role evidence.
                return new TraceResult(cur, EvidenceQuality.unresolved());
            }

            if (opc == PcodeOp.CALL && def.getOutput() != null && def.getOutput().equals(cur)) {
                // hard stop on unknown call returns; allow malloc/realloc family only.
                if (!isAllowedAllocCall(program, def)) {
                    return new TraceResult(cur, EvidenceQuality.unresolved());
                }
                return new TraceResult(cur, weak ? EvidenceQuality.weak() : EvidenceQuality.strong());
            }

            // unknown transform
            return new TraceResult(cur, weak ? EvidenceQuality.weak() : EvidenceQuality.strong());
        }

        return new TraceResult(cur, EvidenceQuality.unresolved());
    }

    private static boolean isAllowedAllocCall(Program program, PcodeOp callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return false;
        }
        Varnode targetVn = callOp.getInput(0);
        if (targetVn == null || targetVn.getAddress() == null) {
            return false;
        }
        Function f = program.getFunctionManager().getFunctionAt(targetVn.getAddress());
        String raw = f != null ? f.getName() : null;
        CanonicalApi api = CallsiteClassifier.canonicalize(raw);
        return api == CanonicalApi.MALLOC || api == CanonicalApi.CALLOC || api == CanonicalApi.REALLOC;
    }

    static final class TraceResult {
        final Varnode root;
        final EvidenceQuality quality;

        TraceResult(Varnode root, EvidenceQuality quality) {
            this.root = root;
            this.quality = quality;
        }
    }
}
