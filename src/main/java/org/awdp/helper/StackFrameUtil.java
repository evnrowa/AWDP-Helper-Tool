package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import org.awdp.helper.analysis.stack.StackAnalyzer;
import org.awdp.helper.analysis.stack.StackFrameFacts;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.Register;
import ghidra.program.model.scalar.Scalar;

/**
 * Conservative helpers for extracting stack frame allocation size from a function.
 *
 * <p>Used only for "definite overflow" fallbacks or heuristics; never used to claim a write is SAFE.</p>
 */
final class StackFrameUtil {
    private static final long PTR_SIZE_BYTES = 8; // ELF64 x86-64 v1 scope

    static final class FrameInfo {
        final long allocationBytes;       // stack allocation from sub/add rsp (preferred) or frame model
        final long prologueAllocBytes;    // 0 if not found
        final long ghidraModelBytes;      // 0 if not available
        final boolean hasFramePointer;    // detected via prologue patterns (mov rbp,rsp)
        final boolean pushRbp;            // prologue contains "push rbp"

        FrameInfo(long allocationBytes,
                  long prologueAllocBytes,
                  long ghidraModelBytes,
                  boolean hasFramePointer,
                  boolean pushRbp) {
            this.allocationBytes = allocationBytes;
            this.prologueAllocBytes = prologueAllocBytes;
            this.ghidraModelBytes = ghidraModelBytes;
            this.hasFramePointer = hasFramePointer;
            this.pushRbp = pushRbp;
        }
    }

    static long resolveStackFrameSizeBytes(Program program, Function function) {
        return analyze(program, function).allocationBytes;
    }

    static FrameInfo analyze(Program program, Function function) {
        if (program == null || function == null) {
            return new FrameInfo(0, 0, 0, false, false);
        }

        // FACT MIGRATION (v1/2.2): frame facts are derived by StackAnalyzer.
        StackFrameFacts facts = StackAnalyzer.analyzeStackFrameFacts(program, function);
        long prologue = facts.prologueAllocBytes();
        long ghidraModel = facts.ghidraModelBytes();
        long allocation = facts.allocationBytes();

        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[frame] function=" + function.getName());
            System.err.println("[frame] alloc=0x" + Long.toHexString(allocation) + ", has_fp=" + facts.hasFramePointer());
        }

        boolean hasPrologue = prologue > 0;
        boolean hasModel = ghidraModel > 0;
        if (DebugFlags.PATCH_DEBUG && hasPrologue) {
            System.err.println("[frame] stack_allocation=0x" + Long.toHexString(prologue) + " (source=prologue_sub_rsp)");
        }
        if (DebugFlags.PATCH_DEBUG && hasModel) {
            System.err.println("[frame][fallback] stack_allocation=0x" + Long.toHexString(ghidraModel) + " (source=ghidra_frame_model)");
        }
        if (DebugFlags.PATCH_DEBUG && hasPrologue && hasModel && prologue != ghidraModel) {
            System.err.println("[frame][WARN] prologue stack allocation (0x" + Long.toHexString(prologue) + ")");
            System.err.println("              differs from ghidra frame model (0x" + Long.toHexString(ghidraModel) + ")");
            System.err.println("[frame][WARN] using prologue_sub_rsp");
        }

        return new FrameInfo(allocation, prologue, ghidraModel, facts.hasFramePointer(), facts.pushRbp());
    }

    /**
     * Computes a conservative maximum capacity (in bytes) for a stack object beginning at {@code stackOff}.
     *
     * <p>For frame-pointer functions, stack offsets are RBP-relative (locals are negative). In that mode,
     * the maximum contiguous region from {@code [rbp + off]} up to {@code rbp} is {@code -off}. This is the
     * correct bound for patterns like {@code lea rsi, [rbp-0x10]} with {@code sub rsp, 0x10}.
     *
     * <p>This is a heuristic bound used only for UNKNOWN/TRY flows; never used to claim SAFE.</p>
     */
    static long maxPossibleCapacityBytes(FrameInfo frame, long stackOff) {
        if (frame == null || frame.allocationBytes <= 0) {
            return 0;
        }
        StackFrameFacts facts = toFacts(frame);
        if (facts.hasFramePointer()) {
            long rbpOff = StackAnalyzer.normalizeStackOffToRbpOff(facts, stackOff);
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[stack] raw_stack_off=0x" + Long.toHexString(stackOff));
                System.err.println("[stack] rbp_off=0x" + Long.toHexString(rbpOff) + " (normalized)");
            }
            return StackAnalyzer.maxPossibleCapacityBytes(facts, stackOff);
        }
        return StackAnalyzer.maxPossibleCapacityBytes(facts, stackOff);
    }

    static long normalizeStackOffToRbpOff(FrameInfo frame, long stackOff) {
        // FACT MIGRATION (v1/2.2): frame offset normalization lives in StackAnalyzer.
        return StackAnalyzer.normalizeStackOffToRbpOff(toFacts(frame), stackOff);
    }

    private static StackFrameFacts toFacts(FrameInfo frame) {
        if (frame == null) {
            return new StackFrameFacts(0, 0, 0, false, false);
        }
        return new StackFrameFacts(frame.allocationBytes, frame.prologueAllocBytes, frame.ghidraModelBytes, frame.hasFramePointer, frame.pushRbp);
    }

    @SuppressWarnings("unused")
    private static long resolveGhidraFrameModel(Program program, Function function) {
        try {
            int fs = function.getStackFrame().getFrameSize();
            return fs > 0 ? fs : 0;
        } catch (Exception ignored) {
            return 0;
        }
    }

    @SuppressWarnings("unused")
    private static long resolvePrologueSubRsp(Program program, Function function) {
        try {
            Listing listing = program.getListing();
            Instruction ins = listing.getInstructionAt(function.getEntryPoint());
            if (ins == null) {
                return 0;
            }

            if (DebugFlags.PATCH_DEBUG) {
                StringBuilder sb = new StringBuilder();
                Instruction cursor = ins;
                int show = 0;
                while (cursor != null && show++ < 3) {
                    if (show > 1) sb.append("; ");
                    sb.append(cursor.toString());
                    cursor = cursor.getNext();
                }
                System.err.println("[frame] prologue: " + sb);
            }

            int limit = 24;
            while (ins != null && limit-- > 0) {
                String m = ins.getMnemonicString();
                if (m != null) {
                    m = m.toUpperCase();
                }
                if ("SUB".equals(m) || "ADD".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    Object[] o1 = ins.getOpObjects(1);
                    Object op0 = o0.length > 0 ? o0[0] : null;
                    Object op1 = o1.length > 0 ? o1[0] : null;
                    if (op0 instanceof Register &&
                            "RSP".equalsIgnoreCase(((Register) op0).getName()) &&
                            op1 instanceof Scalar) {
                        long imm = ((Scalar) op1).getSignedValue();
                        long size;
                        if ("SUB".equals(m)) {
                            size = imm;
                        } else {
                            // add rsp, -imm allocates stack
                            size = -imm;
                        }
                        if (size > 0 && size < (1L << 20)) {
                            return size;
                        }
                    }
                }
                ins = ins.getNext();
            }
            return 0;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static final class FramePointerProbe {
        final boolean hasFramePointer;
        final boolean pushRbp;

        FramePointerProbe(boolean hasFramePointer, boolean pushRbp) {
            this.hasFramePointer = hasFramePointer;
            this.pushRbp = pushRbp;
        }
    }

    @SuppressWarnings("unused")
    private static FramePointerProbe probeFramePointer(Program program, Function function) {
        try {
            Listing listing = program.getListing();
            Instruction ins = listing.getInstructionAt(function.getEntryPoint());
            boolean sawPushRbp = false;
            boolean sawMovRbpRsp = false;
            int limit = 12;
            while (ins != null && limit-- > 0) {
                String m = ins.getMnemonicString();
                if (m != null) {
                    m = m.toUpperCase();
                }
                if ("PUSH".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    if (o0.length > 0 && o0[0] instanceof Register) {
                        if ("RBP".equalsIgnoreCase(((Register) o0[0]).getName())) {
                            sawPushRbp = true;
                        }
                    }
                } else if ("MOV".equals(m)) {
                    Object[] o0 = ins.getOpObjects(0);
                    Object[] o1 = ins.getOpObjects(1);
                    Object d = o0.length > 0 ? o0[0] : null;
                    Object s = o1.length > 0 ? o1[0] : null;
                    if (d instanceof Register && s instanceof Register) {
                        Register dr = (Register) d;
                        Register sr = (Register) s;
                        if ("RBP".equalsIgnoreCase(dr.getName()) && "RSP".equalsIgnoreCase(sr.getName())) {
                            sawMovRbpRsp = true;
                        }
                    }
                }
                if (sawMovRbpRsp) {
                    break;
                }
                ins = ins.getNext();
            }
            // v1 contract: only treat as frame-pointer when prologue explicitly sets it up.
            // This avoids mis-normalizing in frameless or non-canonical cases.
            boolean hasFp = sawPushRbp && sawMovRbpRsp;
            return new FramePointerProbe(hasFp, sawPushRbp);
        } catch (Exception ignored) {
            return new FramePointerProbe(false, false);
        }
    }

    private StackFrameUtil() {
    }
}
