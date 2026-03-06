package org.awdp.helper.analysis;
import org.awdp.helper.model.ResultModel;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.awdp.helper.DisplayFormatter;
import org.awdp.helper.MemoryRegionResolver;
import org.awdp.helper.SrcTerminatorAnalyzer;
import org.awdp.helper.model.ResultModel;
import org.awdp.helper.StackCopyOverflowDetails;
import org.awdp.helper.StackCopyOverflowDetails.LengthKind;
import org.awdp.helper.StackCopyOverflowDetails.OverflowClass;
import org.awdp.helper.StackCopyOverflowDetails.PatchPolicyHint;
import org.awdp.helper.StackSlotKey;
import org.awdp.helper.StorageLocation;
import org.awdp.helper.PointerSliceAnalyzer;
import org.awdp.helper.analysis.stack.StackAnalyzer;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

/**
 * P1: detection-only analyzer for stack buffer overflow risks in copy-like APIs.
 */
public final class StackCopyOverflowAnalyzer {

    private final Program program;
    private final PointerSliceAnalyzer sliceAnalyzer;
    private final CopyLikeRegistry registry;
    private final MemoryRegionResolver regionResolver;
    private final SrcTerminatorAnalyzer srcTerminatorAnalyzer;

    public StackCopyOverflowAnalyzer(Program program, PointerSliceAnalyzer sliceAnalyzer, CopyLikeRegistry registry) {
        this.program = program;
        this.sliceAnalyzer = sliceAnalyzer;
        this.registry = registry;
        this.regionResolver = new MemoryRegionResolver.StackLocalRegionResolver(program, sliceAnalyzer);
        this.srcTerminatorAnalyzer = new SrcTerminatorAnalyzer(program, sliceAnalyzer);
    }

    public List<ResultModel.Finding> analyze(List<CallSite> callsites, DisplayFormatter formatter) {
        List<ResultModel.Finding> out = new ArrayList<>();
        List<CopyOverflowFinding> withCtx = analyzeFindings(callsites, formatter);
        if (withCtx == null || withCtx.isEmpty()) {
            return out;
        }
        for (CopyOverflowFinding f : withCtx) {
            if (f != null && f.finding() != null) {
                out.add(f.finding());
            }
        }
        return out;
    }

    /**
     * Same detection-only logic as {@link #analyze(List, DisplayFormatter)}, but preserves
     * callsite context so later analyzers can attach additive metadata (e.g. guard semantics)
     * without changing detection decisions.
     */
    public List<CopyOverflowFinding> analyzeFindings(List<CallSite> callsites, DisplayFormatter formatter) {
        List<CopyOverflowFinding> out = new ArrayList<>();
        if (callsites == null || callsites.isEmpty()) {
            return out;
        }
        for (CallSite site : callsites) {
            if (site == null || site.callOp() == null || site.caller() == null || site.highFunction() == null) {
                continue;
            }
            Optional<CopyLikeSpec> specOpt = registry.match(site);
            if (specOpt.isEmpty()) {
                continue;
            }
            CopyLikeSpec spec = specOpt.get();
            if (!(spec instanceof CopyLikeRegistry.Builtin builtin)) {
                continue;
            }

            PcodeOpAST callOp = site.callOp();
            Varnode dstPtr = arg(callOp, builtin.argIndex(ArgRole.DEST));
            Varnode srcVn = arg(callOp, builtin.argIndex(ArgRole.SRC));
            if (dstPtr == null) {
                continue;
            }

            MemoryRegionResolver.ResolvedRegion dst = regionResolver.resolveDst(site.caller(), site.highFunction(), callOp, dstPtr);
            if (dst == null || dst.objectSize <= 0) {
                continue;
            }

            ObjectRef destObj = new ObjectRef(StackSlotKey.from(site.caller(), dst.objectStart, dst.objectSize), dst.objectSize);

            Varnode lenVn = null;
            Optional<ValueRef> lenRef = Optional.empty();
            LengthKind lengthKind;
            if (spec.isUnbounded() || builtin.lenRole().isEmpty()) {
                lengthKind = LengthKind.UNBOUNDED;
            } else {
                lenVn = arg(callOp, builtin.argIndex(ArgRole.LEN));
                Long imm = tryEvalConst(lenVn);
                if (imm != null) {
                    lengthKind = LengthKind.IMMEDIATE;
                    lenRef = Optional.of(new ValueRef.Immediate(imm));
                } else {
                    lengthKind = LengthKind.VARIABLE;
                    String expr = lenVn != null ? lenVn.toString() : "unknown";
                    lenRef = Optional.of(new ValueRef.Variable(expr));
                }
            }

            CopyOverflowContext ctx = new CopyOverflowContext(site, spec, destObj, lenRef);

            DecisionResult d = decide(ctx, lengthKind, srcVn);
            if (d == null || d.decision() == Decision.SKIP) {
                continue;
            }

            ResultModel.Finding finding = buildFinding(ctx, formatter, lengthKind, d);
            if (finding != null) {
                out.add(new CopyOverflowFinding(finding, site, spec, lengthKind, lenVn));
            }
        }
        return out;
    }

    private enum Decision {
        CONFIRMED,
        POSSIBLE,
        SKIP
    }

    private record DecisionResult(Decision decision,
                                  OverflowClass overflowClass,
                                  PatchPolicyHint patchPolicyHint,
                                  String proofHint) {
    }

    private DecisionResult decide(CopyOverflowContext ctx, LengthKind lengthKind, Varnode srcVn) {
        if (ctx == null || ctx.destObject == null) {
            return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
        }
        long destSize = ctx.destObject.size;
        if (destSize <= 0) {
            return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
        }

        if (lengthKind == LengthKind.UNBOUNDED) {
            return assessUnbounded(ctx, srcVn);
        }

        if (ctx.length == null || ctx.length.isEmpty()) {
            return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
        }
        ValueRef v = ctx.length.get();
        if (v instanceof ValueRef.Immediate imm) {
            // Spec (P1): simple immediate compare only.
            long len = imm.value();
            return (len > destSize)
                    ? new DecisionResult(Decision.CONFIRMED, OverflowClass.CONFIRMED_OOB_WRITE, PatchPolicyHint.PATCH_ELIGIBLE, "len_immediate_gt_dest")
                    : new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
        }
        if (v instanceof ValueRef.Variable) {
            return new DecisionResult(Decision.POSSIBLE, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, "len_variable_unresolved");
        }
        return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
    }

    private DecisionResult assessUnbounded(CopyOverflowContext ctx, Varnode srcVn) {
        if (ctx == null || ctx.spec == null || ctx.destObject == null) {
            return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, null);
        }
        String api = ctx.spec.name() != null ? ctx.spec.name().toLowerCase() : "";
        long destSize = ctx.destObject.size;

        // For strcpy, use firstNul(src) semantics.
        if ("strcpy".equals(api)) {
            SrcTerminatorAnalyzer.TerminatorFact tf = srcTerminatorAnalyzer.analyze(ctx.callSite, srcVn);
            if (tf != null && tf.boundKind() == SrcTerminatorAnalyzer.BoundKind.EQUAL && tf.boundValue() != null) {
                long firstNul = tf.boundValue();
                if (firstNul == destSize) {
                    return new DecisionResult(
                            Decision.CONFIRMED,
                            OverflowClass.CONFIRMED_OOB_NULL,
                            PatchPolicyHint.REPORT_ONLY,
                            tf.evidence());
                }
                if (firstNul > destSize) {
                    return new DecisionResult(
                            Decision.CONFIRMED,
                            OverflowClass.CONFIRMED_OOB_WRITE,
                            PatchPolicyHint.PATCH_ELIGIBLE,
                            tf.evidence());
                }
                return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, tf.evidence());
            }
            if (tf != null && tf.boundKind() == SrcTerminatorAnalyzer.BoundKind.UPPER && tf.boundValue() != null) {
                long ub = tf.boundValue();
                if (ub < destSize) {
                    return new DecisionResult(Decision.SKIP, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, tf.evidence());
                }
                return new DecisionResult(Decision.POSSIBLE, OverflowClass.POTENTIAL_OOB, PatchPolicyHint.PATCH_ELIGIBLE, tf.evidence());
            }
            return new DecisionResult(Decision.POSSIBLE, OverflowClass.POTENTIAL_OOB,
                    PatchPolicyHint.PATCH_ELIGIBLE,
                    tf != null ? tf.evidence() : "strcpy_first_nul_unknown");
        }

        // Preserve legacy behavior for other truly unbounded APIs (e.g., gets).
        return new DecisionResult(Decision.CONFIRMED, OverflowClass.CONFIRMED_OOB_WRITE,
                PatchPolicyHint.PATCH_ELIGIBLE,
                "unbounded_api");
    }

    private ResultModel.Finding buildFinding(CopyOverflowContext ctx,
                                            DisplayFormatter formatter,
                                            LengthKind lengthKind,
                                            DecisionResult decisionResult) {
        if (decisionResult == null) {
            return null;
        }
        Decision decision = decisionResult.decision();
        CallSite site = ctx.callSite;
        CopyLikeSpec spec = ctx.spec;
        if (site == null || spec == null) {
            return null;
        }

        Address callAddr = site.callAddress();
        String section = resolveSectionName(program, callAddr);
        String fn = formatter != null ? formatter.formatFunctionName(site.caller()) : site.caller().getName();
        String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");

        String target = CopyLikeRegistry.normalizeCalleeLower(site.calleeNameLower());
        if (target == null) {
            target = "unknown";
        }

        StorageLocation dstLoc = StorageLocation.unknown();
        if (site.callOp() != null && spec instanceof CopyLikeRegistry.Builtin builtin) {
            Varnode dstVn = arg(site.callOp(), builtin.argIndex(ArgRole.DEST));
            if (dstVn != null && sliceAnalyzer != null) {
                dstLoc = sliceAnalyzer.resolveStorage(dstVn, site.callOp());
            }
        }
        if (dstLoc == null || dstLoc.getKind() != StorageLocation.Kind.STACK) {
            return null; // Scope: only STACK
        }

        String matchMode = "COPYLIKE_" + spec.name().toUpperCase();
        ResultModel.Finding f = ResultModel.Finding.stackOverflow(fn, ca, section, target, matchMode, dstLoc, (int) ctx.destObject.size);
        f.patchPlan = null;
        f.patchRejectReason = null;

        // typed-details (mandatory for this analyzer)
        f.details = new StackCopyOverflowDetails(
                spec.name(),
                ctx.destObject.size,
                lengthKind,
                decisionResult.overflowClass(),
                decisionResult.proofHint(),
                decisionResult.patchPolicyHint());
        Long writeSize = null;
        if (lengthKind == LengthKind.IMMEDIATE && ctx.length != null && ctx.length.isPresent()
                && ctx.length.get() instanceof ValueRef.Immediate imm) {
            writeSize = imm.value();
        }
        f.risk = classifyStackOverflowRisk(site.caller(), ctx.destObject.stackSlot.getFrameOffset(), writeSize);

        if (decision == Decision.CONFIRMED) {
            f.confidence = "CONFIRMED";
            if (decisionResult.overflowClass() == OverflowClass.CONFIRMED_OOB_NULL) {
                f.overflowReason = "strcpy_off_by_null";
            } else {
                f.overflowReason = (lengthKind == LengthKind.UNBOUNDED) ? "unbounded_copy_to_stack" : "len_gt_stack_object";
            }
        } else if (decision == Decision.POSSIBLE) {
            f.confidence = "POSSIBLE";
            f.overflowReason = (lengthKind == LengthKind.UNBOUNDED)
                    ? "strcpy_unbounded_source_len_unknown"
                    : "len_unknown_or_variable";
        }
        return f;
    }

    private static Varnode arg(PcodeOpAST callOp, int idx) {
        if (callOp == null || idx < 0 || callOp.getNumInputs() <= idx) {
            return null;
        }
        return callOp.getInput(idx);
    }

    private static Long tryEvalConst(Varnode vn) {
        if (vn == null) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        int steps = 0;
        Varnode cur = vn;
        while (cur != null && steps++ < 12) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                return null;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
                cur = def.getInput(def.getNumInputs() - 1);
                if (cur != null && cur.isConstant()) {
                    return cur.getOffset();
                }
                continue;
            }
            return null;
        }
        return null;
    }

    private static String resolveSectionName(Program program, Address addr) {
        if (program == null || addr == null) {
            return "unknown";
        }
        try {
            ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(addr);
            return block != null ? block.getName() : "unknown";
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private String classifyStackOverflowRisk(ghidra.program.model.listing.Function function,
                                             long stackOff,
                                             Long writeSize) {
        if (function == null) {
            return "WARN";
        }
        if (writeSize == null || writeSize <= 0) {
            return "WARN";
        }
        var frame = StackAnalyzer.analyzeStackFrameFacts(program, function);
        long max = StackAnalyzer.maxPossibleCapacityBytes(frame, stackOff);
        if (max > 0 && writeSize > max) {
            return "HIGH";
        }
        return "WARN";
    }
}
