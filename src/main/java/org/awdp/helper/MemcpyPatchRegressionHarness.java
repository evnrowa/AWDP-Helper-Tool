package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import org.awdp.helper.model.ResultModel;
import org.awdp.helper.types.AddressStyle;

import java.io.File;

/**
 * Minimal regression harness (no JUnit) to validate:
 * - MemcpySafetyAnalyzer classifies a specific call as CONFIRMED_RISK / CONFIRMED_OVERFLOW
 * - Planner produces a PatchPlan with the expected clamp size:
 *     - constant len => MEMCPY_CLAMP_IMM (rewrite immediate)
 *     - variable len  => MEMCPY_CLAMP_LEN (runtime clamp)
 *
 * Usage:
 *   ./gradlew runMemcpyPatchHarness \
 *     -Dawdp.harness.bin=/path/to/elf \
 *     -Dawdp.harness.call=0x401234 \
 *     -Dawdp.harness.expectClamp=32
 */
public final class MemcpyPatchRegressionHarness {

    public static void main(String[] args) throws Exception {
        String bin = System.getProperty("awdp.harness.bin", null);
        String callAddr = System.getProperty("awdp.harness.call", null);
        String expectClamp = System.getProperty("awdp.harness.expectClamp", null);
        String expectLenUc = System.getProperty("awdp.harness.expectLenUserControlled", null);
        String expectOverflow = System.getProperty("awdp.harness.expectOverflow", null);
        boolean skipPatchPlan = Boolean.parseBoolean(System.getProperty("awdp.harness.skipPatchPlan", "false"));
        if (expectLenUc != null && expectLenUc.isBlank()) {
            expectLenUc = null;
        }
        if (bin == null || callAddr == null) {
            throw new IllegalArgumentException("Missing -Dawdp.harness.bin / -Dawdp.harness.call");
        }

        Integer expectedClamp = null;
        if (!skipPatchPlan) {
            if (expectClamp == null) {
                throw new IllegalArgumentException("Missing -Dawdp.harness.expectClamp (or set -Dawdp.harness.skipPatchPlan=true)");
            }
            expectedClamp = Integer.parseInt(expectClamp.trim());
            if (expectedClamp <= 0) {
                throw new IllegalArgumentException("Invalid expectClamp: " + expectedClamp);
            }
        }

        File f = new File(bin);
        if (!f.exists()) {
            throw new IllegalArgumentException("Binary not found: " + f);
        }

        GhidraBootstrap.initializeHeadless();
        ProgramLoader loader = new ProgramLoader(f);
        Program program = loader.loadProgram();
        try {
            Address callAt = program.getAddressFactory().getDefaultAddressSpace().getAddress(parseHex(callAddr));
            Function fn = program.getFunctionManager().getFunctionContaining(callAt);
            if (fn == null) {
                throw new IllegalStateException("Containing function not found for CALL at: " + callAddr);
            }

            var decomp = new ghidra.app.decompiler.DecompInterface();
            decomp.openProgram(program);
            decomp.toggleSyntaxTree(true);
            var res = decomp.decompileFunction(fn, 60, ghidra.util.task.TaskMonitor.DUMMY);
            HighFunction hf = res.getHighFunction();
            if (hf == null) {
                throw new IllegalStateException("Decompile failed for: " + fn.getName());
            }

            PcodeOpAST sink = null;
            var it = hf.getPcodeOps();
            while (it.hasNext()) {
                PcodeOpAST op = it.next();
                if (op == null || op.getOpcode() != PcodeOp.CALL) {
                    continue;
                }
                Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
                if (callAt.equals(at)) {
                    sink = op;
                    break;
                }
            }
            if (sink == null) {
                throw new IllegalStateException("CALL not found at: " + callAddr);
            }

            boolean pie = ElfUtil.isPieExecutable(f);
            DisplayFormatter formatter = new DisplayFormatter(program, AddressStyle.GHIDRA, pie);
            PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, formatter.isImageRelativeDisplayEnabled());

            // Seed forward-only taint from input APIs (read/scanf/etc) within the program.
            // This mirrors the AnalysisRunner pipeline: build ReadChecks, ingest into InputBufFactIndex,
            // then analyze memcpy sinks.
            ReadCallLocator readLocator = new ReadCallLocator(program);
            StackOverflowAutoPatcher overflowPatcher = new StackOverflowAutoPatcher();
            ResultModel model = new ResultModel();
            for (ReadCallLocator.CallSite site : readLocator.findReadCalls(ghidra.util.task.TaskMonitor.DUMMY)) {
                if (site == null || site.callOp == null) {
                    continue;
                }
                if (ApiSemantics.isPrintfFamilyCall(program, site.callOp)) {
                    continue;
                }
                Address callAddrRaw = site.getAddress();
                String section = AnalysisRunner.resolveSectionName(program, callAddrRaw);
                String fnName = formatter.formatFunctionName(site.function);
                String ca = formatter.formatFreeAddress(callAddrRaw);
                String target = AnalysisRunner.resolveTargetName(program, site.callOp);
                StorageLocation bufLoc = site.callOp.getNumInputs() > 2
                        ? sliceAnalyzer.resolveStorage(site.callOp.getInput(2), site.callOp)
                        : StorageLocation.unknown();

                StackOverflowAutoPatcher.ReadSemantics sem = overflowPatcher.analyzeReadSemantics(program, site, sliceAnalyzer);
                ResultModel.ReadCheck check = new ResultModel.ReadCheck();
                check.function = fnName;
                check.callAddress = ca;
                check.callAddressRaw = callAddrRaw;
                check.functionRef = site.function;
                check.section = section;
                check.targetSymbol = target;
                check.bufSummary = bufLoc != null ? bufLoc.toString() : "unknown";
                if (bufLoc != null) {
                    StorageLocation.Kind k = bufLoc.getKind();
                    check.bufLocationKind = (k == StorageLocation.Kind.STACK) ? "STACK"
                            : (k == StorageLocation.Kind.GLOBAL || k == StorageLocation.Kind.GLOBAL_ARRAY || k == StorageLocation.Kind.GLOBAL_PTR || k == StorageLocation.Kind.FIELD)
                            ? "GLOBAL"
                            : "UNKNOWN";
                    if ("GLOBAL".equals(check.bufLocationKind) && bufLoc.getBase() != null) {
                        check.bufAddr = "0x" + Long.toHexString(bufLoc.getBase().getOffset());
                    }
                }
                if (sem != null) {
                    check.bufSize = sem.bufSize;
                    check.bufObjectSize = sem.bufObjectSize;
                    check.bufRemaining = sem.bufRemaining;
                    check.bufSizeProof = sem.bufSizeProof;
                    check.nbyte = sem.nbyte;
                    check.nbyteProof = sem.nbyteProof;
                }

                boolean provableOverflow = sem != null && sem.bufOk && sem.nbyteConst && sem.bufSize != null && sem.nbyte != null &&
                        sem.nbyte > (long) sem.bufSize;
                boolean provableSafe = sem != null && sem.bufOk && sem.nbyteConst && sem.bufSize != null && sem.nbyte != null &&
                        sem.nbyte <= (long) sem.bufSize;

                if (provableOverflow) {
                    check.decision = "OVERFLOW";
                    check.reason = "nbyte_gt_buf_size";
                } else if (provableSafe) {
                    check.decision = "NO_OVERFLOW";
                    check.reason = "nbyte_leq_buf_size";
                } else if (sem != null && !sem.nbyteConst) {
                    check.decision = "UNKNOWN";
                    check.reason = "unknown_write_size";
                } else if (sem != null && !sem.bufOk) {
                    check.decision = "UNKNOWN";
                    check.reason = sem.bufRejectReason != null ? sem.bufRejectReason : "buf_size_unknown";
                } else {
                    check.decision = "UNKNOWN";
                    check.reason = "unknown_write_size";
                }
                if ("UNKNOWN".equals(check.decision) && sem != null && sem.bufSizeProof != null) {
                    if (sem.bufSizeProof.startsWith("resolved_local:") || sem.bufSizeProof.startsWith("fallback_interval:")) {
                        check.reason = sem.bufSizeProof;
                    }
                }
                model.addReadCheck(check);
            }

            InputBufFactIndex factIndex = new InputBufFactIndex(program);
            factIndex.ingestReadChecks(model.getReadChecks());
            MemcpySafetyAnalyzer analyzer = new MemcpySafetyAnalyzer(program, sliceAnalyzer);
            ResultModel.MemcpyCheck mc = analyzer.analyze(fn, hf, sink, "memcpy", factIndex, formatter);
            if (mc == null) {
                throw new AssertionError("Expected a MemcpyCheck (dst not resolvable?)");
            }
            if (expectOverflow != null && !expectOverflow.isBlank()) {
                String want = expectOverflow.trim().toUpperCase();
                String got = mc.overflowResult != null ? mc.overflowResult.trim().toUpperCase() : "UNKNOWN";
                if (!want.equals(got)) {
                    throw new AssertionError("Expected overflowResult=" + want + " but got " + got);
                }
            } else {
                if (!("CONFIRMED_RISK".equals(mc.overflowResult) || "CONFIRMED_OVERFLOW".equals(mc.overflowResult))) {
                    throw new AssertionError("Expected overflowResult=CONFIRMED_RISK/CONFIRMED_OVERFLOW but got " + mc.overflowResult);
                }
            }
            if (expectLenUc != null) {
                String want = expectLenUc.trim().toUpperCase();
                String got = mc.lenUserControlled != null ? mc.lenUserControlled.trim().toUpperCase() : "UNKNOWN";
                if (!want.equals(got)) {
                    throw new AssertionError("Expected lenUserControlled=" + want + " but got " + got);
                }
            }

            if (skipPatchPlan) {
                System.out.println(
                        "ok overflowResult=" + mc.overflowResult +
                                " lenUserControlled=" + mc.lenUserControlled +
                                (mc.evidence != null ? " evidence=" + mc.evidence : ""));
                return;
            }

            Long constLen = LenUserControlAnalyzer.tryEvalConstForMemcpyLen(sink.getInput(3));
            boolean isConstLen = constLen != null && constLen > 0;

            org.awdp.helper.pipeline.PatchPlanningStage patchPlanningStage = new org.awdp.helper.pipeline.PatchPlanningStage();
            org.awdp.helper.pipeline.PatchPlanningStage.PlanResult attempt = isConstLen
                    ? patchPlanningStage.planMemcpyClampImm(program, f, fn, hf, sink, callAt, sliceAnalyzer)
                    : patchPlanningStage.planMemcpyClampLen(program, f, fn, hf, sink, callAt, sliceAnalyzer);
            if (attempt == null || attempt.plan == null) {
                throw new AssertionError("Expected patch plan but got reject=" + (attempt != null ? attempt.reason : "null"));
            }
            PatchPlan.Kind expectKind = isConstLen ? PatchPlan.Kind.MEMCPY_CLAMP_IMM : PatchPlan.Kind.MEMCPY_CLAMP_LEN;
            if (attempt.plan.kind != expectKind) {
                throw new AssertionError("Expected plan kind " + expectKind + " but got " + attempt.plan.kind);
            }
            if (expectedClamp != null && attempt.plan.bufSize != expectedClamp) {
                throw new AssertionError("Expected clamp bufSize=" + expectedClamp + " but got " + attempt.plan.bufSize);
            }

            System.out.println(
                    "ok overflowResult=" + mc.overflowResult +
                            " lenUserControlled=" + mc.lenUserControlled +
                            (mc.evidence != null ? " evidence=" + mc.evidence : "") +
                            " plan=" + attempt.plan.kind +
                            " bufSize=" + attempt.plan.bufSize);
        } finally {
            loader.close();
        }
    }

    private static long parseHex(String s) {
        String t = s.trim().toLowerCase();
        if (t.startsWith("0x")) {
            t = t.substring(2);
        }
        return Long.parseUnsignedLong(t, 16);
    }
}
