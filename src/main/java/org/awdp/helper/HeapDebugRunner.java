package org.awdp.helper;
import org.awdp.helper.model.Finding;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.types.AddressStyle;
import org.awdp.helper.types.AnalysisMode;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.ProofResult;

import java.io.File;
import java.util.List;

/**
 * HeapDebugRunner: minimal headless runner for heap analysis debug.
 *
 * <p>Usage:
 *   ./gradlew -q runHeapDebug --args='<path-to-elf>'
 *
 * <p>Optional debug flags (stderr only):
 *   -Dawdp.debug.heap.registry=true
 *   -Dawdp.debug.heap.facts=true
 *   -Dawdp.debug.heap.closure=true
 *   -Dawdp.debug.heap.findings=true
 */
public final class HeapDebugRunner {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: HeapDebugRunner <ELF>");
            System.exit(2);
        }

        File elf = new File(args[0]);
        if (!elf.isFile()) {
            System.err.println("Not a file: " + elf.getAbsolutePath());
            System.exit(2);
        }

        GhidraBootstrap.initializeHeadless();

        boolean pie;
        try {
            pie = ElfUtil.isPieExecutable(elf);
        } catch (Exception ex) {
            pie = false;
        }

        ProgramLoader loader = new ProgramLoader(elf);
        Program program = loader.loadProgram();
        try {
            AnalysisMode mode = AnalysisMode.fromProperty(System.getProperty("awdp.analysis.mode", "light"));
            org.awdp.helper.solver.FullSolver fullSolver = mode == AnalysisMode.FULL
                    ? new org.awdp.helper.solver.HeuristicFullSolver()
                    : new org.awdp.helper.solver.NoopFullSolver();
            System.err.println("[debug][heap.solve] fullSolver=" + fullSolver.getClass().getSimpleName());
            AnalysisContext ctx = new AnalysisContext(
                    program,
                    elf,
                    new DisplayFormatter(program, AddressStyle.GHIDRA, false),
                    new AnalysisConfig(AddressStyle.GHIDRA, pie, false, mode),
                    new Budgets(),
                    "heap-debug",
                    TaskMonitor.DUMMY,
                    fullSolver);

            HeapProblemAnalysisEntrypoint entry = new HeapProblemAnalysisEntrypoint(program);
            HeapProblemAnalysisEntrypoint.EntryResult r = entry.analyze(ctx);

            System.err.println("[debug][heap.debug] elf='" + elf.getAbsolutePath() + "' pie=" + pie);
            System.err.println("[debug][heap.debug] mode=" + mode);
            System.err.println("[debug][heap.debug] enterHeapMode=" + r.enterHeapMode + " reason='" + r.reason + "'");
            if (r.detection != null) {
                int regsN = r.detection.registries != null ? r.detection.registries.size() : 0;
                int allocN = r.detection.allocCandidates != null ? r.detection.allocCandidates.size() : 0;
                System.err.println("[debug][heap.debug] registries=" + regsN + " allocCandidates=" + allocN);
            }

            List<Finding> findings = ctx.getHeapFindings();
            int n = findings != null ? findings.size() : 0;
            System.err.println("[debug][heap.debug] findings=" + n);
            if (findings != null) {
                for (Finding f : findings) {
                    if (f == null) {
                        continue;
                    }
                    String fnName = f.fn != null ? f.fn.getName() : "?";
                    long entryOff = (f.fn != null && f.fn.getEntryPoint() != null) ? f.fn.getEntryPoint().getOffset() : -1;
                    String regName = (f.registry != null && f.registry.baseName != null) ? f.registry.baseName : "?";
                    System.err.println("[debug][heap.debug]   fn=" + fnName + "@0x" + Long.toHexString(entryOff) +
                            " type=" + f.type +
                            " sev=" + f.severity +
                            " registry=@" + regName);
                }
            }

            boolean enableSolve = Boolean.parseBoolean(System.getProperty("awdp.full.solve", "false"));
            if (enableSolve && mode == AnalysisMode.FULL) {
                runFullSolve(ctx);
            }
        } finally {
            loader.close();
        }
    }

    private HeapDebugRunner() {
    }

    private static void runFullSolve(AnalysisContext ctx) {
        if (ctx == null || ctx.fullSolver == null) {
            System.err.println("[debug][heap.solve] skip: fullSolver missing");
            return;
        }
        List<Finding> findings = ctx.getHeapFindings();
        if (findings == null || findings.isEmpty()) {
            System.err.println("[debug][heap.solve] skip: no findings");
            return;
        }
        for (Finding f : findings) {
            if (f == null) {
                System.err.println("[debug][heap.solve] skip: null finding");
                continue;
            }
            if (f.type != FindingType.OOB_NULL_WRITE_POSSIBLE) {
                System.err.println("[debug][heap.solve] skip: non-obn type=" + f.type);
                continue;
            }
            if (f.fn == null || f.registry == null) {
                System.err.println("[debug][heap.solve] skip: missing fn/registry");
                continue;
            }
            FunctionRoleFacts.EditHit hit = findEditHit(ctx, f);
            if (hit == null) {
                System.err.println("[debug][heap.solve] skip: no edit hit for fn=" + f.fn.getName());
                continue;
            }
            var hf = FunctionUtils.getHighFunction(f.fn);
            if (hf == null) {
                System.err.println("[debug][heap.solve] skip: failed decompile for fn=" + f.fn.getName());
                continue;
            }
            var wrapperReq = buildWrapperSolveRequest(ctx, hf, hit);
            org.awdp.helper.solver.FullSolver.SolveResult res = null;
            if (wrapperReq != null) {
                res = ctx.fullSolver.solveNullWrite(wrapperReq);
                if (res != null && res.proof == ProofResult.UNKNOWN) {
                    res = null;
                }
            }
            if (res == null) {
                Integer lenIdx = hit.lenExpr != null ? LenUserControlAnalyzer.getParamIndex(hf, hit.lenExpr) : null;
                var req = new org.awdp.helper.solver.FullSolver.SolveRequest(
                        hf,
                        -1,
                        lenIdx != null ? lenIdx : -1,
                        hit.lenExpr,
                        hit.nullWriteKind,
                        hit.nullWriteSource,
                        java.util.Map.of(),
                        hit.nullWriteProof);
                res = ctx.fullSolver.solveNullWrite(req);
            }
            String fnName = f.fn.getName();
            System.err.println("[debug][heap.solve] fn=" + fnName +
                    " proof=" + res.proof +
                    " size=" + res.exampleSize +
                    " payload=" + res.examplePayload +
                    " evidence=" + formatEvidence(res.evidenceAddresses) +
                    " note=" + res.note);
        }
    }

    private static FunctionRoleFacts.EditHit findEditHit(AnalysisContext ctx, Finding f) {
        if (ctx == null || f == null || f.fn == null || f.registry == null) {
            return null;
        }
        for (FunctionRoleFacts frf : ctx.getHeapFunctionRoleFacts()) {
            if (frf == null || frf.fn == null || !frf.fn.equals(f.fn)) {
                continue;
            }
            for (FunctionRoleFacts.RoleHit rh : frf.hits) {
                if (rh instanceof FunctionRoleFacts.EditHit eh) {
                    if (eh.registry != null && eh.registry.equals(f.registry)
                            && eh.nullWriteKind != NullWriteKind.NONE) {
                        return eh;
                    }
                }
            }
        }
        return null;
    }

    private static org.awdp.helper.solver.FullSolver.SolveRequest buildWrapperSolveRequest(AnalysisContext ctx,
                                                                                           HighFunction callerHf,
                                                                                           FunctionRoleFacts.EditHit hit) {
        if (ctx == null || callerHf == null || hit == null || hit.callsite == null) {
            return null;
        }
        CallsiteFact cs = findCallsiteFact(ctx, hit.callsite);
        Function wrapperFn = FunctionUtils.resolveDirectCallTarget(callerHf, hit.callsite);
        if (wrapperFn == null) {
            return null;
        }
        Integer bufIdx = cs != null ? cs.wrapperBufParamIndex : null;
        Integer lenIdx = cs != null ? cs.wrapperLenParamIndex : null;
        if (bufIdx == null || lenIdx == null) {
            InputWrapperResolver resolver = new InputWrapperResolver(wrapperFn.getProgram());
            InputWrapperResolver.WrapperInfo wi = resolver.resolve(wrapperFn);
            if (wi != null) {
                bufIdx = bufIdx != null ? bufIdx : wi.bufParamIndex;
                lenIdx = lenIdx != null ? lenIdx : wi.lenParamIndex;
            }
        }
        if (bufIdx == null || lenIdx == null) {
            if (wrapperFn.getParameterCount() >= 2) {
                bufIdx = bufIdx != null ? bufIdx : 0;
                lenIdx = lenIdx != null ? lenIdx : 1;
            } else {
                return null;
            }
        }
        HighFunction wrapperHf = FunctionUtils.getHighFunction(wrapperFn);
        if (wrapperHf == null) {
            return null;
        }
        return new org.awdp.helper.solver.FullSolver.SolveRequest(
                wrapperHf,
                bufIdx != null ? bufIdx : -1,
                lenIdx != null ? lenIdx : -1,
                null,
                hit.nullWriteKind,
                hit.nullWriteSource,
                java.util.Map.of(),
                hit.nullWriteProof);
    }

    private static CallsiteFact findCallsiteFact(AnalysisContext ctx, Address callsite) {
        if (ctx == null || callsite == null) {
            return null;
        }
        for (CallsiteFact cs : ctx.getHeapCallsiteFacts()) {
            if (cs != null && callsite.equals(cs.callsite)) {
                return cs;
            }
        }
        return null;
    }

    private static String formatEvidence(List<Long> addrs) {
        if (addrs == null || addrs.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < addrs.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append("0x").append(Long.toHexString(addrs.get(i)));
        }
        sb.append("]");
        return sb.toString();
    }
}
