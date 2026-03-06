package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.model.ResultModel;
import org.awdp.helper.types.AddressStyle;

import java.io.File;

/**
 * Minimal, unit-like harness (no JUnit) for regression validation.
 *
 * Usage:
 *   ./gradlew runLenHarness \
 *     -Dawdp.harness.bin=/path/to/elf \
 *     -Dawdp.harness.call=0x401234 \
 *     -Dawdp.harness.fn=0x401000 \
 *     -Dawdp.harness.expectMaxLen=1023
 */
public final class LenUserControlRegressionHarness {

    public static void main(String[] args) throws Exception {
        String bin = System.getProperty("awdp.harness.bin", null);
        String fnAddr = System.getProperty("awdp.harness.fn", null);
        String callAddr = System.getProperty("awdp.harness.call", null);
        String expectMaxLen = System.getProperty("awdp.harness.expectMaxLen", null);
        if (bin == null || callAddr == null) {
            throw new IllegalArgumentException("Missing -Dawdp.harness.bin and/or -Dawdp.harness.call");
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
            Function fn;
            if (fnAddr != null && !fnAddr.isBlank()) {
                Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(parseHex(fnAddr));
                fn = program.getFunctionManager().getFunctionAt(entry);
                if (fn == null) {
                    throw new IllegalStateException("Function not found at: " + fnAddr);
                }
            } else {
                fn = program.getFunctionManager().getFunctionContaining(callAt);
                if (fn == null) {
                    throw new IllegalStateException("Containing function not found for CALL at: " + callAddr);
                }
                System.err.println("[harness] auto_fn=" + fn.getName() + " entry=" + fn.getEntryPoint());
            }

            // Find first memcpy-like call in this function.
            MemcpyCallLocator loc = new MemcpyCallLocator(program);
            // We reuse decompiler via locator by scanning just this function.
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
                if (op == null || op.getOpcode() != ghidra.program.model.pcode.PcodeOp.CALL) {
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

            if (sink.getNumInputs() < 4) {
                throw new IllegalStateException("Sink CALL does not have enough inputs for memcpy-like len");
            }

            boolean pie = ElfUtil.isPieExecutable(f);
            DisplayFormatter formatter = new DisplayFormatter(program, AddressStyle.GHIDRA, pie);
            PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, formatter.isImageRelativeDisplayEnabled());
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

            Varnode lenVn = sink.getInput(3);
            LenUserControlAnalyzer a = new LenUserControlAnalyzer(program);
            InputBufFactIndex factIndex = new InputBufFactIndex(program);
            factIndex.ingestReadChecks(model.getReadChecks());
            LenAnalysisResult r = a.analyzeMemcpyLen(hf, sink, lenVn, new DstInfo("dest", 32, 32), factIndex);
            System.out.println("len_user_controlled=" + r.userControlled);
            System.out.println("maxLenBound=" + r.maxLenBound);
            System.out.println("evidence_steps=" + (r.evidence != null ? r.evidence.steps().size() : 0));
            if (r.userControlled != MemcpySafetyAnalyzer.TaintResult.YES) {
                throw new AssertionError("Expected YES");
            }
            boolean sawFactHit = r.evidence != null && r.evidence.steps().stream()
                    .anyMatch(s -> s != null && s.kind == EvidenceKind.FACT_HIT);
            if (!sawFactHit) {
                throw new AssertionError("Expected FACT_HIT evidence");
            }
            if (expectMaxLen != null) {
                long expected = Long.parseLong(expectMaxLen);
                if (r.maxLenBound == null || r.maxLenBound.longValue() != expected) {
                    throw new AssertionError("Expected maxLenBound=" + expected + " but got " + r.maxLenBound);
                }
            }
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
