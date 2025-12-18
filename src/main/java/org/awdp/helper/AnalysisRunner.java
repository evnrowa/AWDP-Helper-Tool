package org.awdp.helper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Thin wrapper around the existing CLI analyzer so the GUI can reuse it
 * without changing any analysis behavior.
 */
public class AnalysisRunner {

    public static class Result {
        private final ResultModel model;
        private final String json;

        public Result(ResultModel model, String json) {
            this.model = model;
            this.json = json;
        }

        public ResultModel getModel() {
            return model;
        }

        public String getJson() {
            return json;
        }
    }

    /**
     * Runs the exact same analysis pipeline used by the CLI entry point.
     * Ghidra is initialized headlessly, the program is loaded, analyzed,
     * and the JSON report is generated in-memory for the GUI to display.
     */
    public Result analyze(File binary) throws Exception {
        return analyze(binary, AddressStyle.GHIDRA);
    }

    public Result analyze(File binary, AddressStyle style) throws Exception {
        GhidraBootstrap.initializeHeadless();
        boolean pie = ElfUtil.isPieExecutable(binary);
        DisplayFormatter formatter = new DisplayFormatter(null, style, pie);
        ProgramLoader loader = new ProgramLoader(binary);
        Program program = loader.loadProgram();
        try {
            formatter = new DisplayFormatter(program, style, pie);
            ResultModel model = runAnalysis(program, formatter, binary);
            ByteArrayOutputStream jsonOut = new ByteArrayOutputStream();
            new JsonReportWriter().write(model, jsonOut);
            String json = jsonOut.toString(StandardCharsets.UTF_8);
            return new Result(model, json);
        } finally {
            loader.close();
        }
    }

    private ResultModel runAnalysis(Program program, DisplayFormatter formatter, File binary) throws CancelledException {
        boolean imageRel = formatter != null && formatter.isImageRelativeDisplayEnabled();
        PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, imageRel);
        FreeCallLocator freeLocator = new FreeCallLocator(program);
        PrintfCallLocator printfLocator = new PrintfCallLocator(program);
        ReadCallLocator readLocator = new ReadCallLocator(program);
        GetsCallLocator getsLocator = new GetsCallLocator(program);
        ScanfCallLocator scanfLocator = new ScanfCallLocator(program);
        DanglingPointerAnalyzer danglingAnalyzer = new DanglingPointerAnalyzer(program, sliceAnalyzer, formatter);
        FreeCallAutoPatcher patcher = new FreeCallAutoPatcher();
        PrintfAutoPatcher printfPatcher = new PrintfAutoPatcher();
        StackOverflowAutoPatcher overflowPatcher = new StackOverflowAutoPatcher();
        FormatStringDetector formatStringDetector = new FormatStringDetector();
        ResultModel model = new ResultModel();

        for (FreeCallLocator.FreeCallSite site : freeLocator.findFreeCalls(TaskMonitor.DUMMY)) {
            ResultModel.Finding finding = danglingAnalyzer.analyze(site, TaskMonitor.DUMMY);
            if (finding != null) {
                FreeCallAutoPatcher.PatchAttempt attempt = patcher.buildPatchAttempt(program, binary, site, finding.storageLocation);
                finding.patchPlan = attempt != null ? attempt.plan : null;
                finding.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
                if (attempt != null && attempt.plan != null) {
                    StorageLocation.Kind k = finding.storageLocation != null ? finding.storageLocation.getKind() : StorageLocation.Kind.UNKNOWN;
                    boolean isTry = attempt.reason != null && attempt.reason.endsWith("_TRY");
                    // DANGLING_POINTER patch confidence is independent from BUFFER_OVERFLOW buf-size heuristics.
                    finding.patchConfidence = isTry ? "try" : "safe";
                    finding.patchWarning = isTry ? "slot/address maybe wrong" : null;
                    if (DebugFlags.PATCH_DEBUG) {
                        System.err.println("[patch] type=DANGLING_POINTER kind=" + k + " -> " + (isTry ? "TRY patch" : "SAFE patch"));
                    }
                }
                model.addFinding(finding);
            }
        }

        for (PrintfCallLocator.PrintfCallSite site : printfLocator.findPrintfCalls(TaskMonitor.DUMMY)) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
            String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr) : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
            String target = resolveTargetName(program, site.callOp);
            ApiSemantics.Category sem = ApiSemantics.classifyCall(program, site.callOp);
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[call] addr=" + (callAddr != null ? ("0x" + Long.toHexString(callAddr.getOffset())) : "null") +
                        " target=" + (target != null ? target : "unknown") +
                        " semantics=" + sem);
            }
            if (sem != ApiSemantics.Category.PRINTF_FAMILY) {
                continue;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[fmt] call=" + (callAddr != null ? ("0x" + Long.toHexString(callAddr.getOffset())) : "null") +
                        " entering printf detector");
            }
            FormatStringDetector.Assessment a = formatStringDetector.analyze(program, sliceAnalyzer, site);
            if (a == null || !a.nonLiteral) {
                // Detector logs the decision in debug mode.
                continue;
            }
            String expr = a.formatVarnode != null ? a.formatVarnode.toString() : "unknown";
            String formatAddr = a.formatAddress != null ? "0x" + Long.toHexString(a.formatAddress.getOffset()) : null;

            boolean report = a.writable && a.definite;
            if (!report) {
                continue;
            }

            String matchMode = (site.callOp.getNumInputs() == 2 && a.calleeKind == FormatStringDetector.CalleeKind.PRINTF)
                    ? "PRINTF_1ARG_RW_FORMAT"
                    : "PRINTF_RW_FORMAT";
            String risk = "HIGH";
            ResultModel.Finding finding = ResultModel.Finding.formatStringV2(
                    fn,
                    ca,
                    section,
                    target,
                    expr,
                    a.formatStorage,
                    matchMode,
                    risk,
                    a.reason,
                    formatAddr,
                    a.formatLocationKind,
                    a.memBlockName,
                    a.memPerms,
                    true);

            boolean patchEligible = true &&
                    a.calleeKind == FormatStringDetector.CalleeKind.PRINTF &&
                    site.callOp.getNumInputs() == 2;
            if (patchEligible) {
                PrintfAutoPatcher.PatchAttempt attempt = printfPatcher.buildPatchAttempt(program, binary, site);
                finding.patchPlan = attempt != null ? attempt.plan : null;
                finding.patchRejectReason = attempt != null ? attempt.reason : null;
                if (attempt != null && attempt.plan != null) {
                    finding.patchConfidence = "try";
                    finding.patchWarning = "format string is writable; patched conservatively";
                    if (DebugFlags.PATCH_DEBUG) {
                        System.err.println("[patch] plan=PRINTF_FORCE_S confidence=try call=" + (callAddr != null ? ("0x" + Long.toHexString(callAddr.getOffset())) : "null"));
                    }
                }
            }

            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[fmt] printf-family call detected");
                System.out.println("[fmt] format addr: " + (formatAddr != null ? formatAddr : "UNKNOWN") +
                        " (" + (a.memBlockName != null ? a.memBlockName : "unknown") +
                        (a.memPerms != null ? (", " + a.memPerms) : "") + ")");
                System.out.println("[fmt] decision: FORMAT_STRING (definite)");
                System.out.println("[fmt] patch: PRINTF_FORCE_S (confidence=try)" +
                        (finding.patchPlan != null ? "" : (" rejected=" + (finding.patchRejectReason != null ? finding.patchRejectReason : "unknown"))));
            }

            model.addFinding(finding);
        }

        for (ReadCallLocator.CallSite site : readLocator.findReadCalls(TaskMonitor.DUMMY)) {
            if (site == null || site.callOp == null) {
                continue;
            }
            if (ApiSemantics.isPrintfFamilyCall(program, site.callOp)) {
                if (DebugFlags.PATCH_DEBUG) {
                    Address at = site.getAddress();
                    System.err.println("[read][SKIP] call@" + (at != null ? ("0x" + Long.toHexString(at.getOffset())) : "null") +
                            " reason=printf_family");
                }
                continue;
            }
            Address callAddr = site.getAddress();
            String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr) : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
            String target = resolveTargetName(program, site.callOp);
            StorageLocation bufLoc = site.callOp.getNumInputs() > 2 ? sliceAnalyzer.resolveStorage(site.callOp.getInput(2), site.callOp) : StorageLocation.unknown();

            StackOverflowAutoPatcher.ReadSemantics sem = overflowPatcher.analyzeReadSemantics(program, site, sliceAnalyzer);
            StackOverflowAutoPatcher.PatchAttempt attempt = overflowPatcher.planReadClamp(program, binary, site, sliceAnalyzer);
            ResultModel.ReadCheck check = new ResultModel.ReadCheck();
            check.function = fn;
            check.callAddress = ca;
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
                if (sem.bufSizeProof != null) {
                    if ("high_local_symbol".equals(sem.bufSizeProof)) {
                        check.bufSizeProof = "symbol";
                    } else {
                        check.bufSizeProof = sem.bufSizeProof;
                    }
                } else {
                    check.bufSizeProof = null;
                }
                check.nbyte = sem.nbyte;
                check.nbyteProof = sem.nbyteProof;
            }

            boolean provableOverflow = sem != null && sem.bufOk && sem.nbyteConst && sem.bufSize != null && sem.nbyte != null &&
                    sem.nbyte > (long) sem.bufSize;
            boolean provableSafe = sem != null && sem.bufOk && sem.nbyteConst && sem.bufSize != null && sem.nbyte != null &&
                    sem.nbyte <= (long) sem.bufSize;

            // Conservative fallback: if we know it's a STACK destination and nbytes is constant but the
            // stack object size is unknown (e.g., stripped binary with no useful local symbols),
            // only report a definite overflow when nbytes exceeds the total stack frame allocation.
            StackFrameUtil.FrameInfo frame = null;
            long frameSize = 0;
            boolean stackSizeUnknown = sem != null && !sem.bufOk && "buf_size_unknown".equals(sem.bufRejectReason) &&
                    sem.nbyteConst && sem.nbyte != null &&
                    bufLoc != null && bufLoc.getKind() == StorageLocation.Kind.STACK;
            if (stackSizeUnknown) {
                frame = StackFrameUtil.analyze(program, site.function);
                frameSize = frame.allocationBytes;
                if (DebugFlags.PATCH_DEBUG) {
                    System.err.println("[read] stack size unknown, frame_size=" + frameSize + ", nbytes=" + sem.nbyte +
                            " \u2192 " + ((frameSize > 0 && sem.nbyte > frameSize) ? "DEFINITE OVERFLOW" : "UNKNOWN"));
                    long max = StackFrameUtil.maxPossibleCapacityBytes(frame, bufLoc.getOffset());
                    System.err.println("[stack] location=" + bufLoc);
                    System.err.println("[stack] frame_size=0x" + Long.toHexString(frameSize));
                    if (max > 0) {
                        if (frame.hasFramePointer) {
                            long rbpOff = StackFrameUtil.normalizeStackOffToRbpOff(frame, bufLoc.getOffset());
                            System.err.println("[stack] raw_stack_off=0x" + Long.toHexString(bufLoc.getOffset()));
                            System.err.println("[stack] rbp_off=0x" + Long.toHexString(rbpOff) + " (normalized)");
                        }
                        System.err.println("[stack] off=" + bufLoc +
                                " -> max_possible=0x" + Long.toHexString(max) +
                                (frame.hasFramePointer ? " (rbp-relative)" : " (rsp-relative)"));
                    } else {
                        System.err.println("[stack] max_possible=unknown");
                    }
                }
            }
            boolean provableOverflowByFrame = stackSizeUnknown && frameSize > 0 && sem.nbyte > frameSize;
            if (provableOverflowByFrame) {
                check.bufSize = (int) Math.min(Integer.MAX_VALUE, frameSize);
                check.bufSizeProof = "frame_fallback";
            }

            int inferredSize = 0;
            boolean heuristicOverflow = false;
            if (stackSizeUnknown && !provableOverflowByFrame) {
                boolean byref = site.callOp.getNumInputs() > 2 && StackOverflowAutoPatcher.isLikelyByrefStackAddress(site.callOp.getInput(2));
                StackObjectHeuristicScanner.Result h = new StackObjectHeuristicScanner()
                        .infer(site.function, bufLoc.getOffset(), sem.nbyte, frame, byref);
                if (h.ok) {
                    inferredSize = h.inferredSizeBytes;
                    check.bufSummary = bufLoc.toString() + " (~" + inferredSize + " bytes, heuristic)";
                    check.bufSize = inferredSize;
                    check.bufSizeProof = "heuristic_stack_scan";
                    if (sem.nbyte > (long) inferredSize) {
                        heuristicOverflow = true;
                        if (DebugFlags.PATCH_DEBUG) {
                            System.err.println("[heuristic] " + bufLoc + ", inferred_size=" + inferredSize + ", nbytes=" + sem.nbyte +
                                    " \u2192 OVERFLOW (heuristic) proof=" + h.proof);
                        }
                    } else if (DebugFlags.PATCH_DEBUG) {
                        System.err.println("[heuristic] " + bufLoc + ", inferred_size=" + inferredSize + ", nbytes=" + sem.nbyte +
                                " \u2192 UNKNOWN (never SAFE)");
                    }
                }
            }

            if (provableOverflow || provableOverflowByFrame || heuristicOverflow) {
                check.decision = "OVERFLOW";
                if (provableOverflowByFrame) {
                    check.reason = "write_exceeds_stack_frame_size";
                } else if (heuristicOverflow) {
                    check.reason = "write_exceeds_inferred_stack_object_size_heuristic";
                } else {
                    check.reason = "nbyte_gt_buf_size";
                }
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
            model.addReadCheck(check);

            // Emit finding only when overflow is provably detected from call semantics.
            if (!(provableOverflow || provableOverflowByFrame || heuristicOverflow)) {
                continue;
            }
            PatchPlan plan = attempt != null ? attempt.plan : null;
            String planBufLoc = plan != null ? plan.bufLocation : (sem != null ? sem.bufLocation : null);
            Integer planBufSize = plan != null ? plan.bufSize : (check.bufSize != null ? check.bufSize : sem.bufSize);
            ResultModel.Finding finding = "STACK".equals(planBufLoc)
                    ? ResultModel.Finding.stackOverflow(fn, ca, section, target, "READ_CLAMP_IMM", bufLoc, planBufSize)
                    : ResultModel.Finding.overflow(fn, ca, section, target, "READ_CLAMP_IMM", bufLoc, planBufSize);
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
            finding.bufSize = planBufSize;
            finding.bufSizeProof = check.bufSizeProof;
            finding.writeSize = sem.nbyte;
            if (check.nbyte != null) {
                finding.overflowReason = "read writes 0x" + Long.toHexString(check.nbyte) + " bytes into 0x" +
                        Integer.toHexString(planBufSize != null ? planBufSize : 0) +
                        ("STACK".equals(planBufLoc) ? " stack buffer" : " buffer");
                if (provableOverflowByFrame) {
                    finding.overflowReason = "read writes 0x" + Long.toHexString(check.nbyte) + " bytes exceeding stack frame size 0x" +
                            Long.toHexString(frameSize);
                }
                if (heuristicOverflow) {
                    finding.overflowReason = "read writes 0x" + Long.toHexString(check.nbyte) +
                            " bytes exceeding inferred stack object size 0x" + Integer.toHexString(inferredSize) + " (heuristic)";
                }
            }
            finding.bufLocation = planBufLoc;
            if (attempt != null && attempt.plan != null) {
                boolean isTry = attempt.reason != null && attempt.reason.endsWith("_TRY");
                finding.patchConfidence = isTry ? "try" : "safe";
                finding.patchWarning = isTry ? "buf size maybe wrong" : null;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[patch] mode=READ_CLAMP_IMM");
                System.err.println("[patch] buf_size_proof=" + (finding.bufSizeProof != null ? finding.bufSizeProof : "unknown"));
                System.err.println("[patch] patchable=" + (finding.patchPlan != null));
                if (finding.patchPlan != null) {
                    System.err.println("[patch] confidence=" + (finding.patchConfidence != null ? finding.patchConfidence : "unknown"));
                    if (finding.patchWarning != null) {
                        System.err.println("[patch] warning=\"" + finding.patchWarning + "\"");
                    }
                } else {
                    System.err.println("[patch] patchable=false reason=\"" + (finding.patchRejectReason != null ? finding.patchRejectReason : "unknown") + "\"");
                }
            }
            model.addFinding(finding);
        }

        for (GetsCallLocator.CallSite site : getsLocator.findGetsCalls(TaskMonitor.DUMMY)) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
            String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr) : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
            String target = resolveTargetName(program, site.callOp);
            StorageLocation bufLoc = site.callOp.getNumInputs() > 1 ? sliceAnalyzer.resolveStorage(site.callOp.getInput(1), site.callOp) : StorageLocation.unknown();

            ResultModel.Finding finding = ResultModel.Finding.overflow(fn, ca, section, target, "GETS_TO_READ", bufLoc, null);
            StackOverflowAutoPatcher.PatchAttempt attempt = overflowPatcher.planGetsToRead(program, binary, site, sliceAnalyzer);
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = attempt != null ? attempt.reason : null;
            if (finding.patchPlan != null) {
                finding.bufSize = finding.patchPlan.bufSize;
                finding.bufLocation = finding.patchPlan.bufLocation;
                boolean isTry = attempt.reason != null && attempt.reason.endsWith("_TRY");
                finding.bufSizeProof = isTry ? "heuristic_stack_scan" : "symbol";
                finding.patchConfidence = isTry ? "try" : "safe";
                finding.patchWarning = isTry ? "buf size maybe wrong" : null;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[patch] mode=GETS_TO_READ");
                System.err.println("[patch] buf_size_proof=" + (finding.bufSizeProof != null ? finding.bufSizeProof : "unknown"));
                System.err.println("[patch] patchable=" + (finding.patchPlan != null));
                if (finding.patchPlan != null) {
                    System.err.println("[patch] confidence=" + (finding.patchConfidence != null ? finding.patchConfidence : "unknown"));
                    if (finding.patchWarning != null) {
                        System.err.println("[patch] warning=\"" + finding.patchWarning + "\"");
                    }
                } else {
                    System.err.println("[patch] patchable=false reason=\"" + (finding.patchRejectReason != null ? finding.patchRejectReason : "unknown") + "\"");
                }
            }
            model.addFinding(finding);
        }

        for (ScanfCallLocator.CallSite site : scanfLocator.findScanfCalls(TaskMonitor.DUMMY)) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
            String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr) : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
            String target = resolveTargetName(program, site.callOp);
            Varnode fmtVn = site.callOp.getNumInputs() > 1 ? site.callOp.getInput(1) : null;
            ScanfFormatParser.Analysis fmtA = ScanfFormatParser.analyzeConstFormat(program, fmtVn);
            if (DebugFlags.PATCH_DEBUG) {
                System.out.println("[dangling][SCANF_FORMAT] call@" + ca);
                System.out.println("  target=" + target);
                System.out.println("  kind=" + fmtA.kind + (fmtA.formatString != null ? (" fmt=\"" + fmtA.formatString + "\"") : ""));
                if (fmtA.kind == ScanfFormatParser.Kind.STRING_SINGLE) {
                    System.out.println("  width=" + (fmtA.widthChars != null ? fmtA.widthChars : "<none>") + " scanset=" + fmtA.scansetSpec);
                }
                if (fmtA.reason != null) {
                    System.out.println("  reason=" + fmtA.reason);
                }
            }
            // Scalar-only scanf formats are safe w.r.t. variable-length writes; do not emit a finding.
            if (fmtA.kind == ScanfFormatParser.Kind.SCALAR_SINGLE || fmtA.kind == ScanfFormatParser.Kind.NO_CONVERSIONS) {
                continue;
            }

            StorageLocation bufLoc = site.callOp.getNumInputs() > 2 ? sliceAnalyzer.resolveStorage(site.callOp.getInput(2), site.callOp) : StorageLocation.unknown();

            if (fmtA.kind == ScanfFormatParser.Kind.MIXED_OR_MULTIPLE) {
                ResultModel.Finding f = ResultModel.Finding.overflowWithRisk(fn, ca, section, target, "SCANF_MIXED_FORMAT", bufLoc, null, "LOW");
                f.patchPlan = null;
                f.patchRejectReason = fmtA.reason != null ? fmtA.reason : "format_has_multiple_or_mixed_specifiers";
                model.addFinding(f);
                continue;
            }
            if (fmtA.kind == ScanfFormatParser.Kind.NON_CONST || fmtA.kind == ScanfFormatParser.Kind.INVALID) {
                ResultModel.Finding f = ResultModel.Finding.overflowWithRisk(fn, ca, section, target, "SCANF_FORMAT_NON_CONST", bufLoc, null, "LOW");
                f.patchPlan = null;
                f.patchRejectReason = fmtA.reason != null ? fmtA.reason : "format_not_constant";
                model.addFinding(f);
                continue;
            }
            if (fmtA.kind != ScanfFormatParser.Kind.STRING_SINGLE) {
                continue;
            }

            StackOverflowAutoPatcher.PatchAttempt attempt;
            if (fmtA.scansetSpec) {
                // v1: scansets are treated as "string-like" but we do not attempt to preserve scanset semantics in width-limited mode.
                attempt = overflowPatcher.planScanfToRead(program, binary, site, sliceAnalyzer);
            } else {
                attempt = overflowPatcher.planScanfWidthLimit(program, binary, site, sliceAnalyzer);
            }
            int maxWrite = ScanfFormatParser.maxWriteBytesForString(fmtA);
            if (attempt != null && attempt.plan != null && maxWrite > 0 && maxWrite <= attempt.plan.bufSize) {
                // Bounded string formats that fit in the buffer are safe; do not emit a finding.
                continue;
            }

            String mode = (attempt != null && attempt.plan != null) ? attempt.plan.kind.name()
                    : (fmtA.scansetSpec ? "SCANF_S_TO_READ" : "SCANF_WIDTH_LIMIT");
            ResultModel.Finding finding = ResultModel.Finding.overflow(fn, ca, section, target, mode, bufLoc, null);
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = attempt != null ? attempt.reason : null;
            if (finding.patchPlan != null) {
                finding.bufSize = finding.patchPlan.bufSize;
                finding.bufLocation = finding.patchPlan.bufLocation;
                boolean isTry = attempt != null && attempt.reason != null && attempt.reason.endsWith("_TRY");
                finding.bufSizeProof = isTry ? "heuristic_stack_scan" : "symbol";
                finding.patchConfidence = isTry ? "try" : "safe";
                finding.patchWarning = isTry ? "buf size maybe wrong" : null;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[patch] mode=" + mode);
                System.err.println("[patch] buf_size_proof=" + (finding.bufSizeProof != null ? finding.bufSizeProof : "unknown"));
                System.err.println("[patch] patchable=" + (finding.patchPlan != null));
                if (finding.patchPlan != null) {
                    System.err.println("[patch] confidence=" + (finding.patchConfidence != null ? finding.patchConfidence : "unknown"));
                    if (finding.patchWarning != null) {
                        System.err.println("[patch] warning=\"" + finding.patchWarning + "\"");
                    }
                } else {
                    System.err.println("[patch] patchable=false reason=\"" + (finding.patchRejectReason != null ? finding.patchRejectReason : "unknown") + "\"");
                }
            }
            model.addFinding(finding);
        }
        return model;
    }

    private static String resolveSectionName(Program program, Address addr) {
        if (program == null || addr == null) {
            return "unknown";
        }
        ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(addr);
        return block != null ? block.getName() : "unknown";
    }

    private static String resolveTargetName(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return "unknown";
        }
        Varnode t = callOp.getInput(0);
        Address a = t != null ? t.getAddress() : null;
        if (a == null) {
            return "unknown";
        }
        ghidra.program.model.listing.Function callee = program.getFunctionManager().getFunctionAt(a);
        return callee != null ? callee.getName() : "unknown";
    }

    // stack frame parsing moved to StackFrameUtil
}
