package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.analysis.stack.StackAnalyzer;

import java.util.List;
import java.util.Set;


/**
 * Stage 3: analyze callsites and build ResultModel (including patch-plan candidates).
 */
public final class SemanticsAnalysisStage {

    private final PatchPlanningStage patchPlanningStage;

    public SemanticsAnalysisStage(PatchPlanningStage patchPlanningStage) {
        this.patchPlanningStage = patchPlanningStage;
    }

    public ResultModel analyze(CallsiteDiscoveryStage.DiscoveredCallsites callsites, AnalysisContext ctx) throws Exception {
        Program program = ctx.program;
        DisplayFormatter formatter = ctx.formatter;
        boolean imageRel = formatter != null && formatter.isImageRelativeDisplayEnabled();

        PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, imageRel);
        DanglingPointerAnalyzer danglingAnalyzer = new DanglingPointerAnalyzer(program, sliceAnalyzer, formatter);
        MemcpySafetyAnalyzer memcpyAnalyzer = new MemcpySafetyAnalyzer(program, sliceAnalyzer);

        // P1: detection-only copy-like stack overflow analyzer (does NOT plan/apply patches).
        org.awdp.helper.analysis.CopyLikeRegistry copyRegistry = new org.awdp.helper.analysis.CopyLikeRegistry();
        org.awdp.helper.analysis.StackCopyOverflowAnalyzer copyOverflowAnalyzer =
            new org.awdp.helper.analysis.StackCopyOverflowAnalyzer(program, sliceAnalyzer, copyRegistry);

        ResultModel model = new ResultModel();

        // Free() family (dangling pointer).
        for (FreeCallLocator.FreeCallSite site : callsites.freeCalls) {
            ResultModel.Finding finding = danglingAnalyzer.analyze(site, ctx.monitor);
            if (finding != null) {
                // DECISION-layer source of truth for dangling pointer patchability is typed-details.
                // If canPatch=false (e.g., DROP: already nullified / escaped / non-constant stride),
                // we must not generate PatchPlans, otherwise selector may waste arena budget on NOOPs.
                if (finding.details instanceof DanglingPointerDetails dp && !dp.canPatch) {
                    finding.patchPlan = null;
                    finding.patchRejectReason = dp.eligibilityReason != null && !dp.eligibilityReason.isBlank()
                            ? dp.eligibilityReason
                            : (dp.eligibilityLevel != null ? ("eligibility=" + dp.eligibilityLevel) : "not patchable");
                } else {
                    FreeCallAutoPatcher.PatchAttempt attempt =
                            patchPlanningStage.planDanglingPointer(program, ctx.binary, site, finding.storageLocation);
                    finding.patchPlan = attempt != null ? attempt.plan : null;
                    finding.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
                    if (attempt != null && attempt.plan != null) {
                        StorageLocation.Kind k = finding.storageLocation != null
                                ? finding.storageLocation.getKind()
                                : StorageLocation.Kind.UNKNOWN;
                        boolean isTry = attempt.reason != null && attempt.reason.endsWith("_TRY");
                        finding.patchConfidence = isTry ? "try" : "safe";
                        finding.patchWarning = isTry ? "slot/address maybe wrong" : null;
                        if (DebugFlags.PATCH_DEBUG) {
                            System.err.println("[patch] type=DANGLING_POINTER kind=" + k + " -> " + (isTry ? "TRY patch" : "SAFE patch"));
                        }
                    }
                }
                model.addFinding(finding);
            }
        }

        // Printf family (format-string).
        for (org.awdp.helper.PrintfCallLocator.PrintfCallSite site : callsites.printfCalls) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
            String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                    : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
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

            var a = patchPlanningStage.analyzeFormatString(program, sliceAnalyzer, site);
            if (a == null || !a.nonLiteral) {
                continue;
            }
            String expr = a.formatVarnode != null ? a.formatVarnode.toString() : "unknown";
            String formatAddr = a.formatAddress != null ? "0x" + Long.toHexString(a.formatAddress.getOffset()) : null;

            boolean report = a.writable && a.definite;
            if (!report) {
                continue;
            }

            String matchMode = (site.callOp.getNumInputs() == 2 && a.calleeKind == org.awdp.helper.FormatStringDetector.CalleeKind.PRINTF)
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

                // P2 typed-details (additive, legacy fields remain the external contract).
                finding.details = new PrintfDetails("unknown", true);

            boolean patchEligible = true &&
                    a.calleeKind == org.awdp.helper.FormatStringDetector.CalleeKind.PRINTF &&
                    site.callOp.getNumInputs() == 2;
            if (patchEligible) {
                var attempt = patchPlanningStage.planPrintf(program, ctx.binary, site);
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

        // Read() overflow checks.
        for (ReadCallLocator.CallSite site : callsites.readCalls) {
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
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                    : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
                String target = resolveTargetName(program, site.callOp);
            StorageLocation bufLoc = site.callOp.getNumInputs() > 2
                    ? sliceAnalyzer.resolveStorage(site.callOp.getInput(2), site.callOp)
                    : StorageLocation.unknown();

            StackOverflowAutoPatcher.ReadSemantics sem = patchPlanningStage.analyzeReadSemantics(program, site, sliceAnalyzer);
            StackOverflowAutoPatcher.PatchAttempt attempt = patchPlanningStage.planReadClamp(program, ctx.binary, site, sliceAnalyzer);

            ResultModel.ReadCheck check = new ResultModel.ReadCheck();
            check.function = fn;
            check.callAddress = ca;
            check.callAddressRaw = callAddr;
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

            if (!provableOverflow) {
                continue;
            }

            org.awdp.helper.PatchPlan plan = attempt != null ? attempt.plan : null;
            String planBufLoc = plan != null ? plan.bufLocation : (sem != null ? sem.bufLocation : null);
            Integer planBufSize = plan != null ? plan.bufSize : (check.bufSize != null ? check.bufSize : sem.bufSize);
            ResultModel.Finding finding = "STACK".equals(planBufLoc)
                    ? ResultModel.Finding.stackOverflow(fn, ca, section, target, "READ_CLAMP_IMM", bufLoc, planBufSize)
                    : ResultModel.Finding.overflow(fn, ca, section, target, "READ_CLAMP_IMM", bufLoc, planBufSize);

                // P2 typed-details (best-effort; keep legacy fields unchanged).
                int destSize = sem != null && sem.bufSize != null ? sem.bufSize : -1;
                String lenExpr = sem != null ? (sem.nbyteConst ? "immediate" : "n") : "unknown";
                boolean userControlled = sem != null && !sem.nbyteConst;
                int maxSafeLen = sem != null && sem.bufSize != null ? sem.bufSize : -1;
                finding.details = new StackOverflowDetails("read", destSize, lenExpr, userControlled, maxSafeLen);

                // P3(V2) evidence (additive; not serialized; not used for logic).
                finding.confidence = "CONFIRMED";
                long callAddrOff = callAddr != null ? callAddr.getOffset() : -1L;
                finding.addEvidence(new CallsiteEvidence(target, callAddrOff,
                    new EvidenceOrigin("instruction", callAddrOff, "read callsite")));
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
            finding.bufSize = planBufSize;
            finding.bufObjectSize = sem != null ? sem.bufObjectSize : null;
            finding.bufRemaining = sem != null ? sem.bufRemaining : null;
            finding.bufSizeProof = check.bufSizeProof;
            finding.writeSize = sem.nbyte;
            if (check.nbyte != null) {
                finding.overflowReason = "read writes 0x" + Long.toHexString(check.nbyte) + " bytes into 0x" +
                        Integer.toHexString(planBufSize != null ? planBufSize : 0) +
                        ("STACK".equals(planBufLoc) ? " stack buffer" : " buffer");
            }
            finding.bufLocation = planBufLoc;
            applyStackOverflowRisk(finding, program, site.function, bufLoc, sem != null ? sem.nbyte : null);
            if (attempt != null && attempt.plan != null) {
                finding.patchConfidence = "safe";
                finding.patchWarning = null;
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

        // Gets() -> read() rewrite.
        for (GetsCallLocator.CallSite site : callsites.getsCalls) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
                String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                    : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
                String target = resolveTargetName(program, site.callOp);
            StorageLocation bufLoc = site.callOp.getNumInputs() > 1
                    ? sliceAnalyzer.resolveStorage(site.callOp.getInput(1), site.callOp)
                    : StorageLocation.unknown();

            ResultModel.Finding finding = ResultModel.Finding.overflow(fn, ca, section, target, "GETS_TO_READ", bufLoc, null);
            StackOverflowAutoPatcher.PatchAttempt attempt = patchPlanningStage.planGetsToRead(program, ctx.binary, site, sliceAnalyzer);
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = attempt != null ? attempt.reason : null;
            if (finding.patchPlan != null) {
                finding.bufSize = finding.patchPlan.bufSize;
                finding.bufLocation = finding.patchPlan.bufLocation;
                finding.bufSizeProof = null;
                finding.patchConfidence = "safe";
                finding.patchWarning = null;
            }

            // P2 typed-details (additive): keep legacy fields unchanged.
            int getsDestSize = finding.bufSize != null ? finding.bufSize : -1;
            finding.details = new StackOverflowDetails(
                    "gets",
                    getsDestSize,
                    "unknown",
                    true,
                    getsDestSize > 0 ? (getsDestSize - 1) : -1
            );
            applyStackOverflowRisk(finding, program, site.function, bufLoc, null);

                // P3(V2) evidence (additive; not serialized; not used for logic).
                finding.confidence = "CONFIRMED";
                long getsCallOff = callAddr != null ? callAddr.getOffset() : -1L;
                finding.addEvidence(new CallsiteEvidence(target, getsCallOff,
                    new EvidenceOrigin("instruction", getsCallOff, "gets callsite")));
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

        // Scanf() family.
        for (ScanfCallLocator.CallSite site : callsites.scanfCalls) {
            if (site == null || site.callOp == null) {
                continue;
            }
            Address callAddr = site.getAddress();
                String section = resolveSectionName(program, callAddr);
            String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
            String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                    : (callAddr != null ? "0x" + Long.toHexString(callAddr.getOffset()) : "unknown");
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
            if (fmtA.kind == ScanfFormatParser.Kind.SCALAR_SINGLE || fmtA.kind == ScanfFormatParser.Kind.NO_CONVERSIONS) {
                continue;
            }

            StorageLocation bufLoc = site.callOp.getNumInputs() > 2
                    ? sliceAnalyzer.resolveStorage(site.callOp.getInput(2), site.callOp)
                    : StorageLocation.unknown();
            Integer resolvedBufSize = tryResolveBufObjectSize(program, site.function, site.highFunction, bufLoc);

            if (fmtA.kind == ScanfFormatParser.Kind.MIXED_OR_MULTIPLE) {
                ResultModel.Finding f = ResultModel.Finding.overflowWithRisk(fn, ca, section, target, "SCANF_MIXED_FORMAT", bufLoc, null, "LOW");
                f.patchPlan = null;
                f.patchRejectReason = fmtA.reason != null ? fmtA.reason : "format_has_multiple_or_mixed_specifiers";
                int ds = resolvedBufSize != null ? resolvedBufSize : -1;
                String lenExpr = fmtA.widthChars != null ? "immediate" : "unknown";
                f.details = new StackOverflowDetails("scanf", ds, lenExpr, true, ds > 0 ? (ds - 1) : -1);
                applyStackOverflowRisk(f, program, site.function, bufLoc, null);
                model.addFinding(f);
                continue;
            }
            if (fmtA.kind == ScanfFormatParser.Kind.NON_CONST || fmtA.kind == ScanfFormatParser.Kind.INVALID) {
                ResultModel.Finding f = ResultModel.Finding.overflowWithRisk(fn, ca, section, target, "SCANF_FORMAT_NON_CONST", bufLoc, null, "LOW");
                f.patchPlan = null;
                f.patchRejectReason = fmtA.reason != null ? fmtA.reason : "format_not_constant";
                int ds = resolvedBufSize != null ? resolvedBufSize : -1;
                String lenExpr = fmtA.widthChars != null ? "immediate" : "unknown";
                f.details = new StackOverflowDetails("scanf", ds, lenExpr, true, ds > 0 ? (ds - 1) : -1);
                applyStackOverflowRisk(f, program, site.function, bufLoc, null);
                model.addFinding(f);
                continue;
            }
            if (fmtA.kind != ScanfFormatParser.Kind.STRING_SINGLE) {
                continue;
            }

            StackOverflowAutoPatcher.PatchAttempt attempt;
            if (fmtA.scansetSpec) {
                attempt = patchPlanningStage.planScanfToRead(program, ctx.binary, site, sliceAnalyzer);
            } else {
                attempt = patchPlanningStage.planScanfWidthLimit(program, ctx.binary, site, sliceAnalyzer);
            }
            int maxWrite = ScanfFormatParser.maxWriteBytesForString(fmtA);
            if (attempt != null && attempt.plan != null && maxWrite > 0 && maxWrite <= attempt.plan.bufSize) {
                continue;
            }

            String mode = (attempt != null && attempt.plan != null) ? attempt.plan.kind.name()
                    : (fmtA.scansetSpec ? "SCANF_S_TO_READ" : "SCANF_WIDTH_LIMIT");
            ResultModel.Finding finding = ResultModel.Finding.overflow(fn, ca, section, target, mode, bufLoc, null);
            finding.patchPlan = attempt != null ? attempt.plan : null;
            finding.patchRejectReason = attempt != null ? attempt.reason : null;
            if (fmtA.widthChars == null && resolvedBufSize != null && resolvedBufSize > 0) {
                finding.bufSize = resolvedBufSize;
                finding.bufSizeProof = "object";
                finding.overflowReason = "scanf_string_without_width";
            }
            if (finding.patchPlan != null) {
                finding.bufSize = finding.patchPlan.bufSize;
                finding.bufLocation = finding.patchPlan.bufLocation;
                finding.bufSizeProof = null;
                finding.patchConfidence = "safe";
                finding.patchWarning = null;
            }

            // P2 typed-details (additive): keep legacy fields unchanged.
            int scanfDestSize = finding.bufSize != null ? finding.bufSize : (resolvedBufSize != null ? resolvedBufSize : -1);
            String scanfLenExpr = fmtA.widthChars != null ? "immediate" : "unknown";
            finding.details = new StackOverflowDetails(
                    "scanf",
                    scanfDestSize,
                    scanfLenExpr,
                    true,
                    scanfDestSize > 0 ? (scanfDestSize - 1) : -1
            );
            Integer widthBytes = fmtA.widthChars != null ? fmtA.widthChars : null;
            applyStackOverflowRisk(finding, program, site.function, bufLoc, widthBytes != null ? widthBytes.longValue() : null);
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

        InputBufFactIndex factIndex = new InputBufFactIndex(program);
        factIndex.ingestReadChecks(model.getReadChecks());

        for (MemcpyCallLocator.MemcpyCallSite site : callsites.memcpyCalls) {
            if (site == null || site.callOp == null || site.highFunction == null || site.function == null) {
                continue;
            }
            ResultModel.MemcpyCheck check = memcpyAnalyzer.analyze(site.function, site.highFunction, site.callOp, site.callee, factIndex, formatter);
            if (check != null) {
                model.addMemcpyCheck(check);

                boolean confirmed = "CONFIRMED_RISK".equals(check.overflowResult) || "CONFIRMED_OVERFLOW".equals(check.overflowResult);
                boolean potential = "POTENTIAL_OVERFLOW".equals(check.overflowResult);
                boolean patchEligible = (confirmed || potential) && check.dstStackVarSize != null && check.dstStackVarSize > 0;
                if (patchEligible) {
                    Address callAddr = site.getAddress();
                    String section = resolveSectionName(program, callAddr);
                    String fn = formatter != null ? formatter.formatFunctionName(site.function) : site.function.getName();
                    String ca = formatter != null ? formatter.formatFreeAddress(callAddr)
                            : (callAddr != null ? ("0x" + Long.toHexString(callAddr.getOffset())) : "unknown");
                    String target = resolveTargetName(program, site.callOp);
                    StorageLocation dstLoc = sliceAnalyzer.resolveStorage(site.callOp.getInput(1), site.callOp);

                    Long constLen = LenUserControlAnalyzer.tryEvalConstForMemcpyLen(site.callOp.getInput(3));
                    boolean isConstLen = constLen != null;
                    StackOverflowAutoPatcher.PatchAttempt attempt = isConstLen
                            ? patchPlanningStage.planMemcpyClampImm(program, ctx.binary, site.function, site.highFunction, site.callOp, callAddr, sliceAnalyzer)
                            : patchPlanningStage.planMemcpyClampLen(program, ctx.binary, site.function, site.highFunction, site.callOp, callAddr, sliceAnalyzer);

                    ResultModel.Finding finding = ResultModel.Finding.stackOverflow(fn, ca, section, target,
                            isConstLen ? "MEMCPY_CLAMP_IMM" : "MEMCPY_CLAMP_LEN", dstLoc, check.dstStackVarSize);
                    finding.patchPlan = attempt != null ? attempt.plan : null;
                    finding.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
                    if (finding.patchPlan != null) {
                        finding.bufSize = finding.patchPlan.bufSize;
                        finding.bufLocation = finding.patchPlan.bufLocation;
                        finding.bufSizeProof = null;
                        finding.patchConfidence = potential ? "try" : "safe";
                        finding.patchWarning = potential
                                ? "Potential overflow risk only: patch is provided in review-required mode."
                                : null;
                        finding.overflowReason = isConstLen ? "memcpy_const_len_clamped_to_dst_size" : "memcpy_len_clamped_to_dst_size";
                    } else {
                        finding.bufSizeProof = "object";
                        finding.overflowReason = potential ? "memcpy_potential_overflow_risk" : "memcpy_confirmed_risk";
                    }
                    if (potential) {
                        finding.risk = "MEDIUM";
                    }

                    // P2 typed-details (additive): keep legacy fields unchanged.
                    int memcpyDestSize = check.dstStackVarSize != null ? check.dstStackVarSize : -1;
                    finding.details = new StackOverflowDetails(
                            "memcpy",
                            memcpyDestSize,
                            isConstLen ? "immediate" : "n",
                            !isConstLen,
                            memcpyDestSize > 0 ? memcpyDestSize : -1
                    );
                    applyStackOverflowRisk(finding, program, site.function, dstLoc, constLen);
                    if (potential) {
                        finding.risk = "MEDIUM";
                    }

                    // P3(V2) evidence (additive; not serialized; not used for logic).
                    finding.confidence = potential ? "POSSIBLE" : "CONFIRMED";
                    long memcpyCallOff = callAddr != null ? callAddr.getOffset() : -1L;
                    finding.addEvidence(new CallsiteEvidence(target, memcpyCallOff,
                            new EvidenceOrigin("instruction", memcpyCallOff, "memcpy callsite")));
                    model.addFinding(finding);
                }
            }
        }

        // P1: Copy-like stack overflow detection for APIs not covered by dedicated locators.
        // Scope: only STRCPY in this task to avoid duplicating existing memcpy/read/gets/scanf pipelines.
        try {
            org.awdp.helper.analysis.CopyLikeCallLocator loc =
                    new org.awdp.helper.analysis.CopyLikeCallLocator(program, copyRegistry, Set.of("strcpy"));
            List<org.awdp.helper.analysis.CallSite> copyCalls = loc.findCopyLikeCalls(ctx.monitor);
            org.awdp.helper.analysis.GuardAnalyzer guardAnalyzer = new org.awdp.helper.analysis.GuardAnalyzer(program);
            List<org.awdp.helper.analysis.CopyOverflowFinding> extra = copyOverflowAnalyzer.analyzeFindings(copyCalls, formatter);
            if (extra != null && !extra.isEmpty()) {
                for (org.awdp.helper.analysis.CopyOverflowFinding w : extra) {
                    ResultModel.Finding f = w != null ? w.finding() : null;
                    if (f != null && f.details instanceof org.awdp.helper.StackCopyOverflowDetails sc) {
                        org.awdp.helper.GuardRelation g = guardAnalyzer.analyzeGuard(w);
                        if (g != null) {
                            f.details = new org.awdp.helper.StackCopyOverflowDetails(
                                    sc.apiName,
                                    sc.destSize,
                                    sc.lengthKind,
                                    sc.overflowClass,
                                    sc.proofHint,
                                    sc.patchPolicyHint,
                                    g);
                            sc = (org.awdp.helper.StackCopyOverflowDetails) f.details;
                        }

                        // P6: add patch path for strcpy on x86_64 SysV Linux (additive only).
                        // Policy: plan when we have deterministic destination size and unbounded strcpy.
                        // Potential findings stay patchable but are marked review-required.
                        if (f.patchPlan == null
                                && sc.destSize > 0
                                && sc.lengthKind == org.awdp.helper.StackCopyOverflowDetails.LengthKind.UNBOUNDED
                                && "strcpy".equalsIgnoreCase(sc.apiName)
                                && w.callSite() != null
                                && w.callSite().callOp() != null
                                && w.callSite().callAddress() != null
                                && w.callSite().caller() != null
                                && w.callSite().highFunction() != null) {
                            try {
                                if (sc.patchPolicyHint == org.awdp.helper.StackCopyOverflowDetails.PatchPolicyHint.REPORT_ONLY) {
                                    f.patchPlan = null;
                                    f.patchRejectReason = "report_only_obn";
                                    f.patchConfidence = null;
                                    f.patchWarning = "Off-by-null findings are currently report-only.";
                                    f.overflowReason = "strcpy_obn_report_only";
                                } else {
                                    var attempt = patchPlanningStage.planStrcpyClampRepMovsb(
                                            program,
                                            ctx.binary,
                                            w.callSite().caller(),
                                            w.callSite().highFunction(),
                                            w.callSite().callOp(),
                                            w.callSite().callAddress(),
                                            sliceAnalyzer);
                                    f.patchPlan = attempt != null ? attempt.plan : null;
                                    f.patchRejectReason = (attempt != null && attempt.plan == null) ? attempt.reason : null;
                                    if (f.patchPlan != null) {
                                        boolean potential = sc.overflowClass == org.awdp.helper.StackCopyOverflowDetails.OverflowClass.POTENTIAL_OOB
                                                || "POSSIBLE".equalsIgnoreCase(f.confidence);
                                        f.bufSize = f.patchPlan.bufSize;
                                        f.bufLocation = f.patchPlan.bufLocation;
                                        f.patchConfidence = potential ? "try" : "safe";
                                        f.patchWarning = potential
                                                ? "Not Confirmed: potential overflow risk only."
                                                : null;
                                        if (potential) {
                                            f.risk = "MEDIUM";
                                            f.overflowReason = "strcpy_potential_risk_clamped_to_dst_size";
                                        } else {
                                            f.overflowReason = "strcpy_clamped_to_dst_size";
                                        }
                                    }
                                }
                            } catch (Throwable ignored) {
                                // best-effort; keep detection unaffected
                            }
                        }
                    }
                    if (f != null) {
                        model.addFinding(f);
                    }
                }
            }
        } catch (Throwable ignored) {
            // Best-effort only; never break existing analysis pipelines.
        }

        addMemcpyRiskWarnings(model);
        return model;
    }


    private static void applyStackOverflowRisk(ResultModel.Finding finding,
                                               Program program,
                                               Function function,
                                               StorageLocation bufLoc,
                                               Long writeSize) {
        if (finding == null || program == null || function == null || bufLoc == null) {
            return;
        }
        if (bufLoc.getKind() != StorageLocation.Kind.STACK) {
            return;
        }
        finding.risk = classifyStackOverflowRisk(program, function, bufLoc.getStackOffSigned(), writeSize);
    }

    private static String classifyStackOverflowRisk(Program program,
                                                    Function function,
                                                    long stackOff,
                                                    Long writeSize) {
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

    private static Integer tryResolveBufObjectSize(Program program,
                                                  ghidra.program.model.listing.Function function,
                                                  ghidra.program.model.pcode.HighFunction highFunction,
                                                  StorageLocation bufLoc) {
        if (program == null || function == null || bufLoc == null) {
            return null;
        }
        try {
            if (bufLoc.getKind() == StorageLocation.Kind.STACK) {
                long stackOff = bufLoc.getStackOffSigned();
                StackLayout layout = StackLayout.fromHighFunction(program, function, highFunction);
                StackObject obj = resolveBestPrimaryStackObjectAtStart(layout, stackOff);
                if (obj == null || obj.sizeBytes <= 0 || obj.inferred) {
                    return null;
                }
                return obj.sizeBytes;
            }
            if (bufLoc.getKind() == StorageLocation.Kind.GLOBAL || bufLoc.getKind() == StorageLocation.Kind.GLOBAL_ARRAY) {
                Address base = bufLoc.getBase();
                if (base == null) {
                    return null;
                }
                Listing listing = program.getListing();
                ghidra.program.model.listing.Data d = listing != null ? listing.getDataAt(base) : null;
                if (d == null && listing != null) {
                    d = listing.getDataContaining(base);
                }
                if (d != null && d.getAddress() != null && !d.getAddress().equals(base)) {
                    return null;
                }
                if (d != null && d.getDataType() != null) {
                    int len = d.getDataType().getLength();
                    return len > 0 ? len : null;
                }
            }
        } catch (Throwable ignored) {
            return null;
        }
        return null;
    }

    private static StackObject resolveBestPrimaryStackObjectAtStart(StackLayout layout, long writeStart) {
        if (layout == null || layout.isEmpty()) {
            return null;
        }
        StackObject best = null;
        for (StackObject obj : layout.getObjects()) {
            if (obj == null || obj.inferred || obj.sizeBytes <= 0) {
                continue;
            }
            if (!obj.containsOffset(writeStart)) {
                continue;
            }
            if (best == null || obj.sizeBytes < best.sizeBytes) {
                best = obj;
            }
        }
        return best;
    }

    private void addMemcpyRiskWarnings(ResultModel model) {
        if (model == null || model.getMemcpyChecks() == null) {
            return;
        }
        List<ResultModel.MemcpyCheck> checks = model.getMemcpyChecks();
        for (int i = 0; i < checks.size(); i++) {
            ResultModel.MemcpyCheck mc = checks.get(i);
            if (mc == null) {
                continue;
            }
            boolean userControlled = "YES".equals(mc.lenUserControlled);
            boolean confirmedRisk = "CONFIRMED_RISK".equals(mc.overflowResult) || "CONFIRMED_OVERFLOW".equals(mc.overflowResult);
            boolean potential = "POTENTIAL_OVERFLOW".equals(mc.overflowResult);

            // This task's contract:
            // - Add a UI-visible risk_warning ONLY when:
            //   len_user_controlled==YES AND dst_size is known (>0) AND overflow_result==POTENTIAL_OVERFLOW.
            // - Keep existing warnings for CONFIRMED_* (back-compat).
            boolean dstKnown = mc.dstStackVarSize != null && mc.dstStackVarSize > 0;
            boolean shouldWarn = confirmedRisk || (potential && userControlled && dstKnown);
            if (!shouldWarn) {
                continue;
            }
            // Keep legacy dedupe for confirmed findings, but still allow POTENTIAL warnings
            // even when a review-required patch candidate is present.
            if (!potential && hasMemcpyFindingForCallAddress(model, mc.callAddress)) {
                continue;
            }
            if (hasMemcpyRiskWarning(model, i)) {
                continue;
            }
            Integer dstSize = mc.dstStackVarSize;
            Long maxLen = mc.maxLen;
            ResultModel.RiskWarning w = new ResultModel.RiskWarning();
            w.function = mc.function;
            w.callAddress = mc.callAddress;
            if (potential) {
                w.id = "MEMCPY_LEN_USER_CONTROLLED";
                w.severity = "MEDIUM";
                w.category = "STACK_OVERFLOW";
                w.summary = "memcpy length is derived from user input; destination size is known; potential overflow risk";
            } else {
                w.id = "STACK_OVERFLOW_MEMCPY";
                w.severity = "HIGH";
                w.category = "STACK_OVERFLOW";
                w.summary = userControlled
                        ? "User-controlled length used in memcpy to fixed-size stack buffer"
                        : "Memcpy to fixed-size stack buffer classified as confirmed risk";
            }
            java.util.Map<String, Object> details = new java.util.LinkedHashMap<>();
            details.put("sink", "memcpy");
            if (dstSize != null) {
                details.put("dst_size", dstSize);
            }
            if (maxLen != null) {
                details.put("max_len", maxLen);
            }
            if (userControlled) {
                details.put("len_user_controlled", true);
                details.put("len_source", "user input");
                details.put("analysis_depth", 4);
            }
            details.put("confidence", potential ? "POTENTIAL" : "CONFIRMED");
            if (mc.overflowResult != null) {
                details.put("overflow_result", mc.overflowResult);
            }
            w.details = details;
            java.util.Map<String, Object> ref = new java.util.LinkedHashMap<>();
            ref.put("memcpy_check_index", i);
            ref.put("memcpy_call_address", mc.callAddress);
            w.evidenceRef = ref;
            model.addRiskWarning(w);
        }
    }

    private boolean hasMemcpyFindingForCallAddress(ResultModel model, String callAddress) {
        if (model == null || model.getFindings() == null || callAddress == null) {
            return false;
        }
        for (ResultModel.Finding f : model.getFindings()) {
            if (f == null) {
                continue;
            }
            if (!"STACK_OVERFLOW".equals(f.type)) {
                continue;
            }
            if (f.callAddress == null || !callAddress.equals(f.callAddress)) {
                continue;
            }
            if (f.matchMode != null && f.matchMode.startsWith("MEMCPY_")) {
                return true;
            }
        }
        return false;
    }

    private boolean hasMemcpyRiskWarning(ResultModel model, int idx) {
        if (model == null || model.getRiskWarnings() == null) {
            return false;
        }
        for (ResultModel.RiskWarning w : model.getRiskWarnings()) {
            if (w == null || w.evidenceRef == null) {
                continue;
            }
            Object v = w.evidenceRef.get("memcpy_check_index");
            if (v instanceof Number && ((Number) v).intValue() == idx) {
                return true;
            }
        }
        return false;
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
}
