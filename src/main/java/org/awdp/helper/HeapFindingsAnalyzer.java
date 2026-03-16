package org.awdp.helper;
import org.awdp.helper.analysis.heap.*;
import org.awdp.helper.evidence.*;
import org.awdp.helper.model.Finding;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.FindingType;
import org.awdp.helper.types.LenGuardSemantics;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.ProofResult;
import org.awdp.helper.types.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * HeapFindingsAnalyzer: step-7 facts-only "Findings" layer.
 *
 * <p>Design constraints:
 * - Only consume existing facts/closure (FunctionRoleFacts / GuardFacts / LayoutGuess / SemanticClosureResult).
 * - Must not read IR / P-code beyond what's already embedded in facts.
 * - Must not affect legacy outputs, JSON, reports, or patch planning.
 */
public final class HeapFindingsAnalyzer {

    public List<Finding> analyzeAll(List<HeapRegistry> registries,
                                   List<FunctionRoleFacts> functionRoleFacts,
                                   List<GuardFacts> guardFacts,
                                   List<LayoutGuess> layoutGuesses,
                                   List<SemanticClosureResult> closureResults,
                                   Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence,
                                   List<NonRegistryWriteHit> nonRegistryWriteHits,
                                   List<GrowableInputFact> growableInputFacts,
                                   HeapContractBuilder.Result contractResult,
                                   Map<HeapSinkKey, List<HeapGuardContract>> sinkGuardContracts,
                                   Map<HeapSinkKey, HeapProofResult> writeProofs,
                                   Map<HeapSinkKey, HeapProofResult> readProofs) {
        if (danglingSlotEvidence == null) {
            danglingSlotEvidence = Map.of();
        }
        if (contractResult == null) {
            contractResult = HeapContractBuilder.Result.empty();
        }
        if (sinkGuardContracts == null) {
            sinkGuardContracts = Map.of();
        }
        if (writeProofs == null) {
            writeProofs = Map.of();
        }
        if (readProofs == null) {
            readProofs = Map.of();
        }

        Map<HeapRegistry, SemanticClosureResult> closureByRegistry = indexClosure(closureResults);
        Map<HeapRegistry, LayoutGuess> layoutByRegistry = indexLayout(layoutGuesses);
        Map<HeapRegistry, Map<Function, GuardFacts>> guardByRegistryFn = indexGuards(guardFacts);
        Map<HeapRegistry, Map<Function, FnRoleSummary>> roleByRegistryFn = indexRoles(functionRoleFacts);
        List<HeapRegistry> effectiveRegistries = mergeRegistries(registries, roleByRegistryFn, guardByRegistryFn,
                layoutByRegistry, closureByRegistry, danglingSlotEvidence);
        if (effectiveRegistries.isEmpty()) {
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();

        // 0) Non-registry heap write underflow (facts-only, same function)
        if (nonRegistryWriteHits != null && !nonRegistryWriteHits.isEmpty()) {
            for (NonRegistryWriteHit hit : nonRegistryWriteHits) {
                if (hit == null || hit.lenExpr == null || hit.allocSizeExpr == null) {
                    if (DebugGate.enabled("heap.nonreg")) {
                        DebugGate.log("heap.nonreg", "underflow skip: null hit/len/size");
                    }
                    continue;
                }
                if (!hit.lenUserControlled || !hit.sizeUserControlled) {
                    if (DebugGate.enabled("heap.nonreg")) {
                        DebugGate.logf("heap.nonreg",
                                "underflow skip: lenCtl=%s sizeCtl=%s",
                                hit.lenUserControlled,
                                hit.sizeUserControlled);
                    }
                    continue;
                }
                if (hit.sizeNonZeroGuard) {
                    if (DebugGate.enabled("heap.nonreg")) {
                        DebugGate.log("heap.nonreg", "underflow skip: sizeNonZeroGuard");
                    }
                    continue;
                }
                UnderflowCandidate cand = detectUnderflowFromSize(hit.lenExpr, hit.allocSizeExpr, hit.sizeUserControlled);
                if (cand == null || cand.subConst <= 0) {
                    if (DebugGate.enabled("heap.nonreg")) {
                        DebugGate.log("heap.nonreg", "underflow skip: no candidate");
                    }
                    continue;
                }
                Severity sev = isUnsignedWriteApi(hit.writeApi) ? Severity.HIGH : Severity.MED;
                String summary = "非 registry 堆写入长度存在下溢回绕风险（size - k）";
                String evidence = String.format(Locale.ROOT,
                        "len_from_input=%s size_from_input=%s subConst=%d sizeNonZeroGuard=%s api=%s",
                        hit.lenUserControlled ? "true" : "false",
                        hit.sizeUserControlled ? "true" : "false",
                        cand.subConst,
                        hit.sizeNonZeroGuard ? "true" : "false",
                        hit.writeApi != null ? hit.writeApi : "?");
                String impact = "当 size==0 时，size-k 下溢导致写入长度变为大整数，可能造成 OOB 写。";
                findings.add(new Finding(null, hit.function,
                        FindingType.SIZE_UNDERFLOW_POSSIBLE,
                        sev,
                        summary,
                        buildExplanation(hit.function, null, null, evidence, impact),
                        hit.evidenceQuality,
                        hit.callsite));
            }
        }

        // 0c) Growable helper trailing-NUL off-by-null (facts-only, same function)
        if (growableInputFacts != null && !growableInputFacts.isEmpty()) {
            for (GrowableInputFact fact : growableInputFacts) {
                if (fact == null || fact.function == null) {
                    continue;
                }
                String summary = "手写 growable 输入 helper 存在 off-by-null 越界写入风险";
                String evidence = String.format(Locale.ROOT,
                        "inputApi=%s reallocGrowth=%s returnsHeapBuffer=%s",
                        fact.inputApi,
                        fact.hasReallocGrowth ? "true" : "false",
                        fact.returnsHeapBuffer ? "true" : "false");
                String impact = "当缓冲区恰好写满且下一字符触发退出时，末尾 NUL 可能落到 chunk 边界外 1 字节。";
                findings.add(new Finding(null,
                        fact.function,
                        FindingType.OOB_NULL_WRITE_POSSIBLE,
                        fact.evidenceQuality != null && fact.evidenceQuality.confidence == EvidenceQuality.Confidence.STRONG
                                ? Severity.HIGH
                                : Severity.MED,
                        summary,
                        buildExplanation(fact.function, null, null, evidence, impact),
                        fact.evidenceQuality,
                        fact.terminatorWriteSite));
            }
        }

        // 0b) Non-registry off-by-null (facts-only, same function)
        if (nonRegistryWriteHits != null && !nonRegistryWriteHits.isEmpty()) {
            for (NonRegistryWriteHit hit : nonRegistryWriteHits) {
                if (hit == null || hit.nullWriteKind == NullWriteKind.NONE) {
                    continue;
                }
                if (hit.nullWriteProof == ProofResult.PROVED_SAFE) {
                    continue;
                }
                if (!(hit.lenUserControlled || hit.sizeUserControlled)) {
                    continue;
                }
                if (hit.lenExpr == null || hit.allocSizeExpr == null) {
                    continue;
                }
                boolean oob = hit.nullWriteProof == ProofResult.PROVED_OOB ||
                        nullWriteOobAgainstSize(hit.nullWriteKind, hit.lenExpr, hit.allocSizeExpr);
                if (!oob) {
                    continue;
                }
                String summary = "存在 off-by-null 越界写入风险（仅写入 NUL 字节）";
                String evidence = String.format(Locale.ROOT,
                        "nullWriteKind=%s source=%s proof=%s len_from_input=%s size_from_input=%s",
                        hit.nullWriteKind,
                        hit.nullWriteSource,
                        hit.nullWriteProof,
                        hit.lenUserControlled ? "true" : "false",
                        hit.sizeUserControlled ? "true" : "false");
                String impact = "当写入位置恰好越过 chunk 边界时，可能影响相邻元数据/指针低字节。";
                Severity sev = hit.nullWriteQuality != null && hit.nullWriteQuality.confidence == EvidenceQuality.Confidence.WEAK
                        ? Severity.MED
                        : Severity.HIGH;
                findings.add(new Finding(null, hit.function,
                        FindingType.OOB_NULL_WRITE_POSSIBLE,
                        sev,
                        summary,
                        buildExplanation(hit.function, null, null, evidence, impact),
                        hit.evidenceQuality,
                        hit.callsite));
            }
        }

        // Track registry-level severity for later suppression and INFO-only findings.
        Map<HeapRegistry, Boolean> hasHighOrMed = new HashMap<>();
        Map<HeapRegistry, Boolean> hasIdxHighOrMed = new HashMap<>();

        for (HeapRegistry registry : effectiveRegistries) {
            if (registry == null) {
                continue;
            }
            SemanticClosureResult closure = closureByRegistry.get(registry);
            LayoutGuess layout = layoutByRegistry.get(registry);
            Map<Function, GuardFacts> guardsByFn = guardByRegistryFn.getOrDefault(registry, Map.of());
            Map<Function, FnRoleSummary> rolesByFn = roleByRegistryFn.getOrDefault(registry, Map.of());

            // 7.1 Index-class findings (highest priority)
            for (Map.Entry<Function, GuardFacts> e : guardsByFn.entrySet()) {
                Function fn = e.getKey();
                GuardFacts gf = e.getValue();
                if (fn == null || gf == null) {
                    continue;
                }

                Address callsite = callsiteForFn(rolesByFn, fn);
                FnRoleSummary rsForIdx = rolesByFn.get(fn);
                boolean hasRiskyTransformHere = rsForIdx != null && rsForIdx.hasRiskyIdxTransform;

                // 7.1.1 Negative bypass (HIGH)
                boolean signed = gf.idxSignedness == GuardFacts.IdxSignedness.SIGNED || gf.idxSignedness == GuardFacts.IdxSignedness.MIXED;
                boolean fullIdxGuard = gf.idxGuard == GuardFacts.GuardStrength.FULL;
                // Only report this when we have evidence of an upper-bound check (PARTIAL)
                // but not a proven lower-bound (i.e., not FULL). If there are no observed
                // bounds at all (NONE), we can't distinguish "missing lower bound" from
                // "no bound observed" with sufficient precision.
                boolean hasUpperBoundEvidence = (gf.idxUpperBoundConst != null && gf.idxUpperBoundConst > 1)
                        || gf.idxGuard == GuardFacts.GuardStrength.PARTIAL;
                // If we have an explicit risky transform (e.g., narrowing cast), prefer the transform finding.
                boolean userControlledIdx = rsForIdx != null && rsForIdx.hasUserControlledIdx;
                if (signed && hasUpperBoundEvidence && !fullIdxGuard && !hasRiskyTransformHere && userControlledIdx) {
                    String summary = "索引可能存在负数绕过（下界缺失）";
                    String evidence = String.format(Locale.ROOT,
                            "idxSigned=%s idxGuard=%s idxUpperBound=%s",
                            gf.idxSignedness,
                            gf.idxGuard,
                            gf.idxUpperBoundConst != null ? gf.idxUpperBoundConst : "?");
                    String impact = "可能通过 idx<0 访问 registry，造成越界读/写或非法指针使用。";
                    findings.add(new Finding(registry, fn,
                            FindingType.IDX_NEGATIVE_BYPASS,
                            Severity.HIGH,
                            summary,
                            buildExplanation(fn, registry, rolesByFn.get(fn), evidence, impact),
                            bestQuality(gf.evidenceQuality, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                    mark(hasIdxHighOrMed, registry, true);
                }

                Long registryCapacity = registryCapacity(registry);
                if (registryCapacity == null) {
                    registryCapacity = fallbackRegistryCapacity(guardsByFn, rolesByFn);
                }
                if (registryCapacity != null && registryCapacity > 0 &&
                        gf.idxUpperBoundConst != null && gf.idxUpperBoundConst >= registryCapacity &&
                        rsForIdx != null && rsForIdx.roles.contains(FunctionRoleFacts.Role.ALLOC)) {
                    String summary = "索引上界存在 off-by-one，允许落到 registry 尾后槽位";
                    String evidence = String.format(Locale.ROOT,
                            "idxGuard=%s idxUpperBound=%s registryCapacity=%d",
                            gf.idxGuard,
                            gf.idxUpperBoundConst,
                            registryCapacity);
                    String impact = "可能把分配结果或用户对象写到 registry 后方的相邻全局数据。";
                    findings.add(new Finding(registry, fn,
                            FindingType.IDX_UPPER_BOUND_OFF_BY_ONE,
                            Severity.HIGH,
                            summary,
                            buildExplanation(fn, registry, rsForIdx, evidence, impact),
                            bestQuality(gf.evidenceQuality, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                    mark(hasIdxHighOrMed, registry, true);
                }

                // 7.1.2 Trunc/mask/add transform (HIGH/MED)
                FnRoleSummary rs = rolesByFn.get(fn);
                if (rs != null && rs.hasRiskyIdxTransform) {
                    boolean isWriteClass = rs.hasEditOrDelete || rs.roles.contains(FunctionRoleFacts.Role.ALLOC);
                    Severity sev = isWriteClass ? Severity.HIGH : Severity.MED;
                    String summary = "索引存在截断/掩码/加常数等变换，可能绕过边界检查";
                    String evidence = String.format(Locale.ROOT,
                        "idxTransformKinds=%s closureIdxTransformSafe=%s",
                        rs.riskyTransformKinds,
                        closure != null ? String.valueOf(closure.idxTransformSafe) : "?");
                    String impact = isWriteClass
                        ? "可能导致写路径出现越界写。"
                        : "可能导致读路径出现越界读。";
                    findings.add(new Finding(registry, fn,
                        FindingType.IDX_OVERFLOW_OR_TRUNCATION,
                        sev,
                        summary,
                        buildExplanation(fn, registry, rs, evidence, impact),
                        bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                        callsite));
                    mark(hasHighOrMed, registry, true);
                    mark(hasIdxHighOrMed, registry, true);
                }
            }

            // 7.1.3 Guard inconsistency across functions (MED)
            boolean anyFull = guardsByFn.values().stream().anyMatch(g -> g != null && g.idxGuard == GuardFacts.GuardStrength.FULL);
            boolean anyWeak = guardsByFn.values().stream().anyMatch(g -> g != null && g.idxGuard != GuardFacts.GuardStrength.FULL);
            if (anyFull && anyWeak) {
                for (Map.Entry<Function, GuardFacts> e : guardsByFn.entrySet()) {
                    GuardFacts gf = e.getValue();
                    Function fn = e.getKey();
                    FnRoleSummary rs = rolesByFn.get(fn);
                    if (gf == null || fn == null) {
                        continue;
                    }
                    Address callsite = callsiteForFn(rolesByFn, fn);
                    if (gf.idxGuard == GuardFacts.GuardStrength.FULL) {
                        continue;
                    }
                    if (rs == null || !rs.hasUserControlledIdx) {
                        continue;
                    }
                    boolean hasUpperBoundEvidence = (gf.idxUpperBoundConst != null && gf.idxUpperBoundConst > 1)
                            || gf.idxGuard == GuardFacts.GuardStrength.PARTIAL;
                    if (!hasUpperBoundEvidence) {
                        continue;
                    }
                    String summary = "同一 registry 的索引 guard 在不同函数中不一致";
                    String evidence = String.format(Locale.ROOT,
                            "idxGuard(thisFn)=%s (others include FULL)",
                            gf.idxGuard);
                    String impact = "可能在 guard 较弱的函数路径触发越界访问。";
                    findings.add(new Finding(registry, fn,
                            FindingType.IDX_GUARD_INCONSISTENT,
                            Severity.MED,
                            summary,
                            buildExplanation(fn, registry, rs, evidence, impact),
                            bestQuality(gf.evidenceQuality, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                    mark(hasIdxHighOrMed, registry, true);
                }
            }

            // 7.2 Size/nbytes findings (DESCRIPTOR_STRUCT only)
            if (registry.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT && closure != null) {
                for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                    Function fn = e.getKey();
                    FnRoleSummary rs = e.getValue();
                    if (fn == null || rs == null) {
                        continue;
                    }
                    Address callsite = callsiteForFn(rolesByFn, fn);
                    GuardFacts gf = guardsByFn.get(fn);

                    // 7.2.1 OOB write (HIGH): EDIT + size not closed + nbytes not FULL
                    if (rs.hasEdit) {
                        boolean sizeClosed = closure.sizeSemanticClosed;
                        boolean nbytesFull = gf != null && (gf.nbytesGuard == GuardFacts.GuardStrength.FULL || gf.sizeGuard == GuardFacts.GuardStrength.FULL);
                        if (!sizeClosed && !nbytesFull) {
                            String summary = "写路径可能存在越界写（size 语义未闭环且 nbytes 未充分约束）";
                            String evidence = String.format(Locale.ROOT,
                                    "role=EDIT sizeSemanticClosed=%s nbytesGuard=%s sizeGuard=%s",
                                    sizeClosed,
                                    gf != null ? gf.nbytesGuard : "?",
                                    gf != null ? gf.sizeGuard : "?");
                            String impact = "写 API 的长度可能超过 chunk 实际大小，导致 OOB 写。";
                            findings.add(new Finding(registry, fn,
                                    FindingType.OOB_WRITE_POSSIBLE,
                                    Severity.HIGH,
                                    summary,
                                    buildExplanation(fn, registry, rs, evidence, impact),
                                    bestQuality(rs.bestEvidence, closure.confidence),
                                    callsite));
                            mark(hasHighOrMed, registry, true);
                        }
                    }

                    // 7.2.2 OOB read (HIGH/MED): SHOW + size unstable or mismatch
                    if (rs.hasShow) {
                        boolean sizeLooksBad = !closure.sizeFieldStable || closure.sizeConsistency != LayoutGuess.SizeConsistency.STRONG_MATCH;
                        if (sizeLooksBad) {
                            Severity sev = rs.anyLenNonConst ? Severity.HIGH : Severity.MED;
                            String summary = "读路径可能存在越界读（size 字段不稳定或不一致）";
                            String evidence = String.format(Locale.ROOT,
                                    "role=SHOW sizeFieldStable=%s sizeConsistency=%s lenConst=%s",
                                    closure.sizeFieldStable,
                                    closure.sizeConsistency,
                                    rs.anyLenNonConst ? "false" : "true");
                            String impact = "读 API 的长度可能超过 chunk 实际大小，导致 OOB 读/信息泄露。";
                            findings.add(new Finding(registry, fn,
                                    FindingType.OOB_READ_POSSIBLE,
                                    sev,
                                    summary,
                                    buildExplanation(fn, registry, rs, evidence, impact),
                                    bestQuality(rs.bestEvidence, closure.confidence),
                                    callsite));
                            mark(hasHighOrMed, registry, true);
                        }
                    }
                }

                // 7.2.3 Size field mismatch (MED)
                boolean sizeMismatch = closure.sizeConsistency == LayoutGuess.SizeConsistency.WEAK_MATCH
                        || closure.sizeConsistency == LayoutGuess.SizeConsistency.NO_MATCH;
                boolean hasEditOrShow = rolesByFn.values().stream().anyMatch(r -> r != null && (r.hasEdit || r.hasShow));
                boolean hasSizeOffset = layout != null && layout.sizeOffset != null;
                if (sizeMismatch && hasEditOrShow && hasSizeOffset) {
                    Function anyFn = pickAnyFunction(rolesByFn);
                    Address callsite = callsiteForFn(rolesByFn, anyFn);
                    String summary = "size 字段与使用方式不一致（可能存在错误的长度源）";
                    String evidence = String.format(Locale.ROOT,
                            "sizeConsistency=%s sizeOffset=%s",
                            closure.sizeConsistency,
                            layout.sizeOffset.absoluteOffset);
                    String impact = "可能导致长度检查/长度使用与真实 size 脱节，增加 OOB 风险。";
                    findings.add(new Finding(registry, anyFn,
                            FindingType.SIZE_FIELD_MISMATCH,
                            Severity.MED,
                            summary,
                            buildExplanation(anyFn, registry, null, evidence, impact),
                            closure.confidence,
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }
            }

            // 7.2a Length underflow (all entry kinds, facts-only)
            for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                Function fn = e.getKey();
                FnRoleSummary rs = e.getValue();
                if (fn == null || rs == null || rs.editHits.isEmpty()) {
                    continue;
                }
                GuardFacts gf = guardsByFn.get(fn);

                for (FunctionRoleFacts.EditHit eh : rs.editHits) {
                    if (eh == null || eh.lenExpr == null) {
                        continue;
                    }
                    boolean wrapperExcludesZero = eh.wrapperLenGuardSemantics == LenGuardSemantics.EXCLUDES_ZERO
                            || eh.wrapperLenNonZeroGuarded;
                    boolean sizeZeroAllowed = (gf == null || !gf.sizeNonZeroGuard) && !wrapperExcludesZero;
                    if (!sizeZeroAllowed) {
                        continue;
                    }
                    if (!eh.lenUserControlled) {
                        continue;
                    }
                    Address callsite = eh.callsite != null ? eh.callsite : callsiteForFn(rolesByFn, fn);
                    UnderflowCandidate cand = detectUnderflowFromAlloc(eh.lenExpr, rs.allocHits);
                    if (cand == null || cand.subConst <= 0) {
                        continue;
                    }
                    if (!cand.sizeUserControlled) {
                        continue;
                    }
                    Severity sev = isUnsignedWriteApi(eh.writeApi) ? Severity.HIGH : Severity.MED;
                    String summary = "写长度存在下溢回绕风险（size - k），可能触发超长写入";
                    String evidence = String.format(Locale.ROOT,
                            "len_from_input=%s size_from_input=%s subConst=%d sizeNonZeroGuard=%s api=%s",
                            eh.lenUserControlled ? "true" : "false",
                            cand.sizeUserControlled ? "true" : "false",
                            cand.subConst,
                            gf != null ? String.valueOf(gf.sizeNonZeroGuard) : "?",
                            eh.writeApi != null ? eh.writeApi : "?");
                    String impact = "当 size==0 时，size-k 发生下溢导致写入长度变为大整数，可能造成 OOB 写。";
                    findings.add(new Finding(registry, fn,
                            FindingType.SIZE_UNDERFLOW_POSSIBLE,
                            sev,
                            summary,
                            buildExplanation(fn, registry, rs, evidence, impact),
                            bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }
            }

            // 7.2a2 Off-by-null (facts-only, same function)
            for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                Function fn = e.getKey();
                FnRoleSummary rs = e.getValue();
                if (fn == null || rs == null || rs.editHits.isEmpty()) {
                    continue;
                }
                for (FunctionRoleFacts.EditHit eh : rs.editHits) {
                    if (eh == null || eh.nullWriteKind == NullWriteKind.NONE) {
                        continue;
                    }
                    if (eh.nullWriteProof == ProofResult.PROVED_SAFE) {
                        continue;
                    }
                    if (!(eh.lenUserControlled || rs.anyAllocSizeUserControlled || isEditLenCoupledToSidecarSize(registry, fn))) {
                        continue;
                    }
                    if (eh.lenExpr == null) {
                        continue;
                    }
                    NullWriteEval eval = nullWriteOobAgainstAllocHits(eh.nullWriteKind, eh.lenExpr, rs.allocHits);
                    if (eh.nullWriteProof == ProofResult.PROVED_OOB) {
                        eval = new NullWriteEval(true, eval != null && eval.sizeUserControlled);
                    }
                    if (eval == null || !eval.oob) {
                        continue;
                    }
                    Address callsite = eh.callsite != null ? eh.callsite : callsiteForFn(rolesByFn, fn);
                    String summary = "存在 off-by-null 越界写入风险（仅写入 NUL 字节）";
                    String evidence = String.format(Locale.ROOT,
                            "nullWriteKind=%s source=%s proof=%s len_from_input=%s size_from_input=%s",
                            eh.nullWriteKind,
                            eh.nullWriteSource,
                            eh.nullWriteProof,
                            eh.lenUserControlled ? "true" : "false",
                            eval.sizeUserControlled ? "true" : "false");
                    String impact = "当写入位置恰好越过 chunk 边界时，可能影响相邻元数据/指针低字节。";
                    Severity sev = eh.nullWriteQuality != null && eh.nullWriteQuality.confidence == EvidenceQuality.Confidence.WEAK
                            ? Severity.MED
                            : Severity.HIGH;
                    findings.add(new Finding(registry, fn,
                            FindingType.OOB_NULL_WRITE_POSSIBLE,
                            sev,
                            summary,
                            buildExplanation(fn, registry, rs, evidence, impact),
                            bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }
            }

            // 7.2b Size/nbytes findings
            // PTR_ARRAY now prefers sink-level write proof. SHOW/read sinks will use a separate
            // read-side contract/proof path, because "read past object boundary" and
            // "write past object boundary" are different semantics even if they share len/size facts.
            if (registry.entryKind == HeapRegistry.EntryKind.PTR_ARRAY) {
                for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                    Function fn = e.getKey();
                    FnRoleSummary rs = e.getValue();
                    if (fn == null || rs == null || rs.editHits == null || rs.editHits.isEmpty()) {
                        continue;
                    }
                    for (FunctionRoleFacts.EditHit eh : rs.editHits) {
                        if (eh == null) {
                            continue;
                        }
                        if (isWrapperOnlyEditHit(eh) && hasConcreteEditSinkElsewhere(rolesByFn, fn)) {
                            continue;
                        }
                        if (rs.roles.contains(FunctionRoleFacts.Role.ALLOC) && isLenCoupledToAllocSize(rs)
                                && eh.allocLenRelation != FunctionRoleFacts.AllocLenRelation.PLUS_CONST) {
                            continue;
                        }
                        HeapSinkKey sinkKey = HeapSinkKey.forEdit(fn, eh);
                        FunctionRoleFacts.AllocLenRelation allocRel = resolveFreshAllocInitRelation(eh, rs);
                        if (allocRel == FunctionRoleFacts.AllocLenRelation.EXACT
                                || allocRel == FunctionRoleFacts.AllocLenRelation.MINUS_CONST
                                || allocRel == FunctionRoleFacts.AllocLenRelation.UNKNOWN) {
                            continue;
                        }
                        if (isLenCoupledToAllocSize(eh, contractResult)
                                && allocRel != FunctionRoleFacts.AllocLenRelation.PLUS_CONST) {
                            continue;
                        }
                        if (isEditLenCoupledToSidecarSize(registry, fn)) {
                            continue;
                        }
                        HeapProofResult proof = writeProofs.get(sinkKey);
                        if (proof != null && proof.verdict == HeapProofResult.Verdict.PROVED_SAFE) {
                            continue;
                        }

                        Address callsite = eh.callsite != null ? eh.callsite : callsiteForFn(rolesByFn, fn);
                        if (proof != null && (proof.verdict == HeapProofResult.Verdict.PROVED_OOB ||
                                proof.verdict == HeapProofResult.Verdict.POSSIBLE_OOB)) {
                            String summary = proof.verdict == HeapProofResult.Verdict.PROVED_OOB
                                    ? "写路径已证明存在越界写（sink 级约束）"
                                    : "写路径可能存在越界写（sink 级约束未闭环）";
                            String evidence = String.format(Locale.ROOT,
                                    "role=EDIT entryKind=%s verdict=%s reason=%s proof=%s",
                                    registry.entryKind,
                                    proof.verdict,
                                    proof.reason,
                                    proof.proof);
                            String impact = "写 API 的长度可能超过 chunk 实际大小，导致 OOB 写。";
                            findings.add(new Finding(registry, fn,
                                    FindingType.OOB_WRITE_POSSIBLE,
                                    Severity.HIGH,
                                    summary,
                                    buildExplanation(fn, registry, rs, evidence, impact),
                                    bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                                    callsite));
                            mark(hasHighOrMed, registry, true);
                            continue;
                        }

                        if (eh.lenExpr == null || eh.lenExpr.isConstant()) {
                            continue;
                        }
                        if (hasSinkBoundGuard(sinkGuardContracts.get(sinkKey))) {
                            continue;
                        }

                        String summary = "写路径可能存在越界写（回退到旧启发式）";
                        String evidence = String.format(Locale.ROOT,
                                "role=EDIT entryKind=%s lenConst=false sinkProof=%s",
                                registry.entryKind,
                                proof != null ? proof.verdict : "UNKNOWN");
                        String impact = "写 API 的长度可能超过 chunk 实际大小，导致 OOB 写。";
                        findings.add(new Finding(registry, fn,
                                FindingType.OOB_WRITE_POSSIBLE,
                                Severity.HIGH,
                                summary,
                                buildExplanation(fn, registry, rs, evidence, impact),
                                bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                                callsite));
                        mark(hasHighOrMed, registry, true);
                    }
                }

                for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                    Function fn = e.getKey();
                    FnRoleSummary rs = e.getValue();
                    if (fn == null || rs == null || rs.showHits == null || rs.showHits.isEmpty()) {
                        continue;
                    }
                    for (FunctionRoleFacts.ShowHit sh : rs.showHits) {
                        if (sh == null) {
                            continue;
                        }
                        HeapSinkKey sinkKey = HeapSinkKey.forShow(fn, sh);
                        if (isLenCoupledToAllocSize(sh, contractResult)) {
                            continue;
                        }
                        if (isShowLenCoupledToSidecarSize(registry, fn)) {
                            continue;
                        }
                        HeapProofResult proof = readProofs.get(sinkKey);
                        if (proof != null && proof.verdict == HeapProofResult.Verdict.PROVED_SAFE) {
                            continue;
                        }

                        Address callsite = sh.callsite != null ? sh.callsite : callsiteForFn(rolesByFn, fn);
                        if (proof != null && (proof.verdict == HeapProofResult.Verdict.PROVED_OOB ||
                                proof.verdict == HeapProofResult.Verdict.POSSIBLE_OOB)) {
                            String summary = proof.verdict == HeapProofResult.Verdict.PROVED_OOB
                                    ? "读路径已证明存在越界读（sink 级约束）"
                                    : "读路径可能存在越界读（sink 级约束未闭环）";
                            String evidence = String.format(Locale.ROOT,
                                    "role=SHOW entryKind=%s verdict=%s reason=%s proof=%s",
                                    registry.entryKind,
                                    proof.verdict,
                                    proof.reason,
                                    proof.proof);
                            String impact = "读 API 的长度可能超过 chunk 实际大小，导致 OOB 读/信息泄露。";
                            findings.add(new Finding(registry, fn,
                                    FindingType.OOB_READ_POSSIBLE,
                                    Severity.HIGH,
                                    summary,
                                    buildExplanation(fn, registry, rs, evidence, impact),
                                    bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                                    callsite));
                            mark(hasHighOrMed, registry, true);
                            continue;
                        }

                        if (sh.lenExpr == null || sh.lenExpr.isConstant()) {
                            continue;
                        }
                        if (hasSinkBoundGuard(sinkGuardContracts.get(sinkKey))) {
                            continue;
                        }

                        String summary = "读路径可能存在越界读（回退到旧启发式）";
                        String evidence = String.format(Locale.ROOT,
                                "role=SHOW entryKind=%s lenConst=false sinkProof=%s",
                                registry.entryKind,
                                proof != null ? proof.verdict : "UNKNOWN");
                        String impact = "读 API 的长度可能超过 chunk 实际大小，导致 OOB 读/信息泄露。";
                        findings.add(new Finding(registry, fn,
                                FindingType.OOB_READ_POSSIBLE,
                                Severity.HIGH,
                                summary,
                                buildExplanation(fn, registry, rs, evidence, impact),
                                bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                                callsite));
                        mark(hasHighOrMed, registry, true);
                    }
                }
            } else if (registry.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
                for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
                    Function fn = e.getKey();
                    FnRoleSummary rs = e.getValue();
                    if (fn == null || rs == null) {
                        continue;
                    }
                    Address callsite = callsiteForFn(rolesByFn, fn);
                    if (!rs.hasEdit || !rs.anyLenNonConst) {
                        continue;
                    }

                    // If the write length is derived from the malloc size inside this function
                    // (e.g., create path reads exactly the allocated size), do not flag OOB here.
                    if (isLenCoupledToAllocSize(rs)) {
                        continue;
                    }

                    // PTR_ARRAY improvement: if len is coupled to a per-index size sidecar table
                    // (sizeTable[idx]) inferred from ALLOC, suppress this conservative OOB.
                    if (isEditLenCoupledToSidecarSize(registry, fn)) {
                        continue;
                    }

                    GuardFacts gf = guardsByFn.get(fn);
                    boolean hasAnySizeGuard = gf != null &&
                            (gf.sizeGuard != GuardFacts.GuardStrength.NONE || gf.nbytesGuard != GuardFacts.GuardStrength.NONE);
                    if (hasAnySizeGuard) {
                        continue;
                    }

                    String summary = "写路径可能存在越界写（长度为变量且未观察到 size/nbytes 约束）";
                    String evidence = String.format(Locale.ROOT,
                            "role=EDIT entryKind=%s lenConst=false sizeGuard=%s nbytesGuard=%s",
                            registry.entryKind,
                            gf != null ? gf.sizeGuard : "?",
                            gf != null ? gf.nbytesGuard : "?");
                    String impact = "写 API 的长度可能超过 chunk 实际大小，导致 OOB 写。";
                    findings.add(new Finding(registry, fn,
                            FindingType.OOB_WRITE_POSSIBLE,
                            Severity.HIGH,
                            summary,
                            buildExplanation(fn, registry, rs, evidence, impact),
                            bestQuality(rs.bestEvidence, closure != null ? closure.confidence : null),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }
            }

            // 7.3 Lifecycle findings (best-effort, facts-only conservative)
            // Note: We do not do path reachability proofs; suppress when evidence is weak.
            boolean hasDeleteRole = rolesByFn.values().stream().anyMatch(r -> r != null && r.hasDelete);
            boolean hasEditOrShowRole = rolesByFn.values().stream().anyMatch(r -> r != null && (r.hasEdit || r.hasShow));
            if (hasDeleteRole && hasEditOrShowRole && closure != null) {
                boolean hasAnyPtrGuard = guardsByFn.values().stream().anyMatch(g -> g != null && g.ptrNonNullGuard != GuardFacts.GuardStrength.NONE);
                boolean hasAnyUsedGuard = guardsByFn.values().stream().anyMatch(g -> g != null && g.usedGuard != GuardFacts.GuardStrength.NONE);

                // 7.3.1 UAF possible: delete exists + used stability/guard weak
                // Integration: Unified with existing dangling-pointer UAF detection.
                // Priority: (1) dangling-slot evidence (DanglingPointerAnalyzer), (2) closure heuristic.
                HeapDanglingSlotEvidence.Summary slotEv = danglingSlotEvidence.get(registry);
                boolean observedFreeForRegistry = slotEv != null && slotEv.observed();
                boolean danglingSlotObserved = slotEv != null && slotEv.hasDanglingSlot();

                // Prefer the existing dangling-slot logic when we have direct evidence.
                // If it observed frees but did NOT observe a dangling slot, suppress UAF here.
                // The DanglingPointerAnalyzer already analyzed free-call sites + pointer slices,
                // so we trust its decision over the closure heuristic.
                boolean shouldReportUaf;
                if (observedFreeForRegistry) {
                    shouldReportUaf = danglingSlotObserved;
                } else {
                    // Fallback to the closure/guard heuristic when we don't have free-call evidence.
                    shouldReportUaf = (!closure.usedFieldStable || !hasAnyUsedGuard);
                }

                if (shouldReportUaf) {
                    Severity sev;
                    if (!hasAnyPtrGuard && !hasAnyUsedGuard) {
                        sev = Severity.HIGH;
                    } else {
                        sev = Severity.MED;
                    }

                    Function anyFn = pickAnyFunction(rolesByFn);
                    Address callsite = callsiteForFn(rolesByFn, anyFn);
                    String summary = "可能存在 UAF 风险（delete 后缺少 used/ptr 有效约束）";
                    String evidence = String.format(Locale.ROOT,
                            "deletePresent=true usedFieldStable=%s hasUsedGuard=%s hasPtrGuard=%s danglingSlotEvidence=%s",
                            closure.usedFieldStable,
                            hasAnyUsedGuard,
                            hasAnyPtrGuard,
                            slotEv != null ? slotEv.toString() : "<none>");
                    String impact = "释放后对象仍可能被 edit/show 路径访问，导致 UAF。";
                    findings.add(new Finding(registry, anyFn,
                            FindingType.UAF_POSSIBLE,
                            sev,
                            summary,
                            buildExplanation(anyFn, registry, null, evidence, impact),
                            bestQuality(closure.confidence, strongestGuardEvidence(guardsByFn.values())),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }

                // 7.3.2 Double free: evidence of delete-in-loop + no used guard
                boolean deleteInLoop = rolesByFn.values().stream().anyMatch(r -> r != null && r.deleteInLoop);
                if (deleteInLoop && !hasAnyUsedGuard) {
                    Function anyFn = pickAnyFunction(rolesByFn);
                    Address callsite = callsiteForFn(rolesByFn, anyFn);
                    String summary = "可能存在 double free 风险（delete 可重复触发且缺少 used guard）";
                    String evidence = "deleteInLoop=true hasUsedGuard=false";
                    String impact = "同一 slot 可能被重复 free，触发 double free。";
                    findings.add(new Finding(registry, anyFn,
                            FindingType.DOUBLE_FREE_POSSIBLE,
                            Severity.HIGH,
                            summary,
                            buildExplanation(anyFn, registry, null, evidence, impact),
                            bestQuality(closure.confidence, strongestGuardEvidence(guardsByFn.values())),
                            callsite));
                    mark(hasHighOrMed, registry, true);
                }
            }

            // 7.4 PTR_ARRAY-only simplified rules
            if (registry.entryKind == HeapRegistry.EntryKind.PTR_ARRAY && closure != null) {
                boolean idxRisk = hasIdxHighOrMed.getOrDefault(registry, false);
                if (closure.implicitKind == SemanticClosureResult.ImplicitGuardKind.PTR_ONLY && !idxRisk) {
                    Function anyFn = pickAnyFunction(rolesByFn);
                    Address callsite = callsiteForFn(rolesByFn, anyFn);
                    String summary = "仅观察到 ptr gate（弱隐式），建议不要当作完整安全保证";
                    String evidence = "implicitKind=PTR_ONLY";
                    String impact = "可能仍然存在 idx/OOB 相关风险，需要更强 guard 才能降低不确定性。";
                    findings.add(new Finding(registry, anyFn,
                            FindingType.IMPLICIT_GUARD_ONLY,
                            Severity.INFO,
                            summary,
                            buildExplanation(anyFn, registry, null, evidence, impact),
                            closure.confidence,
                            callsite));
                }
            }

            // Step 7.0 false-positive suppression (must happen before adding context-only INFO)
            if (closure != null
                    && closure.hasEffectiveGuard
                    && closure.guardSource == SemanticClosureResult.GuardSource.IMPLICIT
                    && closure.implicitKind == SemanticClosureResult.ImplicitGuardKind.SIZE_USED
                    && !hasIdxHighOrMed.getOrDefault(registry, false)) {
                // Only allow INFO IMPLICIT_GUARD_ONLY; suppress HIGH/MED and other INFO.
                findings.removeIf(f -> Objects.equals(f.registry, registry) && f.type != FindingType.IMPLICIT_GUARD_ONLY);

                if (findings.stream().noneMatch(f -> Objects.equals(f.registry, registry) && f.type == FindingType.IMPLICIT_GUARD_ONLY)) {
                    Function anyFn = pickAnyFunction(roleByRegistryFn.getOrDefault(registry, Map.of()));
                    Address callsite = callsiteForFn(roleByRegistryFn.getOrDefault(registry, Map.of()), anyFn);
                    String summary = "存在 SIZE_USED 隐式 guard（闭环），按规则抑制高/中危误报";
                    String evidence = "guardSource=IMPLICIT implicitKind=SIZE_USED hasEffectiveGuard=true";
                    String impact = "在未命中 idx 高风险前提下，仅输出信息型提示。";
                    findings.add(new Finding(registry, anyFn,
                            FindingType.IMPLICIT_GUARD_ONLY,
                            Severity.INFO,
                            summary,
                            buildExplanation(anyFn, registry, null, evidence, impact),
                            closure.confidence,
                            callsite));
                }

                // Mark as no HIGH/MED for this registry after suppression.
                hasHighOrMed.put(registry, false);
            }

            // 7.5 Context dependent (INFO): only if no HIGH/MED remains
            boolean hasHM = findings.stream().anyMatch(f -> Objects.equals(f.registry, registry) && (f.severity == Severity.HIGH || f.severity == Severity.MED));
            if (!hasHM && closure != null && closure.guardSource == SemanticClosureResult.GuardSource.CONTEXT) {
                Function anyFn = pickAnyFunction(rolesByFn);
                Address callsite = callsiteForFn(rolesByFn, anyFn);
                String summary = "guard 依赖上下文（未观察到充分显式/隐式约束）";
                String evidence = "guardSource=CONTEXT";
                String impact = "安全性可能依赖外层调度/全局不变量，建议人工复核调用路径。";
                findings.add(new Finding(registry, anyFn,
                        FindingType.CONTEXT_DEPENDENT_GUARD,
                        Severity.INFO,
                        summary,
                        buildExplanation(anyFn, registry, null, evidence, impact),
                        closure.confidence,
                        callsite));
            }
        }

        findings.removeIf(f -> f != null
                && f.severity == Severity.INFO
                && (f.type == FindingType.IMPLICIT_GUARD_ONLY || f.type == FindingType.CONTEXT_DEPENDENT_GUARD)
                && findings.stream().anyMatch(other -> other != null
                && Objects.equals(other.registry, f.registry)
                && (other.severity == Severity.HIGH || other.severity == Severity.MED)));

        findings.removeIf(f -> f != null
                && f.type == FindingType.IDX_GUARD_INCONSISTENT
                && findings.stream().anyMatch(other -> other != null
                && other != f
                && Objects.equals(other.registry, f.registry)
                && Objects.equals(other.fn, f.fn)
                && other.type != FindingType.IDX_GUARD_INCONSISTENT
                && (other.severity == Severity.HIGH || other.severity == Severity.MED)));

        // Make output stable-ish for debug: registry name, then fn, then type.
        findings.sort(Comparator
                .comparing((Finding f) -> f.registry != null ? String.valueOf(f.registry.baseName) : "")
                .thenComparing(f -> f.fn != null ? f.fn.getName() : "")
                .thenComparing(f -> f.type != null ? f.type.name() : ""));

        return List.copyOf(findings);
    }

    private static List<HeapRegistry> mergeRegistries(List<HeapRegistry> registries,
                                                      Map<HeapRegistry, Map<Function, FnRoleSummary>> roleByRegistryFn,
                                                      Map<HeapRegistry, Map<Function, GuardFacts>> guardByRegistryFn,
                                                      Map<HeapRegistry, LayoutGuess> layoutByRegistry,
                                                      Map<HeapRegistry, SemanticClosureResult> closureByRegistry,
                                                      Map<HeapRegistry, HeapDanglingSlotEvidence.Summary> danglingSlotEvidence) {
        Set<HeapRegistry> merged = new LinkedHashSet<>();
        if (registries != null) {
            merged.addAll(registries);
        }
        if (roleByRegistryFn != null) {
            merged.addAll(roleByRegistryFn.keySet());
        }
        if (guardByRegistryFn != null) {
            merged.addAll(guardByRegistryFn.keySet());
        }
        if (layoutByRegistry != null) {
            merged.addAll(layoutByRegistry.keySet());
        }
        if (closureByRegistry != null) {
            merged.addAll(closureByRegistry.keySet());
        }
        if (danglingSlotEvidence != null) {
            merged.addAll(danglingSlotEvidence.keySet());
        }
        return new ArrayList<>(merged);
    }

    private static final class FnRoleSummary {
        final Set<FunctionRoleFacts.Role> roles = EnumSet.noneOf(FunctionRoleFacts.Role.class);
        boolean hasEdit;
        boolean hasShow;
        boolean hasDelete;
        boolean hasEditOrDelete;
        boolean hasRiskyIdxTransform;
        boolean hasUserControlledIdx;
        boolean deleteInLoop;
        boolean anyLenNonConst;
        boolean anyLenUserControlled;
        final List<Varnode> allocSizeExprs = new ArrayList<>();
        final List<Varnode> editLenExprs = new ArrayList<>();
        final List<Varnode> showLenExprs = new ArrayList<>();
        final List<FunctionRoleFacts.EditHit> editHits = new ArrayList<>();
        final List<FunctionRoleFacts.ShowHit> showHits = new ArrayList<>();
        final List<FunctionRoleFacts.AllocHit> allocHits = new ArrayList<>();
        boolean anyAllocSizeUserControlled;
        EvidenceQuality bestEvidence = EvidenceQuality.unresolved();
        String riskyTransformKinds = "";
        Address representativeCallsite;
    }

    private static boolean isLenCoupledToAllocSize(FnRoleSummary rs) {
        if (rs == null || rs.allocSizeExprs.isEmpty() || rs.editLenExprs.isEmpty()) {
            return false;
        }
        for (Varnode len : rs.editLenExprs) {
            if (len == null) {
                continue;
            }
            for (Varnode sz : rs.allocSizeExprs) {
                if (sz == null) {
                    continue;
                }
                if (isTransparentDerived(len, sz) || isTransparentDerived(sz, len)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isLenCoupledToAllocSize(FunctionRoleFacts.EditHit eh,
                                                   HeapContractBuilder.Result contractResult) {
        if (eh == null || contractResult == null) {
            return false;
        }
        for (Map.Entry<HeapSinkKey, HeapWriteContract> e : contractResult.writeContracts.entrySet()) {
            HeapSinkKey key = e.getKey();
            HeapWriteContract wc = e.getValue();
            if (key == null || wc == null || wc.lenExpr == null || eh.callsite == null || eh.registry == null) {
                continue;
            }
            if (!eh.registry.equals(key.registry) || !eh.callsite.equals(key.sinkCallsite)) {
                continue;
            }
            HeapObjectContract oc = contractResult.objectContracts.get(key);
            return oc != null && oc.objectSizeExpr != null && HeapContractSupport.relates(wc.lenExpr, oc.objectSizeExpr);
        }
        return false;
    }

    private static FunctionRoleFacts.AllocLenRelation resolveFreshAllocInitRelation(FunctionRoleFacts.EditHit eh, FnRoleSummary rs) {
        if (eh == null || rs == null || eh.registry == null || eh.idxExpr == null || eh.lenExpr == null) {
            return FunctionRoleFacts.AllocLenRelation.NONE;
        }
        if (eh.freshAllocInitLike && eh.allocLenRelation != null && eh.allocLenRelation != FunctionRoleFacts.AllocLenRelation.NONE) {
            return eh.allocLenRelation;
        }
        if (rs.allocHits == null || rs.allocHits.isEmpty()) {
            return FunctionRoleFacts.AllocLenRelation.NONE;
        }
        for (FunctionRoleFacts.AllocHit ah : rs.allocHits) {
            if (ah == null || ah.registry == null || ah.idxExpr == null || ah.allocSizeExpr == null) {
                continue;
            }
            if (!eh.registry.equals(ah.registry)) {
                continue;
            }
            if (!HeapContractSupport.relates(eh.idxExpr, ah.idxExpr)) {
                continue;
            }
            FunctionRoleFacts.AllocLenRelation rel = classifyAllocLenRelation(eh.lenExpr, ah.allocSizeExpr);
            if (rel != FunctionRoleFacts.AllocLenRelation.NONE) {
                return rel;
            }
        }
        return FunctionRoleFacts.AllocLenRelation.NONE;
    }

    private static boolean isLenCoupledToAllocSize(FunctionRoleFacts.ShowHit sh,
                                                   HeapContractBuilder.Result contractResult) {
        if (sh == null || contractResult == null) {
            return false;
        }
        for (Map.Entry<HeapSinkKey, HeapReadContract> e : contractResult.readContracts.entrySet()) {
            HeapSinkKey key = e.getKey();
            HeapReadContract rc = e.getValue();
            if (key == null || rc == null || rc.lenExpr == null || sh.callsite == null || sh.registry == null) {
                continue;
            }
            if (!sh.registry.equals(key.registry) || !sh.callsite.equals(key.sinkCallsite)) {
                continue;
            }
            HeapObjectContract oc = contractResult.objectContracts.get(key);
            return oc != null && oc.objectSizeExpr != null && HeapContractSupport.relates(rc.lenExpr, oc.objectSizeExpr);
        }
        return false;
    }

    private static boolean hasSinkBoundGuard(List<HeapGuardContract> guards) {
        if (guards == null || guards.isEmpty()) {
            return false;
        }
        for (HeapGuardContract g : guards) {
            if (g == null) {
                continue;
            }
            if (g.kind == HeapGuardContract.Kind.LEN_LE_OBJECT_SIZE &&
                    g.dominatesSink &&
                    g.directlyRelatesToSink &&
                    g.strength != GuardFacts.GuardStrength.NONE) {
                return true;
            }
        }
        return false;
    }

    private static boolean isWrapperOnlyEditHit(FunctionRoleFacts.EditHit eh) {
        return eh != null && eh.derefLevel <= 1 && eh.lenExpr == null;
    }

    private static boolean hasConcreteEditSinkElsewhere(Map<Function, FnRoleSummary> rolesByFn, Function currentFn) {
        if (rolesByFn == null || rolesByFn.isEmpty()) {
            return false;
        }
        for (Map.Entry<Function, FnRoleSummary> entry : rolesByFn.entrySet()) {
            Function fn = entry.getKey();
            FnRoleSummary rs = entry.getValue();
            if (fn == null || rs == null || fn.equals(currentFn) || rs.editHits == null) {
                continue;
            }
            for (FunctionRoleFacts.EditHit candidate : rs.editHits) {
                if (candidate != null && (candidate.derefLevel >= 2 || candidate.lenExpr != null)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isTransparentDerived(Varnode expr, Varnode base) {
        return isTransparentDerived(expr, base, 6, new HashSet<>());
    }

    private static boolean isTransparentDerived(Varnode expr, Varnode base, int depth, Set<Varnode> seen) {
        if (expr == null || base == null || depth < 0 || !seen.add(expr)) {
            return false;
        }
        if (expr.equals(base) || sameStorage(expr, base)) {
            return true;
        }
        PcodeOp def = expr.getDef();
        if (def == null) {
            return false;
        }
        int opc = def.getOpcode();
        if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT ||
                opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE) {
            return isTransparentDerived(def.getInput(def.getNumInputs() - 1), base, depth - 1, seen);
        }
        return false;
    }

    private static boolean sameStorage(Varnode a, Varnode b) {
        if (a == null || b == null || a.getSize() != b.getSize()) {
            return false;
        }
        HighVariable ha = a.getHigh();
        HighVariable hb = b.getHigh();
        if (ha != null && hb != null && ha == hb) {
            return true;
        }
        Address aa = a.getAddress();
        Address bb = b.getAddress();
        if (aa == null || bb == null || aa.getAddressSpace() == null || bb.getAddressSpace() == null) {
            return false;
        }
        if (aa.equals(bb)) {
            return true;
        }
        if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
            return aa.getOffset() == bb.getOffset();
        }
        return false;
    }

    private static boolean isEditLenCoupledToSidecarSize(HeapRegistry registry, Function fn) {
        return isLenCoupledToSidecarSize(registry, fn, HeapPtrArraySidecarAnalyzer.META_LEN_COUPLED_EDIT_FNS);
    }

    private static boolean isShowLenCoupledToSidecarSize(HeapRegistry registry, Function fn) {
        return isLenCoupledToSidecarSize(registry, fn, HeapPtrArraySidecarAnalyzer.META_LEN_COUPLED_SHOW_FNS);
    }

    private static Long registryCapacity(HeapRegistry registry) {
        if (registry == null || registry.metadata == null) {
            return null;
        }
        Object raw = registry.metadata.get(HeapRegistry.META_ENTRY_CAPACITY_HINT);
        if (raw instanceof Number n) {
            long v = n.longValue();
            return v > 0 ? v : null;
        }
        return null;
    }

    private static Long fallbackRegistryCapacity(Map<Function, GuardFacts> guardsByFn,
                                                 Map<Function, FnRoleSummary> rolesByFn) {
        if (guardsByFn == null || guardsByFn.isEmpty()) {
            return null;
        }
        Long best = null;
        for (Map.Entry<Function, GuardFacts> entry : guardsByFn.entrySet()) {
            Function fn = entry.getKey();
            GuardFacts gf = entry.getValue();
            FnRoleSummary rs = rolesByFn != null ? rolesByFn.get(fn) : null;
            if (gf == null || gf.idxUpperBoundConst == null || gf.idxUpperBoundConst < 0 || rs == null) {
                continue;
            }
            if (rs.roles.contains(FunctionRoleFacts.Role.ALLOC)) {
                continue;
            }
            if (!(rs.hasEdit || rs.hasShow || rs.hasDelete)) {
                continue;
            }
            long inferred = gf.idxUpperBoundConst + 1L;
            best = best == null ? inferred : Math.max(best, inferred);
        }
        return best;
    }

    private static boolean isLenCoupledToSidecarSize(HeapRegistry registry,
                                                     Function fn,
                                                     String metadataKey) {
        if (registry == null || fn == null || fn.getEntryPoint() == null || registry.metadata == null) {
            return false;
        }
        Object o = registry.metadata.get(metadataKey);
        if (!(o instanceof Set<?> s)) {
            return false;
        }
        long ep = fn.getEntryPoint().getOffset();
        return s.contains(ep);
    }

    private static Address callsiteForFn(Map<Function, FnRoleSummary> rolesByFn, Function fn) {
        if (rolesByFn == null || fn == null) {
            return null;
        }
        FnRoleSummary rs = rolesByFn.get(fn);
        return rs != null ? rs.representativeCallsite : null;
    }

    private static Map<HeapRegistry, SemanticClosureResult> indexClosure(List<SemanticClosureResult> closures) {
        Map<HeapRegistry, SemanticClosureResult> m = new HashMap<>();
        if (closures == null) {
            return m;
        }
        for (SemanticClosureResult r : closures) {
            if (r == null || r.registry == null) {
                continue;
            }
            m.putIfAbsent(r.registry, r);
        }
        return m;
    }

    private static Map<HeapRegistry, LayoutGuess> indexLayout(List<LayoutGuess> layouts) {
        Map<HeapRegistry, LayoutGuess> m = new HashMap<>();
        if (layouts == null) {
            return m;
        }
        for (LayoutGuess lg : layouts) {
            if (lg == null || lg.registry == null) {
                continue;
            }
            m.putIfAbsent(lg.registry, lg);
        }
        return m;
    }

    private static Map<HeapRegistry, Map<Function, GuardFacts>> indexGuards(List<GuardFacts> guards) {
        Map<HeapRegistry, Map<Function, GuardFacts>> m = new HashMap<>();
        if (guards == null) {
            return m;
        }
        for (GuardFacts gf : guards) {
            if (gf == null || gf.registry == null || gf.function == null) {
                continue;
            }
            m.computeIfAbsent(gf.registry, k -> new HashMap<>()).putIfAbsent(gf.function, gf);
        }
        return m;
    }

    private static Map<HeapRegistry, Map<Function, FnRoleSummary>> indexRoles(List<FunctionRoleFacts> roleFacts) {
        Map<HeapRegistry, Map<Function, FnRoleSummary>> m = new HashMap<>();
        if (roleFacts == null) {
            return m;
        }
        for (FunctionRoleFacts frf : roleFacts) {
            if (frf == null || frf.fn == null || frf.hits == null) {
                continue;
            }
            Function fn = frf.fn;
            for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                if (hit == null || hit.registry() == null) {
                    continue;
                }
                HeapRegistry reg = hit.registry();
                FnRoleSummary rs = m.computeIfAbsent(reg, k -> new HashMap<>())
                        .computeIfAbsent(fn, k -> new FnRoleSummary());

                rs.roles.add(hit.role());
                rs.hasEdit = rs.roles.contains(FunctionRoleFacts.Role.EDIT);
                rs.hasShow = rs.roles.contains(FunctionRoleFacts.Role.SHOW);
                rs.hasDelete = rs.roles.contains(FunctionRoleFacts.Role.DELETE);
                rs.hasEditOrDelete = rs.roles.contains(FunctionRoleFacts.Role.EDIT) || rs.roles.contains(FunctionRoleFacts.Role.DELETE);

                rs.bestEvidence = bestQuality(rs.bestEvidence, hit.evidenceQuality());
                if (rs.representativeCallsite == null && hit.callsite() != null) {
                    rs.representativeCallsite = hit.callsite();
                }

                // idx transform risk evidence (facts-only)
                IndexTransform t = hit.idxTransform();
                if (t != null) {
                    IndexTransform.Kind k = t.kind;
                    if (k == IndexTransform.Kind.ADD_CONST || k == IndexTransform.Kind.AND_MASK || k == IndexTransform.Kind.CAST) {
                        rs.hasRiskyIdxTransform = true;
                        rs.riskyTransformKinds = mergeKinds(rs.riskyTransformKinds, k.name());
                    }
                }

                IndexOrigin o = hit.idxOrigin();
                if (o != null && o.fromInput) {
                    rs.hasUserControlledIdx = true;
                }

                // delete-in-loop as weak evidence of multiple free reachability
                if (hit.role() == FunctionRoleFacts.Role.DELETE && hit.controlFlow() != null && hit.controlFlow().inLoop) {
                    rs.deleteInLoop = true;
                }

                // show/edit len constness (facts-only; no dataflow)
                if (hit instanceof FunctionRoleFacts.ShowHit) {
                    FunctionRoleFacts.ShowHit sh = (FunctionRoleFacts.ShowHit) hit;
                    if (sh.lenExpr != null) {
                        rs.showLenExprs.add(sh.lenExpr);
                    }
                    rs.showHits.add(sh);
                    if (sh.lenExpr != null && !sh.lenExpr.isConstant()) {
                        rs.anyLenNonConst = true;
                    }
                }
                if (hit instanceof FunctionRoleFacts.EditHit) {
                    FunctionRoleFacts.EditHit eh = (FunctionRoleFacts.EditHit) hit;
                    if (eh.lenExpr != null) {
                        rs.editLenExprs.add(eh.lenExpr);
                    }
                    rs.editHits.add(eh);
                    if (eh.lenExpr != null && !eh.lenExpr.isConstant()) {
                        rs.anyLenNonConst = true;
                    }
                    if (eh.lenUserControlled) {
                        rs.anyLenUserControlled = true;
                    }
                }

                if (hit instanceof FunctionRoleFacts.AllocHit) {
                    FunctionRoleFacts.AllocHit ah = (FunctionRoleFacts.AllocHit) hit;
                    if (ah.allocSizeExpr != null) {
                        rs.allocSizeExprs.add(ah.allocSizeExpr);
                    }
                    rs.allocHits.add(ah);
                    if (ah.allocSizeUserControlled) {
                        rs.anyAllocSizeUserControlled = true;
                    }
                }
            }
        }
        return m;
    }

    private static String mergeKinds(String existing, String add) {
        if (add == null || add.isBlank()) {
            return existing != null ? existing : "";
        }
        if (existing == null || existing.isBlank()) {
            return add;
        }
        if (existing.contains(add)) {
            return existing;
        }
        return existing + "," + add;
    }

    private static final class UnderflowCandidate {
        final long subConst;
        final boolean sizeUserControlled;

        UnderflowCandidate(long subConst, boolean sizeUserControlled) {
            this.subConst = subConst;
            this.sizeUserControlled = sizeUserControlled;
        }
    }

    private static final class NullWriteEval {
        final boolean oob;
        final boolean sizeUserControlled;

        NullWriteEval(boolean oob, boolean sizeUserControlled) {
            this.oob = oob;
            this.sizeUserControlled = sizeUserControlled;
        }
    }

    private static boolean nullWriteOobAgainstSize(NullWriteKind kind, Varnode lenExpr, Varnode sizeExpr) {
        if (kind == null || kind == NullWriteKind.NONE || lenExpr == null || sizeExpr == null) {
            return false;
        }
        boolean lenEq = isTransparentDerived(lenExpr, sizeExpr) || isTransparentDerived(sizeExpr, lenExpr);
        Long plus = detectLenPlusConst(lenExpr, sizeExpr);
        if (kind == NullWriteKind.AT_LEN) {
            return lenEq || (plus != null && plus >= 1);
        }
        if (kind == NullWriteKind.AT_LEN_MINUS1) {
            return plus != null && plus >= 1;
        }
        if (kind == NullWriteKind.AT_LEN_PLUS1) {
            if (lenEq) {
                return true;
            }
            return plus != null && plus >= -1;
        }
        return false;
    }

    private static NullWriteEval nullWriteOobAgainstAllocHits(NullWriteKind kind, Varnode lenExpr, List<FunctionRoleFacts.AllocHit> allocHits) {
        if (kind == null || kind == NullWriteKind.NONE || lenExpr == null || allocHits == null || allocHits.isEmpty()) {
            return null;
        }
        for (FunctionRoleFacts.AllocHit ah : allocHits) {
            if (ah == null || ah.allocSizeExpr == null) {
                continue;
            }
            boolean lenEq = isTransparentDerived(lenExpr, ah.allocSizeExpr) || isTransparentDerived(ah.allocSizeExpr, lenExpr);
            Long plus = detectLenPlusConst(lenExpr, ah.allocSizeExpr);
            boolean oob = false;
            if (kind == NullWriteKind.AT_LEN) {
                oob = lenEq || (plus != null && plus >= 1);
            } else if (kind == NullWriteKind.AT_LEN_MINUS1) {
                oob = plus != null && plus >= 1;
            } else if (kind == NullWriteKind.AT_LEN_PLUS1) {
                oob = lenEq || (plus != null && plus >= -1);
            }
            if (oob) {
                return new NullWriteEval(true, ah.allocSizeUserControlled);
            }
        }
        return null;
    }

    private static Long detectLenPlusConst(Varnode lenExpr, Varnode sizeExpr) {
        if (lenExpr == null || sizeExpr == null) {
            return null;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(lenExpr, 4);
        if (cur == null || cur.getDef() == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long c = constSigned(right);
            if (c != null && (isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left))) {
                return c;
            }
            c = constSigned(left);
            if (c != null && (isTransparentDerived(right, sizeExpr) || isTransparentDerived(sizeExpr, right))) {
                return c;
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long c = constSigned(right);
            if (c != null && (isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left))) {
                return -c;
            }
        }
        return null;
    }

    private static UnderflowCandidate detectUnderflowFromAlloc(Varnode lenExpr, List<FunctionRoleFacts.AllocHit> allocHits) {
        if (lenExpr == null || allocHits == null || allocHits.isEmpty()) {
            return null;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(lenExpr, 4);
        if (cur == null || cur.getDef() == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        int opc = def.getOpcode();
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long k = constPositive(right);
            if (k == null || k <= 0) {
                return null;
            }
            for (FunctionRoleFacts.AllocHit ah : allocHits) {
                if (ah == null || ah.allocSizeExpr == null) {
                    continue;
                }
                if (isTransparentDerived(left, ah.allocSizeExpr) || isTransparentDerived(ah.allocSizeExpr, left)) {
                    return new UnderflowCandidate(k, ah.allocSizeUserControlled);
                }
            }
        }
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long neg = constNegativeMagnitude(right);
            if (neg == null || neg <= 0) {
                return null;
            }
            for (FunctionRoleFacts.AllocHit ah : allocHits) {
                if (ah == null || ah.allocSizeExpr == null) {
                    continue;
                }
                if (isTransparentDerived(left, ah.allocSizeExpr) || isTransparentDerived(ah.allocSizeExpr, left)) {
                    return new UnderflowCandidate(neg, ah.allocSizeUserControlled);
                }
            }
        }
        return null;
    }

    private static FunctionRoleFacts.AllocLenRelation classifyAllocLenRelation(Varnode lenExpr, Varnode sizeExpr) {
        if (lenExpr == null || sizeExpr == null) {
            return FunctionRoleFacts.AllocLenRelation.NONE;
        }
        Varnode uLen = VarnodeFlowUtil.unwrapTransparent(lenExpr, 4);
        Varnode uSize = VarnodeFlowUtil.unwrapTransparent(sizeExpr, 4);
        if (uLen == null) {
            uLen = lenExpr;
        }
        if (uSize == null) {
            uSize = sizeExpr;
        }
        if (HeapContractSupport.relates(uLen, uSize)) {
            return FunctionRoleFacts.AllocLenRelation.EXACT;
        }
        PcodeOp def = uLen.getDef();
        if (def == null || def.getNumInputs() < 2) {
            return FunctionRoleFacts.AllocLenRelation.NONE;
        }
        Varnode in0 = VarnodeFlowUtil.unwrapTransparent(def.getInput(0), 4);
        Varnode in1 = VarnodeFlowUtil.unwrapTransparent(def.getInput(1), 4);
        if (in0 == null) {
            in0 = def.getInput(0);
        }
        if (in1 == null) {
            in1 = def.getInput(1);
        }
        switch (def.getOpcode()) {
            case PcodeOp.INT_SUB -> {
                if (HeapContractSupport.relates(in0, uSize) && in1 != null && in1.isConstant() && in1.getOffset() > 0) {
                    return FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
                }
            }
            case PcodeOp.INT_ADD -> {
                if (HeapContractSupport.relates(in0, uSize) && in1 != null && in1.isConstant()) {
                    return in1.getOffset() >= 0
                            ? FunctionRoleFacts.AllocLenRelation.PLUS_CONST
                            : FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
                }
                if (HeapContractSupport.relates(in1, uSize) && in0 != null && in0.isConstant()) {
                    return in0.getOffset() >= 0
                            ? FunctionRoleFacts.AllocLenRelation.PLUS_CONST
                            : FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
                }
            }
        }
        if (HeapContractSupport.relates(uLen, uSize)) {
            return FunctionRoleFacts.AllocLenRelation.UNKNOWN;
        }
        return FunctionRoleFacts.AllocLenRelation.NONE;
    }

    private static UnderflowCandidate detectUnderflowFromSize(Varnode lenExpr, Varnode sizeExpr, boolean sizeUserControlled) {
        if (lenExpr == null || sizeExpr == null) {
            return null;
        }
        Varnode cur = VarnodeFlowUtil.unwrapTransparent(lenExpr, 4);
        if (DebugGate.enabled("heap.nonreg")) {
            DebugGate.logf("heap.nonreg",
                    "underflow check lenExpr=%s sizeExpr=%s cur=%s",
                    lenExpr,
                    sizeExpr,
                    cur);
        }
        if (cur == null || cur.getDef() == null) {
            return null;
        }
        PcodeOp def = cur.getDef();
        int opc = def.getOpcode();
        if (DebugGate.enabled("heap.nonreg")) {
            DebugGate.logf("heap.nonreg",
                    "underflow def=%s in0=%s in1=%s",
                    PcodeOp.getMnemonic(opc),
                    def.getNumInputs() > 0 ? def.getInput(0) : "null",
                    def.getNumInputs() > 1 ? def.getInput(1) : "null");
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long k = constPositive(right);
            if (k == null || k <= 0) {
                return null;
            }
            if (DebugGate.enabled("heap.nonreg")) {
                DebugGate.logf("heap.nonreg",
                        "underflow sub k=%d left=%s size=%s same=%s",
                        k,
                        left,
                        sizeExpr,
                        isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left));
            }
            if (isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left)) {
                return new UnderflowCandidate(k, sizeUserControlled);
            }
        }
        if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
            Varnode left = def.getInput(0);
            Varnode right = def.getInput(1);
            Long neg = constNegativeMagnitude(right);
            if (neg == null || neg <= 0) {
                return null;
            }
            if (DebugGate.enabled("heap.nonreg")) {
                DebugGate.logf("heap.nonreg",
                        "underflow add neg=%d left=%s size=%s same=%s",
                        neg,
                        left,
                        sizeExpr,
                        isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left));
            }
            if (isTransparentDerived(left, sizeExpr) || isTransparentDerived(sizeExpr, left)) {
                return new UnderflowCandidate(neg, sizeUserControlled);
            }
        }
        return null;
    }

    private static Long constPositive(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long v = vn.getOffset();
        return v > 0 ? v : null;
    }

    private static Long constSigned(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        return bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
    }

    private static Long constNegativeMagnitude(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long raw = vn.getOffset();
        int bits = vn.getSize() * 8;
        long signed = bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
        if (signed >= 0) {
            return null;
        }
        long mag = -signed;
        return mag > 0 ? mag : null;
    }

    private static boolean isUnsignedWriteApi(CanonicalApi api) {
        if (api == null) {
            return false;
        }
        return switch (api) {
            case READ, RECV, FREAD, GETLINE, FGETS, GETS, SCANF, MEMCPY, MEMMOVE, STRNCPY, STRCPY -> true;
            default -> false;
        };
    }

    private static EvidenceQuality bestQuality(EvidenceQuality a, EvidenceQuality b) {
        EvidenceQuality qa = a != null ? a : EvidenceQuality.unresolved();
        EvidenceQuality qb = b != null ? b : EvidenceQuality.unresolved();
        if (rank(qb) > rank(qa)) {
            return qb;
        }
        return qa;
    }

    private static int rank(EvidenceQuality q) {
        if (q == null || q.confidence == null) {
            return 0;
        }
        switch (q.confidence) {
            case STRONG:
                return 3;
            case WEAK:
                return 2;
            case UNRESOLVED:
            default:
                return 1;
        }
    }

    private static EvidenceQuality strongestGuardEvidence(Iterable<GuardFacts> guards) {
        EvidenceQuality best = EvidenceQuality.unresolved();
        if (guards == null) {
            return best;
        }
        for (GuardFacts g : guards) {
            if (g == null) {
                continue;
            }
            best = bestQuality(best, g.evidenceQuality);
        }
        return best;
    }

    private static void mark(Map<HeapRegistry, Boolean> m, HeapRegistry r, boolean v) {
        if (r == null) {
            return;
        }
        if (!v) {
            return;
        }
        m.put(r, true);
    }

    private static Function pickAnyFunction(Map<Function, FnRoleSummary> rolesByFn) {
        if (rolesByFn == null || rolesByFn.isEmpty()) {
            return null;
        }
        // prefer edit/delete (more actionable), else any
        for (Map.Entry<Function, FnRoleSummary> e : rolesByFn.entrySet()) {
            if (e.getKey() != null && e.getValue() != null && e.getValue().hasEditOrDelete) {
                return e.getKey();
            }
        }
        return rolesByFn.keySet().stream().filter(Objects::nonNull).findFirst().orElse(null);
    }

    private static String buildExplanation(Function fn,
                                          HeapRegistry registry,
                                          FnRoleSummary roles,
                                          String evidence,
                                          String impact) {
        String fnName = fn != null ? fn.getName() : "?";
        String regName = registry != null && registry.baseName != null ? registry.baseName : "?";
        String regKind = registry != null ? String.valueOf(registry.entryKind) : "?";

        String roleStr = roles != null ? String.valueOf(roles.roles) : "?";

        String p1 = String.format(Locale.ROOT,
                "触发点：fn=%s roles=%s registry=@%s kind=%s",
                fnName,
                roleStr,
                regName,
                regKind);
        String p2 = "证据：" + (evidence != null ? evidence : "(none)");
        String p3 = "影响：" + (impact != null ? impact : "(unknown)");
        return p1 + "\n" + p2 + "\n" + p3;
    }
}
