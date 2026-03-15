package org.awdp.helper.report;
import org.awdp.helper.evidence.*;
import org.awdp.helper.runtime.debug.DebugFlags;
import org.awdp.helper.FindingDetails;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.*;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Minimal JSON writer to avoid external dependencies.
 */
public class JsonReportWriter {

    public void write(ResultModel model, OutputStream out) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"schemaVersion\":1,\"findings\":[");
        List<ResultModel.Finding> list = model.getFindings();
        for (int i = 0; i < list.size(); i++) {
            ResultModel.Finding f = list.get(i);
            if (i > 0) {
                sb.append(",");
            }
            appendFinding(sb, f);
        }
        sb.append("],\"read_checks\":[");
        List<ResultModel.ReadCheck> checks = model.getReadChecks();
        for (int i = 0; i < checks.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            appendReadCheck(sb, checks.get(i));
        }
        sb.append("],\"memcpy_checks\":[");
        List<ResultModel.MemcpyCheck> mcs = model.getMemcpyChecks();
        for (int i = 0; i < mcs.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            appendMemcpyCheck(sb, mcs.get(i));
        }
        sb.append("],\"risk_warnings\":[");
        List<ResultModel.RiskWarning> warnings = model.getRiskWarnings();
        for (int i = 0; i < warnings.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            appendRiskWarning(sb, warnings.get(i));
        }
        sb.append("],\"heap_findings\":[");
        List<ResultModel.HeapFinding> heapFindings = model.getHeapFindings();
        for (int i = 0; i < heapFindings.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            appendHeapFinding(sb, heapFindings.get(i));
        }
        sb.append("]}");
        // Trailing newline keeps Gradle/console logs from colliding with JSON
        sb.append("\n");
        out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private void appendMemcpyCheck(StringBuilder sb, ResultModel.MemcpyCheck c) {
        sb.append("{");
        field(sb, "function", c.function != null ? c.function : "unknown").append(",");
        field(sb, "call_address", c.callAddress != null ? c.callAddress : "unknown").append(",");
        field(sb, "section", c.section != null ? c.section : "unknown").append(",");
        if (c.callee != null) {
            field(sb, "callee", c.callee).append(",");
        }
        if (c.dstStackVar != null) {
            field(sb, "dst_stack_var", c.dstStackVar).append(",");
        }
        if (c.dstStackVarSize != null) {
            field(sb, "dst_stack_var_size", String.valueOf(c.dstStackVarSize)).append(",");
            // New schema name.
            field(sb, "dst_size", String.valueOf(c.dstStackVarSize)).append(",");
        }
        if (c.dstStackStart != null) {
            field(sb, "dst_stack_start", signedHex(c.dstStackStart)).append(",");
        }
        if (c.dstWriteStart != null) {
            field(sb, "dst_write_start", signedHex(c.dstWriteStart)).append(",");
        }
        field(sb, "len_expr", c.lenExpr != null ? c.lenExpr : "unknown").append(",");
        field(sb, "overflow_result", c.overflowResult != null ? c.overflowResult : "UNKNOWN").append(",");
        field(sb, "len_user_controlled", c.lenUserControlled != null ? c.lenUserControlled : "UNKNOWN");

        // evidence_steps: always present per schema.
        sb.append(",\"evidence_steps\":[");
        if (c.evidenceSteps != null && !c.evidenceSteps.isEmpty()) {
            for (int i = 0; i < c.evidenceSteps.size(); i++) {
                EvidenceStep s = c.evidenceSteps.get(i);
                if (i > 0) {
                    sb.append(",");
                }
                sb.append("{");
                field(sb, "kind", s.kind != null ? s.kind.name() : "STOP").append(",");
                field(sb, "func", s.func != null ? s.func : "unknown").append(",");
                field(sb, "addr", s.addr != null ? ("0x" + Long.toHexString(s.addr.getOffset())) : "unknown").append(",");
                field(sb, "detail", s.detail != null ? s.detail : "");
                sb.append("}");
            }
        }
        sb.append("]");

        // bounds: optional
        if (c.maxLen != null) {
            sb.append(",\"bounds\":{");
            sb.append("\"maxLen\":").append(c.maxLen);
            sb.append("}");
        }
        if (c.evidence != null && !c.evidence.isBlank()) {
            sb.append(",");
            field(sb, "evidence", c.evidence);
        }
        sb.append("}");
    }

    private void appendRiskWarning(StringBuilder sb, ResultModel.RiskWarning w) {
        sb.append("{");
        field(sb, "id", w.id != null ? w.id : "UNKNOWN").append(",");
        field(sb, "severity", w.severity != null ? w.severity : "UNKNOWN").append(",");
        field(sb, "category", w.category != null ? w.category : "UNKNOWN").append(",");
        field(sb, "function", w.function != null ? w.function : "unknown").append(",");
        field(sb, "call_address", w.callAddress != null ? w.callAddress : "unknown").append(",");
        field(sb, "summary", w.summary != null ? w.summary : "").append(",");
        sb.append("\"details\":");
        appendMap(sb, w.details);
        sb.append(",");
        sb.append("\"evidence_ref\":");
        appendMap(sb, w.evidenceRef);
        sb.append("}");
    }

    private void appendHeapFinding(StringBuilder sb, ResultModel.HeapFinding finding) {
        sb.append("{");
        field(sb, "type", finding.type != null ? finding.type : "UNKNOWN").append(",");
        field(sb, "severity", finding.severity != null ? finding.severity : "UNKNOWN").append(",");
        field(sb, "function", finding.function != null ? finding.function : "unknown").append(",");
        field(sb, "call_address", finding.callAddress != null ? finding.callAddress : "unknown").append(",");
        field(sb, "summary", finding.summary != null ? finding.summary : "").append(",");
        field(sb, "explanation", finding.explanation != null ? finding.explanation : "").append(",");
        field(sb, "confidence", finding.confidence != null ? finding.confidence : "UNRESOLVED").append(",");
        sb.append("\"registry\":{");
        field(sb, "name", finding.registryName != null ? finding.registryName : "unknown").append(",");
        field(sb, "base", finding.registryBase != null ? finding.registryBase : "unknown").append(",");
        field(sb, "base_kind", finding.registryBaseKind != null ? finding.registryBaseKind : "UNKNOWN").append(",");
        field(sb, "entry_kind", finding.registryEntryKind != null ? finding.registryEntryKind : "UNKNOWN");
        if (finding.registryEntryStride != null) {
            sb.append(",\"entry_stride\":").append(finding.registryEntryStride);
        }
        if (finding.registryInitSite != null) {
            sb.append(",");
            field(sb, "init_site", finding.registryInitSite);
        }
        sb.append("}");
        sb.append("}");
    }

    private void appendFinding(StringBuilder sb, ResultModel.Finding f) {
        sb.append("{");
        field(sb, "type", f.type).append(",");
        field(sb, "function", f.function).append(",");
        if ("FORMAT_STRING".equals(f.type)) {
            field(sb, "call_address", f.callAddress != null ? f.callAddress : f.freeAddress).append(",");
            field(sb, "target_symbol", f.targetSymbol != null ? f.targetSymbol : "unknown").append(",");
            field(sb, "format_expr", f.formatExpr != null ? f.formatExpr : "unknown").append(",");
            field(sb, "match_mode", f.matchMode != null ? f.matchMode : "unknown").append(",");
            if (f.reason != null) {
                field(sb, "reason", f.reason).append(",");
            }
            if (f.definite != null) {
                sb.append("\"definite\":").append(f.definite).append(",");
            }
            if (f.formatLocationKind != null) {
                field(sb, "format_location_kind", f.formatLocationKind).append(",");
            }
            if (f.formatAddr != null) {
                field(sb, "format_addr", f.formatAddr).append(",");
            }
            if (f.memBlockName != null) {
                field(sb, "mem_block_name", f.memBlockName).append(",");
            }
            if (f.memPerms != null) {
                field(sb, "mem_perms", f.memPerms).append(",");
                // Back-compat / external consumers expect this name.
                field(sb, "memory_perms", f.memPerms).append(",");
            }
        } else if ("BUFFER_OVERFLOW".equals(f.type) || "STACK_OVERFLOW".equals(f.type)) {
            field(sb, "call_address", f.callAddress != null ? f.callAddress : f.freeAddress).append(",");
            field(sb, "target_symbol", f.targetSymbol != null ? f.targetSymbol : "unknown").append(",");
            field(sb, "match_mode", f.matchMode != null ? f.matchMode : "unknown").append(",");
            if (f.bufSize != null) {
                field(sb, "buf_size", String.valueOf(f.bufSize)).append(",");
            }
            if (f.bufObjectSize != null) {
                field(sb, "buf_object_size", String.valueOf(f.bufObjectSize)).append(",");
            }
            if (f.bufRemaining != null) {
                field(sb, "buf_remaining", String.valueOf(f.bufRemaining)).append(",");
            }
            if (f.bufSizeProof != null) {
                field(sb, "buf_size_proof", f.bufSizeProof).append(",");
            }
            if (f.writeSize != null) {
                field(sb, "write_size", "0x" + Long.toHexString(f.writeSize)).append(",");
            }
            if (f.overflowReason != null) {
                field(sb, "reason", f.overflowReason).append(",");
            }
        } else {
            field(sb, "free_address", f.freeAddress).append(",");
        }
        field(sb, "section", f.section).append(",");

        sb.append("\"storage_location\":{");
        field(sb, "kind", f.storageLocation.getKind().name()).append(",");
        String base = f.storageLocation.formatBase();
        String offset = f.storageLocation.formatOffset();
        field(sb, "base", base).append(",");
        if (f.storageLocation.getBaseReg() != null) {
            field(sb, "base_reg", f.storageLocation.getBaseReg()).append(",");
        }
        field(sb, "offset", offset);
        if (DebugFlags.PATCH_DEBUG && f.storageLocation.getKind() == StorageLocation.Kind.STACK) {
            if (f.storageLocation.getConstSizeBytes() > 0) {
                sb.append(",");
                field(sb, "offset_raw", "0x" + Long.toHexString(f.storageLocation.getRawConstBits())).append(",");
                field(sb, "offset_size", String.valueOf(f.storageLocation.getConstSizeBytes()));
            }
            if (offset.startsWith("0xffffffff")) {
                System.err.println("[stack-resolve/v1] raw_stack_offset_leaked_into_output offset=" + offset);
            }
        }
        sb.append("},");

        sb.append("\"nullified\":").append(f.nullified).append(",");
        sb.append("\"escaped\":").append(f.escaped).append(",");
        sb.append("\"dangling_slot\":").append(f.danglingSlot).append(",");
        field(sb, "risk", f.risk).append(",");

        // Projection rule (DANGLING_POINTER only): details.can_patch is the single source of truth.
        // For all other findings, keep legacy behavior (patchable iff patchPlan != null).
        final DanglingPointerDetails dpDetails = (f.details instanceof DanglingPointerDetails dp) ? dp : null;
        final boolean patchable = (dpDetails != null) ? dpDetails.canPatch : (f.patchPlan != null);
        if (dpDetails != null) {
            assert patchable == dpDetails.canPatch : "patchable must equal details.can_patch";
        }

        sb.append("\"patchable\":").append(patchable);
        if (patchable && f.patchPlan != null) {
            sb.append(",");
            sb.append("\"patch_plan\":{");
            String mode;
            if (f.patchPlan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && f.patchPlan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
                mode = "GLOBAL_NULLIFY_AFTER_FREE";
            } else if (f.patchPlan.kind == PatchPlan.Kind.FREE_SLOT_CLEAR && f.patchPlan.mode != null) {
                mode = f.patchPlan.mode.name();
            } else if (f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING) {
                mode = "PRINTF_FORCE_S";
            } else {
                mode = f.patchPlan.kind != null ? f.patchPlan.kind.name()
                        : (f.patchPlan.mode != null ? f.patchPlan.mode.name() : "UNKNOWN");
            }
            String summary = f.patchPlan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING
                    ? "printf(\"%s\", " + (f.formatExpr != null ? f.formatExpr : "buf") + ")"
                    : PatchPresentation.patchAction(f.storageLocation, f.patchPlan);
            field(sb, "mode", mode).append(",");
            field(sb, "summary", summary);
            if (f.patchConfidence != null) {
                sb.append(",");
                field(sb, "confidence", f.patchConfidence);
            }
            if (f.patchWarning != null) {
                sb.append(",");
                field(sb, "warning", f.patchWarning);
            }
            sb.append("}");
        } else if (!patchable) {
            // For DANGLING_POINTER, project reject reason from details.eligibility_reason.
            if (dpDetails != null) {
                if (dpDetails.eligibilityReason != null && !dpDetails.eligibilityReason.isEmpty()) {
                    sb.append(",");
                    field(sb, "patch_reject_reason", dpDetails.eligibilityReason);
                }
            } else if (f.patchRejectReason != null && !f.patchRejectReason.isBlank()) {
                sb.append(",");
                field(sb, "patch_reject_reason", PatchPresentation.humanRejectReason(f.patchRejectReason));
            }
        }

        // P2 typed-details: additive and optional.
        if (f.details != null) {
            sb.append(",\"details\":");
            appendFindingDetails(sb, f.details);
        }
        sb.append("}");
    }

    private void appendFindingDetails(StringBuilder sb, FindingDetails d) {
        if (d == null) {
            sb.append("null");
            return;
        }
        sb.append("{");
        if (d instanceof DanglingPointerDetails dp) {
            field(sb, "type", "DANGLING_POINTER").append(",");
            field(sb, "free_address", "0x" + Long.toHexString(dp.freeAddress)).append(",");
            field(sb, "storage_kind", dp.storageKind).append(",");
            sb.append("\"escaped\":").append(dp.escaped);
            
            // P4: Enhanced stride + storage region + eligibility fields
            if (dp.strideConstant && dp.stride > 0) {
                sb.append(",\"stride\":").append(dp.stride).append(",");
                field(sb, "stride_derivation", dp.strideDerivation);
            } else if (!dp.strideConstant) {
                sb.append(",");
                field(sb, "stride_derivation", dp.strideDerivation);
            }
            
            if (dp.storageRegion != null && !dp.storageRegion.equals("UNKNOWN")) {
                sb.append(",");
                field(sb, "storage_region", dp.storageRegion);
                if (dp.storageEvidence != null && !dp.storageEvidence.isEmpty()) {
                    sb.append(",");
                    field(sb, "storage_evidence", dp.storageEvidence);
                }
            }
            
            if (dp.eligibilityLevel != null && !dp.eligibilityLevel.equals("DROP")) {
                sb.append(",");
                field(sb, "eligibility_level", dp.eligibilityLevel);
                if (dp.eligibilityReason != null && !dp.eligibilityReason.isEmpty()) {
                    sb.append(",");
                    field(sb, "eligibility_reason", dp.eligibilityReason);
                }
                sb.append(",\"can_patch\":").append(dp.canPatch);
            } else if (dp.eligibilityReason != null && !dp.eligibilityReason.isEmpty()) {
                sb.append(",");
                field(sb, "eligibility_level", dp.eligibilityLevel != null ? dp.eligibilityLevel : "DROP").append(",");
                field(sb, "eligibility_reason", dp.eligibilityReason);
            }
        } else if (d instanceof PrintfDetails pd) {
            field(sb, "type", "PRINTF").append(",");
            field(sb, "format_kind", pd.formatKind).append(",");
            sb.append("\"user_controlled\":").append(pd.userControlled);
        } else if (d instanceof StackOverflowDetails sd) {
            field(sb, "type", "STACK_OVERFLOW").append(",");
            field(sb, "call_kind", sd.callKind).append(",");
            sb.append("\"dest_size\":").append(sd.destSize).append(",");
            field(sb, "length_expr", sd.lengthExpr).append(",");
            sb.append("\"user_controlled\":").append(sd.userControlled).append(",");
            sb.append("\"max_safe_len\":").append(sd.maxSafeLen);
        } else if (d instanceof StackCopyOverflowDetails sc) {
            // P1 additive typed-details for copy-like stack overflow detection.
            field(sb, "type", "STACK_OVERFLOW").append(",");
            field(sb, "api_name", sc.apiName).append(",");
            sb.append("\"dest_size\":").append(sc.destSize).append(",");
            field(sb, "length_kind", sc.lengthKind != null ? sc.lengthKind.name() : "UNKNOWN");
            sb.append(",");
            field(sb, "overflow_class", sc.overflowClass != null ? sc.overflowClass.name() : "POTENTIAL_OOB");
            if (sc.patchPolicyHint != null) {
                sb.append(",");
                field(sb, "patch_policy_hint", sc.patchPolicyHint.name());
            }
            if (sc.proofHint != null && !sc.proofHint.isBlank()) {
                sb.append(",");
                field(sb, "proof_hint", sc.proofHint);
            }
            if (sc.guard != null) {
                sb.append(",\"guard\":{");
                field(sb, "guard_address", "0x" + Long.toHexString(sc.guard.guardAddress)).append(",");
                field(sb, "relation", sc.guard.relation != null ? sc.guard.relation.name() : "UNKNOWN").append(",");
                field(sb, "guard_domain", sc.guard.guardDomain != null ? sc.guard.guardDomain.name() : "UNKNOWN").append(",");
                sb.append("\"is_effective\":").append(sc.guard.isEffective);
                sb.append("}");
            }
        } else {
            field(sb, "type", "UNKNOWN");
        }
        sb.append("}");
    }


    private void appendReadCheck(StringBuilder sb, ResultModel.ReadCheck c) {
        sb.append("{");
        field(sb, "function", c.function != null ? c.function : "unknown").append(",");
        field(sb, "call_address", c.callAddress != null ? c.callAddress : "unknown").append(",");
        field(sb, "section", c.section != null ? c.section : "unknown").append(",");
        if (c.targetSymbol != null) {
            field(sb, "target_symbol", c.targetSymbol).append(",");
        }
        field(sb, "buf_summary", c.bufSummary != null ? c.bufSummary : "unknown").append(",");
        if (c.bufLocationKind != null) {
            field(sb, "buf_location_kind", c.bufLocationKind).append(",");
        }
        if (c.bufAddr != null) {
            field(sb, "buf_addr", c.bufAddr).append(",");
        }
        if (c.bufSize != null) {
            field(sb, "buf_size", String.valueOf(c.bufSize)).append(",");
        }
        if (c.bufObjectSize != null) {
            field(sb, "buf_object_size", String.valueOf(c.bufObjectSize)).append(",");
        }
        if (c.bufRemaining != null) {
            field(sb, "buf_remaining", String.valueOf(c.bufRemaining)).append(",");
        }
        if (c.bufSizeProof != null) {
            field(sb, "buf_size_proof", c.bufSizeProof).append(",");
        }
        if (c.nbyte != null) {
            field(sb, "nbyte", "0x" + Long.toHexString(c.nbyte)).append(",");
        }
        if (c.nbyteProof != null) {
            field(sb, "nbyte_proof", c.nbyteProof).append(",");
        }
        field(sb, "decision", c.decision != null ? c.decision : "unknown").append(",");
        field(sb, "reason", c.reason != null ? PatchPresentation.humanRejectReason(c.reason) : "unknown");
        sb.append("}");
    }

    private StringBuilder field(StringBuilder sb, String name, String value) {
        sb.append("\"").append(escape(name)).append("\":");
        sb.append("\"").append(escape(value)).append("\"");
        return sb;
    }

    private void appendMap(StringBuilder sb, Map<String, Object> map) {
        sb.append("{");
        if (map != null && !map.isEmpty()) {
            boolean first = true;
            for (Map.Entry<String, Object> e : map.entrySet()) {
                if (e == null || e.getKey() == null || e.getValue() == null) {
                    continue;
                }
                if (!first) {
                    sb.append(",");
                }
                sb.append("\"").append(escape(e.getKey())).append("\":");
                appendValue(sb, e.getValue());
                first = false;
            }
        }
        sb.append("}");
    }

    private void appendValue(StringBuilder sb, Object value) {
        if (value instanceof Number || value instanceof Boolean) {
            sb.append(value.toString());
            return;
        }
        sb.append("\"").append(escape(String.valueOf(value))).append("\"");
    }

    private String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private String signedHex(long v) {
        if (v == 0) {
            return "0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }
}
