package org.awdp.helper;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Minimal JSON writer to avoid external dependencies.
 */
public class JsonReportWriter {

    public void write(ResultModel model, OutputStream out) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"findings\":[");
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
        sb.append("]}");
        // Trailing newline keeps Gradle/console logs from colliding with JSON
        sb.append("\n");
        out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        out.flush();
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
        field(sb, "base", base).append(",");
        field(sb, "offset", f.storageLocation.formatOffset()).append("},");

        sb.append("\"nullified\":").append(f.nullified).append(",");
        sb.append("\"escaped\":").append(f.escaped).append(",");
        sb.append("\"dangling_slot\":").append(f.danglingSlot).append(",");
        field(sb, "risk", f.risk).append(",");
        boolean patchable = f.patchPlan != null;
        sb.append("\"patchable\":").append(patchable);
        if (patchable) {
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
        } else if (f.patchRejectReason != null && !f.patchRejectReason.isBlank()) {
            sb.append(",");
            field(sb, "patch_reject_reason", PatchPresentation.humanRejectReason(f.patchRejectReason));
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

    private String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
