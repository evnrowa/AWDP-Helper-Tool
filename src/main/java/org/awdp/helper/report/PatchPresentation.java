package org.awdp.helper.report;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import org.awdp.helper.patch.startup.SeccompFilterSpec;

import java.util.LinkedHashMap;
import java.util.Map;

public final class PatchPresentation {

    private PatchPresentation() {
    }

    public static String patchAction(StorageLocation storage, PatchPlan plan) {
        if (plan == null) {
            return "no patch plan";
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING || plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            return "printf(\"%s\", buf)";
        }
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            return "install seccomp-bpf startup filter";
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM) {
            return "read(..., buf, " + plan.bufSize + ") (clamped)";
        }
        if (plan.kind == PatchPlan.Kind.GETS_TO_READ) {
            return "gets(buf) → read(0, buf, " + plan.bufSize + ") (syscall)";
        }
        if (plan.kind == PatchPlan.Kind.SCANF_S_TO_READ) {
            return "scanf(fmt, buf) → read(0, buf, " + plan.bufSize + ") (syscall)";
        }
        if (plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT) {
            int width = Math.max(1, plan.bufSize - 1);
            return "scanf(\"%" + width + "s\", buf) (width-limited)";
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_IMM) {
            return "memcpy(dst, src, " + plan.bufSize + ") (imm-clamped)";
        }
        if (plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN) {
            return "memcpy(dst, src, min(len, " + plan.bufSize + ")) (clamped)";
        }
        if (plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            int maxCopy = Math.max(0, plan.bufSize - 1);
            return "strcpy(dst, src) (clamped to " + maxCopy + "+NUL)";
        }
        if (plan.mode == null) {
            return plan.kind != null ? plan.kind.name() : "unknown patch";
        }
        String base = storage != null ? storage.formatBase() : "unknown";
        switch (plan.mode) {
            case BY_GLOBAL_PTR:
                return "*(&" + base + ") = NULL after free";
            case BY_STACK_INDEX:
                return "*(" + base + " + idx*" + plan.scale + ") = NULL (idx from stack) after free";
            case BY_BASE_OFFSET:
                // storeBaseReg already contains the addend (possibly scaled).
                String add = plan.storeBaseRegister != null ? plan.storeBaseRegister.getName() : "reg";
                return "*(&" + base + " + " + add + ") = NULL after free";
            case BY_INDEX:
            default:
                String idx = plan.idxLiveRegister != null ? plan.idxLiveRegister.getName() : "idx";
                return "*(" + base + " + " + idx + "*" + plan.scale + ") = NULL after free";
        }
    }

    public static String patchDataSource(StorageLocation storage, PatchPlan plan) {
        if (plan == null) {
            return "";
        }
        if (plan.kind == PatchPlan.Kind.PRINTF_FORCE_STRING || plan.kind == PatchPlan.Kind.PRINTF_REWRITE_PERCENT_S) {
            return "Format source: non-constant pointer";
        }
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            SeccompFilterSpec spec = plan.seccompFilterSpec;
            String action = spec != null ? spec.action().name() : "UNKNOWN";
            int count = spec != null ? spec.blockedSyscalls().size() : 0;
            String hookKind = plan.startupCallKind != null ? plan.startupCallKind.name() : "NONE";
            return "Startup filter: " + count + " blocked syscall(s), action=" + action + ", hook=" + hookKind;
        }
        if (plan.kind == PatchPlan.Kind.READ_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.GETS_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_S_TO_READ ||
                plan.kind == PatchPlan.Kind.SCANF_WIDTH_LIMIT ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_IMM ||
                plan.kind == PatchPlan.Kind.MEMCPY_CLAMP_LEN ||
                plan.kind == PatchPlan.Kind.STRCPY_CLAMP_REPMOVSB) {
            String loc = plan.bufLocation != null ? plan.bufLocation : "UNKNOWN";
            return "Buffer: " + loc + " (size=" + plan.bufSize + ")";
        }
        if (plan.mode == null) {
            return "";
        }
        switch (plan.mode) {
            case BY_GLOBAL_PTR:
                return "Pointer slot: &" + (storage != null ? storage.formatBase() : "unknown");
            case BY_STACK_INDEX:
                return "Index source: [rbp" + formatSignedDisp(plan.rbpDisp) + "] (" + plan.idxWidthBits + "-bit)";
            case BY_BASE_OFFSET:
                return "Addend source: " + regName(plan.storeBaseRegister) + " (live at call)";
            case BY_INDEX:
            default:
                return "Index source: " + regName(plan.idxLiveRegister) + " (live at call)";
        }
    }

    public static String tooltip(PatchPlan plan) {
        if (plan == null) {
            return null;
        }
        String hook = fmt(plan.hookAddress);
        String shell = fmt(plan.ehFrameShellcode);
        String resume = fmt(plan.resumeAddress);
        String n = plan.shellcodeSizeBytes > 0 ? String.valueOf(plan.shellcodeSizeBytes) : "?";
        if (plan.kind == PatchPlan.Kind.STARTUP_SECCOMP_FILTER) {
            return "Injects " + n + " bytes into .eh_frame\n" +
                    "Startup hook: " + hook + " \u2192 " + shell + " \u2192 " + resume;
        }
        return "Injects " + n + " bytes into .eh_frame\n" +
                "Jump: " + hook + " \u2192 " + shell + " \u2192 " + resume;
    }

    public static Map<String, Long> modeBreakdown(ResultModel model) {
        Map<String, Long> out = new LinkedHashMap<>();
        if (model == null || model.getFindings() == null) {
            return out;
        }
        for (ResultModel.Finding f : model.getFindings()) {
            PatchPlan p = f != null ? f.patchPlan : null;
            if (p == null) {
                continue;
            }
            String k;
            if (p.kind != null && p.kind != PatchPlan.Kind.FREE_SLOT_CLEAR) {
                k = p.kind.name();
            } else if (p.mode != null) {
                k = p.mode.name();
            } else {
                k = "UNKNOWN";
            }
            out.put(k, out.getOrDefault(k, 0L) + 1L);
        }
        return out;
    }

    public static Map<String, Long> formatStringMatchModeBreakdown(ResultModel model) {
        Map<String, Long> out = new LinkedHashMap<>();
        if (model == null || model.getFindings() == null) {
            return out;
        }
        for (ResultModel.Finding f : model.getFindings()) {
            if (f == null || !"FORMAT_STRING".equals(f.type)) {
                continue;
            }
            String mode = (f.matchMode == null || f.matchMode.isBlank()) ? "UNKNOWN" : f.matchMode;
            out.put(mode, out.getOrDefault(mode, 0L) + 1L);
        }
        return out;
    }

    public static String humanRejectReason(String raw) {
        if (raw == null || raw.isBlank()) {
            return "unknown";
        }
        String r = raw.trim();
        // Common patcher reasons (string-matching is fine; this is presentation-only).
        if (r.contains("storage is not patchable kind")) return "storage kind is not patchable";
        if (r.contains("storage_is_not_patchable_kind")) return "storage kind is not patchable";
        if (r.contains("missing/invalid .eh_frame")) return "missing or invalid .eh_frame section";
        if (r.contains(".eh_frame too small")) return ".eh_frame is too small for shellcode injection";
        if (r.contains("missing PT_LOAD")) return "missing PT_LOAD segment mapping .eh_frame";
        if (r.contains("call rel32 out of range") || r.contains("jmp rel32 out of range") || r.contains("rel32 out of range"))
            return "relative jump/call is out of range";
        if (r.contains("idxLiveRegister")) return "cannot prove index value at call site";
        if (r.contains("storeBaseRegister")) return "cannot prove slot address addend register at call site";
        if (r.contains("clobbered_by_mem_load_listing") || r.contains("clobbered_by_mem_load"))
            return "index register clobbered before call";
        if (r.contains("buf_is_not_true_array")) return "buffer is not a true array";
        if (r.contains("buf_has_extra_offset")) return "buffer pointer has extra offset";
        if (r.contains("ptr_buffer_size_unknown_malloc")) return "pointer buffer from malloc is unsupported in v1";
        if (r.contains("format_not_constant")) return "format is not a constant C string";
        if (r.contains("format_pointer_unresolved")) return "format pointer is unresolved (SUSPECT)";
        if (r.contains("format_not_unbounded_s")) return "format does not contain unbounded %s";
        if (r.contains("format_has_multiple_or_mixed_specifiers")) return "format has multiple or mixed specifiers";
        if (r.contains("nbyte_not_constant")) return "read nbyte is not a constant immediate";
        if (r.contains("nbyte_leq_buf_size")) return "read nbyte does not exceed buffer size";
        if (r.contains("scalar_size1_safe_read")) return "safe scalar read (size 1)";
        if (r.contains("base symbol rip disp32 out of range") || r.contains("rip disp32 out of range"))
            return "RIP-relative address is out of range";
        if (r.contains("cannot map hook address")) return "cannot map hook address to ELF file offset";
        if (r.contains("report_only_obn")) return "off-by-null findings are report-only in current policy";
        // Fallback: normalize underscores if debugDecision-coded values are stored.
        return r.replace('_', ' ');
    }

    private static String regName(Register r) {
        return r != null ? r.getName() : "unknown";
    }

    private static String fmt(Address a) {
        if (a == null) {
            return "null";
        }
        return "0x" + Long.toHexString(a.getOffset());
    }

    private static String formatSignedDisp(int disp) {
        if (disp == 0) {
            return "+0";
        }
        if (disp > 0) {
            return "+0x" + Integer.toHexString(disp);
        }
        return "-0x" + Integer.toHexString(-disp);
    }
}
