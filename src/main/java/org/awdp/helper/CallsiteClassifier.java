package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import org.awdp.helper.types.ApiKind;
import org.awdp.helper.types.LenGuardSemantics;

import java.util.ArrayList;
import java.util.List;

/**
 * Classifies callsites into a unified {@link CallsiteFact} structure.
 */
public final class CallsiteClassifier {

    private final Program program;
    private final ControlFlowAnalyzer cfa;
    private final InputWrapperResolver inputWrapperResolver;

    public CallsiteClassifier(Program program) {
        this.program = program;
        this.cfa = new ControlFlowAnalyzer(program);
        this.inputWrapperResolver = program != null ? new InputWrapperResolver(program) : null;
    }

    public List<CallsiteFact> classify(Function caller, HighFunction hf) {
        List<CallsiteFact> out = new ArrayList<>();
        if (caller == null || hf == null) {
            return out;
        }

        var it = hf.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc != PcodeOp.CALL && opc != PcodeOp.CALLIND) {
                continue;
            }

            Address callsite = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
            String raw = resolveRawCalleeName(program, op);
            CanonicalApi canon = canonicalize(raw);
            ApiKind kind = classifyKind(canon);
            Integer wrapperBufParamIndex = null;
            Integer wrapperLenParamIndex = null;
            String wrapperInnerCallee = null;
            boolean wrapperLenNonZeroGuarded = false;
            LenGuardSemantics wrapperLenGuardSemantics = LenGuardSemantics.NONE;

            if (canon == CanonicalApi.OTHER && inputWrapperResolver != null && opc == PcodeOp.CALL) {
                Function targetFn = resolveTargetFunction(program, op);
                if (targetFn != null) {
                    InputWrapperResolver.WrapperInfo wi = inputWrapperResolver.resolve(targetFn);
                    if (wi != null && wi.canonicalApi != CanonicalApi.OTHER) {
                        canon = wi.canonicalApi;
                        kind = classifyKind(canon);
                        wrapperBufParamIndex = wi.bufParamIndex;
                        wrapperLenParamIndex = wi.lenParamIndex;
                        wrapperInnerCallee = wi.innerCallee;
                        wrapperLenNonZeroGuarded = wi.lenNonZeroGuarded;
                        wrapperLenGuardSemantics = wi.lenGuardSemantics;
                    }
                }
            }

            // Standardize args as the call inputs excluding the destination.
            // For recognized wrappers, keep the raw call arguments instead of aggressively
            // unwrapping them; internal wrapper calls often lose dst/len separation if both
            // arguments are collapsed through transparent COPY/CAST chains.
            List<Varnode> args = new ArrayList<>();
            boolean preserveRawWrapperArgs = wrapperBufParamIndex != null || wrapperLenParamIndex != null;
            int nIn = op.getNumInputs();
            for (int i = 1; i < nIn; i++) {
                Varnode arg = op.getInput(i);
                args.add(preserveRawWrapperArgs ? arg : VarnodeFlowUtil.unwrapTransparent(arg, 2));
            }

            if (DebugGate.enabled("heap.callsites")) {
                Address targetAddr = null;
                Varnode targetVn = op.getInput(0);
                if (targetVn != null) {
                    targetAddr = targetVn.getAddress();
                }
                DebugGate.logf(
                        "heap.callsites",
                        "call@%s caller=%s opcode=%s target=%s raw=%s canon=%s kind=%s nIn=%d nArgs=%d arg0=%s",
                        callsite,
                        caller.getName(),
                        (opc == PcodeOp.CALL ? "CALL" : "CALLIND"),
                        targetAddr,
                        raw,
                        canon,
                        kind,
                        nIn,
                        args.size(),
                        (args.isEmpty() ? "<none>" : String.valueOf(args.get(0)))
                );
            }

            Varnode ret = op.getOutput();
            ControlFlowContext ctx = cfa.contextFor(caller, callsite);
            out.add(new CallsiteFact(caller, callsite, kind, canon, args, ret, raw, ctx,
                    wrapperBufParamIndex, wrapperLenParamIndex, wrapperInnerCallee,
                    wrapperLenNonZeroGuarded, wrapperLenGuardSemantics));
        }

        return out;
    }

    /**
     * Symbol-resolution stage canonicalization: map libc/glibc variants to stable canonical IDs.
     */
    public static CanonicalApi canonicalize(String rawSymbolName) {
        if (rawSymbolName == null || rawSymbolName.isBlank()) {
            return CanonicalApi.OTHER;
        }
        String n = rawSymbolName.trim();

        // Drop namespaces like "EXTERNAL::read".
        int ns = n.lastIndexOf("::");
        if (ns >= 0 && ns + 2 < n.length()) {
            n = n.substring(ns + 2);
        }

        // Common import prefixes.
        if (n.startsWith("__imp_")) {
            n = n.substring("__imp_".length());
        }
        if (n.startsWith("imp_")) {
            n = n.substring("imp_".length());
        }

        // Drop version / plt suffix.
        int at = n.indexOf('@');
        if (at >= 0) {
            n = n.substring(0, at);
        }
        n = n.trim();

        // Keep at most one leading underscore.
        while (n.startsWith("__")) {
            n = n.substring(1);
        }

        // Keep at most one leading underscore (both forms exist in this repo).
        while (n.startsWith("__GI_")) {
            n = n.substring("__GI_".length());
        }
        if (n.startsWith("__GI___")) {
            n = n.substring("__GI___".length());
        }
        // glibc internal aliases
        if (n.startsWith("__libc_")) {
            n = n.substring("__libc_".length());
        }
        if (n.startsWith("__isoc99_")) {
            n = n.substring("__isoc99_".length());
        }
        if (n.startsWith("__isoc23_")) {
            n = n.substring("__isoc23_".length());
        }
        if (n.startsWith("_isoc99_")) {
            n = n.substring("_isoc99_".length());
        }
        if (n.startsWith("_isoc23_")) {
            n = n.substring("_isoc23_".length());
        }

        String lower = n.toLowerCase();
        // printf-family special
        if ("__printf_chk".equals(lower) || "___printf_chk".equals(lower)) {
            return CanonicalApi.PRINTF;
        }

        // Common wrapper names seen in CTF-style binaries.
        // These are treated as canonical READ; downstream logic may interpret them as (dst,len).
        if ("read_input".equals(lower) || "readn".equals(lower) || "read_n".equals(lower)) {
            return CanonicalApi.READ;
        }

        return switch (lower) {
            case "malloc", "_malloc" -> CanonicalApi.MALLOC;
            case "calloc", "_calloc" -> CanonicalApi.CALLOC;
            case "realloc", "_realloc" -> CanonicalApi.REALLOC;
            case "free", "_free" -> CanonicalApi.FREE;

            case "read", "_read" -> CanonicalApi.READ;
            case "recv", "_recv" -> CanonicalApi.RECV;
            case "fread", "_fread" -> CanonicalApi.FREAD;
            case "getline", "_getline" -> CanonicalApi.GETLINE;
            case "fgets", "_fgets" -> CanonicalApi.FGETS;
            case "gets", "_gets" -> CanonicalApi.GETS;
            case "scanf", "_scanf" -> CanonicalApi.SCANF;

            case "memcpy", "_memcpy" -> CanonicalApi.MEMCPY;
            case "memmove", "_memmove" -> CanonicalApi.MEMMOVE;
            case "strncpy", "_strncpy" -> CanonicalApi.STRNCPY;
            case "strcpy", "_strcpy" -> CanonicalApi.STRCPY;

            case "write", "_write" -> CanonicalApi.WRITE;
            case "send", "_send" -> CanonicalApi.SEND;
            case "fwrite", "_fwrite" -> CanonicalApi.FWRITE;
            case "puts", "_puts" -> CanonicalApi.PUTS;
            case "printf", "_printf" -> CanonicalApi.PRINTF;

            default -> CanonicalApi.OTHER;
        };
    }

    public static ApiKind classifyKind(CanonicalApi api) {
        if (api == null) {
            return ApiKind.OTHER;
        }
        return switch (api) {
            case MALLOC, CALLOC, REALLOC -> ApiKind.ALLOC;
            case FREE -> ApiKind.FREE;
            case READ, RECV, FREAD, GETLINE, FGETS, GETS, SCANF, MEMCPY, MEMMOVE, STRNCPY, STRCPY -> ApiKind.WRITE_MEM;
            case WRITE, SEND, FWRITE, PUTS, PRINTF -> ApiKind.OUTPUT;
            default -> ApiKind.OTHER;
        };
    }

    static String resolveRawCalleeName(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }

        // First try the direct call target when available.
        Varnode targetVn = callOp.getInput(0);
        Address target = targetVn != null ? targetVn.getAddress() : null;
        String byTarget = resolveNameByTargetAddress(program, target);
        if (byTarget != null) {
            return byTarget;
        }

        // Fallback: consult references from the callsite itself.
        // This is important for imported ELFs where external libraries are not configured:
        // the call target may point into an EXTERNAL/unknown block, but the call reference
        // still carries the external symbol name.
        Address callsite = callOp.getSeqnum() != null ? callOp.getSeqnum().getTarget() : null;
        if (callsite != null) {
            var rm = program.getReferenceManager();
            if (rm != null) {
                Reference[] refs = rm.getReferencesFrom(callsite);
                if (refs == null) {
                    return null;
                }
                for (Reference r : refs) {
                    if (r == null) {
                        continue;
                    }
                    RefType rt = r.getReferenceType();
                    if (rt == null || !rt.isCall()) {
                        continue;
                    }
                    Address to = r.getToAddress();
                    String byRef = resolveNameByTargetAddress(program, to);
                    if (byRef != null) {
                        return byRef;
                    }
                }
            }
        }

        return null;
    }

    private static String resolveNameByTargetAddress(Program program, Address target) {
        if (program == null || target == null) {
            return null;
        }

        // Prefer resolved functions when present (direct calls or PLT thunks).
        var fm = program.getFunctionManager();
        Function callee = fm.getFunctionAt(target);
        if (callee == null) {
            callee = fm.getFunctionContaining(target);
        }
        if (callee != null) {
            return callee.getName();
        }

        // Fall back to symbol table. This is important when external libraries are not
        // configured in the project (common in headless/imported ELF scenarios), where
        // function lookups can fail but symbols still exist.
        var st = program.getSymbolTable();
        if (st != null) {
            Symbol primary = st.getPrimarySymbol(target);
            if (primary != null) {
                return primary.getName();
            }
            Symbol[] syms = st.getSymbols(target);
            if (syms != null) {
                for (Symbol s : syms) {
                    if (s != null && s.getName() != null && !s.getName().isBlank()) {
                        return s.getName();
                    }
                }
            }
        }

        return null;
    }

    private static Function resolveTargetFunction(Program program, PcodeOpAST callOp) {
        if (program == null || callOp == null || callOp.getNumInputs() < 1) {
            return null;
        }
        Varnode targetVn = callOp.getInput(0);
        Address target = targetVn != null ? targetVn.getAddress() : null;
        if (target == null) {
            return null;
        }
        return program.getFunctionManager().getFunctionAt(target);
    }
}
