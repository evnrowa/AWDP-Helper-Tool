package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

final class StackOverflowAnalyzer {
    static final long LARGE_WRITE_THRESHOLD = 0x400L;

    static final class Finding {
        final Address site;
        final String functionName;
        final String writeKind;
        final long destStackOffset;
        final String destName;
        final Integer destSize;
        final Long writeSize;
        final boolean overflow;
        final String confidence;
        final String reason;

        Finding(Address site,
                String functionName,
                String writeKind,
                long destStackOffset,
                String destName,
                Integer destSize,
                Long writeSize,
                boolean overflow,
                String confidence,
                String reason) {
            this.site = site;
            this.functionName = functionName;
            this.writeKind = writeKind;
            this.destStackOffset = destStackOffset;
            this.destName = destName;
            this.destSize = destSize;
            this.writeSize = writeSize;
            this.overflow = overflow;
            this.confidence = confidence;
            this.reason = reason;
        }
    }

    List<Finding> analyze(Function function, HighFunction highFunction) {
        List<Finding> findings = new ArrayList<>();
        if (function == null || highFunction == null) {
            return findings;
        }
        Program program = function.getProgram();
        List<PcodeOpAST> ops = new ArrayList<>();
        Set<Long> observedBases = new HashSet<>();

        Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
        while (it != null && it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op == null) {
                continue;
            }
            ops.add(op);
            Long base = resolveObservedStackBase(function, op);
            if (base != null) {
                observedBases.add(base);
            }
        }

        // Use the exact HighFunction instance that generated these P-code ops.
        HighFunction hf = highFunction;
        StackLayout layout = StackLayout.fromHighFunction(program, function, hf)
                .withObservedStackBases(observedBases);
        boolean hasLayout = layout != null && layout.hasAnyLayout() && !layout.isEmpty();

        if (DebugFlags.PATCH_DEBUG) {
            int hfId = hf != null ? System.identityHashCode(hf) : 0;
            String fn = function.getName();
            Address entry = function.getEntryPoint();
            System.err.println("[stack-debug] hf_id=" + hfId + " function=" + fn + " entry=" +
                    (entry != null ? ("0x" + Long.toHexString(entry.getOffset())) : "null"));
        }

        for (PcodeOpAST op : ops) {
            if (op == null) {
                continue;
            }
            int opc = op.getOpcode();
            if (opc == PcodeOp.STORE) {
                analyzeStore(findings, function, layout, hasLayout, op);
            } else if (opc == PcodeOp.CALL) {
                analyzeCall(findings, program, function, layout, hasLayout, op);
            }
        }
        return findings;
    }

    private static void analyzeStore(List<Finding> findings,
                                     Function function,
                                     StackLayout layout,
                                     boolean hasLayout,
                                     PcodeOpAST op) {
        Varnode addrVn = op.getInput(1);
        Varnode valVn = op.getInput(2);
        if (addrVn == null || valVn == null) {
            return;
        }
        Long stackOff = resolveStackOffset(function, layout, addrVn);
        if (stackOff == null) {
            return;
        }
        int size = valVn.getSize();
        if (size <= 0) {
            return;
        }
        Address site = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
        addFinding(findings, function, layout, hasLayout, site, "STORE", stackOff, (long) size);
    }

    private static void analyzeCall(List<Finding> findings,
                                    Program program,
                                    Function function,
                                    StackLayout layout,
                                    boolean hasLayout,
                                    PcodeOpAST op) {
        Function callee = resolveDirectCall(program, op);
        if (callee == null || callee.getName() == null) {
            return;
        }
        String name = callee.getName().toLowerCase();
        if (!isWriteLikeCall(name)) {
            return;
        }
        if (op.getNumInputs() < 2) {
            return;
        }
        Varnode destVn = op.getInput(1);
        Long stackOff = resolveStackOffset(function, layout, destVn);
        if (stackOff == null) {
            return;
        }
        Long writeSize = resolveCallWriteSize(name, op);
        if (writeSize == null || writeSize <= 0) {
            return;
        }
        Address site = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
        addFinding(findings, function, layout, hasLayout, site, name, stackOff, writeSize);
    }

    private static void addFinding(List<Finding> findings,
                                   Function function,
                                   StackLayout layout,
                                   boolean hasLayout,
                                   Address site,
                                   String kind,
                                   long stackOff,
                                   long writeSize) {
        String fnName = function != null ? function.getName() : "unknown";
        if (DebugFlags.PATCH_DEBUG) {
            long end = stackOff + writeSize;
            System.err.println("[stack-resolve/v2] stackOff=" + formatSignedHex(stackOff) +
                    " write=[" + formatSignedHex(stackOff) + "," + formatSignedHex(end) + ")");
        }
        if (hasLayout) {
            StackObject obj = layout.resolveLocalByStart(stackOff);
            if (obj == null || obj.sizeBytes <= 0) {
                return;
            }
            long used = stackOff - obj.stackOffset;
            long remaining = (long) obj.sizeBytes - used;
            if (remaining < 0) {
                remaining = 0;
            }
            if (DebugFlags.PATCH_DEBUG) {
                System.err.println("[stacklayout] remaining=0x" + Long.toHexString(remaining) +
                        " nbytes=0x" + Long.toHexString(writeSize) +
                        " overflow=" + (writeSize > remaining));
            }
            if (writeSize > remaining) {
                findings.add(new Finding(
                        site,
                        fnName,
                        kind,
                        stackOff,
                        obj.name,
                        obj.sizeBytes,
                        writeSize,
                        true,
                        "high",
                        "write_exceeds_stack_object"));
            }
            return;
        }
        if (writeSize > LARGE_WRITE_THRESHOLD) {
            findings.add(new Finding(
                    site,
                    fnName,
                    kind,
                    stackOff,
                    null,
                    null,
                    writeSize,
                    true,
                    "low",
                    "large_write_unknown_stack_object"));
        }
    }

    private static boolean isWriteLikeCall(String name) {
        return "memcpy".equals(name) || "memmove".equals(name) || "strcpy".equals(name) || "strncpy".equals(name);
    }

    private static Long resolveCallWriteSize(String name, PcodeOpAST op) {
        if ("strcpy".equals(name)) {
            return null;
        }
        int lenIdx = 3;
        if (op.getNumInputs() <= lenIdx) {
            return null;
        }
        Varnode lenVn = op.getInput(lenIdx);
        return resolveConstLength(lenVn);
    }

    private static Function resolveDirectCall(Program program, PcodeOpAST op) {
        if (program == null || op == null || op.getNumInputs() < 1) {
            return null;
        }
        Varnode target = op.getInput(0);
        if (target == null) {
            return null;
        }
        Address addr = target.getAddress();
        if (addr == null) {
            return null;
        }
        return program.getFunctionManager().getFunctionAt(addr);
    }

    private static Long resolveConstLength(Varnode vn) {
        if (vn == null || !vn.isConstant()) {
            return null;
        }
        long v = signExtendConst(vn);
        if (v <= 0) {
            return null;
        }
        return v;
    }

    private static Long resolveStackOffset(Function function, StackLayout layout, Varnode vn) {
        if (function == null || vn == null) {
            return null;
        }
        Varnode cur = stripCasts(vn);
        Address addr = cur.getAddress();
        if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isStackSpace()) {
            return addr.getOffset();
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int opc = def.getOpcode();
        if ((opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_ADD) && def.getNumInputs() >= 2) {
            Varnode base = def.getInput(0);
            Varnode off = def.getInput(1);
            if (base != null && base.isRegister() && off != null && off.isConstant()) {
                ghidra.program.model.lang.Register reg = function.getProgram().getRegister(base);
                String regName = reg != null ? reg.getName() : null;
                if (!isStackBaseRegisterName(regName)) {
                    return null;
                }
                long signedOff = signExtendConstForStackOffset(off);
                if (layout != null && !layout.isEmpty()) {
                    if (layout.resolveLocal(signedOff) != null) {
                        return signedOff;
                    }
                    long neg = -signedOff;
                    if (layout.resolveLocal(neg) != null) {
                        return neg;
                    }
                }
                return signedOff;
            }
        }
        if (opc == PcodeOp.INT_SUB && def.getNumInputs() >= 2) {
            Varnode base = def.getInput(0);
            Varnode off = def.getInput(1);
            if (base != null && base.isRegister() && off != null && off.isConstant()) {
                ghidra.program.model.lang.Register reg = function.getProgram().getRegister(base);
                String regName = reg != null ? reg.getName() : null;
                if (!isStackBaseRegisterName(regName)) {
                    return null;
                }
                long signedOff = signExtendConstForStackOffset(off);
                long stackOff = -signedOff;
                if (layout != null && !layout.isEmpty()) {
                    if (layout.resolveLocal(stackOff) != null) {
                        return stackOff;
                    }
                    long neg = -stackOff;
                    if (layout.resolveLocal(neg) != null) {
                        return neg;
                    }
                }
                return stackOff;
            }
        }
        return null;
    }

    private static Long resolveObservedStackBase(Function function, PcodeOpAST op) {
        if (function == null || op == null) {
            return null;
        }
        int opc = op.getOpcode();
        Varnode addrVn = null;
        if (opc == PcodeOp.STORE && op.getNumInputs() > 1) {
            addrVn = op.getInput(1);
        } else if (opc == PcodeOp.CALL && op.getNumInputs() > 1) {
            addrVn = op.getInput(1);
        }
        if (addrVn == null) {
            return null;
        }
        Varnode cur = stripCasts(addrVn);
        Address addr = cur.getAddress();
        if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isStackSpace()) {
            return addr.getOffset();
        }
        PcodeOp def = cur.getDef();
        if (def == null) {
            return null;
        }
        int defOpc = def.getOpcode();
        if ((defOpc == PcodeOp.PTRSUB || defOpc == PcodeOp.INT_ADD || defOpc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
            Varnode base = def.getInput(0);
            Varnode off = def.getInput(1);
            if (base != null && base.isRegister() && off != null && off.isConstant()) {
                ghidra.program.model.lang.Register reg = function.getProgram().getRegister(base);
                String regName = reg != null ? reg.getName() : null;
                if (!isStackBaseRegisterName(regName)) {
                    return null;
                }
                long signedOff = signExtendConstForStackOffset(off);
                return defOpc == PcodeOp.INT_SUB ? -signedOff : signedOff;
            }
        }
        return null;
    }

    private static long signExtendConstForStackOffset(Varnode vn) {
        long raw = vn.getOffset();
        int size = vn.getSize();
        long signed = signExtendConst(vn);
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println("[stack-offset/v2] raw=0x" + Long.toHexString(raw) +
                    " size=" + size + " signed=" + formatSignedHex(signed));
        }
        return signed;
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "+0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }

    private static Varnode stripCasts(Varnode vn) {
        Varnode cur = vn;
        int depth = 0;
        while (cur != null && depth++ < 8) {
            PcodeOp def = cur.getDef();
            if (def == null) {
                break;
            }
            int opc = def.getOpcode();
            if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT) {
                cur = def.getInput(0);
                continue;
            }
            break;
        }
        return cur;
    }

    private static boolean isStackBaseRegisterName(String regName) {
        if (regName == null) {
            return false;
        }
        String n = regName.trim().toUpperCase();
        return "RBP".equals(n) || "EBP".equals(n) || "BP".equals(n) ||
                "RSP".equals(n) || "ESP".equals(n) || "SP".equals(n) ||
                n.contains("SPACEBASE") || n.contains("STACK");
    }

    private static long signExtendConst(Varnode c) {
        long v = c.getOffset();
        int bits = c.getSize() * 8;
        if (bits <= 0 || bits >= 64) {
            return v;
        }
        long signBit = 1L << (bits - 1);
        long mask = (1L << bits) - 1L;
        v &= mask;
        return (v ^ signBit) - signBit;
    }
}
