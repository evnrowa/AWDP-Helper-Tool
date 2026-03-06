package org.awdp.helper;
import org.awdp.helper.model.ResultModel;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Per-analysis index of stack-local input buffer facts derived from read checks.
 */
public final class InputBufFactIndex {
    private final Program program;
    // Key by function entry address (stable) rather than Function object identity.
    private final Map<Address, Map<StackSlotKey, InputBufFact>> index = new HashMap<>();

    public InputBufFactIndex(Program program) {
        this.program = program;
    }

    public void ingestReadChecks(List<ResultModel.ReadCheck> readChecks) {
        if (readChecks == null) {
            return;
        }
        for (ResultModel.ReadCheck c : readChecks) {
            if (c == null) {
                continue;
            }
            if (!"STACK".equalsIgnoreCase(c.bufLocationKind)) {
                continue;
            }
            // Taint seeding is based on a deterministic *write into a stack slot* by an input API.
            // We do NOT require the destination object size to be known here: size determinism is enforced
            // elsewhere (e.g., patching only for non-inferred stack arrays). This allows marking user-controlled
            // flows even when buffer size isn't deterministically recoverable.
            Function f = resolveFunction(c);
            if (f == null) {
                continue;
            }
            Long frameOff = parseStackOffset(c.bufSummary);
            if (frameOff == null) {
                continue;
            }

            // Object size may be unknown; that's fine for taint seeding.
            long objSize = c.bufObjectSize != null ? c.bufObjectSize
                    : (c.bufSize != null ? c.bufSize : -1L);
            StackSlotKey key = StackSlotKey.from(f, frameOff, objSize);

            Long maxLenBound = null;
            String boundProof = null;
            if (c.nbyte != null && "pcode_constant".equalsIgnoreCase(c.nbyteProof)) {
                maxLenBound = c.nbyte;
                boundProof = "read nbyte pcode_constant";
            } else if (c.bufRemaining != null && "NO_OVERFLOW".equalsIgnoreCase(c.decision)) {
                maxLenBound = c.bufRemaining.longValue();
                boundProof = "read buf_remaining";
            } else if (c.bufObjectSize != null) {
                maxLenBound = c.bufObjectSize.longValue();
                boundProof = "read buf_object_size";
            } else if (c.bufSize != null) {
                maxLenBound = c.bufSize.longValue();
                boundProof = "read buf_size";
            }
            if (maxLenBound != null && maxLenBound <= 0) {
                maxLenBound = null;
                boundProof = null;
            }

            Address readAddr = c.callAddressRaw != null ? c.callAddressRaw : parseAddress(c.callAddress);
            String bufSummary = c.bufSummary != null ? c.bufSummary : ("STACK:" + formatSignedHex(frameOff));
            String apiName = c.targetSymbol;
            InputBufFact fact = new InputBufFact(f, readAddr, key, objSize, maxLenBound, boundProof, apiName, bufSummary);
            insertFact(f, key, fact);
        }
    }

    public Optional<InputBufFact> lookup(Function f, StackSlotKey key) {
        if (f == null || key == null) {
            return Optional.empty();
        }
        Address entry = f.getEntryPoint();
        if (entry == null) {
            return Optional.empty();
        }
        Map<StackSlotKey, InputBufFact> bySlot = index.get(entry);
        if (bySlot == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(bySlot.get(key));
    }

    public Optional<InputBufFact> lookupByOffset(Function f, long frameOffset) {
        if (f == null) {
            return Optional.empty();
        }
        Address entry = f.getEntryPoint();
        if (entry == null) {
            return Optional.empty();
        }
        Map<StackSlotKey, InputBufFact> bySlot = index.get(entry);
        if (bySlot == null || bySlot.isEmpty()) {
            return Optional.empty();
        }
        InputBufFact best = null;
        for (InputBufFact fact : bySlot.values()) {
            if (fact == null || fact.slotKey == null) {
                continue;
            }
            if (fact.slotKey.getFrameOffset() != frameOffset) {
                continue;
            }
            if (best == null) {
                best = fact;
                continue;
            }
            Long a = best.maxLenBound;
            Long b = fact.maxLenBound;
            if (b != null && (a == null || b.longValue() < a.longValue())) {
                best = fact;
            }
        }
        return Optional.ofNullable(best);
    }

    private void insertFact(Function f, StackSlotKey key, InputBufFact fact) {
        if (f == null || f.getEntryPoint() == null) {
            return;
        }
        Address entry = f.getEntryPoint();
        Map<StackSlotKey, InputBufFact> bySlot = index.computeIfAbsent(entry, k -> new HashMap<>());
        InputBufFact existing = bySlot.get(key);
        if (existing == null) {
            bySlot.put(key, fact);
            return;
        }
        InputBufFact chosen = chooseMorePrecise(existing, fact);
        bySlot.put(key, chosen);
    }

    private static InputBufFact chooseMorePrecise(InputBufFact a, InputBufFact b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        if (a.maxLenBound == null && b.maxLenBound != null) {
            return b;
        }
        if (a.maxLenBound != null && b.maxLenBound != null) {
            if (b.maxLenBound.longValue() < a.maxLenBound.longValue()) {
                return b;
            }
        }
        return a;
    }

    private Function resolveFunction(ResultModel.ReadCheck c) {
        if (c == null) {
            return null;
        }
        if (c.functionRef != null) {
            return c.functionRef;
        }
        Address addr = c.callAddressRaw != null ? c.callAddressRaw : parseAddress(c.callAddress);
        if (addr == null || program == null) {
            return null;
        }
        return program.getFunctionManager().getFunctionContaining(addr);
    }

    private Address parseAddress(String s) {
        if (program == null || s == null) {
            return null;
        }
        String t = s.trim().toLowerCase();
        if (!t.startsWith("0x")) {
            return null;
        }
        try {
            long off = Long.parseUnsignedLong(t.substring(2), 16);
            AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
            return space != null ? space.getAddress(off) : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static Long parseStackOffset(String summary) {
        if (summary == null) {
            return null;
        }
        int idx = summary.indexOf("STACK:");
        if (idx < 0) {
            return null;
        }
        String tail = summary.substring(idx + "STACK:".length()).trim();
        return parseSignedHex(tail);
    }

    private static Long parseSignedHex(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        String t = s.trim().toLowerCase();
        boolean neg = false;
        if (t.startsWith("+")) {
            t = t.substring(1);
        } else if (t.startsWith("-")) {
            t = t.substring(1);
            neg = true;
        }
        if (t.startsWith("0x")) {
            t = t.substring(2);
        }
        if (t.isEmpty()) {
            return null;
        }
        try {
            long v = Long.parseUnsignedLong(t, 16);
            return neg ? -v : v;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static String formatSignedHex(long v) {
        if (v == 0) {
            return "0x0";
        }
        if (v > 0) {
            return "+0x" + Long.toHexString(v);
        }
        return "-0x" + Long.toHexString(-v);
    }
}
