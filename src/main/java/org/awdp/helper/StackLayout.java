package org.awdp.helper;
import org.awdp.helper.runtime.debug.DebugFlags;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.awdp.helper.analysis.stack.StackAnalyzer;
import org.awdp.helper.analysis.stack.StackObjectFacts;
import org.awdp.helper.analysis.stack.StackRegionFacts;

import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;

final class StackLayout {
    private final List<StackObject> objects;
    private final boolean hasLocalSymbols;
    private final boolean hasStackFrame;
    private final int pointerSize;
    private final List<Long> observedStackBases;
    private List<StackObject> fallbackObjects;

    private StackLayout(List<StackObject> objects,
                        boolean hasLocalSymbols,
                        boolean hasStackFrame,
                        int pointerSize,
                        List<Long> observedStackBases) {
        this.objects = objects;
        this.hasLocalSymbols = hasLocalSymbols;
        this.hasStackFrame = hasStackFrame;
        this.pointerSize = pointerSize;
        this.observedStackBases = observedStackBases != null ? observedStackBases : Collections.emptyList();
    }

    static StackLayout build(Function function, HighFunction highFunction) {
        return fromHighFunction(function != null ? function.getProgram() : null, function, highFunction);
    }

    static StackLayout fromHighFunction(Program program, Function function, HighFunction highFunction) {
        if (function == null) {
            return new StackLayout(Collections.emptyList(), false, false, 0, Collections.emptyList());
        }
        List<StackObject> objs = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        boolean hasLocalSymbols = false;
        boolean hasStackFrame = false;
        int ptrSize = resolvePointerSize(program);

        if (DebugFlags.PATCH_DEBUG) {
            String fn = function.getName();
            String entry = function.getEntryPoint() != null ? ("0x" + Long.toHexString(function.getEntryPoint().getOffset())) : "null";
            int hfId = highFunction != null ? System.identityHashCode(highFunction) : 0;
            debugLine("[stacklayout] build function=" + fn + " entry=" + entry + " hf_id=" + hfId + " ptrSize=" + ptrSize);
        }

        // FACT MIGRATION (v1/2.3): stack local layout facts are derived by StackAnalyzer.
        // Keep legacy implementation below for rollback.
        if (true) {
            StackRegionFacts facts = StackAnalyzer.analyzeStackRegionFacts(program, function, highFunction);
            objs.clear();
            seen.clear();
            if (facts != null) {
                for (StackObjectFacts f : facts.objects()) {
                    addUnique(objs, seen, new StackObject(f.name(), f.stackOffset(), f.sizeBytes(), f.dataType(), f.inferred(), f.storage()));
                }
                hasLocalSymbols = facts.hasLocalSymbols();
                hasStackFrame = facts.hasStackFrame();
                ptrSize = facts.pointerSize();
            }
        } else {
            if (highFunction != null) {
            LocalSymbolMap map = highFunction.getLocalSymbolMap();
            if (map != null) {
                hasLocalSymbols = true;
                java.util.Iterator<HighSymbol> it = map.getSymbols();
                while (it != null && it.hasNext()) {
                    HighSymbol sym = it.next();
                    if (sym == null) {
                        continue;
                    }
                    // HighSymbol storage aligns with P-code stack space offsets; prefer this over listing variables.
                    VariableStorage storage = sym.getStorage();
                    if (storage == null || !storage.isStackStorage()) {
                        continue;
                    }
                    DataType dt = sym.getDataType();
                    int size = dt != null ? dt.getLength() : -1;
                    if (size <= 0) {
                        size = storage.size();
                    }
                    if (size <= 0) {
                        continue;
                    }

                    // Some decompiler locals carry an element type (e.g. undefined1) while the storage spans
                    // multiple bytes (e.g. local_28[32]). When we can deterministically factor the storage into
                    // repeated elements, normalize the data type to an Array so downstream logic can treat it as
                    // a bounded stack array.
                    if (dt != null && !(dt instanceof Array)) {
                        int elemLen = dt.getLength();
                        int storageSize = storage.size();
                        if (elemLen > 0 && storageSize > elemLen && storageSize % elemLen == 0) {
                            int count = storageSize / elemLen;
                            try {
                                dt = new ArrayDataType(dt, count, elemLen);
                            } catch (Throwable ignored) {
                                // Best-effort only; keep original dt.
                            }
                        }
                    }

                    long off = storage.getStackOffset();
                    // Stack locals live at negative offsets; exclude saved FP/RA region.
                    if (!isLocalStackOffset(off, ptrSize)) {
                        continue;
                    }
                    size = clampToLocals(off, size, ptrSize);
                    if (size <= 0) {
                        continue;
                    }
                    String name = sym.getName() != null ? sym.getName() : ("local_" + Long.toHexString(off));
                    addUnique(objs, seen, new StackObject(name, off, size, dt, false, storage.toString()));
                }
            }
            }
            // Also incorporate listing stack variables (when available). These can be more precise than
            // decompiler locals for arrays/structs and help resolve exact-base stack objects deterministically.
            try {
                hasStackFrame = function.getStackFrame() != null;
                if (hasStackFrame) {
                    Variable[] vars = function.getStackFrame().getStackVariables();
                    if (vars != null) {
                        for (Variable v : vars) {
                            if (v == null) {
                                continue;
                            }
                            long off = v.getStackOffset();
                            if (!isLocalStackOffset(off, ptrSize)) {
                                continue;
                            }
                            DataType dt = v.getDataType();
                            int size = v.getLength();
                            if (size <= 0 && dt != null) {
                                size = dt.getLength();
                            }
                            if (size <= 0) {
                                continue;
                            }
                            size = clampToLocals(off, size, ptrSize);
                            if (size <= 0) {
                                continue;
                            }
                            String name = v.getName() != null ? v.getName() : ("stackvar_" + Long.toHexString(off));
                            addUnique(objs, seen, new StackObject(name, off, size, dt, false, "listing_stack_var"));
                        }
                    }
                }
            } catch (Exception ignored) {
                // If stack variable recovery fails, return whatever we got from the local symbol map.
            }
        }

        if (DebugFlags.PATCH_DEBUG) {
            debugLine("[stacklayout] primary_locals_count=" + objs.size());
            if (objs.isEmpty()) {
                debugLine("[stacklayout] primary_locals: <empty>");
            } else {
                for (StackObject obj : objs) {
                    debugLine("[stacklayout] primary_local name=" + obj.name +
                            " off=" + formatSignedHex(obj.stackOffset) +
                            " size=0x" + Integer.toHexString(obj.sizeBytes) +
                            " end=" + formatSignedHex(obj.endOffsetExclusive()) +
                            " storage=" + (obj.storage != null ? obj.storage : "null"));
                }
            }
        }

        return new StackLayout(objs, hasLocalSymbols, hasStackFrame, ptrSize, Collections.emptyList());
    }

    StackLayout withObservedStackBases(Set<Long> bases) {
        // FACT MIGRATION (v1/2.3): observed base normalization lives in StackAnalyzer.
        List<Long> list = StackAnalyzer.normalizeObservedStackBases(bases, pointerSize);
        if (DebugFlags.PATCH_DEBUG) {
            debugLine("[stacklayout] observed_bases: " + formatOffsetList(list));
        }
        return new StackLayout(objects, hasLocalSymbols, hasStackFrame, pointerSize, list);
    }

    boolean hasAnyLayout() {
        return hasLocalSymbols || hasStackFrame;
    }

    boolean isEmpty() {
        return objects.isEmpty();
    }

    List<StackObject> getObjects() {
        return Collections.unmodifiableList(objects);
    }

    StackObject resolveLocal(long stackOff) {
        return resolveLocalByStart(stackOff);
    }

    // Buffer selection must be start-based; range overlap is only for FP/RA classification.
    StackObject resolveLocalByStart(long writeStart) {
        if (!isLocalStackOffset(writeStart, pointerSize)) {
            if (DebugFlags.PATCH_DEBUG) {
                debugLine("[stacklayout] resolve_start writeStart=" + formatSignedHex(writeStart) + " hit=none");
            }
            return null;
        }
        StackObject obj = findContainingIn(objects, writeStart);
        if (DebugFlags.PATCH_DEBUG) {
            if (obj != null) {
                debugLine("[stacklayout] resolve_start writeStart=" + formatSignedHex(writeStart) +
                        " hit=primary:" + obj.name);
            } else {
                debugLine("[stacklayout] resolve_start writeStart=" + formatSignedHex(writeStart) + " hit=none");
            }
        }
        if (obj != null) {
            return obj;
        }
        StackObject fallback = findContainingIn(getFallbackObjects(), writeStart);
        if (DebugFlags.PATCH_DEBUG) {
            if (fallback != null) {
                debugLine("[stacklayout] resolve_start writeStart=" + formatSignedHex(writeStart) +
                        " hit=fallback:" + formatSignedHex(fallback.stackOffset));
            } else {
                debugLine("[stacklayout] resolve_start writeStart=" + formatSignedHex(writeStart) + " hit=none");
            }
        }
        return fallback;
    }

    StackObject resolveLocalByOverlap(long writeStart, long writeEndExclusive) {
        if (writeEndExclusive <= writeStart) {
            return null;
        }
        if (isLocalStackOffset(writeStart, pointerSize)) {
            StackObject obj = findOverlapping(objects, writeStart, writeEndExclusive);
            if (obj != null) {
                if (DebugFlags.PATCH_DEBUG) {
                    debugResolve(writeStart, writeEndExclusive, "primary:" + obj.name);
                }
                return obj;
            }
        }
        List<StackObject> inferred = getFallbackObjects();
        StackObject fallback = findOverlapping(inferred, writeStart, writeEndExclusive);
        if (DebugFlags.PATCH_DEBUG) {
            if (fallback != null) {
                debugResolve(writeStart, writeEndExclusive, "fallback:" + formatSignedHex(fallback.stackOffset));
            } else {
                debugResolve(writeStart, writeEndExclusive, "none");
            }
        }
        return fallback;
    }

    OverflowResult classifyOverflow(long startOffset, long writeSize) {
        if (writeSize <= 0) {
            return OverflowResult.unknown("invalid_write_size", false);
        }
        if (pointerSize <= 0) {
            return OverflowResult.unknown("unknown_pointer_size", false);
        }
        long endExclusive = startOffset + writeSize;
        if (!hasAnyLayout()) {
            if (hitsReturnAddress(startOffset, endExclusive)) {
                OverflowResult r = new OverflowResult(OverflowResult.Kind.RETURN_ADDRESS_CORRUPTION, "low", "no_stack_layout");
                debugClassify(startOffset, endExclusive, true, false, null, r);
                return r;
            }
            if (hitsSavedFramePointer(startOffset, endExclusive)) {
                OverflowResult r = new OverflowResult(OverflowResult.Kind.FRAME_POINTER_CORRUPTION, "low", "no_stack_layout");
                debugClassify(startOffset, endExclusive, false, true, null, r);
                return r;
            }
            OverflowResult r = OverflowResult.unknown("no_stack_layout", true);
            debugClassify(startOffset, endExclusive, false, false, null, r);
            return r;
        }
        boolean hitsRa = hitsReturnAddress(startOffset, endExclusive);
        boolean hitsFp = hitsSavedFramePointer(startOffset, endExclusive);
        if (hitsRa) {
            OverflowResult r = new OverflowResult(OverflowResult.Kind.RETURN_ADDRESS_CORRUPTION, "high", "write_hits_return_address");
            debugClassify(startOffset, endExclusive, hitsRa, hitsFp, null, r);
            return r;
        }
        if (hitsFp) {
            OverflowResult r = new OverflowResult(OverflowResult.Kind.FRAME_POINTER_CORRUPTION, "high", "write_hits_saved_frame_pointer");
            debugClassify(startOffset, endExclusive, hitsRa, hitsFp, null, r);
            return r;
        }
        StackObject local = resolveLocalByStart(startOffset);
        if (local == null || local.sizeBytes <= 0) {
            // Debug output prints write range and hits to explain why resolution returned UNKNOWN.
            OverflowResult r = OverflowResult.unknown("no_local_at_start", true);
            debugClassify(startOffset, endExclusive, hitsRa, hitsFp, null, r);
            return r;
        }
        if (endExclusive > local.endOffsetExclusive()) {
            OverflowResult r = new OverflowResult(OverflowResult.Kind.LOCAL_OVERFLOW, local.inferred ? "low" : "high", "write_exceeds_local");
            debugClassify(startOffset, endExclusive, hitsRa, hitsFp, local, r);
            return r;
        }
        OverflowResult r = new OverflowResult(OverflowResult.Kind.NO_OVERFLOW, local.inferred ? "low" : "high", "write_within_local");
        debugClassify(startOffset, endExclusive, hitsRa, hitsFp, local, r);
        return r;
    }

    private StackObject findOverlapping(List<StackObject> list, long writeStart, long writeEndExclusive) {
        StackObject best = null;
        for (StackObject obj : list) {
            if (!rangesOverlap(writeStart, writeEndExclusive, obj.stackOffset, obj.endOffsetExclusive())) {
                continue;
            }
            if (best == null || obj.sizeBytes < best.sizeBytes) {
                best = obj;
            } else if (best != null && obj.sizeBytes == best.sizeBytes) {
                if (precisionScore(obj) > precisionScore(best)) {
                    best = obj;
                }
            }
        }
        return best;
    }

    private StackObject findContainingIn(List<StackObject> list, long writeStart) {
        // Heuristic:
        // - If any stack object starts exactly at writeStart, prefer those and pick the *largest* (tie-break
        //   by precision). This avoids selecting tiny listing fragments (e.g. 1-byte locals) when a larger,
        //   real array local exists at the same base offset.
        // - Otherwise, fall back to the smallest containing object (tie-break by precision).
        StackObject bestExactStart = null;
        StackObject bestContaining = null;
        for (StackObject obj : list) {
            if (!obj.containsOffset(writeStart)) {
                continue;
            }
            if (obj.stackOffset == writeStart) {
                if (bestExactStart == null || obj.sizeBytes > bestExactStart.sizeBytes) {
                    bestExactStart = obj;
                } else if (obj.sizeBytes == bestExactStart.sizeBytes) {
                    if (precisionScore(obj) > precisionScore(bestExactStart)) {
                        bestExactStart = obj;
                    }
                }
                continue;
            }

            if (bestContaining == null || obj.sizeBytes < bestContaining.sizeBytes) {
                bestContaining = obj;
            } else if (obj.sizeBytes == bestContaining.sizeBytes) {
                if (precisionScore(obj) > precisionScore(bestContaining)) {
                    bestContaining = obj;
                }
            }
        }
        return bestExactStart != null ? bestExactStart : bestContaining;
    }

    private static int precisionScore(StackObject obj) {
        if (obj == null) {
            return 0;
        }
        int score = 0;
        if (obj.dataType != null) {
            score += 1;
        }
        if (isArrayType(obj.dataType)) {
            score += 4;
        }
        // Listing stack variables often preserve array/struct shapes more accurately than decompiler locals.
        if (obj.storage != null && obj.storage.startsWith("listing_")) {
            score += 2;
        }
        return score;
    }

    private static boolean isArrayType(DataType dt) {
        DataType cur = dt;
        int depth = 0;
        while (cur instanceof TypeDef && depth++ < 8) {
            try {
                DataType next = ((TypeDef) cur).getDataType();
                if (next == null || next == cur) {
                    break;
                }
                cur = next;
            } catch (Exception ignored) {
                break;
            }
        }
        return cur instanceof Array;
    }

    private List<StackObject> getFallbackObjects() {
        if (fallbackObjects != null) {
            return fallbackObjects;
        }
        if (observedStackBases.isEmpty()) {
            fallbackObjects = Collections.emptyList();
            return fallbackObjects;
        }
        // FACT MIGRATION (v1/2.3): fallback inference lives in StackAnalyzer.
        // Keep legacy implementation below for rollback.
        if (true) {
            List<StackObjectFacts> inferred = StackAnalyzer.inferFallbackObjects(observedStackBases, pointerSize);
            List<StackObject> mapped = new ArrayList<>();
            for (StackObjectFacts f : inferred) {
                mapped.add(new StackObject(f.name(), f.stackOffset(), f.sizeBytes(), f.dataType(), f.inferred(), f.storage()));
            }
            fallbackObjects = mapped;
        } else {
            // Fallback: infer intervals from observed STACK bases when decompiler locals are missing.
            List<StackObject> inferred = new ArrayList<>();
            for (int i = 0; i < observedStackBases.size(); i++) {
                long base = observedStackBases.get(i);
                long end = (i + 1 < observedStackBases.size())
                        ? observedStackBases.get(i + 1)
                        : -pointerSize;
                if (end <= base) {
                    continue;
                }
                int size = (int) Math.min(Integer.MAX_VALUE, end - base);
                size = clampToLocals(base, size, pointerSize);
                if (size <= 0) {
                    continue;
                }
                String name = "stack_obj_" + Long.toHexString(base);
                inferred.add(new StackObject(name, base, size, null, true));
            }
            fallbackObjects = inferred;
        }
        if (DebugFlags.PATCH_DEBUG) {
            debugLine("[stacklayout] fallback_locals_count=" + fallbackObjects.size());
            if (fallbackObjects.isEmpty()) {
                debugLine("[stacklayout] fallback_locals: <empty>");
            } else {
                for (StackObject obj : fallbackObjects) {
                    debugLine("[stacklayout] fallback_local off=" + formatSignedHex(obj.stackOffset) +
                            " size=0x" + Integer.toHexString(obj.sizeBytes) +
                            " end=" + formatSignedHex(obj.endOffsetExclusive()));
                }
            }
        }
        return fallbackObjects;
    }

    private static void addUnique(List<StackObject> objs, Set<String> seen, StackObject obj) {
        if (obj == null) {
            return;
        }
        String key = obj.stackOffset + ":" + obj.sizeBytes + ":" + obj.name;
        if (seen.add(key)) {
            objs.add(obj);
        }
    }

    private static boolean isLocalStackOffset(long off, int ptrSize) {
        // FACT MIGRATION (v1/2.3): local offset classification lives in StackAnalyzer.
        return StackAnalyzer.isLocalStackOffset(off, ptrSize);
    }

    private boolean hitsSavedFramePointer(long start, long endExclusive) {
        if (pointerSize <= 0) {
            return false;
        }
        long fpStart = -pointerSize;
        long fpEnd = 0;
        return rangesOverlap(start, endExclusive, fpStart, fpEnd);
    }

    private boolean hitsReturnAddress(long start, long endExclusive) {
        if (pointerSize <= 0) {
            return false;
        }
        long raStart = 0;
        long raEnd = pointerSize;
        return rangesOverlap(start, endExclusive, raStart, raEnd);
    }

    private static boolean rangesOverlap(long aStart, long aEnd, long bStart, long bEnd) {
        long a0 = Math.min(aStart, aEnd);
        long a1 = Math.max(aStart, aEnd);
        return a1 > bStart && bEnd > a0;
    }

    private static int clampToLocals(long off, int size, int ptrSize) {
        // FACT MIGRATION (v1/2.3): locals clamp logic lives in StackAnalyzer.
        return StackAnalyzer.clampToLocals(off, size, ptrSize);
    }

    private static int resolvePointerSize(Program program) {
        // FACT MIGRATION (v1/2.3): pointer size resolution lives in StackAnalyzer.
        return StackAnalyzer.resolvePointerSize(program);
    }

    private static void debugResolve(long start, long end, String hit) {
        if ("none".equals(hit)) {
            debugLine("[stacklayout] resolve_overlap write=[" + formatSignedHex(start) + "," + formatSignedHex(end) + ") hit=none");
            return;
        }
        debugLine("[stacklayout] resolve_overlap write=[" + formatSignedHex(start) + "," + formatSignedHex(end) + ") hit=" + hit);
    }

    private static void debugClassify(long start,
                                      long end,
                                      boolean hitsRa,
                                      boolean hitsFp,
                                      StackObject local,
                                      OverflowResult result) {
        if (!DebugFlags.PATCH_DEBUG) {
            return;
        }
        debugLine("[stack-debug] classify:");
        debugLine("  write=[" + formatSignedHex(start) + "," + formatSignedHex(end) + ")");
        debugLine("  hits_fp=" + hitsFp);
        debugLine("  hits_ra=" + hitsRa);
        debugLine("  local=" + (local != null ? local.name : "null"));
        debugLine("  result=" + (result != null ? result.kind.name() : "null"));
        debugLine("  confidence=" + (result != null ? result.confidence : "null"));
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

    private static String formatOffsetList(List<Long> list) {
        if (list == null || list.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(formatSignedHex(list.get(i)));
        }
        sb.append("]");
        return sb.toString();
    }

    private static void debugLine(String msg) {
        if (DebugFlags.PATCH_DEBUG) {
            System.err.println(msg);
        }
    }
}
