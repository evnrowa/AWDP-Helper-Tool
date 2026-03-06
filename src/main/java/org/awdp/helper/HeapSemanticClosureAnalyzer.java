package org.awdp.helper;
import org.awdp.helper.evidence.*;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * HeapSemanticClosureAnalyzer: step-6 analysis-only semantic closure + implicit guard judgment.
 *
 * <p>Important: this class must only consume existing facts (no new P-code scans).
 */
public final class HeapSemanticClosureAnalyzer {

    public List<SemanticClosureResult> analyzeAll(List<HeapRegistry> registries,
                                                 List<FunctionRoleFacts> functionRoleFacts,
                                                 List<GuardFacts> guardFacts,
                                                 List<LayoutGuess> layoutGuesses) {
        if (registries == null || registries.isEmpty()) {
            return List.of();
        }

        Map<HeapRegistry, LayoutGuess> layoutByReg = new HashMap<>();
        if (layoutGuesses != null) {
            for (LayoutGuess lg : layoutGuesses) {
                if (lg == null || lg.registry == null) {
                    continue;
                }
                layoutByReg.putIfAbsent(lg.registry, lg);
            }
        }

        Map<Key, GuardFacts> guardByFnReg = new HashMap<>();
        if (guardFacts != null) {
            for (GuardFacts gf : guardFacts) {
                if (gf == null || gf.function == null || gf.registry == null) {
                    continue;
                }
                guardByFnReg.putIfAbsent(new Key(gf.function.getName(), gf.function.getEntryPoint() != null ? gf.function.getEntryPoint().getOffset() : -1, gf.registry), gf);
            }
        }

        // Gather role hits per registry + roles per (fn,reg)
        Map<HeapRegistry, List<FunctionRoleFacts.RoleHit>> hitsByReg = new HashMap<>();
        Map<Key, Set<FunctionRoleFacts.Role>> rolesByFnReg = new HashMap<>();
        if (functionRoleFacts != null) {
            for (FunctionRoleFacts frf : functionRoleFacts) {
                if (frf == null || frf.fn == null || frf.hits == null) {
                    continue;
                }
                long fnEntry = frf.fn.getEntryPoint() != null ? frf.fn.getEntryPoint().getOffset() : -1;
                String fnName = frf.fn.getName();
                for (FunctionRoleFacts.RoleHit hit : frf.hits) {
                    if (hit == null || hit.registry() == null) {
                        continue;
                    }
                    HeapRegistry reg = hit.registry();
                    hitsByReg.computeIfAbsent(reg, _k -> new ArrayList<>()).add(hit);
                    Key k = new Key(fnName, fnEntry, reg);
                    rolesByFnReg.computeIfAbsent(k, _k -> new HashSet<>()).add(hit.role());
                }
            }
        }

        List<SemanticClosureResult> out = new ArrayList<>();
        for (HeapRegistry reg : registries) {
            if (reg == null) {
                continue;
            }
            LayoutGuess lg = layoutByReg.get(reg);
            List<FunctionRoleFacts.RoleHit> hits = hitsByReg.getOrDefault(reg, List.of());

            if (reg.entryKind == HeapRegistry.EntryKind.PTR_ARRAY) {
                out.add(analyzePtrArrayClosure(reg, hits, rolesByFnReg, guardByFnReg));
                continue;
            }

            IdxSummary idx = summarizeIdx(hits);
            FieldSummary fields = summarizeFields(reg, lg, hits);
            SizeSummary size = summarizeSize(reg, lg, rolesByFnReg, guardByFnReg);

            GuardSummary guard = summarizeGuard(reg, rolesByFnReg, guardByFnReg, fields, size);

            EvidenceQuality confidence = combineConfidence(lg, guard);

            out.add(new SemanticClosureResult(
                    reg,
                    idx.idxConsistent,
                    idx.idxTransformSafe,
                    idx.idxIssue,
                    fields.ptrFieldStable,
                    fields.sizeFieldStable,
                    fields.usedFieldStable,
                    size.sizeSemanticClosed,
                    size.sizeConsistency,
                    guard.hasEffectiveGuard,
                    guard.guardSource,
                    guard.implicitKind,
                    confidence,
                    guard.warnings
            ));
        }

        return out;
    }

    private SemanticClosureResult analyzePtrArrayClosure(HeapRegistry reg,
                                                        List<FunctionRoleFacts.RoleHit> hits,
                                                        Map<Key, Set<FunctionRoleFacts.Role>> rolesByFnReg,
                                                        Map<Key, GuardFacts> guardByFnReg) {
        IdxSummary idx = summarizeIdx(hits);

        // PTR_ARRAY has no size/used fields; we don't infer size semantics.
        boolean ptrStable = true; // default true; we do not scan for slot overwrites.
        boolean sizeStable = false; // N/A (kept false internally)
        boolean usedStable = false; // N/A (kept false internally)
        boolean sizeClosed = false;
        LayoutGuess.SizeConsistency sc = LayoutGuess.SizeConsistency.UNKNOWN;

        PtrArrayGuardSummary guard = summarizePtrArrayGuard(reg, rolesByFnReg, guardByFnReg, idx);

        // For PTR_ARRAY, confidence is derived from guard evidence only.
        EvidenceQuality confidence = guard.confidence;

        return new SemanticClosureResult(
                reg,
                idx.idxConsistent,
                idx.idxTransformSafe,
                idx.idxIssue,
                ptrStable,
                sizeStable,
                usedStable,
                sizeClosed,
                sc,
                guard.hasEffectiveGuard,
                guard.guardSource,
                // Always mark PTR_ARRAY branch as PTR_ONLY kind (even if source != IMPLICIT).
                SemanticClosureResult.ImplicitGuardKind.PTR_ONLY,
                confidence,
                guard.warnings
        );
    }

    private static final class Key {
        final String fnName;
        final long fnEntry;
        final HeapRegistry reg;

        Key(String fnName, long fnEntry, HeapRegistry reg) {
            this.fnName = fnName != null ? fnName : "";
            this.fnEntry = fnEntry;
            this.reg = reg;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Key)) return false;
            Key key = (Key) o;
            return fnEntry == key.fnEntry && Objects.equals(fnName, key.fnName) && Objects.equals(reg, key.reg);
        }

        @Override
        public int hashCode() {
            return Objects.hash(fnName, fnEntry, reg);
        }
    }

    private static final class IdxSummary {
        final boolean idxConsistent;
        final boolean idxTransformSafe;
        final String idxIssue;

        IdxSummary(boolean idxConsistent, boolean idxTransformSafe, String idxIssue) {
            this.idxConsistent = idxConsistent;
            this.idxTransformSafe = idxTransformSafe;
            this.idxIssue = idxIssue != null ? idxIssue : "";
        }
    }

    private static IdxSummary summarizeIdx(List<FunctionRoleFacts.RoleHit> hits) {
        if (hits == null || hits.isEmpty()) {
            return new IdxSummary(true, true, "");
        }

        Set<String> originKeys = new HashSet<>();
        boolean transformSafe = true;
        String issue = "";

        for (FunctionRoleFacts.RoleHit hit : hits) {
            if (hit == null) {
                continue;
            }
            originKeys.add(originKey(hit));

            IndexTransform.Kind k = hit.idxTransform() != null ? hit.idxTransform().kind : IndexTransform.Kind.UNKNOWN;
            if (k == IndexTransform.Kind.ADD_CONST || k == IndexTransform.Kind.CAST || k == IndexTransform.Kind.AND_MASK) {
                transformSafe = false;
                if (issue.isEmpty()) {
                    issue = k.name();
                }
            } else if (k == IndexTransform.Kind.UNKNOWN) {
                // Conservative: unknown transform makes closure less trustworthy.
                transformSafe = false;
                if (issue.isEmpty()) {
                    issue = "UNKNOWN_TRANSFORM";
                }
            }
        }

        boolean consistent = originKeys.size() <= 1;
        if (!consistent && issue.isEmpty()) {
            issue = "MIXED_IDX_ORIGIN";
        }
        return new IdxSummary(consistent, transformSafe, issue);
    }

    private static String originKey(FunctionRoleFacts.RoleHit hit) {
        if (hit == null) {
            return "<null-hit>";
        }
        IndexOrigin o = hit.idxOrigin();
        if (o != null && o.fromInput) {
            String src = o.inputSource != null ? o.inputSource : "input";
            return "INPUT(" + src + ")";
        }
        if (o != null && o.fromParameter) {
            return "PARAM(" + o.paramIndex + ")";
        }
        // Fall back to the recorded idx expression (facts-only; no new scans).
        return "EXPR(" + String.valueOf(hit.idxExpr()) + ")";
    }

    private static final class FieldSummary {
        final boolean ptrFieldStable;
        final boolean sizeFieldStable;
        final boolean usedFieldStable;

        FieldSummary(boolean ptrFieldStable, boolean sizeFieldStable, boolean usedFieldStable) {
            this.ptrFieldStable = ptrFieldStable;
            this.sizeFieldStable = sizeFieldStable;
            this.usedFieldStable = usedFieldStable;
        }
    }

    private static FieldSummary summarizeFields(HeapRegistry reg,
                                                LayoutGuess lg,
                                                List<FunctionRoleFacts.RoleHit> hits) {
        if (reg == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return new FieldSummary(false, false, false);
        }
        boolean sawAlloc = false;
        boolean sawDelete = false;
        if (hits != null) {
            for (FunctionRoleFacts.RoleHit hit : hits) {
                if (hit == null) {
                    continue;
                }
                if (hit.role() == FunctionRoleFacts.Role.ALLOC) {
                    sawAlloc = true;
                } else if (hit.role() == FunctionRoleFacts.Role.DELETE) {
                    sawDelete = true;
                }
            }
        }

        // Best-effort: we only assert "stable" when we have at least lifecycle evidence.
        boolean ptrStable = lg != null && lg.ptrOffset != null && sawAlloc && sawDelete;
        boolean sizeStable = lg != null && lg.sizeOffset != null && lg.sizeConsistency != LayoutGuess.SizeConsistency.NO_MATCH;
        boolean usedStable = lg != null && lg.usedOffset != null && sawAlloc && sawDelete;
        return new FieldSummary(ptrStable, sizeStable, usedStable);
    }

    private static final class SizeSummary {
        final boolean sizeSemanticClosed;
        final LayoutGuess.SizeConsistency sizeConsistency;

        SizeSummary(boolean sizeSemanticClosed, LayoutGuess.SizeConsistency sizeConsistency) {
            this.sizeSemanticClosed = sizeSemanticClosed;
            this.sizeConsistency = sizeConsistency != null ? sizeConsistency : LayoutGuess.SizeConsistency.UNKNOWN;
        }
    }

    private static SizeSummary summarizeSize(HeapRegistry reg,
                                             LayoutGuess lg,
                                             Map<Key, Set<FunctionRoleFacts.Role>> rolesByFnReg,
                                             Map<Key, GuardFacts> guardByFnReg) {
        LayoutGuess.SizeConsistency sc = lg != null ? lg.sizeConsistency : LayoutGuess.SizeConsistency.UNKNOWN;
        if (reg == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
            return new SizeSummary(false, sc);
        }

        boolean sizeStable = lg != null && lg.sizeOffset != null && sc == LayoutGuess.SizeConsistency.STRONG_MATCH;
        if (!sizeStable) {
            return new SizeSummary(false, sc);
        }

        // "edit/show 的 nbytesGuard == FULL" (facts-only approximation)
        boolean sawEditShow = false;
        boolean allEditShowHaveBound = true;
        for (Key k : rolesByFnReg.keySet()) {
            if (!Objects.equals(k.reg, reg)) {
                continue;
            }
            Set<FunctionRoleFacts.Role> roles = rolesByFnReg.get(k);
            if (roles == null) {
                continue;
            }
            boolean isEditShow = roles.contains(FunctionRoleFacts.Role.EDIT) || roles.contains(FunctionRoleFacts.Role.SHOW);
            if (!isEditShow) {
                continue;
            }
            sawEditShow = true;
            GuardFacts gf = guardByFnReg.get(k);
            if (gf == null) {
                allEditShowHaveBound = false;
                continue;
            }

            // If layout says the size field is a strong match for length use, allow a PARTIAL size guard
            // to count as an effective bound (facts-only approximation for clamp/min patterns).
            boolean ok = gf.nbytesGuard == GuardFacts.GuardStrength.FULL
                    || gf.sizeGuard == GuardFacts.GuardStrength.FULL
                    || (sc == LayoutGuess.SizeConsistency.STRONG_MATCH && gf.sizeGuard == GuardFacts.GuardStrength.PARTIAL);
            if (!ok) {
                allEditShowHaveBound = false;
            }
        }

        return new SizeSummary(sawEditShow && allEditShowHaveBound, sc);
    }

    private static final class GuardSummary {
        final boolean hasEffectiveGuard;
        final SemanticClosureResult.GuardSource guardSource;
        final SemanticClosureResult.ImplicitGuardKind implicitKind;
        final List<String> warnings;

        final EvidenceQuality confidence;

        GuardSummary(boolean hasEffectiveGuard,
                     SemanticClosureResult.GuardSource guardSource,
                     SemanticClosureResult.ImplicitGuardKind implicitKind,
                     EvidenceQuality confidence,
                     List<String> warnings) {
            this.hasEffectiveGuard = hasEffectiveGuard;
            this.guardSource = guardSource != null ? guardSource : SemanticClosureResult.GuardSource.NONE;
            this.implicitKind = implicitKind != null ? implicitKind : SemanticClosureResult.ImplicitGuardKind.NONE;
            this.confidence = confidence != null ? confidence : EvidenceQuality.unresolved();
            this.warnings = warnings != null ? List.copyOf(warnings) : List.of();
        }
    }

    private static GuardSummary summarizeGuard(HeapRegistry reg,
                                              Map<Key, Set<FunctionRoleFacts.Role>> rolesByFnReg,
                                              Map<Key, GuardFacts> guardByFnReg,
                                              FieldSummary fields,
                                              SizeSummary size) {
        if (reg == null) {
            return new GuardSummary(false, SemanticClosureResult.GuardSource.NONE, SemanticClosureResult.ImplicitGuardKind.NONE, EvidenceQuality.unresolved(), List.of());
        }

        boolean hasExplicit = false;
        boolean anyContextDependent = false;
        boolean editShowHasExplicit = false;
        List<String> warnings = new ArrayList<>();

        for (Key k : rolesByFnReg.keySet()) {
            if (!Objects.equals(k.reg, reg)) {
                continue;
            }
            GuardFacts gf = guardByFnReg.get(k);
            if (gf == null) {
                continue;
            }

            boolean explicitHere = gf.idxGuard == GuardFacts.GuardStrength.FULL || gf.nbytesGuard == GuardFacts.GuardStrength.FULL;
            if (explicitHere) {
                hasExplicit = true;
            }
            if (gf.isContextDependent) {
                anyContextDependent = true;
            }

            Set<FunctionRoleFacts.Role> roles = rolesByFnReg.get(k);
            if (roles != null && (roles.contains(FunctionRoleFacts.Role.EDIT) || roles.contains(FunctionRoleFacts.Role.SHOW))) {
                if (explicitHere) {
                    editShowHasExplicit = true;
                }
            }
        }

        if (hasExplicit) {
            return new GuardSummary(true, SemanticClosureResult.GuardSource.EXPLICIT, SemanticClosureResult.ImplicitGuardKind.NONE, EvidenceQuality.strong(), warnings);
        }

        boolean implicitOk = reg.entryKind == HeapRegistry.EntryKind.DESCRIPTOR_STRUCT
                && fields.ptrFieldStable
                && fields.sizeFieldStable
                && fields.usedFieldStable
                && size.sizeSemanticClosed
                && !editShowHasExplicit;

        if (implicitOk) {
            return new GuardSummary(true, SemanticClosureResult.GuardSource.IMPLICIT, SemanticClosureResult.ImplicitGuardKind.SIZE_USED, EvidenceQuality.weak(), warnings);
        }

        if (anyContextDependent) {
            return new GuardSummary(false, SemanticClosureResult.GuardSource.CONTEXT, SemanticClosureResult.ImplicitGuardKind.NONE, EvidenceQuality.weak(), warnings);
        }

        return new GuardSummary(false, SemanticClosureResult.GuardSource.NONE, SemanticClosureResult.ImplicitGuardKind.NONE, EvidenceQuality.unresolved(), warnings);
    }

    private static final class PtrArrayGuardSummary {
        final boolean hasEffectiveGuard;
        final SemanticClosureResult.GuardSource guardSource;
        final EvidenceQuality confidence;
        final List<String> warnings;

        PtrArrayGuardSummary(boolean hasEffectiveGuard,
                             SemanticClosureResult.GuardSource guardSource,
                             EvidenceQuality confidence,
                             List<String> warnings) {
            this.hasEffectiveGuard = hasEffectiveGuard;
            this.guardSource = guardSource != null ? guardSource : SemanticClosureResult.GuardSource.NONE;
            this.confidence = confidence != null ? confidence : EvidenceQuality.unresolved();
            this.warnings = warnings != null ? List.copyOf(warnings) : List.of();
        }
    }

    private static PtrArrayGuardSummary summarizePtrArrayGuard(HeapRegistry reg,
                                                              Map<Key, Set<FunctionRoleFacts.Role>> rolesByFnReg,
                                                              Map<Key, GuardFacts> guardByFnReg,
                                                              IdxSummary idx) {
        if (reg == null) {
            return new PtrArrayGuardSummary(false, SemanticClosureResult.GuardSource.NONE, EvidenceQuality.unresolved(), List.of());
        }

        boolean hasExplicit = false;
        boolean anyContextDependent = false;

        boolean sawEditShowDelete = false;
        boolean allEditShowDeleteHavePtrGate = true;

        for (Key k : rolesByFnReg.keySet()) {
            if (!Objects.equals(k.reg, reg)) {
                continue;
            }
            GuardFacts gf = guardByFnReg.get(k);
            Set<FunctionRoleFacts.Role> roles = rolesByFnReg.get(k);
            if (gf == null || roles == null) {
                continue;
            }

            if (gf.idxGuard == GuardFacts.GuardStrength.FULL || gf.nbytesGuard == GuardFacts.GuardStrength.FULL) {
                hasExplicit = true;
            }
            if (gf.isContextDependent) {
                anyContextDependent = true;
            }

            boolean isESD = roles.contains(FunctionRoleFacts.Role.EDIT)
                    || roles.contains(FunctionRoleFacts.Role.SHOW)
                    || roles.contains(FunctionRoleFacts.Role.DELETE);
            if (isESD) {
                sawEditShowDelete = true;
                boolean hasPtrGate = gf.ptrNonNullGuard != null && gf.ptrNonNullGuard != GuardFacts.GuardStrength.NONE;
                if (!hasPtrGate) {
                    allEditShowDeleteHavePtrGate = false;
                }
            }
        }

        if (hasExplicit) {
            return new PtrArrayGuardSummary(true, SemanticClosureResult.GuardSource.EXPLICIT, EvidenceQuality.strong(), List.of());
        }

        boolean ptrGateImplicit = sawEditShowDelete
                && allEditShowDeleteHavePtrGate
                && idx != null
                && idx.idxConsistent
                && idx.idxTransformSafe;

        if (ptrGateImplicit) {
            // Weak implicit form: ptr!=NULL gate only.
            return new PtrArrayGuardSummary(true, SemanticClosureResult.GuardSource.IMPLICIT, EvidenceQuality.weak(), List.of());
        }

        if (anyContextDependent) {
            return new PtrArrayGuardSummary(false, SemanticClosureResult.GuardSource.CONTEXT, EvidenceQuality.weak(), List.of());
        }

        return new PtrArrayGuardSummary(false, SemanticClosureResult.GuardSource.NONE, EvidenceQuality.unresolved(), List.of());
    }

    private static EvidenceQuality combineConfidence(LayoutGuess lg, GuardSummary guard) {
        // Keep output deterministic and conservative.
        EvidenceQuality.Confidence c = EvidenceQuality.Confidence.UNRESOLVED;
        if (lg != null) {
            // Approximate: HIGH -> STRONG, LOW -> WEAK.
            if (lg.confidence == LayoutGuess.Confidence.HIGH) {
                c = EvidenceQuality.Confidence.STRONG;
            } else if (lg.confidence == LayoutGuess.Confidence.MEDIUM) {
                c = EvidenceQuality.Confidence.WEAK;
            } else if (lg.confidence == LayoutGuess.Confidence.LOW) {
                c = EvidenceQuality.Confidence.WEAK;
            }
        }
        if (guard != null && guard.confidence != null && guard.confidence.confidence != EvidenceQuality.Confidence.UNRESOLVED) {
            // Guard evidence can only lower confidence if unresolved.
            if (c == EvidenceQuality.Confidence.UNRESOLVED) {
                c = guard.confidence.confidence;
            }
        }
        return new EvidenceQuality(c);
    }

    static String fmtRegistryHeader(HeapRegistry reg) {
        if (reg == null) {
            return "registry=@?";
        }
        return String.format(Locale.ROOT,
                "registry=@%s kind=%s stride=%d",
                reg.baseName != null ? reg.baseName : "?",
                reg.entryKind,
                reg.entryStride);
    }
}
