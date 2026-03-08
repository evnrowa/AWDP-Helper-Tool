package org.awdp.helper;
import org.awdp.helper.evidence.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.Varnode;
import org.awdp.helper.types.LenGuardSemantics;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Per-function role classification based on HeapRegistry + API callsites.
 */
public final class FunctionRoleFacts {

    public enum Role {
        ALLOC,
        EDIT,
        SHOW,
        DELETE
    }

    public enum AllocLenRelation {
        NONE,
        EXACT,
        MINUS_CONST,
        PLUS_CONST,
        UNKNOWN
    }

    public interface RoleHit {
        Role role();

        HeapRegistry registry();

        Varnode idxExpr();

        IndexOrigin idxOrigin();

        IndexTransform idxTransform();

        ControlFlowContext controlFlow();

        EvidenceQuality evidenceQuality();

        default Address callsite() {
            return null;
        }
    }

    public static final class AllocHit implements RoleHit {
        public final HeapRegistry registry;
        public final Varnode idxExpr;
        public final IndexOrigin idxOrigin;
        public final IndexTransform idxTransform;
        public final ControlFlowContext controlFlow;
        public final EvidenceQuality evidenceQuality;
        public final Address callsite;

        public final long ptrWriteOffset;
        public final Varnode allocSizeExpr;
        public final boolean allocSizeUserControlled;
        public final String allocSizeSource;

        AllocHit(HeapRegistry registry,
                 Varnode idxExpr,
                 IndexOrigin idxOrigin,
                 IndexTransform idxTransform,
                 ControlFlowContext controlFlow,
                 EvidenceQuality evidenceQuality,
                 long ptrWriteOffset,
                 Varnode allocSizeExpr,
                 boolean allocSizeUserControlled,
                 String allocSizeSource,
                 Address callsite) {
            this.registry = registry;
            this.idxExpr = idxExpr;
            this.idxOrigin = idxOrigin;
            this.idxTransform = idxTransform;
            this.controlFlow = controlFlow;
            this.evidenceQuality = evidenceQuality;
            this.ptrWriteOffset = ptrWriteOffset;
            this.allocSizeExpr = allocSizeExpr;
            this.allocSizeUserControlled = allocSizeUserControlled;
            this.allocSizeSource = allocSizeSource;
            this.callsite = callsite;
        }

        @Override
        public Role role() {
            return Role.ALLOC;
        }

        @Override
        public HeapRegistry registry() {
            return registry;
        }

        @Override
        public Varnode idxExpr() {
            return idxExpr;
        }

        @Override
        public IndexOrigin idxOrigin() {
            return idxOrigin;
        }

        @Override
        public IndexTransform idxTransform() {
            return idxTransform;
        }

        @Override
        public ControlFlowContext controlFlow() {
            return controlFlow;
        }

        @Override
        public EvidenceQuality evidenceQuality() {
            return evidenceQuality;
        }

        @Override
        public Address callsite() {
            return callsite;
        }

        @Override
        public String toString() {
            return "AllocHit{" +
                    "registry=" + (registry != null ? registry.baseName : "null") +
                    ", idxExpr=" + idxExpr +
                    ", idxOrigin=" + idxOrigin +
                    ", idxTransform=" + idxTransform +
                    ", controlFlow=" + controlFlow +
                    ", evidenceQuality=" + evidenceQuality +
                    ", ptrWriteOffset=" + ptrWriteOffset +
                    ", allocSizeExpr=" + allocSizeExpr +
                    ", allocSizeUserControlled=" + allocSizeUserControlled +
                    ", allocSizeSource=" + allocSizeSource +
                    ", callsite=" + callsite +
                    '}';
        }
    }

    public static final class EditHit implements RoleHit {
        public final HeapRegistry registry;
        public final Varnode idxExpr;
        public final IndexOrigin idxOrigin;
        public final IndexTransform idxTransform;
        public final ControlFlowContext controlFlow;
        public final EvidenceQuality evidenceQuality;
        public final Varnode dstExpr;
        public final long dstFieldOffset;
        public final Varnode lenExpr;
        public final CanonicalApi writeApi;
        public final NullWriteKind nullWriteKind;
        public final NullWriteSource nullWriteSource;
        public final ProofResult nullWriteProof;
        public final EvidenceQuality nullWriteQuality;
        public final int derefLevel;
        public final boolean lenUserControlled;
        public final String lenControlSource;
        public final boolean freshAllocInitLike;
        public final AllocLenRelation allocLenRelation;
        public final boolean wrapperLenNonZeroGuarded;
        public final LenGuardSemantics wrapperLenGuardSemantics;
        public final Address callsite;

        EditHit(HeapRegistry registry,
                Varnode idxExpr,
                IndexOrigin idxOrigin,
                IndexTransform idxTransform,
                ControlFlowContext controlFlow,
                EvidenceQuality evidenceQuality,
                Varnode dstExpr,
                long dstFieldOffset,
                Varnode lenExpr,
                CanonicalApi writeApi,
                NullWriteKind nullWriteKind,
                NullWriteSource nullWriteSource,
                ProofResult nullWriteProof,
                EvidenceQuality nullWriteQuality,
                int derefLevel,
                boolean lenUserControlled,
                String lenControlSource,
                boolean freshAllocInitLike,
                AllocLenRelation allocLenRelation,
                boolean wrapperLenNonZeroGuarded,
                LenGuardSemantics wrapperLenGuardSemantics,
                Address callsite) {
            this.registry = registry;
            this.idxExpr = idxExpr;
            this.idxOrigin = idxOrigin;
            this.idxTransform = idxTransform;
            this.controlFlow = controlFlow;
            this.evidenceQuality = evidenceQuality;
            this.dstExpr = dstExpr;
            this.dstFieldOffset = dstFieldOffset;
            this.lenExpr = lenExpr;
            this.writeApi = writeApi;
            this.nullWriteKind = nullWriteKind != null ? nullWriteKind : NullWriteKind.NONE;
            this.nullWriteSource = nullWriteSource != null ? nullWriteSource : NullWriteSource.UNKNOWN;
            this.nullWriteProof = nullWriteProof != null ? nullWriteProof : ProofResult.UNKNOWN;
            this.nullWriteQuality = nullWriteQuality != null ? nullWriteQuality : EvidenceQuality.unresolved();
            this.derefLevel = derefLevel;
            this.lenUserControlled = lenUserControlled;
            this.lenControlSource = lenControlSource;
            this.freshAllocInitLike = freshAllocInitLike;
            this.allocLenRelation = allocLenRelation != null ? allocLenRelation : AllocLenRelation.NONE;
            this.wrapperLenNonZeroGuarded = wrapperLenNonZeroGuarded;
            this.wrapperLenGuardSemantics = wrapperLenGuardSemantics != null
                    ? wrapperLenGuardSemantics
                    : (wrapperLenNonZeroGuarded ? LenGuardSemantics.EXCLUDES_ZERO : LenGuardSemantics.NONE);
            this.callsite = callsite;
        }

        @Override
        public Role role() {
            return Role.EDIT;
        }

        @Override
        public HeapRegistry registry() {
            return registry;
        }

        @Override
        public Varnode idxExpr() {
            return idxExpr;
        }

        @Override
        public IndexOrigin idxOrigin() {
            return idxOrigin;
        }

        @Override
        public IndexTransform idxTransform() {
            return idxTransform;
        }

        @Override
        public ControlFlowContext controlFlow() {
            return controlFlow;
        }

        @Override
        public EvidenceQuality evidenceQuality() {
            return evidenceQuality;
        }

        @Override
        public Address callsite() {
            return callsite;
        }

        @Override
        public String toString() {
            return "EditHit{" +
                    "registry=" + (registry != null ? registry.baseName : "null") +
                    ", idxExpr=" + idxExpr +
                    ", idxOrigin=" + idxOrigin +
                    ", idxTransform=" + idxTransform +
                    ", controlFlow=" + controlFlow +
                    ", evidenceQuality=" + evidenceQuality +
                    ", dstExpr=" + dstExpr +
                    ", dstFieldOffset=" + dstFieldOffset +
                    ", lenExpr=" + lenExpr +
                    ", writeApi=" + writeApi +
                    ", nullWriteKind=" + nullWriteKind +
                    ", derefLevel=" + derefLevel +
                    ", lenUserControlled=" + lenUserControlled +
                    ", lenControlSource=" + lenControlSource +
                    ", freshAllocInitLike=" + freshAllocInitLike +
                    ", allocLenRelation=" + allocLenRelation +
                    ", wrapperLenNonZeroGuarded=" + wrapperLenNonZeroGuarded +
                    ", wrapperLenGuardSemantics=" + wrapperLenGuardSemantics +
                    ", callsite=" + callsite +
                    '}';
        }
    }

    public static final class ShowHit implements RoleHit {
        public final HeapRegistry registry;
        public final Varnode idxExpr;
        public final IndexOrigin idxOrigin;
        public final IndexTransform idxTransform;
        public final ControlFlowContext controlFlow;
        public final EvidenceQuality evidenceQuality;
        public final Varnode srcExpr;
        public final Varnode lenExpr;
        public final CanonicalApi outputApi;
        public final int derefLevel;
        public final Address callsite;

        ShowHit(HeapRegistry registry,
                Varnode idxExpr,
                IndexOrigin idxOrigin,
                IndexTransform idxTransform,
                ControlFlowContext controlFlow,
                EvidenceQuality evidenceQuality,
                Varnode srcExpr,
                Varnode lenExpr,
                CanonicalApi outputApi,
                int derefLevel,
                Address callsite) {
            this.registry = registry;
            this.idxExpr = idxExpr;
            this.idxOrigin = idxOrigin;
            this.idxTransform = idxTransform;
            this.controlFlow = controlFlow;
            this.evidenceQuality = evidenceQuality;
            this.srcExpr = srcExpr;
            this.lenExpr = lenExpr;
            this.outputApi = outputApi;
            this.derefLevel = derefLevel;
            this.callsite = callsite;
        }

        @Override
        public Role role() {
            return Role.SHOW;
        }

        @Override
        public HeapRegistry registry() {
            return registry;
        }

        @Override
        public Varnode idxExpr() {
            return idxExpr;
        }

        @Override
        public IndexOrigin idxOrigin() {
            return idxOrigin;
        }

        @Override
        public IndexTransform idxTransform() {
            return idxTransform;
        }

        @Override
        public ControlFlowContext controlFlow() {
            return controlFlow;
        }

        @Override
        public EvidenceQuality evidenceQuality() {
            return evidenceQuality;
        }

        @Override
        public Address callsite() {
            return callsite;
        }

        @Override
        public String toString() {
            return "ShowHit{" +
                    "registry=" + (registry != null ? registry.baseName : "null") +
                    ", idxExpr=" + idxExpr +
                    ", idxOrigin=" + idxOrigin +
                    ", idxTransform=" + idxTransform +
                    ", controlFlow=" + controlFlow +
                    ", evidenceQuality=" + evidenceQuality +
                    ", srcExpr=" + srcExpr +
                    ", lenExpr=" + lenExpr +
                    ", outputApi=" + outputApi +
                    ", derefLevel=" + derefLevel +
                    ", callsite=" + callsite +
                    '}';
        }
    }

    public static final class DeleteHit implements RoleHit {
        public final HeapRegistry registry;
        public final Varnode idxExpr;
        public final IndexOrigin idxOrigin;
        public final IndexTransform idxTransform;
        public final ControlFlowContext controlFlow;
        public final EvidenceQuality evidenceQuality;
        public final Varnode ptrExpr;
        public final Address callsite;

        DeleteHit(HeapRegistry registry,
                  Varnode idxExpr,
                  IndexOrigin idxOrigin,
                  IndexTransform idxTransform,
                  ControlFlowContext controlFlow,
                  EvidenceQuality evidenceQuality,
                  Varnode ptrExpr,
                  Address callsite) {
            this.registry = registry;
            this.idxExpr = idxExpr;
            this.idxOrigin = idxOrigin;
            this.idxTransform = idxTransform;
            this.controlFlow = controlFlow;
            this.evidenceQuality = evidenceQuality;
            this.ptrExpr = ptrExpr;
            this.callsite = callsite;
        }

        @Override
        public Role role() {
            return Role.DELETE;
        }

        @Override
        public HeapRegistry registry() {
            return registry;
        }

        @Override
        public Varnode idxExpr() {
            return idxExpr;
        }

        @Override
        public IndexOrigin idxOrigin() {
            return idxOrigin;
        }

        @Override
        public IndexTransform idxTransform() {
            return idxTransform;
        }

        @Override
        public ControlFlowContext controlFlow() {
            return controlFlow;
        }

        @Override
        public EvidenceQuality evidenceQuality() {
            return evidenceQuality;
        }

        @Override
        public Address callsite() {
            return callsite;
        }

        @Override
        public String toString() {
            return "DeleteHit{" +
                    "registry=" + (registry != null ? registry.baseName : "null") +
                    ", idxExpr=" + idxExpr +
                    ", idxOrigin=" + idxOrigin +
                    ", idxTransform=" + idxTransform +
                    ", controlFlow=" + controlFlow +
                    ", evidenceQuality=" + evidenceQuality +
                    ", ptrExpr=" + ptrExpr +
                    ", callsite=" + callsite +
                    '}';
        }
    }

    public final Function fn;
    public final Set<Role> roles;
    public final List<RoleHit> hits;

    public FunctionRoleFacts(Function fn) {
        this.fn = fn;
        this.roles = EnumSet.noneOf(Role.class);
        this.hits = new ArrayList<>();
    }

    void add(RoleHit hit) {
        if (hit == null) {
            return;
        }
        roles.add(hit.role());
        hits.add(hit);
    }

    @Override
    public String toString() {
        return "FunctionRoleFacts{" +
                "fn=" + (fn != null ? fn.getName() : "null") +
                ", roles=" + roles +
                ", hits=" + hits.size() +
                '}';
    }
}
