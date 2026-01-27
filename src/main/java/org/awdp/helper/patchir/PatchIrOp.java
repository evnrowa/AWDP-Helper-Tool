package org.awdp.helper.patchir;

public sealed interface PatchIrOp
        permits PatchIrOp.ClampLen, PatchIrOp.CallOriginal, PatchIrOp.JumpResume, PatchIrOp.StoreZero, PatchIrOp.GuardIf {

    enum ValueRef {
        LEN
    }

    final class ClampLen implements PatchIrOp {
        public final ValueRef value;
        public final long max;

        public ClampLen(ValueRef value, long max) {
            this.value = value;
            this.max = max;
        }
    }

    final class CallOriginal implements PatchIrOp {
        public final String callee;

        public CallOriginal(String callee) {
            this.callee = callee;
        }
    }

    final class JumpResume implements PatchIrOp {
        public JumpResume() {
        }
    }

    final class StoreZero implements PatchIrOp {
        public final String target;

        public StoreZero(String target) {
            this.target = target;
        }
    }

    final class GuardIf implements PatchIrOp {
        public final String condition;

        public GuardIf(String condition) {
            this.condition = condition;
        }
    }
}