package org.awdp.helper.harness;

import org.awdp.helper.PatchPlan;
import org.awdp.helper.UiPatchFacade;
import org.awdp.helper.patch.startup.SeccompFilterSpec;

import java.io.File;
import java.util.List;

public final class SeccompStartupSmokeHarness {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: SeccompStartupSmokeHarness <path-to-elf>");
            System.exit(2);
        }
        File binary = new File(args[0]);
        if (!binary.isFile()) {
            throw new IllegalArgumentException("Not a file: " + binary.getAbsolutePath());
        }

        SeccompFilterSpec spec = new SeccompFilterSpec(
                List.of(2, 59, 257, 437),
                SeccompFilterSpec.Action.ERRNO_EPERM);
        PatchPlan plan = UiPatchFacade.planStartupSeccomp(null, binary, spec);
        System.out.println("hookKind=" + plan.startupCallKind);
        System.out.println("hook=0x" + Long.toHexString(plan.hookElfVaddr));
        System.out.println("resume=0x" + Long.toHexString(plan.resumeElfVaddr));
        System.out.println("callTarget=0x" + Long.toHexString(plan.startupCallTargetElfVaddr));
        System.out.println("callSlot=0x" + Long.toHexString(plan.startupCallMemorySlotElfVaddr));
        UiPatchFacade.ApplyResult applied = UiPatchFacade.apply(binary, plan);
        if (applied == null || applied.outputElf == null) {
            throw new IllegalStateException("failed to apply seccomp startup patch");
        }
        System.out.println("patched=" + applied.outputElf.getAbsolutePath());
    }

    private SeccompStartupSmokeHarness() {
    }
}
