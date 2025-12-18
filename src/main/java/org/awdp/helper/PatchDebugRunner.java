package org.awdp.helper;

import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.File;

/**
 * Small integration/debug harness that prints which register was selected as the live
 * global-array index at each patchable free() site.
 *
 * Usage:
 *   ./gradlew -q run --args='<path-to-elf>'  (CLI analyzer)
 *   ./gradlew -q run -PmainClass=org.awdp.helper.PatchDebugRunner --args='<path-to-elf>'
 *
 * Or run directly:
 *   ./gradlew -q runPatchDebug --args='<path-to-elf>'
 */
public final class PatchDebugRunner {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: PatchDebugRunner <ELF>");
            System.exit(2);
        }
        if (System.getProperty("dangling.patch.debug") == null) {
            System.setProperty("dangling.patch.debug", "true");
        }
        File binary = new File(args[0]);
        if (!binary.isFile()) {
            throw new IllegalArgumentException("Not a file: " + binary.getAbsolutePath());
        }

        GhidraBootstrap.initializeHeadless();
        boolean pie = ElfUtil.isPieExecutable(binary);

        ProgramLoader loader = new ProgramLoader(binary);
        Program program = loader.loadProgram();
        try {
            PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program, pie);
            FreeCallLocator freeLocator = new FreeCallLocator(program);
            FreeCallAutoPatcher patcher = new FreeCallAutoPatcher();

            int total = 0;
            int patchable = 0;
            for (FreeCallLocator.FreeCallSite site : freeLocator.findFreeCalls(TaskMonitor.DUMMY)) {
                total++;
                StorageLocation storage = sliceAnalyzer.findStorageForArgument(site.callOp);
                FreeCallAutoPatcher.PatchAttempt attempt = patcher.buildPatchAttempt(program, binary, site, storage);
                PatchPlan plan = attempt.plan;
                if (plan == null) {
                    System.out.println("[unpatchable] call@" + fmt(site.getAddress()) +
                            " storage=" + storage +
                            " reason=" + attempt.reason);
                    continue;
                }
                patchable++;
                if (plan.mode == PatchPlan.StoreClearMode.BY_BASE_OFFSET) {
                    System.out.println("[patchable] call@" + fmt(site.getAddress()) +
                            " mode=BY_BASE_OFFSET" +
                            " storeBase=" + (plan.storeBaseRegister != null ? plan.storeBaseRegister.getName() : "null") +
                            " storeSymbolElfVaddr=0x" + Long.toHexString(plan.storeSymbolElfVaddr) +
                            " idxExpr=" + (plan.idxExpressionRegister != null ? plan.idxExpressionRegister.getName() : "null") +
                            " shell@" + fmt(plan.ehFrameShellcode));
                } else if (plan.mode == PatchPlan.StoreClearMode.BY_GLOBAL_PTR) {
                    System.out.println("[patchable] call@" + fmt(site.getAddress()) +
                            " mode=BY_GLOBAL_PTR" +
                            " slotElfVaddr=0x" + Long.toHexString(plan.globalPtrElfVaddr) +
                            " clearWidth=" + plan.clearWidthBytes +
                            " shell@" + fmt(plan.ehFrameShellcode));
                } else if (plan.mode == PatchPlan.StoreClearMode.BY_STACK_INDEX) {
                    System.out.println("[patchable] call@" + fmt(site.getAddress()) +
                            " mode=BY_STACK_INDEX" +
                            " rbpDisp=" + plan.rbpDisp +
                            " idxWidth=" + plan.idxWidthBits +
                            " scale=" + plan.scale +
                            " baseSymbolElfVaddr=0x" + Long.toHexString(plan.baseSymbolElfVaddr) +
                            " idxExpr=" + (plan.idxExpressionRegister != null ? plan.idxExpressionRegister.getName() : "null") +
                            " shell@" + fmt(plan.ehFrameShellcode));
                } else {
                    System.out.println("[patchable] call@" + fmt(site.getAddress()) +
                            " mode=BY_INDEX" +
                            " base=0x" + Long.toHexString(plan.globalBaseAddress) +
                            " scale=" + plan.scale +
                            " idxExpr=" + (plan.idxExpressionRegister != null ? plan.idxExpressionRegister.getName() : "null") +
                            " idxLive=" + (plan.idxLiveRegister != null ? plan.idxLiveRegister.getName() : "null") +
                            " shell@" + fmt(plan.ehFrameShellcode));
                }
            }
            System.out.println("free calls: " + total + " | patchable vulns: " + patchable);
        } finally {
            loader.close();
        }
    }

    private static String fmt(ghidra.program.model.address.Address a) {
        return a == null ? "null" : "0x" + Long.toHexString(a.getOffset());
    }
}
