package org.awdp.helper;

import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.util.List;

/**
 * Compatibility facade for pipeline callsite discovery.
 *
 * @deprecated Use {@link org.awdp.helper.pipeline.CallsiteDiscoveryStage}.
 */
@Deprecated(forRemoval = false)
public final class CallsiteDiscoveryStage {

    private final org.awdp.helper.pipeline.CallsiteDiscoveryStage delegate =
            new org.awdp.helper.pipeline.CallsiteDiscoveryStage();

    /**
     * Compatibility DTO mirroring pipeline callsite discovery output.
     *
     * @deprecated Use {@link org.awdp.helper.pipeline.CallsiteDiscoveryStage.DiscoveredCallsites}.
     */
    @Deprecated(forRemoval = false)
    public static final class DiscoveredCallsites {
        public final List<FreeCallLocator.FreeCallSite> freeCalls;
        public final List<PrintfCallLocator.PrintfCallSite> printfCalls;
        public final List<ReadCallLocator.CallSite> readCalls;
        public final List<GetsCallLocator.CallSite> getsCalls;
        public final List<ScanfCallLocator.CallSite> scanfCalls;
        public final List<MemcpyCallLocator.MemcpyCallSite> memcpyCalls;

        public DiscoveredCallsites(List<FreeCallLocator.FreeCallSite> freeCalls,
                                   List<PrintfCallLocator.PrintfCallSite> printfCalls,
                                   List<ReadCallLocator.CallSite> readCalls,
                                   List<GetsCallLocator.CallSite> getsCalls,
                                   List<ScanfCallLocator.CallSite> scanfCalls,
                                   List<MemcpyCallLocator.MemcpyCallSite> memcpyCalls) {
            this.freeCalls = freeCalls;
            this.printfCalls = printfCalls;
            this.readCalls = readCalls;
            this.getsCalls = getsCalls;
            this.scanfCalls = scanfCalls;
            this.memcpyCalls = memcpyCalls;
        }
    }

    static org.awdp.helper.pipeline.CallsiteDiscoveryStage.DiscoveredCallsites toPipeline(DiscoveredCallsites value) {
        if (value == null) {
            return null;
        }
        return new org.awdp.helper.pipeline.CallsiteDiscoveryStage.DiscoveredCallsites(
                value.freeCalls,
                value.printfCalls,
                value.readCalls,
                value.getsCalls,
                value.scanfCalls,
                value.memcpyCalls);
    }

    static DiscoveredCallsites fromPipeline(org.awdp.helper.pipeline.CallsiteDiscoveryStage.DiscoveredCallsites value) {
        if (value == null) {
            return null;
        }
        return new DiscoveredCallsites(
                value.freeCalls,
                value.printfCalls,
                value.readCalls,
                value.getsCalls,
                value.scanfCalls,
                value.memcpyCalls);
    }

    public DiscoveredCallsites discover(Program program, TaskMonitor monitor) throws CancelledException {
        return fromPipeline(delegate.discover(program, monitor));
    }
}
