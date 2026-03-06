package org.awdp.helper.pipeline;

import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.FreeCallLocator;
import org.awdp.helper.GetsCallLocator;
import org.awdp.helper.MemcpyCallLocator;
import org.awdp.helper.PrintfCallLocator;
import org.awdp.helper.ReadCallLocator;
import org.awdp.helper.ScanfCallLocator;

import java.util.ArrayList;
import java.util.List;


/**
 * Stage 2: discover callsites.
 */
public final class CallsiteDiscoveryStage {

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

    public DiscoveredCallsites discover(Program program, TaskMonitor monitor) throws CancelledException {
        if (monitor == null) {
            monitor = TaskMonitor.DUMMY;
        }

        FreeCallLocator freeLocator = new FreeCallLocator(program);
        PrintfCallLocator printfLocator = new PrintfCallLocator(program);
        ReadCallLocator readLocator = new ReadCallLocator(program);
        GetsCallLocator getsLocator = new GetsCallLocator(program);
        ScanfCallLocator scanfLocator = new ScanfCallLocator(program);
        MemcpyCallLocator memcpyLocator = new MemcpyCallLocator(program);

        List<FreeCallLocator.FreeCallSite> free = new ArrayList<>();
        for (FreeCallLocator.FreeCallSite s : freeLocator.findFreeCalls(monitor)) {
            free.add(s);
        }

        List<PrintfCallLocator.PrintfCallSite> printf = new ArrayList<>();
        for (PrintfCallLocator.PrintfCallSite s : printfLocator.findPrintfCalls(monitor)) {
            printf.add(s);
        }

        List<ReadCallLocator.CallSite> read = new ArrayList<>();
        for (ReadCallLocator.CallSite s : readLocator.findReadCalls(monitor)) {
            read.add(s);
        }

        List<GetsCallLocator.CallSite> gets = new ArrayList<>();
        for (GetsCallLocator.CallSite s : getsLocator.findGetsCalls(monitor)) {
            gets.add(s);
        }

        List<ScanfCallLocator.CallSite> scanf = new ArrayList<>();
        for (ScanfCallLocator.CallSite s : scanfLocator.findScanfCalls(monitor)) {
            scanf.add(s);
        }

        List<MemcpyCallLocator.MemcpyCallSite> memcpy = new ArrayList<>();
        for (MemcpyCallLocator.MemcpyCallSite s : memcpyLocator.findMemcpyLikeCalls(monitor)) {
            memcpy.add(s);
        }

        return new DiscoveredCallsites(free, printf, read, gets, scanf, memcpy);
    }
}
