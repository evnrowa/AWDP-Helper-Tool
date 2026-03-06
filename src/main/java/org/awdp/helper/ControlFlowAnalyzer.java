package org.awdp.helper;

import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.util.*;

/**
 * CFG-only loop context.
 *
 * <p>Implementation notes (no symbolic execution):
 * - Build basic-block CFG using {@link BasicBlockModel}
 * - Compute dominators by fixed-point
 * - Detect back-edges (src -> dst where dst dominates src)
 * - Build natural loops for each back-edge; loopDepth is the number of natural loops containing the block.
 */
public final class ControlFlowAnalyzer {

    private final Program program;

    // Cache per function entrypoint.
    private final Map<Address, LoopInfo> loopInfoByFn = new HashMap<>();

    public ControlFlowAnalyzer(Program program) {
        this.program = program;
    }

    ControlFlowContext contextFor(Function fn, Address callsite) {
        if (program == null || fn == null || callsite == null) {
            return ControlFlowContext.none();
        }
        LoopInfo info = loopInfoFor(fn);
        if (info == null) {
            return ControlFlowContext.none();
        }
        CodeBlock b = info.blockAt(callsite);
        if (b == null) {
            return ControlFlowContext.none();
        }
        Integer depth = info.loopDepthByBlockId.get(info.idOf(b));
        int d = depth != null ? depth : 0;
        return new ControlFlowContext(d > 0, d);
    }

    public boolean dominates(Function fn, Address source, Address target) {
        if (program == null || fn == null || source == null || target == null) {
            return false;
        }
        LoopInfo info = loopInfoFor(fn);
        if (info == null) {
            return false;
        }
        CodeBlock src = info.blockAt(source);
        CodeBlock dst = info.blockAt(target);
        if (src == null || dst == null) {
            return false;
        }
        long srcId = info.idOf(src);
        long dstId = info.idOf(dst);
        if (srcId == dstId) {
            return source.getOffset() <= target.getOffset();
        }
        return LoopInfo.dominates(info.domIndexByBlockId, info.domByBlockId, srcId, dstId);
    }

    static final class ControlFlowSanityCheck {
        final boolean isConsistent;
        final String reason; // debug only

        ControlFlowSanityCheck(boolean isConsistent, String reason) {
            this.isConsistent = isConsistent;
            this.reason = reason;
        }

        static ControlFlowSanityCheck ok() {
            return new ControlFlowSanityCheck(true, null);
        }

        static ControlFlowSanityCheck inconsistent(String reason) {
            return new ControlFlowSanityCheck(false, reason);
        }

        @Override
        public String toString() {
            return "ControlFlowSanityCheck{" +
                    "isConsistent=" + isConsistent +
                    ", reason='" + reason + '\'' +
                    '}';
        }
    }

    /**
     * CFG-only minimal consistency check:
     * In the same function and same HeapRegistry, if there are multiple EDIT/DELETE hits and
     * some are in-loop while others are not, mark inconsistent.
     */
    static ControlFlowSanityCheck checkHeapRoleLoopConsistency(FunctionRoleFacts facts) {
        if (facts == null || facts.hits == null || facts.hits.isEmpty()) {
            return ControlFlowSanityCheck.ok();
        }
        java.util.Map<String, java.util.List<FunctionRoleFacts.RoleHit>> byRegistry = new java.util.HashMap<>();
        for (FunctionRoleFacts.RoleHit h : facts.hits) {
            if (h == null) {
                continue;
            }
            if (h.role() != FunctionRoleFacts.Role.EDIT && h.role() != FunctionRoleFacts.Role.DELETE) {
                continue;
            }
            HeapRegistry r = h.registry();
            if (r == null) {
                continue;
            }
            String key = r.baseKind + ":" + r.baseName + ":" + (r.baseAddress != null ? r.baseAddress.toString() : "<null>");
            byRegistry.computeIfAbsent(key, k -> new java.util.ArrayList<>()).add(h);
        }

        for (java.util.Map.Entry<String, java.util.List<FunctionRoleFacts.RoleHit>> e : byRegistry.entrySet()) {
            java.util.List<FunctionRoleFacts.RoleHit> hs = e.getValue();
            if (hs == null || hs.size() <= 1) {
                continue;
            }
            boolean sawInLoop = false;
            boolean sawOutLoop = false;
            for (FunctionRoleFacts.RoleHit h : hs) {
                ControlFlowContext c = h.controlFlow();
                boolean inLoop = c != null && c.inLoop;
                if (inLoop) {
                    sawInLoop = true;
                } else {
                    sawOutLoop = true;
                }
            }
            if (sawInLoop && sawOutLoop) {
                return ControlFlowSanityCheck.inconsistent("Mixed inLoop EDIT/DELETE hits for registry=" + e.getKey());
            }
        }
        return ControlFlowSanityCheck.ok();
    }

    private LoopInfo loopInfoFor(Function fn) {
        Address ep = fn.getEntryPoint();
        if (ep == null) {
            return null;
        }
        LoopInfo cached = loopInfoByFn.get(ep);
        if (cached != null) {
            return cached;
        }
        LoopInfo built = LoopInfo.build(program, fn);
        loopInfoByFn.put(ep, built);
        return built;
    }

    private static final class LoopInfo {
        final BasicBlockModel bbm;
        final Map<Long, Integer> loopDepthByBlockId;
        final Map<Long, Integer> domIndexByBlockId;
        final Map<Long, BitSet> domByBlockId;

        LoopInfo(BasicBlockModel bbm,
                 Map<Long, Integer> loopDepthByBlockId,
                 Map<Long, Integer> domIndexByBlockId,
                 Map<Long, BitSet> domByBlockId) {
            this.bbm = bbm;
            this.loopDepthByBlockId = loopDepthByBlockId;
            this.domIndexByBlockId = domIndexByBlockId;
            this.domByBlockId = domByBlockId;
        }

        static LoopInfo build(Program program, Function fn) {
            BasicBlockModel bbm = new BasicBlockModel(program);

            Map<Long, Set<Long>> succ = new HashMap<>();
            Map<Long, Set<Long>> pred = new HashMap<>();

            CodeBlock entry = null;
            try {
                entry = bbm.getFirstCodeBlockContaining(fn.getEntryPoint(), TaskMonitor.DUMMY);
            } catch (Exception ignored) {
            }
            Long entryId = entry != null ? entry.getFirstStartAddress().getOffset() : null;

            Set<Long> nodes = new HashSet<>();

            // Enumerate blocks in function body by walking from entry.
            if (entry != null) {
                Deque<CodeBlock> work = new ArrayDeque<>();
                Set<Long> seen = new HashSet<>();
                work.add(entry);
                while (!work.isEmpty()) {
                    CodeBlock b = work.removeFirst();
                    if (b == null) {
                        continue;
                    }
                    long id = b.getFirstStartAddress().getOffset();
                    if (!seen.add(id)) {
                        continue;
                    }
                    nodes.add(id);
                    succ.putIfAbsent(id, new HashSet<>());
                    pred.putIfAbsent(id, new HashSet<>());

                    CodeBlockReferenceIterator out;
                    try {
                        out = b.getDestinations(TaskMonitor.DUMMY);
                    } catch (Exception e) {
                        continue;
                    }
                    try {
                        while (out != null && out.hasNext()) {
                            var ref = out.next();
                            if (ref == null) {
                                continue;
                            }
                            CodeBlock dst = ref.getDestinationBlock();
                            if (dst == null) {
                                continue;
                            }
                            long did = dst.getFirstStartAddress().getOffset();
                            nodes.add(did);
                            succ.get(id).add(did);
                            pred.computeIfAbsent(did, k -> new HashSet<>()).add(id);
                            work.add(dst);
                        }
                    } catch (CancelledException ignored) {
                        // Treat as incomplete CFG; best-effort loop info.
                    }
                }
            }

            Map<Long, Integer> domIdx = buildStableIndex(nodes);
            Map<Long, BitSet> dom = computeDominators(nodes, pred, entryId, domIdx);
            List<Set<Long>> loops = computeNaturalLoops(succ, pred, dom);

            Map<Long, Integer> loopDepth = new HashMap<>();
            for (Long id : nodes) {
                int depth = 0;
                for (Set<Long> lp : loops) {
                    if (lp.contains(id)) {
                        depth++;
                    }
                }
                loopDepth.put(id, depth);
            }

            return new LoopInfo(bbm, loopDepth, domIdx, dom);
        }

        CodeBlock blockAt(Address a) {
            if (a == null || bbm == null) {
                return null;
            }
            try {
                return bbm.getFirstCodeBlockContaining(a, TaskMonitor.DUMMY);
            } catch (Exception e) {
                return null;
            }
        }

        long idOf(CodeBlock b) {
            return b.getFirstStartAddress().getOffset();
        }

        private static Map<Long, Integer> buildStableIndex(Set<Long> nodes) {
            Map<Long, Integer> idx = new HashMap<>();
            List<Long> list = new ArrayList<>(nodes);
            Collections.sort(list);
            for (int i = 0; i < list.size(); i++) {
                idx.put(list.get(i), i);
            }
            return idx;
        }

        private static Map<Long, BitSet> computeDominators(Set<Long> nodes,
                                                           Map<Long, Set<Long>> pred,
                                                           Long entry,
                                                           Map<Long, Integer> idx) {
            List<Long> list = new ArrayList<>(nodes);
            Collections.sort(list);

            Map<Long, BitSet> dom = new HashMap<>();
            BitSet all = new BitSet(list.size());
            all.set(0, list.size());

            for (Long n : list) {
                BitSet bs = new BitSet(list.size());
                if (entry != null && n.equals(entry)) {
                    bs.set(idx.get(n));
                } else {
                    bs.or(all);
                }
                dom.put(n, bs);
            }

            boolean changed;
            do {
                changed = false;
                for (Long n : list) {
                    if (entry != null && n.equals(entry)) {
                        continue;
                    }
                    Set<Long> ps = pred.get(n);
                    if (ps == null || ps.isEmpty()) {
                        continue;
                    }
                    BitSet newDom = new BitSet(list.size());
                    newDom.or(all);
                    for (Long p : ps) {
                        BitSet pd = dom.get(p);
                        if (pd != null) {
                            newDom.and(pd);
                        }
                    }
                    newDom.set(idx.get(n));

                    BitSet old = dom.get(n);
                    if (old != null && !old.equals(newDom)) {
                        dom.put(n, newDom);
                        changed = true;
                    }
                }
            } while (changed);

            return dom;
        }

        private static boolean dominates(Map<Long, Integer> idx, Map<Long, BitSet> dom, Long a, Long b) {
            // a dominates b?
            Integer ia = idx.get(a);
            BitSet db = dom.get(b);
            return ia != null && db != null && db.get(ia);
        }

        private static List<Set<Long>> computeNaturalLoops(Map<Long, Set<Long>> succ,
                                                          Map<Long, Set<Long>> pred,
                                                          Map<Long, BitSet> dom) {
            // Build a stable index map for dominates() checks.
            Set<Long> allNodes = new HashSet<>();
            allNodes.addAll(succ.keySet());
            allNodes.addAll(pred.keySet());
            List<Long> nodes = new ArrayList<>(allNodes);
            Collections.sort(nodes);
            Map<Long, Integer> idx = new HashMap<>();
            for (int i = 0; i < nodes.size(); i++) {
                idx.put(nodes.get(i), i);
            }

            List<Set<Long>> loops = new ArrayList<>();
            for (Map.Entry<Long, Set<Long>> e : succ.entrySet()) {
                Long u = e.getKey();
                for (Long v : e.getValue()) {
                    if (u == null || v == null) {
                        continue;
                    }
                    if (!dominates(idx, dom, v, u)) {
                        continue;
                    }
                    // back-edge u -> v
                    Set<Long> loop = new HashSet<>();
                    loop.add(v);
                    loop.add(u);
                    Deque<Long> stack = new ArrayDeque<>();
                    stack.push(u);
                    while (!stack.isEmpty()) {
                        Long x = stack.pop();
                        Set<Long> ps = pred.get(x);
                        if (ps == null) {
                            continue;
                        }
                        for (Long p : ps) {
                            if (p == null) {
                                continue;
                            }
                            if (loop.add(p)) {
                                stack.push(p);
                            }
                        }
                    }
                    loops.add(loop);
                }
            }
            return loops;
        }
    }
}
