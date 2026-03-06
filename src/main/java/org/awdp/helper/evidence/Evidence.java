package org.awdp.helper.evidence;

/**
 * P3(V2): Evidence is an explanation asset only.
 *
 * <p>Hard constraints:
 * <ul>
 *   <li>Must be pure POJO (primitive/String/enum/long/Map only).</li>
 *   <li>MUST NOT hold analysis framework objects (Ghidra/LLVM/CFG/AST...).</li>
 *   <li>MUST NOT participate in any decision logic.</li>
 * </ul>
 */
public sealed interface Evidence
        permits DataFlowEvidence,
                BoundsEvidence,
                CallsiteEvidence,
                BudgetEvidence,
                HeuristicEvidence {
}
