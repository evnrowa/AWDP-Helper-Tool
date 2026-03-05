package org.awdp.helper.solver.exec;

import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;

final class ExecRunner {

    private ExecRunner() {
    }

    static ExecResult run(HighFunction hf,
                          List<PcodeOpAST> ops,
                          Map<Long, Integer> addrToIndex,
                          ExecState init,
                          ExecConfig config) {
        if (hf == null || ops == null || addrToIndex == null || init == null || config == null) {
            return null;
        }
        Deque<StateFrame> queue = new ArrayDeque<>();
        queue.add(new StateFrame(init, 0));

        while (!queue.isEmpty()) {
            StateFrame frame = queue.poll();
            ExecState st = frame.state;
            int pc = frame.pc;
            while (pc >= 0 && pc < ops.size()) {
                if (st.oobHit) {
                    return new ExecResult(true, st.oobAddress, st.oobStoreOp, "exec-oob");
                }
                if (st.steps++ > config.maxSteps) {
                    break;
                }
                PcodeOpAST op = ops.get(pc);
                if (op == null) {
                    pc++;
                    continue;
                }
                int opc = op.getOpcode();
                if (opc == PcodeOp.CBRANCH) {
                    SimValue cond = PcodeExecEngine.eval(op.getInput(1), st);
                    Integer target = PcodeExecEngine.resolveBranchTarget(op, addrToIndex);
                    if (cond.isUnknown() || target == null) {
                        if (st.branches++ < config.maxBranches && target != null) {
                            ExecState fork = st.copy();
                            queue.add(new StateFrame(fork, target));
                        }
                        pc++;
                        continue;
                    }
                    if (cond.isConst() && cond.value != 0) {
                        pc = target != null ? target : pc + 1;
                    } else {
                        pc++;
                    }
                    continue;
                }
                if (opc == PcodeOp.BRANCH) {
                    Integer target = PcodeExecEngine.resolveBranchTarget(op, addrToIndex);
                    pc = target != null ? target : pc + 1;
                    continue;
                }
                if (opc == PcodeOp.CALL) {
                    PcodeExecEngine.execCall(op, hf, st, config);
                    pc++;
                    continue;
                }
                if (opc == PcodeOp.RETURN) {
                    break;
                }

                PcodeExecEngine.execOp(op, st, config);
                pc++;
            }
        }
        return null;
    }

    private static final class StateFrame {
        final ExecState state;
        final int pc;

        StateFrame(ExecState state, int pc) {
            this.state = state;
            this.pc = pc;
        }
    }
}
