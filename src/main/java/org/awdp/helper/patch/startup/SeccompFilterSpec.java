package org.awdp.helper.patch.startup;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public final class SeccompFilterSpec {

    public enum Action {
        ERRNO_EPERM,
        KILL_PROCESS
    }

    private final List<Integer> blockedSyscalls;
    private final Action action;

    public SeccompFilterSpec(List<Integer> blockedSyscalls, Action action) {
        Set<Integer> dedup = new LinkedHashSet<>();
        if (blockedSyscalls != null) {
            for (Integer value : blockedSyscalls) {
                if (value == null) {
                    continue;
                }
                if (value < 0) {
                    continue;
                }
                dedup.add(value);
            }
        }
        this.blockedSyscalls = List.copyOf(new ArrayList<>(dedup));
        this.action = action != null ? action : Action.ERRNO_EPERM;
    }

    public List<Integer> blockedSyscalls() {
        return blockedSyscalls;
    }

    public Action action() {
        return action;
    }

    public boolean isEmpty() {
        return blockedSyscalls.isEmpty();
    }
}
