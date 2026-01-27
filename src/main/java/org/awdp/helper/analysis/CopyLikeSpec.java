package org.awdp.helper.analysis;

import java.util.Optional;

public interface CopyLikeSpec {
    String name();

    CopyKind kind();

    ArgRole destRole();

    Optional<ArgRole> srcRole();

    Optional<ArgRole> lenRole();

    boolean isUnbounded();
}
