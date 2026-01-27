package org.awdp.helper.analysis;

import java.util.Optional;

public final class CopyOverflowContext {
    public final CallSite callSite;
    public final CopyLikeSpec spec;
    public final ObjectRef destObject; // STACK only
    public final Optional<ValueRef> length;

    public CopyOverflowContext(CallSite callSite,
                               CopyLikeSpec spec,
                               ObjectRef destObject,
                               Optional<ValueRef> length) {
        this.callSite = callSite;
        this.spec = spec;
        this.destObject = destObject;
        this.length = length != null ? length : Optional.empty();
    }
}
