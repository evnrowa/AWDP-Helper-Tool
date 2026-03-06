package org.awdp.helper;

import org.awdp.helper.types.Relation;
import org.awdp.helper.types.ValueDomain;

/**
 * Guard (conditional branch) semantic metadata.
 *
 * <p>IMPORTANT: This is analysis-only metadata.
 * It must never affect finding generation, patch planning, or patch execution.
 */
public final class GuardRelation {
    public final long guardAddress;
    public final Relation relation;
    public final ValueDomain guardDomain;
    public final boolean isEffective;

    public GuardRelation(long guardAddress,
                         Relation relation,
                         ValueDomain guardDomain,
                         boolean isEffective) {
        this.guardAddress = guardAddress;
        this.relation = relation != null ? relation : Relation.LESS_THAN;
        this.guardDomain = guardDomain != null ? guardDomain : ValueDomain.UNKNOWN;
        this.isEffective = isEffective;
    }
}
