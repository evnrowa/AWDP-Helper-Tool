package org.awdp.helper;

import org.awdp.helper.model.ResultModel;

/**
 * Typed, extensible semantic payload for {@link ResultModel.Finding}.
 *
 * <p>Back-compat: legacy fields on {@link ResultModel.Finding} remain the external contract;
 * details is additive and optional.
 */
public sealed interface FindingDetails
        permits DanglingPointerDetails, PrintfDetails, StackOverflowDetails, StackCopyOverflowDetails {
}
