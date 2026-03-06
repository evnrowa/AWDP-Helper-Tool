package org.awdp.helper.analysis;
import org.awdp.helper.model.ResultModel;

import org.awdp.helper.model.ResultModel;
import org.awdp.helper.StackCopyOverflowDetails;

import ghidra.program.model.pcode.Varnode;

/**
 * Internal carrier to keep callsite context alongside an emitted finding.
 *
 * <p>This is required to attach additive metadata (e.g. guard semantics) without
 * changing detection-only decision rules.
 */
public record CopyOverflowFinding(
        ResultModel.Finding finding,
        CallSite callSite,
        CopyLikeSpec spec,
        StackCopyOverflowDetails.LengthKind lengthKind,
        Varnode lengthVarnode
) {
}
