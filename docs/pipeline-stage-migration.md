# Pipeline Stage Migration Guide

This project has moved stage implementations into `org.awdp.helper.pipeline`.
The root-package stage classes in `org.awdp.helper` are now compatibility facades.

## Status

- `org.awdp.helper.pipeline.CallsiteDiscoveryStage`: source of truth
- `org.awdp.helper.pipeline.PatchPlanningStage`: source of truth
- `org.awdp.helper.pipeline.SemanticsAnalysisStage`: source of truth

Root-package wrappers are retained for compatibility and are marked `@Deprecated`.

## Old vs New

- Old: `org.awdp.helper.CallsiteDiscoveryStage`
- New: `org.awdp.helper.pipeline.CallsiteDiscoveryStage`

- Old: `org.awdp.helper.PatchPlanningStage`
- New: `org.awdp.helper.pipeline.PatchPlanningStage`

- Old: `org.awdp.helper.SemanticsAnalysisStage`
- New: `org.awdp.helper.pipeline.SemanticsAnalysisStage`

## DTO mapping

- Old: `CallsiteDiscoveryStage.DiscoveredCallsites`
- New: `pipeline.CallsiteDiscoveryStage.DiscoveredCallsites`

- Old: `PatchPlanningStage.PlanResult`
- New: `pipeline.PatchPlanningStage.PlanResult`

## Internal bridge utilities

To keep package-private analysis components encapsulated, pipeline semantics uses root bridges:

- `org.awdp.helper.ScanfFormatParserBridge`
- `org.awdp.helper.LenUserControlBridge`
- `org.awdp.helper.StackObjectSizeBridge`

These are integration bridges, not new analysis ownership boundaries.

## Migration recommendation

1. Use `org.awdp.helper.pipeline.*` directly in new code.
2. Replace old stage imports in existing code during touchpoints.
3. Avoid introducing new dependencies on root stage facades.

## Compatibility policy

- Current: root facades are available and supported for transition.
- Next cleanup phase: once no internal usage remains outside compatibility layers,
  we can evaluate narrowing/removing facade entrypoints in a major cleanup change.
