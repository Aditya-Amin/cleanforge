# CleanForge Design System (TUI)

Ratatui only — no web/JS frontend. Guided screens share one
left-anchored content column (2-cell margin, ≤90 cells wide); nothing
is centred. The finished investigation result is the exception: it
uses the full terminal width with an adaptive layout (stacked below
116 cols with narrative capped at 100, two-column at >=116). Theme lives in `src/tui/ui.rs` (`theme` module): dark navy
background, muted violet accents, green/amber/red reserved for status
semantics (safe-to-review green, attention amber/red, unverified muted).

## Generative UI components

Fixed whitelist in `src/tui/components.rs`, one renderer per
`UiComponent` variant (`src/agent/ui_spec.rs`): `SummaryPanel`
(result header), `DiskUsageCard`, `FindingCard`, `EvidenceList`,
`ProgressPanel`, `RecommendationPanel`, `WarningPanel`,
`UsagePanel`. Default result view is non-technical: mapped
presentation statuses, friendly categories, measured sizes only.
Raw tool names, paths and outputs appear only in the expanded
`d` technical-details view. The in-flight investigation screen uses
a custom pixel-ring `ActivitySpinner` (amber, event-loop-driven),
a truthful activity heading, the last completed checks, and a
compact metrics panel — no fake progress percentages.

Rules for new screens:

- Compose `UiSpec` in Rust from validated domain data; never render raw
  model text as markup and never accept component types outside the enum.
- Every line fits the terminal width (wrap or truncate by chars);
  must render at 40×12 and resize cleanly. Long/unicode text must not
  corrupt layout.
- Raw technical detail (tool arguments, evidence output, unparsed model
  text) lives behind the `d` details toggle; the default view is plain
  language: status, summary, finding titles, recommendation, usage.
- Bounded scrolling (`j`/`k`) with the offset clamped to content height.
- Components are display-only: no actions, no key handling of their own
  beyond the host screen's documented keys.
- Provider figures are labelled ("reported by OpenRouter" vs
  "estimated"); unverified states say "Could not verify" rather than
  implying safety.
