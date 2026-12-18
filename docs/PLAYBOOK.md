# CleanForge Playbook

Operational record for maintainers. Code remains the source of truth;
this file records decisions, evidence and resume points.

## P8 — Generative UI + agent result reliability (current)

### Live failure investigated (Phase 0)

A real Muse Ember run (15 steps, 85,365 tokens in / 10,403 out) ended:

```text
Status: Cannot verify
Summary: The investigation stopped (the investigation finished)
before the AI produced a usable result.
```

The summary string is produced in exactly one place — the report
builder's parse-failure branch with `stop == Completed`
(`src/agent/runner.rs`). Code audit established:

- Any no-tool-call final reply was mapped to `StopReason::Completed`
  **whether or not it parsed** as the required JSON result document.
- An unparseable final answer (prose, malformed JSON, or an empty
  summary/findings document) ended the run immediately — no recovery —
  after up to 15 steps of tool work. The final text is not persisted
  (by design), so the exact prose cannot be recovered after the fact;
  all sub-cases converge on the same two defects.

Fix (bounded, honest):

1. **One repair turn.** A no-tool-call reply that fails
   `RawResult::parse` earns exactly one follow-up user turn asking for
   ONLY the JSON document (no tools), provided no hard limit
   (steps/tokens/cost/time/cancellation) is exhausted. The finish reason
   is withheld from the sticky stop check for that turn; limits are
   still evaluated. A second unusable reply ends the run.
2. **Honest stop semantics.** `Completed` is assigned only when a usable
   result was parsed. Otherwise the stop is reported as the terminal
   finish reason (e.g. `FinishReason(Stop)`) and the status stays
   `Cannot verify`. Hard limits still win over repair (tested).
3. **Tool-attributed evidence.** The runner now retains bounded
   evidence entries (`tool` + redacted text, ≤24 × 400 chars) on the
   report, in execution order.

Regression tests: prose → repair → valid document completes (steps=2);
empty document → repair; prose twice → `CannotVerify` with
`FinishReason(Stop)`, never `Completed`; no repair request after a hard
token limit; evidence entries carry tool name + output.

### P8.1 — long reports truncated before parsing (live failure)

Two further live runs (15 and 12 steps, tools executing correctly)
still ended `Cannot verify`. Root cause found by audit: `build_report`
parsed the **4000-char-truncated** copy of the final reply
(`truncate_chars(redact(final_text), 4000)` → `RawResult::parse`),
while the loop's repair check parsed the **full** text. A thorough
multi-finding report routinely exceeds 4000 chars, so the loop saw a
usable result (no repair, `Completed`) and the report builder then
failed on the cut-off JSON — dropping every finding. Mock fixtures were
all short, which is why tests missed it.

Fix: parse the full redacted text everywhere (one parse point); the
4000-char truncation is now display-only for the retained raw copy.
Regression test: a >4000-char valid document completes in one step
with all findings intact.

Final-reply diagnostics (`FinalDiagnostics` on the report, bounded, no
transcript): finish reason, content class
(empty/prose/json/malformed), parser vs semantic error, repair
eligibility/attempt/outcome, usable flag. The unusable raw reply shows
only in the expanded Details view (WarningPanel detail). The repair
prompt now spells out the exact schema fields/constraints. If a live
run still fails, Details now names the precise failure category.

### P8.2 — non-technical generative UI redesign

The finished-result screen was redesigned around comprehension, not
agent internals. Deterministic presentation mapping in
`src/agent/ui_spec.rs` converts validated report data into friendly
states (`PresentationStatus`: Ready for review / Review needed /
Protected / Investigation incomplete / Unable to verify / No issues
found) — never from model text, and never mapping unverified states to
positive labels. Findings get deterministic categories
(`FindingCategory` from title/detail keywords + protection state),
icons, evidence-extracted sizes/item counts (parsed number+unit from
check output; absent stays absent — never zero), protection reasons,
and next steps.

New/changed components (`src/tui/components.rs` registry):
`SummaryPanel` (header: title, mapped status, confidence, summary),
`DiskUsageCard` (measured platform volume data for the scanned root —
percentage, used/available via `format_bytes` incl. TiB, bar, plain
explanation; mount path only in advanced details; omitted entirely
when unmeasured), `FindingCard` (category + status + explanation +
measured size/count + protection reason + next step; evidence lines
only when expanded), `EvidenceList` (collapsed = count only, no tool
names/paths; expanded = advanced technical details grouping),
`RecommendationPanel` (requires-review note when planner-backed),
`WarningPanel` ("Please note:" + precise reason; raw reply only when
expanded), `UsagePanel` (model + steps/tokens/labelled cost/elapsed),
`ProgressPanel` (unchanged live view). The old separate
ProtectedItemCard was folded into FindingCard with Protected status.
The `r` review action is now advertised/executed only when the
deterministic planner actually has safe items.

Layout: single column at all sizes (content column ≤90 cells), bounded
`j`/`k` scrolling with clamped offset, footer always visible, header
and disk card prioritised at 40×12. No wide two-column mode (kept
deliberately simple and consistent with existing guided screens).
Safety invariants unchanged: AI findings are display-only, planner
sole authority for review eligibility, approval/quarantine untouched.

### P8.3 — full-width layout, scroll performance, disk consistency

Audit findings (all three live defects traced to source):

1. **Narrow column:** every guided screen, including the agent result,
   was rendered through `content_rect` (max 90 cells, `src/tui/ui.rs`).
   The result screen now bypasses that cap: full terminal width with
   a small margin; narrative lines cap at 100 cells in the medium
   tier; >=116 cols uses a two-column layout (header full width;
   disk/warnings/recommendation/usage left, findings/evidence right).
2. **Scroll jank:** two per-frame costs. (a) `render_spec` rebuilt and
   re-wrapped every component line on every keypress (baseline:
   ~0.64 ms/render on a large spec, 128 ms/200 in the ignored bench).
   (b) The footer called `review_available()` → `cleanup_summary()` →
   a full re-summarisation of all discovery candidates **per frame**.
   Fixes: finished-screen lines are composed once and cached in
   `AgentRunState` keyed by (width, expansion) — cache-hit path
   measured at 40 µs/200 calls; planner availability is computed once
   at finish and cached (`agent_review_ready`). Worker threads already
   terminate/join correctly; the event loop already blocks when idle.
3. **Disk % mismatch (64% card vs 69% narrative):** two definitions.
   The card used `used/total` where platform `used = total - free`
   (`f_bfree`, including superuser-reserved blocks in neither used nor
   available); the narrative matched `df`'s `used/(used+available)`.
   Canonical now: tenths-of-a-percent from the single measured
   snapshot, `used/(used+available)` (df-compatible), one decimal,
   same value drives label and bar fill. Model percentages in summary/
   finding text that disagree by >1 point are rewritten to the
   canonical value, with a card note that the measured value is
   authoritative.

Components: DiskUsageCard now shows measured label + merged
used/available/total line (via `format_bytes`, TiB added) and a bar
sized to the column; FindingCard shows category icon/label and
measured size/count from evidence; EvidenceList collapsed shows only
a count. Safety invariants unchanged (display-only, planner-gated
`r`, approval/quarantine untouched).

### P8.4 — cleanup selection UX, size accounting, navigation

Audit: `summarize()` already separates safe/review/protected bytes per
group with ancestor de-duplication (sizes are scanner-measured
candidate sizes, never directory-entry sizes), and
`safe_candidate_ids_for_groups` is the only path into a plan. defects
were presentational: the review (selection) screen omitted empty
rows (mostly-blank screen), gave protected toggles silent no-ops,
hid `j`/`k` in the footer, and re-summarised all candidates every
frame via `cleanup_summary()`; size formatting was split between
decimal (`guided::format_size`) and binary (`report::format_bytes`)
formatters, and agent token counts printed raw.

Changes: one binary size formatter (`0 B`, `578 KiB`, `1.4 MiB`,
`8.6 GiB`, `127.2 GiB`, TiB) shared by guided screens and the disk
card; compact token formatting (`53.5K`, `1.25M`) and labelled cost
(`$0.00 reported` / `Cost unavailable`) in agent usage lines; the
selection screen (`CLEAN UP YOUR COMPUTER`) now lists every category
row with measured amounts, eligibility state in plain words
(Ready to review / Needs checking / Kept safe / Not scanned),
immediate selection feedback, protected-toggle explanations, and a
complete always-visible footer (`j/k`, arrows, space, A, N, d, esc);
confirmation screen is `READY TO CLEAN` with selected count, estimate
and quarantine wording. `cleanup_summary()` is cached by report
identity. Investigation layout thresholds adjusted (stacked <120,
two-column >=120); presentation labels use kept-safe/needs-checking
wording. Safety invariants unchanged.

### P8.5 — animated AI processing screen

The running investigation now has a dedicated processing screen
(`render_processing` in `src/tui/agent_ui.rs`):

- **Spinner:** custom Ratatui widget (`ActivitySpinner` in
  `src/tui/components.rs`) — a bright amber head orbiting a 5×3 pixel
  ring with a fading trail, drawn two cells per pixel. Frame derives
  from elapsed wall time (~110 ms/step) against the existing 120 ms
  busy-loop tick: no new thread, timer, or wakeups; the existing loop
  already redraws while busy and blocks on input when idle.
- **Heading/activity:** derived only from real runner state
  (`Analyzing storage`, tool labels stripped of paths, retrying,
  `Preparing findings` during the repair turn). Completed checks list
  is reconstructed from actual Started/Completed/Failed events
  (successes only, consecutive duplicates collapsed) — no fabricated
  steps or percentages.
- **Metrics:** bordered Investigation panel (model, step, elapsed,
  compact tokens via `format_tokens`, cost only when known).
- **Lifecycle:** rendered only while `AgentRunState` is Running;
  finish/fail/cancel transitions remove it by construction. `attach`
  resets all state, so no stale activity or metrics across runs.
  Resize is handled by recomputing layout from the current area each
  frame; the finished-result line cache is untouched.
- Footer advertises Esc/Cancel only because both are wired to the
  shared cancellation token during a run.

### P8.6 — non-technical results UX + recovery accounting

Result screens now answer, in order: ready to clean? how much can be
recovered (planner-approved only, prominent recovery card with
per-category amounts)? what is kept safe? what next? The agent result
carries a `RecoveryCard` composed in Rust from the deterministic
cleanup summary (never model text); headings/statuses are mapped
presentation labels (`Ready for review`, `Needs checking`,
`Kept safe`, `Unable to verify`, `Investigation incomplete`,
`No issues found`); raw paths are replaced by friendly labels in the
default view (full text in advanced details); confidence and usage
are advanced-only. Sizes unify on one binary formatter
(`578 KiB`, `1.4 MiB`, `127.2 GiB`, TiB) and compact tokens
(`53.5K`, `1.25M`); cost reads `$0.00 reported` / `Cost unavailable`.
The selection screen lists all six categories (never blank), explains
protected refusals, and takes the planner-gated `r` action only when
safe items exist. The post-cleanup screen distinguishes
`{size} moved to safety` (quarantined) from
`Disk space recovered: X measured | Not measured`.
The disk percentage is canonical df-style `used/(used+available)`
in tenths from one measured snapshot; contradictory model
percentages are scrubbed to it. Cleanup summaries are cached by
report identity (no per-frame re-summarisation).

### P8.5.1 — processing screen polish

The running screen was rebuilt: taller two-row-per-pixel spinner,
accent heading, explicit current-activity subline, "Completed checks"
history from real events, and a content-sized metrics panel (no
full-height stretch). Visual regression coverage via draw-snapshot
tests at 40×12/80×24/100×30/140×40 plus a sized PTY test at 40×12;
Playwright is not applicable (no browser UI) and was not introduced.

### P8.5.2 — compact inline spinner correction

Live feedback: the P8.5 5×3 pixel-ring spinner (scaled 2×) was
oversized and distracting. It is replaced by a single-cell Braille
spinner (`⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏`, amber bold) occupying exactly one
row immediately left of the activity heading, Claude Code-style.
Frame derivation (elapsed/110 ms), event-loop drive, lifecycle and
all other P8.5/P8.6 behaviour are unchanged; renderer tests assert
the one-row footprint, no oversized blocks, and visibility at
40×12 through 140×40, and the lifecycle draw test was updated from
block glyphs to Braille frames (same transition assertions).

### P8.7 — structured cleanup intelligence

Structured contract: `AgentReport` (model findings, coerced) +
deterministic planner `RecoverySummary` (safe bytes/categories from
`cleanup_summary`, supplied by the TUI layer at finish) + measured
`DiskUsage` compose one `UiSpec`. The model never supplies recovery
amounts, eligibility, or statuses Rust doesn't validate.

Two presentation levels share the cache: **Simple Mode** (default,
collapsed) — branded header, mapped heading, boxed recovery card,
disk card, kept-safe notice, compact finding cards (no detail text,
no model/tokens/cost/confidence, paths replaced by friendly labels),
recommendation; **Technical Mode** (`d`) — full spec layout
(two-column at >=120 cols) with finding detail/evidence, tool
evidence entries, usage, and final-reply diagnostics.

SQLite diagnostics (audit findings): the agent already had a read-only
`sqlite_summary` tool (geometry + generic table counts) for the
OpenCode DB located by the deterministic resolver, but no WAL/SHM
sizes, no active-state, and no semantic session/message lines. It now
reports sibling `-wal`/`-shm`/`-journal` sizes, the existing safety
probe's in-use state, and schema-named `sessions:`/`messages:` counts
when those tables exist — contents are never returned. Claude Code
storage is file-backed (`~/.claude/projects/**/*.jsonl`, history,
cache), not SQLite: a new bounded metadata-only
`claude_storage_summary` tool plus deterministic App enrichment
(OpenCode stat/probe entries + Claude counts) feed the Technical
evidence list independent of model tool use. No database file is a
cleanup candidate; diagnostics never affect eligibility.

Post-cleanup accounting: `{size} moved to safety` (quarantined
primary bytes) is shown separately from
`Disk space recovered: X measured | Not measured`, with
restore availability stated. Disk percentage is canonical df-style
`used/(used+available)` in tenths from one measured snapshot;
contradictory model percentages are scrubbed to it. The selection
screen (`CLEAN UP YOUR COMPUTER`) lists all six categories with
measured amounts and plain states, explains protected refusals, and
keeps totals planner-authoritative; summaries are cached by report
identity. Sizes unify on binary units; tokens compact
(`53.5K`/`1.25M`); cost `$0.00 reported`/`Cost unavailable`.

### P8.8 — straightforward cleanup selection UX

The selection screen was rebuilt around one decision: "REVIEW WHAT
WILL BE CLEANED — only items marked SAFE TO CLEAN will be included",
a bordered YOUR SELECTION box (planner-approved total, selected
count, "Nothing has been removed yet"), eligible rows labelled
SAFE TO CLEAN with exact measured amounts, and a bordered
ITEMS NOT INCLUDED box (NEEDS CHECKING with counts, KEPT SAFE with
plain reasons — OpenCode running gets the two-line explanation,
empty categories say NO ITEMS FOUND). Navigation is cursor-following
bounded scroll (header/recovery stay put until the cursor passes the
fold, footer always pinned) with a simplified primary footer
(arrows/j/k · space · enter · esc); `a`/`n`/`d` remain available and
documented in help. One binary size formatter and compact token
formatting are shared across screens; `cleanup_summary()` is cached
by report identity so rendering never re-summarises per frame.
Visual verification: PTY captures rendered through xterm.js +
headless Chromium (Playwright) at 100×30 and 40×12 (scratch harness
under the operator's tmp dir; the repo gains no browser stack), plus
draw-snapshot tests at 40×12/80×24/100×30/140×40.

### P9 — cleanup mission restoration (OpenCode first)

Audit: the planner pipeline was sound; the gap was surfacing.
OpenCode session maintenance already existed as a complete guided
flow (analysis, selection, backup, transactional delete, checkpoint,
optional VACUUM, verify, measured delta) but was reachable only via
an unadvertised `o` key, while the selection screen led with tiny
npm amounts. Claude storage was correctly file-backed with only the
cache directory ever eligible; temp/dev caches already had measured
candidates. Changes are therefore integration + presentation, not new
measurement sources:

- Category hierarchy reordered: OpenCode, Claude Code, Temporary
  files, npm/Node.js, Python caches, Other.
- Selection screen rebuilt: branded header, REVIEW WHAT WILL BE
  CLEANED, bordered YOUR SELECTION recovery box (planner totals,
  "Nothing has been removed yet", Safe-to-clean-now line), ITEMS TO
  CLEAN cards with icons and SAFE TO CLEAN labels, bordered ITEMS NOT
  INCLUDED box (KEPT SAFE with lock + plain reasons, NEEDS CHECKING
  counts, NO ITEMS FOUND), cursor-following bounded scroll,
  simplified footer. The OpenCode row advertises the maintenance flow
  via the o key (Enter keeps its ordinary plan-continue meaning
  everywhere); space still toggles any planner-eligible OpenCode
  cache candidates. OpenCode result screen now shows the retained
  backup path/size and restore guidance. SQLite diagnostics (agent
  tool + deterministic enrichment) and Claude file-storage summaries
  feed Technical Mode evidence; databases are never candidates.
- Post-cleanup accounting unchanged in substance, relabelled:
  `{size} moved to safety` vs `Disk space recovered: X measured`
  (or `Not measured`).

### P10 — evidence-driven AI garbage discovery (audit + implementation)

Audit (source-verified): the agent could only list immediate folder
entries (no recursive measurement — `fs_stat` on a directory returns
its entry size), tool roots were the scan root only (no `$TMPDIR`),
AI findings could never become candidates, OpenCode VACUUM-only was
unreachable (`validate_sessions` rejected empty selections), blocked
OpenCode analysis returned no measurements, and the Why screen was
informational-only. Claude storage was already correctly file-backed
and protected.

Implemented: bounded recursive `measure_directory` tool (depth/entry
budgets, symlink + cross-device skips, largest-children totals);
agent job roots now include `$TMPDIR`; the system prompt directs
measure-then-inspect investigation of unknown large folders.
**Candidate registration:** at run finish, Rust re-validates finding
paths (scope roots, canonical dir, protected-location rejection,
ancestor dedup, >=10 MiB complete measurement) and registers them as
**ReviewRequired-only** discovery candidates — the model can suggest,
never authorise. OpenCode: `ProjectAnalysis` now always carries
database/WAL/SHM sizes, freelist bytes and session totals (measured
even while active, via read-only introspection); VACUUM-only
optimisation is reachable from the guided flow (empty selection +
`V`) with the engine rejecting empty-without-vacuum. Why screen gained
real actions (Enter review, `o` OpenCode maintenance). Selection
hierarchy now leads with OpenCode/Claude; footer advertises `o`.
All P8/P8.4–P8.8 behaviour preserved (990-test baseline green).

### P11 — close AI discovery-to-cleanup gaps (Class B actionable review)

Audit found the P10 registration path was a dead end: registered
candidates were ReviewRequired (correct) but the planner rejected every
ReviewRequired candidate (`evaluate` eligibility check), the selection
screen refused review rows, and `LargeDirectory` candidates are forced
`informational` by category, so unknown garbage could never be cleaned.
Why-screen Enter/`o` actions claimed in P10 were not actually wired.

Implemented: planner `build_plan_approved` channel — ReviewRequired +
Review-risk candidates enter a plan only with explicit per-candidate
user approval; Protected and Low-risk review candidates stay excluded;
all other planner revalidation unchanged. Trait/controller plumbing
(`CleanupService::build` approved set, `build_cleanup_plan_approved`).
App state `approved_review_ids` toggled with `x` on Review/Why rows
(`space`/`A` stay safe-only); selected totals include approved items;
Summary/Overview/agent screens route to review when only needs-review
items exist. Registration now promotes validated candidates out of
`informational` (scanner-ranked large dirs stay informational hints).
Why screen: Enter = primary action (OpenCode maintenance or Review),
`x` = approve, `o` = OpenCode, notices render in-frame. Agent result
Enter = Review & clean when items are ready. Windows: validated
`system_drive_with` resolver added (compile-only, no runtime claim).
E2E proof in `tests/guided_flow.rs`: unknown 64 KiB dir approved ->
planned -> quarantined -> restored; protected content untouched;
quarantined reported as NotFreedYet, never freed.

### P12 — permanent space reclamation path + responsive layout

Root cause of "cleaned 9.9 GiB but disk unchanged": quarantine is a
same-filesystem rename into the holding area, so free space does not
move; permanent purge existed only behind Holding `p` with nothing
preselected and no mention on the outcome screen (footer misleadingly
said "R restore"). Fixes: outcome now states "Disk space has not been
permanently reclaimed yet" and Enter/F opens Holding with exactly this
cleanup's items preselected (`QuarantineState::select_ids`); purge
confirm lists exact items+sizes; `p` with no selection explains itself;
`quarantine::purge` gained an all-items preflight (bad item aborts with
zero deletions) and honest partial-failure reporting. Layout: content
caps raised 90/96 -> 160 cols, selection boxes span the content column,
Holding/agent widths scale with the terminal (left-anchored as before).

Second P12 audit pass (real workstation data): the user's last run
planned 43 items / 485 MiB while the discovery estimate was ~9.9 GiB —
the shrinkage happens at planning (changed-since-discovery), which was
invisible. Fixes: confirmation now summarises exclusions with plain
reasons + scan-time bytes (`PlanOutcome.excluded_summary/bytes`);
outcome lists left-alone items with plain reasons; purge now appends a
history entry (`source=purge`, bytes_deleted, measured-only recovery);
planner rejects cross-filesystem targets (`DifferentFilesystem`)
instead of the executor skipping them post-confirmation (quarantine is
same-filesystem rename-only, payload root
`~/.local/share/cleanforge/quarantine/payloads`); Holding shows the
safety-storage location, held bytes, and same/different filesystem.

### P13 — empty-plan navigation fix

Bug: Review Enter → plan build → if the planner accepted nothing (or
errored), `poll()` cleared `awaiting_confirmation` and silently stayed
on Review (error text, when present, was below the fold). Fix: the
finished-build branch now records `PlanFailure` (message, selected
bytes snapshot, excluded bytes/reasons) and navigates to a dedicated
NOTHING COULD BE CLEANED screen on the Outcome view; Enter/Esc returns
to Review with selection and `x` approvals preserved, `r` rescans.
Valid plans still go straight to READY TO CLEAN confirmation.

### P14 — user-friendly OpenCode shutdown

`sqlite::proc::ProcessInfo` now carries start_time (/proc stat field
22), exe, holds_database and is_opencode. Only processes that are
OpenCode **and** verifiably hold the DB open are shutdown-eligible.
`shutdown_opencode` revalidates pid+start_time (PID-reuse guard), exe
basename, OpenCode identity and DB handle immediately before each
SIGTERM/SIGKILL (libc::kill, no shell commands, no sudo), then polls
the probe until the handle is released or a bounded timeout passes.
Guided flow: Blocked screen lists holders and offers `[C]` graceful
close / `[F]` force stop, each behind its own confirmation (`y/n`);
force is never automatic after a graceful timeout. Completion always
re-runs the fresh safety check; maintenance gates unchanged. Windows:
design-only (sqlite module is Linux-gated), no runtime claim.

### P15 — OpenCode cleanup audit + fixes

Read-only schema inspection (sqlite_master/pragma only) of the real
9.28 GiB DB: 30 tables, 25 indexes, **no triggers**; every session
relationship is FK-cascaded except `automation.session_id`,
`automation.last_message_id`, `job.session_id`, `job.child_session_id`
(checked by `relationship_blocks`) and legacy v1 rows. Sandbox
differential (`tests/native_delete_diff.rs`, real `opencode 2.4.2`,
`--standalone`, XDG dirs in scratch, `debug paths` gate) showed native
delete removes v2 family + GCs blobs but leaves legacy v1 rows, todo and
session_share.

Fixes: (Critical) orphan `blob` payload collection after delete +
orphan check in verification — this is why deleting sessions barely
shrank the DB; (High) parent sessions are now selectable with their
children (`child_ids` preview, approval closure) instead of being
permanently ineligible; (High) PID-reuse-safe signalling via pidfd
open/revalidate/send with **no kill(2) fallback**; graceful close tries
`opencode service stop` first; plain-language schema-drift/version
refusal (2.4.2); same-physical-drive backup warning; f_bavail
verification test. Raw transactional SQL remains the executor: it is
complete for the maintained tables and exact-approval; native delete is
documented as rejected (leaves stale legacy rows, children implicit).

### P15b — scan-to-planner audit (10.2 GiB estimate, empty plan)

Real evidence (read-only discovery + planner run over the owner's
candidates) showed three independent blockers, not a navigation bug:
(1) any candidate tree containing a symlink was rejected outright, and
every `node_modules` has `.bin` links; (2) `.cache` also holds sockets;
(3) discovery sizes are depth-limited (`scan.max_depth` = 6) while the
planner walks the whole tree, so `ChangedSinceDiscovery` fired for
almost every deep tree. `/tmp` was additionally advertised but
unplannable (outside the scan root). Fixes: symlinks are recorded as
identity entries (absolute and in-tree links keep their meaning when a
directory is moved; relative escapes still reject); sockets/FIFOs/
devices are recorded by identity and never opened; size/count drift is
re-measured at planning and surfaced as a warning ("Measured now …"),
with the executor still verifying the plan-time fingerprint; discovery
no longer offers candidates outside the scan root; the empty-plan
screen lists each selected candidate with its plain reason and `d`
shows paths. Result on the real candidate set: 22 of 23 approved
candidates now plan (remaining: a synthetic-fixture fingerprint
artifact), versus 1 before.

### P16 — executor-time drift, zero-move accounting

The executor correctly validates against the plan-time fingerprint; an
active `~/.cache` changes between READY TO CLEAN and `y`, so every item
was skipped and the outcome claimed "CLEANUP COMPLETE" with 0 B. Fixes:
planner now re-measures a drifted tree a second time and excludes it as
`volatile` ("folder is still changing… scan again") instead of
promising it; confirmation says "Size to clean: X · Execution will
revalidate each item. Items that changed may be skipped for safety."
instead of "this is what will move"; executor records per-item
`OperationDetail` (planned bytes, plan and executor fingerprints, reason
code, renamed) and the outcome has `d` execution details; a zero-move
run renders "NOTHING WAS MOVED" with removed/skipped counts, exact
reasons ("changed after you confirmed"), selection preserved, `R` fresh
scan and Enter back to Review. Suite 1037; real-binary PTY captures
verified both a successful quarantine (4 KiB moved) and the zero-move
screen after modifying the fixture post-confirmation.

### P17 — granular cleanup of volatile caches

A volatile cache parent is no longer all-or-nothing. For policy-listed
categories (temp, generic cache, npm/pip/node caches, node_modules,
node_build, opencode/claude cache, python bytecode) the planner splits
a volatile parent into its immediate child directories, re-evaluates
each with the normal checks, and plans the stable ones; volatile,
protected, sensitive-named (`secret`, `token`, `credential`, `cookie`,
`.db`/`.sqlite`, …), escaping-symlink and over-limit (>64 children)
trees are skipped. Unknown large directories, application data,
databases and virtualenvs are never split. Parent is never planned with
children; bytes are summed from measured children only. Confirmation
now lists the exact planned items and the review header shows Found /
ready / needs review / kept safe. Real read-only audit: `.cache`
(~56 subtrees) split into 51 stable planned items with 5 left alone;
whole plan 72 candidates / 11.36 GiB (measured), vs 22 candidates and
zero for `.cache` before.

### P18 — recursive granular cache planning

Root cause of the persistent zero-move outcome: the P16/P17 150 ms
stability probe can miss a slow writer; a parent stable during the
probe (e.g. `~/.cache`) was planned whole, then changed before `y`, so
the executor skipped the single planned item. Fix: allowlisted cache
candidates at least 32 MiB are always split, and volatile children are
split recursively (depth ≤3, ≤64 children per node, ≤128 nodes, 30 s
budget, plan cap 100) with the recurse threshold at 512 MiB to avoid
over-splitting; limit/volatile/protected/sensitive/escaping nodes are
skipped, stable ones planned; parent never planned with descendants.
Real read-only audit: `.cache` now yields 67 planned items totalling
8.03 GiB (recursive splits inside google-chrome, ms-playwright,
codex-runtimes), plan 100 items / 11.23 GiB accepted, ~24 s planning.
Executor and P16 safety checks unchanged.

### P19 — Holding Area individual selection

Root cause (verified on the real manifest: 66 quarantined + 4 failed,
failed at indices 0–2): the Holding Area rendered only quarantined
items, but the cursor, `toggle_selected`, `selected_operation`,
`move_selection`, restore and purge indexed the unfiltered manifest.
Highlighted index 0 showed the first held item while Space read the
first record (a failed one) and silently returned — with 66 items the
selection stayed at 0. Fix: `held_operations()` is the single list for
cursor, toggle, restore and purge; `selected_operation()` reads it;
`move_selection` clamps to it; `refresh()` follows the highlighted
operation id and prunes approvals for items no longer held; the
advanced quarantine list still displays failed/attention records and
highlights via the held selection id. Real-binary PTY + Playwright
(using system Chrome because the scratch Playwright browser was itself
quarantined) confirmed Space → [x] / 1 item · 1.0 MiB, Space again → 0,
Space+j+Space → 2 items · 2.0 MiB, and 40×12 layout.

### P20 — permanent purge reliability

Real-data root cause: purge's `measure_payload` summed every directory
entry while the quarantine record stores deduplicated apparent bytes
(scanner semantics). Three of 165 held payloads contain hard links
(recorded 11.5 MB, "measured" 23.0 MB), so the all-items preflight
raised `RecoveryRequired`, aborted the whole purge, and the Holding
screen rendered that error with restore wording ("could not be put
back"). Fixes: `measure_payload` deduplicates hard-linked inodes
(verified: 0/165 mismatches on the real manifest); purge is now
per-item — invalid/missing/modified items are reported in
`PurgeOutcome.failures` and left untouched while valid selected items
are deleted and their records removed; successful removals leave the
selection, failed ones stay selected; `ActionError` separates purge /
restore / recovery messages; zero-success shows NOTHING WAS PERMANENTLY
REMOVED with per-item reasons and no disk-space claim; partial success
reports removed count/bytes plus retained failures and measured
reclaim separately.

### P21 — purge identity contract

P20's deduplication was correct but not the real refusal cause for the
two remaining records. Forensic read-only audit: both payloads were
**modified after quarantine** by the owning application (same relative
file, mtime +10 s, size grew by exactly 2,772 B), while their payload
directory device/inode still matched the records. The size-snapshot
equality check therefore refused the exact object that was moved.
Fix: permanent removal is gated on the **stored object identity**
(device+inode) plus path/type/state checks, not on byte equality; a
size difference with matching identity is reported as
`PurgeOutcome.reconciled` and removed using the live byte count, while a
replaced object (identity mismatch), missing payload, wrong type or
wrong state is still refused per item with the payload and record kept.
Holding shows "N removed item(s) had changed while held... the exact
verified stored object was removed" and the zero-success screen lists
identity refusals precisely. Real manifest: 2 quarantined records,
identity matches for both, both reconcilable; no real purge executed.

### P22 — purge object binding, TOCTOU and writers

Audit found the P21 purge validated and deleted **by path**: a swap
between `symlink_metadata` and `remove_dir_all` could redirect deletion,
there was no writer awareness, and the manifest was saved only after
the payload was already gone. Fixes: Linux purge now opens the holding
area and operation directory as descriptors (`open_beneath`, no
symlinks), validates the payload with `fstatat`, renames it to a unique
name inside the pinned directory, revalidates that the moved object is
the same device+inode+type, and only then removes it through
`/proc/self/fd/<dirfd>` (never following nested symlinks). Open files
inside selected payloads are detected read-only from `/proc/*/fd` and
reported with process ids and an uncertainty flag; writers never block
the approved deletion or cause process termination. Each item persists a
"removal in progress" recovery state before deletion; if that write
fails nothing is deleted, and if the final manifest write fails the
outcome reports a failure instead of success. The outcome shows
reconciled items, active writers, uncertainty, deleted bytes and measured
reclaim separately. Real manifest: both remaining payloads have active
writers (pids observed) and matching identity; no real purge executed.

### P23 — fd-relative recursive purge deletion

Audit found P22 still removed pinned payload trees with `remove_dir_all`
through a `/proc/self/fd` path. Linux deletion now uses `openat2`
(`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`, falling
back only to an audited single-component `openat(O_NOFOLLOW|O_DIRECTORY)`
walk), `fdopendir`+`readdir` on pinned directory fds, `fstat` identity
checks, and `unlinkat` for files and empty directories. Symlinks are
unlinked, never followed; a directory is revalidated by device+inode
against its opened fd before `unlinkat(AT_REMOVEDIR)`. No path-based
recursive deletion is used on Linux. Nested race boundaries remain
(recursive delete is not atomic): entries may be replaced inside the
pinned payload or a child directory may change after its final check.

Each item persists a `recovery_required` + `purge_started` intent before
deletion; a failure after deletion began keeps that record (never
silently restored to `quarantined`), reports partial deletion, whether
files remain, and shows a recovery-inspection notice in Holding. Recovery
removes a purge record only after verifying the payload is absent and
never retries deletion automatically. Active-writer scanning now ignores
processes that exited during inspection so uncertainty is only reported
when inspection actually failed. Windows/macOS keep the path-based
identity check and deletion and are not claimed to have Linux's
race-hardened guarantees.

### P24 — adversarial purge audit

Source audit of the P23 lifecycle found and fixed:
- Confirmation approval was not snapshotted: Space/A changed selection while
  the purge confirmation was open. Pending purge ids are now captured at P,
  selection mutation/navigation is ignored while confirming, Y sends only
  the snapshot; restore similarly snapshots its highlighted id.
- Recovery finalized an interrupted purge purely by `payload_path` absence,
  so a leftover `.purging-*` entry was ignored. Linux recovery now inspects
  the pinned operation directory: the record is removed only when the
  `item` entry is gone and no entries remain; leftover or unreadable state
  stays `recovery_required` and is reported unresolved. (P25 supersedes
  automatic finalization: recovery is now inspect-only and removal requires
explicit snapshot approval.)
- Successful purge left the empty operation directory behind (recovery saw
  it as an orphan). It is removed after verified deletion/finalization.
- Quarantine outcome UI used the pre/post free-space delta as "Disk space
  recovered", implying a same-filesystem move reclaimed space. It now says
  not reclaimed and reports only the observed change; jargon lint respected.
- Partial-deletion and manifest-finalization failures had no byte
  accounting. `PurgeFailure` now carries `remaining_bytes` and
  `deleted_bytes`; `PurgeOutcome` exposes retained, partially-deleted,
  unreconciled, and total-deleted apparent bytes. Failure after final
  manifest save also reports remaining selected items as not attempted
  instead of silently dropping them. History records failures and total
  apparent deleted bytes; UI labels deleted bytes as apparent size and keeps
  measured free-space reclaim distinct (including 0 B / unavailable).
- Linux payload measurement is now descriptor-relative (`DirFd` + readlinkat)
  and deletion measures the pinned renamed tree for accounting. Absolute
  symlink targets are refused by the containment check instead of accepted.
- 40x12 terminals now render a compact Holding layout so critical outcome,
  refusal, and recovery messages are not clipped; full detail remains at
  larger sizes.
- Test-only manifest save failpoint enables deterministic finalization-failure
  and recovery-write-failure tests; restore and purge state machines are
  unchanged in safety gates.
Real read-only audit: 2 quarantined records remain, both identity-match with
active writers (Chrome cache; broad `~/.cache` held by gnome-shell), so the
controlled real-world purge is refused pending an inactive, known regenerable
small item approved by the owner. No real payload was purged.

### P25 — recovery inspect-only, snapshot approval, identity audit

Recovery safety:
- `recover()` is now strictly read-only: it never writes the manifest,
  removes directories, changes states, or finalizes purge records.
  `RecoveryReport.changed` is always false; `Unresolved` entries carry
  known/unknown/recoverable/explicit-reconciliation fields plus an immutable
  `RecoverySnapshot` fingerprint (full operation record canonicalized
  128-bit FNV digest; non-cryptographic local binding).
- New `reconcile_recovery(layout, operation_id, approved_snapshot, ...)`
  requires the approval fingerprint to equal the fresh current snapshot.
  For `recovery_required + purge_started` it re-verifies the pinned operation
  directory: removes the manifest record only when `item` is absent and no
  leftover entries remain; present payload/leftovers/inspection errors are
  refused. Deterministic non-recovery transitions update manifest state only
  (never move/delete payloads); ambiguous/contradictory evidence is preserved
  with no explicit action available. Orphans/leftovers are never deleted.
- CLI: `cleanforge recover` inspects read-only; explicit action is
  `cleanforge recover --approve OP --snapshot FINGERPRINT`. Controller
  exposes `reconcile_recovery_operation`; TUI recovery action now only
  inspects and Holding explains inspection-only/no-auto-action behavior.
  `format_recovery`/JSON include known/unknown/recoverable, snapshot, and
  purged records. Recovery inspection/reconcile tests updated to explicit
  actions (including fault injection paths).
- `Unresolved` report matrix documented in `docs/RECOVERY.md`; validation
  categories and real-world refusal in `docs/VALIDATION.md`.

Identity audit:
- Optional Linux `mount_id` (`statx STATX_MNT_ID`) and file birth time
  (`STATX_BTIME`) recorded by `mark_quarantined`; historical records load as
  `None` and skip the extra check (serde default). Purge preflight rechecks
  live path values; anchored deletion rechecks through the pinned DirFd
  before and after rename; restore rechecks via DirFd. A recorded value that
  differs or cannot be verified refuses conservatively.
- Identity docs distinguish Linux kernel/FD guarantees from optional
  filesystem-dependent birth time, mount reuse/remount boundaries, and
  path-based non-Linux builds. Device+inode+kind + FD containment remain the
  primary deletion identity. Tests cover mount mismatch, birth mismatch,
  historical `None` acceptance, restore birth mismatch, and field recording.

Controlled real-world validation: read-only re-audit of the real manifest
again found only two quarantined records (Chrome cache with active PID 10461;
broad `~/.cache` with active PID 8536 gnome-shell). Both were rejected as
targets and no purge/approval was run: real-world validation is blocked
pending an explicitly approved inactive narrow regenerable target.

Final P25 gates: `cargo fmt --all -- --check` clean; default and SQLite test
suites 1105 passed / 0 failed each; Clippy 0 warnings for all-features,
sqlite, no-default-features, and Windows target; Windows GNU check 0;
release binary 5,180,400 bytes. PTY/Playwright matrix recaptured at all five
sizes (61 screenshots) after recovery wording changes.

### P25.2 — Claude hosted catalog recognition

Source audit of `src/discovery/adapters/claude.rs` found the recognition gap:
`is_catalog_file` matched `published-floor.json` and `*-cc.json` by filename
only; `published-<hash>.json` was not matched at all, so the live cache was
`ReviewRequired`. The adapter now uses bounded complete-file JSON validation
(no symlinks via shared no-follow regular-file opener, size caps 1 MiB for
catalogs / 64 KiB for floor, conservative failure to unknown):
- `published-floor.json`: JSON object with numeric `version >= 1` and object
  `sources`; metadata only, not strong evidence.
- `*-cc.json`: valid complete JSON containing `"surface":"cc"` or both
  `claude-*` and `models`; strong catalog evidence.
- `published-<32 hex>.json`: valid complete hosted snapshot JSON with
  `version >= 1`, numeric `fetchedAt`/`staleAt` with `staleAt >= fetchedAt`,
  non-empty `etag`, `source == "hosted"`, and plausible base64
  `documentBytes`; strong catalog evidence.
Unrecognized, malformed, oversized, symlinked, unreadable, mixed or
protected entries remain unknown/review or protected. `MAX_CATALOG_READS`
bounds catalog reads to 4; additional catalog files remain unknown.
Recognition is evidence only: `/home/adi/.claude/cache` becomes
`PlanningEligible` under the existing verified-Claude-cache policy only when
changelog + valid catalog content are complete, but it is still not approved,
quarantined or purged; explicit owner selection/plan approval and purge
confirmation remain mandatory, and P25.2 performs read-only revalidation only.
Tests added in `claude.rs` cover valid floor/cc/hosted hash recognition,
malformed/wrong-source/implausible-base64/out-of-order hosted files, arbitrary
and non-hash JSON, malformed floor/cc, mixed content, oversized files,
symlinks, unreadable files, floor-only non-strong behavior, protected entries,
and candidate classification/fingerprint regressions. Real target revalidated
read-only; no manifest or cache changes.
Final P25.2 gates: `cargo fmt --all -- --check` clean; default and SQLite
suites 1116 passed / 0 failed each; Clippy 0 warnings for all-features,
sqlite, no-default-features and Windows target; Windows GNU check 0;
`guided_pty` 7 passed; release binary 5,184,496 bytes. Fresh target
classification: `PlanningEligible`/Risk Low under existing verified-Claude
policy, still not approved/quarantined/purged; explicit owner approval is
required for P25.3.

### UiSpec architecture

`src/agent/ui_spec.rs`: the model never emits a UiSpec. It emits the
existing validated findings document; Rust deterministically composes a
`UiSpec { title, status: Option<ResultStatus>, components }` from the
`AgentReport` in `UiSpec::from_report`:

```text
SummaryPanel → WarningPanel(s) → FindingCard(s) → EvidenceList
             → RecommendationPanel → UsagePanel
```

`UiSpec::progress(...)` composes the single-panel spec used while a run
is in flight. `validate()` enforces: ≤32 components, per-field string
caps (reusing report caps), ≤12 evidence lines per finding, ≤24
evidence entries, evidence references in range, ≤20,000 total chars.
Unknown component types are rejected by serde's tagged-enum decoding.

### Component registry

`src/tui/components.rs` — fixed whitelist, pure renderers over validated
data (no actions, no escapes, no I/O):

| Component | Renders |
|---|---|
| `SummaryPanel` | status (coloured), confidence, wrapped summary |
| `FindingCard` | severity + title; detail/evidence/blocked reason when expanded |
| `EvidenceList` | tool-attributed entries; first 3 collapsed, all when expanded |
| `ProgressPanel` | task, model, step, activity, elapsed, tokens, cost |
| `RecommendationPanel` | next action + optional rationale |
| `WarningPanel` | cannot-verify / blocked-cleanup / cancelled reasons |
| `UsagePanel` | steps, tokens in/out, labelled cost, elapsed |

The finished agent screen renders the spec with bounded scrolling
(`j`/`k`, offset clamped to the rendered height); `d` toggles expanded
finding/evidence detail; `r` still opens the deterministic review.
All lines are width-truncated/wrapped (verified at 40×12 and 100×30,
including unicode).

### Evidence handling

- Runner records one entry per executed tool (success output or
  `failed: <reason>`), already bounded + redacted by the tool layer,
  capped at 24 entries × 400 chars, stored on the report (serde-default
  field; older reports still load).
- Finding cards carry the model's evidence lines; `evidence_refs` are
  computed indices into the spec's evidence entries whose captured
  output the finding actually quotes, and `validate()` rejects dangling
  references.
- Evidence is display-only. It never becomes cleanup candidates.

### Safety boundaries (unchanged)

- LLM output is untrusted: no "safe" status exists in its vocabulary;
  `Safe to review` comes only from the deterministic planner via
  `ResultStatus::derive`.
- AI findings never become candidates; approval stays explicit in the
  existing review; quarantine-first execution unchanged.
- UiSpec/components have no action variants and cannot touch the tool
  registry, permissions, filesystem, or cleanup engine.
- No new tools; diagnostic tools remain read-only; paths stay inside
  the scanned root with protected-location checks.
- API key: keyring only; redaction applies to evidence, events, and
  reports. No transcripts persisted.

### Tests & command evidence (P8)

- `src/agent/ui_spec.rs`: composition, warning-only specs, invalid-spec
  rejection (count/length/refs/unknown type), JSON round-trip.
- `src/tui/components.rs`: every component renders within width at
  40 cols (collapsed + expanded), unicode/long words, spec at 40×12.
- `src/agent/runner.rs`: repair-turn and honest-stop regressions above.
- `src/tui/ui.rs`: finished spec screen at 40×12 and 100×30, details
  expansion, scrolling.
- Full gates: `cargo fmt --all -- --check`, `cargo test --locked`,
  `cargo test --locked --features sqlite`,
  `cargo clippy --locked --all-targets` (+ `--features sqlite`),
  Windows-target check/clippy (compile-only), release binary size
  vs the 10 MiB CI budget. See the P8 final report for exact numbers.

### Remaining limitations

- Live agent validation is user-run (real key entered in the UI);
  automated evidence is mock-provider based. A repair turn recovers the
  common prose-final failure, but a model that twice ignores the schema
  still ends `Cannot verify` (honestly, with raw text in Details).
- `reasoning_details` replay is intentionally not implemented: the
  observed Muse Ember failures were ID serialization and final-answer
  formatting, and replay behaviour differs by upstream provider. If a
  live run surfaces a reasoning-specific rejection, treat it as a
  separate targeted fix.
- Windows is compile-checked only; Linux is the runtime scope.

### Next resume point

P8 complete pending the user's live retest (manual steps in the final
report). P9 not started. If the live run still ends `Cannot verify`,
ask for the sanitized Details text (the AI's final reply) — that
distinguishes schema non-compliance from a parse edge case.
