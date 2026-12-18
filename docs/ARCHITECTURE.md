# CleanForge Architecture (summary)

Rust-only, local-first. `std::thread` + `mpsc` workers; no async
runtime. Deterministic scan → discovery → planner → explicit approval →
quarantine executor is the only mutation path.

## AI agent (`src/agent/`)

Single ephemeral agent per run; no persisted conversation.

| Module | Responsibility |
|---|---|
| `provider` | OpenRouter HTTP/SSE transport, retries, exact-model lookup, key metadata |
| `protocol` | Wire types, SSE decoding, tool-call fragment merging |
| `runner` | Agent loop: stop conditions, hooks, sequential tools, one bounded repair turn, evidence capture |
| `conditions` | OR stop conditions (steps/tokens/cost/time/cancel/repeats/failures/terminal finish) |
| `report` | Structured result parsing/coercion; `Safe to review` only from the deterministic planner |
| `ui_spec` | Validated generative-UI specification composed in Rust from a report |
| `tools` | Typed read-only diagnostic registry (explainable, bounded, redacted) |
| `credentials` | OS keyring storage; the key never enters files/logs/UI |
| `config` | Persisted non-secret AI preferences (model, setup state, pricing cache) |
| `usage` | Token/cost accounting with provider-vs-estimated provenance |

Authority boundaries: Brain/Context (meaning) → Domain (solving) →
Harness (approval/tokens) → Executor (mutation). The agent observes and
explains; it never approves or mutates. Its findings are display data,
composed by Rust into a `UiSpec` and rendered by the fixed component
registry in `src/tui/components.rs`. UI components have no actions.

## Persistence

`config.toml` (`[ai]` section: model/setup/pricing, no secrets),
`state.json` (bounded last-run + last agent-run summary, no transcripts).
All files stay within the 500 KiB metadata budget
(`src/metadata/limits.rs`).

## Platform scope

Linux runtime; Windows compile-checked (`x86_64-pc-windows-gnu`).
Release binary must stay under the CI-enforced 10 MiB budget.

## Quarantine, purge and recovery safety

- The manifest is the source of truth, validated strictly on load
  (`payload_path` derived from operation id). Quarantine is a same-filesystem
  rename; moving bytes to safety storage is never reported as reclaimed space.
- Explicit approval is bound to snapshots: quiescent holding selection captures
  pending purge ids at confirmation and sends only that snapshot; restore
  captures the highlighted id; recovery approval is an immutable operation
  snapshot fingerprint checked against the current record before any action.
- Linux purge is descriptor-relative throughout: pinned `payloads/` and
  operation directory FDs (`openat2` with `RESOLVE_BENEATH|NO_SYMLINKS|
  NO_MAGICLINKS`, audited `openat(O_NOFOLLOW|O_DIRECTORY)` fallback), identity/
  type/state/containment checks, `renameat2(RENAME_NOREPLACE)` pinning with
  post-rename revalidation, recursive deletion via `fdopendir`/`fstat`/
  `unlinkat` (symlinks unlinked, never followed), verified absence before
  manifest finalization. Windows/other builds are path-based and not
  Linux-equivalent race guarantees; macOS is not a build target.
- Primary deletion identity is device + inode + kind. Optional Linux
  `mount_id` and birth time are recorded when supported (historical records
  `None` skip) as defense-in-depth; they are not cryptographic guarantees and
  birth time is filesystem-dependent. See `docs/RECOVERY.md`.
- Recovery is inspect-only by default: it never writes the manifest, removes
  directories, retries deletion, or finalizes purge records. Explicit
  snapshot-approved reconciliation either updates a deterministic non-recovery
  state without touching payloads, or removes a purge-started record only when
  the pinned operation directory is verified empty of payload and leftovers.
  Present/partial payloads, `.purging-*` leftovers, unreadable directories,
  and contradictory manifest evidence remain recovery-required and untouched;
  no automatic retry exists. See `docs/RECOVERY.md`.
- Accounting separates apparent/logical bytes, allocated bytes, partially
  retained bytes, and measured free-space delta (explicit 0/unavailable);
  quarantine movement never claims reclamation.

## Claude Code cache adapter recognition

Only the fixed location `~/.claude/cache` is a cache candidate; `~/.claude`
root, installed versions and state remain protected data candidates. The
cache adapter recognizes:
- `changelog.md` only as strong when its bounded prefix contains both
  `claude code` and `changelog`;
- `model-catalog/published-floor.json` only when complete bounded JSON has
  numeric `version >= 1` and object `sources` (metadata, not strong alone);
- `model-catalog/*-cc.json` only when complete bounded JSON contains the
  `"surface":"cc"` marker or `claude-*` models with `models`;
- `model-catalog/published-<32 hex>.json` only when complete bounded JSON is
  a hosted published catalog snapshot (`version`, `fetchedAt`, `staleAt`,
  `etag`, `source: hosted`, plausible base64 `documentBytes`).

Reads use the shared no-follow regular-file opener with size caps; malformed,
missing-marker, wrong-source, symlinked, unreadable, oversized, unknown or
protected entries keep the candidate conservative (ReviewRequired/Protected).
Recognition is evidence only and never grants quarantine or purge authority:
planning requires explicit selection and approval, and purge remains an
explicit separate confirmation. See `docs/PLAYBOOK.md` P25.2.
