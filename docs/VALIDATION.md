# Validation categories (P25)

These categories are kept strictly separate.

## 1. Automated fixture validation

Scratch-directory tests cover quarantine/restore/purge lifecycle,
recovery inspect-only + snapshot approval, manifest failure injection,
partial deletion, leftover `.purging-*` entries, unreadable operation dirs,
identity mismatches (device/inode/type/mount/birth), concurrent mutation and
writer scenarios, sparse/hardlink accounting, FD exhaustion, and unlink
containment. Exact commands/results are in the P25 report and PLAYBOOK.

## 2. PTY/UI validation

PTY transcripts rendered through xterm.js + Playwright (system Chrome) at
40×12, 80×24, 100×30, 140×40, 200×40 for purge/recovery states. Evidence:
`/home/adi/tmp/opencode/p87-visual/purge-*` screenshots. These are UI
fixtures, not real workstation data.

## 3. Real filesystem read-only validation

Read-only inspection of the real quarantine manifest and processes on
2026-12-15 found two quarantined records:

- `op-1797324964598-002` (`/home/adi/.cache/google-chrome/Default/Cache`):
  identity matches, 1,179,504,600 apparent live bytes (record 1,179,501,828;
  +2,772), active writer PID 10461 `chrome`.
- `op-1797325284860-000` (`/home/adi/.cache`): identity matches, 590,370
  apparent live bytes (record 587,598; +2,772), active writer PID 8536
  `gnome-shell`; broad multi-application cache directory.

Both remain `quarantined`; five older `failed` records have no payload.

## 4. Destructive real-world validation

**Not performed.** P25 target selection rejected both existing candidates:
Chrome cache has an active writer (Chrome running); `~/.cache` is broad and
has an active writer. No narrow small known-regenerable inactive target is
present in Holding. No user data was repurposed to manufacture a target.
Controlled validation is blocked pending explicit owner approval of a safe
inactive regenerable target.

## Final automated gates (P25)

`cargo fmt --all -- --check` clean; `cargo test --locked` and
`cargo test --locked --features sqlite` each 1105 passed / 0 failed; Clippy 0
warnings across all-features/sqlite/no-default-features/Windows; Windows GNU
target check 0; release binary 5,180,400 bytes. PTY/Playwright 61 screenshots
at 40×12, 80×24, 100×30, 140×40, 200×40. Automated, PTY, read-only real, and
destructive real categories above are not conflated.

## Accounting definitions

- Discovery estimate / planner-accepted: planning estimates only.
- Approved bytes: exact selected bytes shown at confirmation.
- Quarantined bytes: apparent size moved to safety storage; never claimed as
  reclaimed.
- Purge-requested bytes: selected bytes at purge confirmation.
- Actually deleted / remaining bytes: apparent logical bytes measured at
  deletion/after partial failure; hardlinks deduplicated; not physical space.
- Measured free-space delta: independent `statvfs` before/after window, shown
  as measured reclaim (potentially noisy) or explicitly 0/unavailable.

## P25.2 fresh read-only candidate revalidation

Fresh read-only inspection of `/home/adi/.claude/cache` at 2026-12-15 23:26 +06
(no quarantine/purge/manifest or cache mutation; P25.1 identity data not
reused):

- Identity: dir, dev 66306, inode 1201353, mode 0775, nlink 3, size 4096,
  blocks 8; mount point `/`, `statx` mount id 44; birth time
  1787032537.934417524.
- Files (4) / directories (2 incl root): `changelog.md` (1,585,643 B, dev
  66306 ino 1201354, mnt 44, birth 1787032537.935417527);
  `model-catalog/be203444-...-cc.json` (15,937 B, ino 1966691, mnt 44);
  `model-catalog/published-dd94e277...json` (309,320 B, ino 1966096, mnt 44);
  `model-catalog/published-floor.json` (138 B, ino 1966081, mnt 44).
- Symlinks 0, hardlink entries 0, special files 0, unreadable entries 0.
- Logical apparent 1,911,038 B; file allocated 1,925,120 B; directory blocks
  8,192 B (1,933,312 B including directory blocks).
- P25.2 bounded content classification: floor valid; `*-cc.json` valid;
  hosted `published-<32 hex>.json` valid (`source: hosted`).
- Same-user `/proc` fd scan observed no writers; no Claude process observed.
  This is point-in-time evidence, not proof files cannot change.
- Manifest fresh read: 7 operations (5 failed, 2 quarantined); no overlap or
  conflict with `/home/adi/.claude/cache`; no recovery-required records.
- Parent `~/.claude` root remains a separate protected data candidate; only
  the fixed cache child is the cache candidate.
- No approval, quarantine, purge, file change or manifest change occurred.
  Owner approval of the exact target path remains required before P25.3.
- P25.2 adapter classification (after implementation): all catalog files
  recognized by bounded content validation; candidate is Risk Low /
  PlanningEligible under the existing verified-Claude-cache policy. This is
  discovery evidence only, not approval, quarantine or purge authorization.
  Final gates: fmt clean; default and SQLite 1116 passed / 0 failed each;
  Clippy 0 across all configs and Windows; `guided_pty` 7 passed; release
  5,184,496 bytes.
