# CleanForge

Safe storage recovery for developer workstations.

CleanForge is a local-only, application-aware storage utility for Linux and
Windows. Discovery is read-only, destructive operations require explicit
approval, and reported recovery is measured rather than estimated.

> **Status: user-centric guided cleanup redesign (Linux runtime; Windows compile-only).**
> This build keeps the hardened planner, executor and quarantine, adds optional
> OpenCode SQLite maintenance, and reports allocated (on-disk) size as the
> primary figure with apparent size as secondary detail. Hard links are
> deduplicated in scan totals with a bounded set, and sparse-file divergence is
> called out in technical output. Ordinary cleanup still has no permanent
> deletion; quarantined data occupies disk and is never reported as recovered.
> Windows runtime validation remains deferred. P7 (the optional OpenRouter
> AI investigation harness) is implemented; P8 remains unstarted.

## Terminal Interface

![CleanForge terminal interface](docs/screenshots/cleanforge-welcome.png)

CleanForge starts with a guided terminal interface showing disk usage and explaining its quarantine-first cleanup approach.

## Install (Linux x86_64)

The recommended install path uses the prebuilt binary from the latest GitHub
Release. It does not require Rust or Cargo.

```bash
curl -fsSL https://raw.githubusercontent.com/Aditya-Amin/cleanforge/main/install.sh | sh
```

The installer downloads the release binary, verifies its SHA-256 checksum, and
installs it to `~/.local/bin/cleanforge`. It does not use root privileges or
modify shell startup files. If `~/.local/bin` is not already on your
`PATH`, add it using the instructions printed by the installer.

Pin a specific release with `CLEANFORGE_VERSION=v0.1.0` (default: latest) and
choose another install directory with `CLEANFORGE_BIN_DIR=/path/to/bin`.

Run:

```bash
cleanforge --version
cleanforge
```

To uninstall the binary, run `rm ~/.local/bin/cleanforge`. This does not remove
CleanForge's application data, configuration, history, or quarantine.

**Current prebuilt target:** Linux x86_64 (GNU/glibc). ARM64 and Windows
installers are not published yet.

The binary is dynamically linked. The tested build requires glibc, OpenSSL 3
(`libssl.so.3` / `libcrypto.so.3`), zlib (`libz.so.1`), zstd
(`libzstd.so.1`) and the GCC runtime (`libgcc_s.so.1`). These libraries
must be available on the target system. Compatibility has not been verified
on every Linux distribution.

The installer requires `curl`, `sha256sum`, and a standard POSIX shell.
A GitHub Release must exist before the installer can download a binary.

## Build

Requires Rust 1.99.0 (pinned in `rust-toolchain.toml`).

```bash
cargo build --release
cargo test

# Optional SQLite maintenance for OpenCode (Linux)
cargo build --release --features sqlite
cargo test --features sqlite
```

## Commands

```bash
cleanforge                    # welcome screen, then the guided cleanup flow
cleanforge --advanced         # original five-screen technical dashboard
cleanforge scan               # read-only scan of the home directory
cleanforge scan --path /var   # scan a specific directory
cleanforge scan --json        # one schema-versioned JSON document
cleanforge discover           # discover cleanup candidates
cleanforge discover --json    # candidates with evidence and risk
cleanforge discover --category npm --category pip
cleanforge plan               # build a reviewable cleanup plan
cleanforge plan --json        # plan with exclusions and estimated size
cleanforge execute <PLAN_ID>  # quarantine approved candidates
cleanforge quarantine list    # operations and states
cleanforge quarantine inspect <OPERATION_ID>
cleanforge restore <OPERATION_ID>
cleanforge recover            # reconcile interrupted operations
cleanforge history            # cleanup history
cleanforge sqlite inspect     # read-only OpenCode database inspection
cleanforge sqlite status      # recorded SQLite operation status
cleanforge sqlite recover     # read-only SQLite recovery report
cleanforge sqlite cleanup --session <ID> --confirm-sessions <ID> \
  --backup-dir <PATH> [--vacuum]   # requires the sqlite feature
cleanforge doctor [--json]    # diagnose installation, config and metadata
cleanforge --version
```

The workflow separates four decisions: discovery proposes candidates, planning
revalidates them and records a reviewable plan, an explicit approval (interactive
or `--yes`) selects one plan, and execution moves its payloads into quarantine.
Quarantine is not deletion: a payload stays on disk until `restore` moves it
back. If that path is occupied, restore reports a conflict and leaves the
payload untouched; there is no force or overwrite option.

`discover` options:

| Option | Meaning |
|---|---|
| `--path <PATH>` | Restrict discovery to this directory. Workstation-wide caches and temporary directories outside it are skipped. Default: home directory. |
| `--category <GROUP>` | Repeatable: `temp`, `cache`, `npm`, `pip`, `python`, `node`, `opencode`, `claude`, `large`. Default: all. |
| `--max-depth <N>` | Discovery walk depth, `0..=64`. Default from config (`8`). |
| `--top <N>` | How many large directories to rank, `1..=1000`. Default from config (`20`). |
| `--min-size <SIZE>` | Minimum size for an informational large directory, e.g. `100MB`, `1GiB`. |

Discovery is read-only and never implies that a candidate is safe to delete.

`scan` options:

| Option | Meaning |
|---|---|
| `--path <PATH>` | Directory to scan. Defaults to the home directory. Relative paths resolve against the working directory. Must be a directory, not a symlink. |
| `--max-depth <N>` | Maximum depth to descend, `0..=64`. `0` scans only the root's own entries. Default from config (`6`). |
| `--top <N>` | How many largest directories to rank, `1..=1000`. Default from config (`20`). |

Exit codes: `0` success, `1` runtime failure, `2` usage error (bad path,
out-of-range limit, unknown flag).

### Default scan scope

The default scope is the user's home directory. CleanForge never scans every
mounted filesystem on its own, never descends across a mount boundary, and
never requires root.

## What a scan measures

| Metric | Meaning |
|---|---|
| Allocated size (**primary**) | Sum of allocated blocks (`st_blocks * 512`) on Unix. `null` on Windows, where the standard library exposes no allocated-size API; reports then fall back to apparent size and label the basis. |
| Apparent size (**secondary**) | Sum of file lengths (`st_size`). Kept for identity and technical detail. |
| Directory aggregate | All regular files below the directory plus every descendant directory. Directory inodes contribute nothing. |
| Files / directories | Regular files counted; directories entered including the root. |

All totals, top-N rankings, candidates and plan estimates lead with allocated
size. Apparent size remains in JSON (`apparent_bytes`) and in TUI technical
detail, so a large divergence is visible instead of silently overstated.

Documented limitations:

* **Hard links** are deduplicated once per `(device, inode)` in scan totals,
  using a bounded set of at most 32,768 multi-link inodes (only `nlink > 1`
  files enter it). Directory aggregates still describe every entry, so an
  ancestor directory can include shared data. Scan totals report
  `shared_apparent_bytes` / `shared_allocated_bytes`; candidate estimates
  exclude those bytes because the other links may lie outside the candidate.
  Past the bound, later identities are still counted (so unique files are not
  lost) and `hardlink_tracking_truncated` warns that totals may double-count
  some shared data.
* **Sparse files** contribute their logical length to apparent size and only
  their real blocks to allocated size. When apparent exceeds allocated by at
  least 4× and 64 MiB, technical output prints a sparse warning.
* **Symlinks** are never followed, never counted and never entered.
  Windows junctions and reparse points are treated the same way.
* **Mount boundaries** are not crossed. Directories on another filesystem are
  counted in `mount_boundaries_skipped`.
* Apparent size is not free-space recovery. These are different numbers and
  CleanForge never presents one as the other.

## Shared scan tolerance

* Permission errors and vanishing files are warnings, never crashes. The scan
  completes with partial data and an accurate warning count.
* Directory ranking is bounded: memory is `O(top-N)`, not `O(directories)`.
* Traversal uses a bounded worker pool, a bounded shared queue, and depth-first
  inline descent when the queue is full. Buffered work is therefore
  `O(queue_capacity + max_depth)`, independent of how many entries a directory
  contains. A single directory with 200,000 children peaks at ~3 MiB.
* Cancellation is cooperative and checked per entry, so a cancelled scan stops
  promptly and reports partial results.

### Work distribution

Directories are work units. For each subdirectory a worker either publishes it
to the shared queue (bounded, fixed capacity) or descends into it immediately,
keeping the parent's directory iterator on a local frame stack. A full queue
never blocks a producer, so there is no deadlock, and a directory with a
million subdirectories cannot create a million buffered tasks.

The cost of inline descent is one open directory iterator per live frame, so
file-descriptor use is `O(workers × depth)`, bounded by `max_depth` (≤ 64).

## Candidate discovery

Discovery runs one shared tree walk and measures fixed locations once each,
outermost first, so nested caches are not walked twice. Categories:

| Category | Evidence required | Risk | Eligibility |
|---|---|---|---|
| Temporary directory | Platform temp location | `review` | `review_required` |
| User cache root | Platform cache location | `review` | `review_required` |
| npm cache | `_cacache` with `content-v2`/`index-v5`; only recognized top-level entries | `low` | `planning_eligible` (unknown entries → `review_required`; protected content → `protected`) |
| pip cache | `http-v2`, `http` or `wheels` with cached content; only recognized top-level entries | `low` | `planning_eligible` (empty/unknown/unverifiable → `review_required`; protected content → `protected`) |
| Yarn cache | Versioned cache dir or Berry archives | `low` | `planning_eligible` |
| pnpm store | Versioned store directory | `low` | `planning_eligible` |
| `__pycache__` | Contains `.pyc` files | `low` | `planning_eligible` |
| Standalone `.pyc` | `.pyc` extension, outside `__pycache__` | `review` | `review_required` |
| Virtual environment | `pyvenv.cfg` or interpreter binary | `review` | `review_required` |
| `node_modules` | Name plus project context | `review` | `review_required` |
| Node build output (`dist`, `build`, `out`, `.next`) | Immediate `package.json` plus framework/build-script/entrypoint or distinctive artifact structure | `low` | `planning_eligible` (weak/ambiguous/unknown → `review_required`; protected content → `protected`) |
| OpenCode cache | versioned `bin/opencode-pty` helper layout; `models.json` is supporting evidence | `low` | `planning_eligible` (unknown/protected content anywhere → `review_required`/`protected`) |
| OpenCode data, state or config | XDG OpenCode application root with recognized markers | `protected` | `protected` (never a cleanup candidate) |
| Claude Code cache | Complete `~/.claude/cache` audit with a Claude Code changelog and Claude-marked model catalog | `low` | `planning_eligible` (unknown/protected/incomplete → `review_required`/`protected`) |
| Claude Code data, versions or state | `~/.claude` application root, installed versions or state root | `protected` | `protected` (never a cleanup candidate) |
| Large directory | Measured size | `review` | `review_required` (informational) |

Rules that are enforced, not advisory:

* A directory merely named `npm`, `pip`, `build`, `.venv`, `opencode` or
  `claude` is not evidence. Structure and project context are required, and
  confidence reflects how much was found.
* `node_modules` and virtual environments are never `planning_eligible`,
  however strong the evidence. Build output is only eligible when project
  context and generated structure both hold.
* Configuration, credentials, session databases and browser profiles are
  protected. A candidate containing such entries at its top level is
  downgraded to `protected`, and a large directory inside a protected location
  is not reported at all.
* Temporary directories are always `review`: active-file detection is not
  performed in P2, so an open file can never be classified as removable.

### npm adapter (P4)

**Supported locations**

| Platform | Default | Override |
|---|---|---|
| Linux | `~/.npm` | `npm_config_cache` / `NPM_CONFIG_CACHE` (absolute only) |
| Windows | `%LOCALAPPDATA%\npm-cache` | same variables (build-compatible, not runtime-validated) |

A location is only accepted when it contains a real `_cacache` directory.
Symlinked locations, a symlinked `_cacache`, or symlinked `content-v2` /
`index-v5` are not accepted. `~/.npmrc` lives outside the cache root and is
never touched.

**Evidence**

* `_cacache` plus at least one of `content-v2` / `index-v5`;
* one bounded `index-v5` entry (at most 8 KiB, never through a symlink) is read
  to look for `request-cache`, registry or integrity markers;
* the shared scan's apparent size, file count and directory count.

**Classification**

* Recognized regenerable entries (`_cacache`, `_logs`, `_npx`, legacy `_locks`
  and npm-internal state files) keep the candidate `low` /
  `planning_eligible`.
* An `_cacache` with neither `content-v2` nor `index-v5`, any unrecognized
  top-level entry, a symlink, a special file, a truncated listing or an
  unreadable top level downgrades the whole candidate to `review` /
  `review_required`. The adapter cannot prove what would move.
* Databases, credentials, `.env`, keys and similar top-level names force
  `protected` through the shared protection policy.

The whole `~/.npm` root is one candidate, so `_logs` and `_npx` are measured
once and never double-counted. Full-tree completeness (symlinks, special files,
mount crossings, unreadable entries, depth truncation) is re-verified by the
P3.1 fingerprint before quarantine; a tree that cannot be verified completely
is excluded from the plan.

**Limitations**

* An npm version that stores an unrecognized state file in `~/.npm` will be
  `review_required` until that name is deliberately added to the known list.
* No npm command is executed and no npm version is assumed; the layout is
  inferred from the filesystem only.
* Windows runtime is not validated; the crate compiles for the target.

### pip adapter (P4)

**Supported locations**

| Platform | Default | Override |
|---|---|---|
| Linux | `$XDG_CACHE_HOME/pip`, else `~/.cache/pip` | `PIP_CACHE_DIR` (absolute only) |
| Windows | `%LOCALAPPDATA%\pip\Cache` | same variable (build-compatible, not runtime-validated) |

The existing platform cache resolution supplies the Linux default. No other
pip environment variable or configuration-file precedence is invented.

**Layout evidence**

* `http-v2` (pip 23.3+), legacy `http`, and `wheels` are recognized only as
  real directories.
* A bounded walk (at most 1,024 entries; depth 3 for HTTP caches, 6 for wheels;
  never following links) confirms cached content and counts wheel files.
* `selfcheck/` is recognized as pip's version-check state. One small hashed
  JSON file (at most 16 KiB) is read for `last_check` / `pypi_version`
  evidence.
* The shared scan supplies apparent/allocated bytes and file/directory counts.

**Classification**

* At least one recognized layout directory must contain cached files within the
  bounded probe. Otherwise the candidate is `review` / `review_required`.
* A fully inspected top level containing only `http-v2`, `http`, `wheels` and
  `selfcheck` keeps the candidate `low` / `planning_eligible`.
* Unknown top-level entries, an empty layout, a truncated or unreadable
  listing, symlinks, special files, or `selfcheck` state that cannot be
  verified downgrade the candidate to `review` / `review_required`.
* `pip.conf`, `pip.ini`, `.pypirc`, `.pydistutils.cfg`, `pyproject.toml`,
  `setup.py`/`setup.cfg`, Pipfile/Poetry/uv lock files, `requirements*.txt`,
  `constraints*.txt`, Python source/bytecode, databases, credentials, `.env`
  and keys force `protected`.

The whole pip cache root is one candidate. Included: the HTTP response cache,
locally built wheels and pip's self-check timestamp. Excluded/protected:
configuration, project files, user source, databases and unknown content.
Unknown content is never automatically removable. Full-tree completeness
(symlinks, special files, mount crossings, unreadable entries, depth
truncation) is re-verified by the P3.1 fingerprint before quarantine.

**Limitations**

* pip versions and layouts are not exhaustively validated. The adapter
  recognizes the documented `http-v2`, `http`, `wheels` and `selfcheck`
  components only.
* The `selfcheck` JSON schema is treated as evidence, not as an API. An
  unrecognized schema becomes `review_required` rather than being assumed safe.
* Discovery probes the cache layout and top level; full-tree completeness is
  enforced by the planner.
* Windows runtime is not validated; the crate compiles for the target.

### Node.js build artifact adapter (P4)

**Recognized directories**

`dist`, `build`, `out` and `.next`. A directory name alone is never evidence.

**Project-context evidence**

* A valid immediate `package.json` is required for automatic planning.
* Recognized build scripts (`build`, `build:*`, `compile`, `prepack`,
  `prepare`) are read, never executed.
* Framework/configuration evidence: `next.config.*`, `vite.config.*`,
  `webpack.config.*`, `rollup.config.*`, `angular.json`, `tsconfig.json`,
  Astro/Nuxt/SvelteKit/Gatsby/Remix configs, and dependency declarations for
  Next.js, Vite, Create React App, Angular, Astro, Nuxt, SvelteKit, Gatsby,
  Remix, Parcel, esbuild, tsup, TypeScript, webpack and Rollup.
* `package.json` entry points, `exports`, `files` and `bin` values that
  reference the artifact name.
* Generated structure: HTML entry files, asset directories, scripts/styles,
  generated manifests, Next.js build metadata or type declarations.

**Classification**

* `low` / `planning_eligible`: immediate project manifest plus strong context
  and generated structure. `.next` requires Next.js context and a `BUILD_ID` /
  build manifest. `out` uses `_next` as a Next.js export marker. `build` can
  use `asset-manifest.json` as a distinctive marker. `dist` can use a Vite
  manifest, or assets plus HTML/scripts.
* `review` / `review_required`: no immediate `package.json`, an ancestor-only or
  invalid manifest, weak/ambiguous build evidence, a generic `dist`/`build`/
  `out`, unknown top-level files, a truncated top-level listing, symlinks,
  special files or unreadable entries.
* `protected` / `protected`: source and configuration (`*.ts`, `*.tsx`,
  `*.jsx`, `*.py`, `*.rs`, `*.config.*`, `tsconfig.json`, `package.json` inside
  `dist`/`build`/`out`, lockfiles), credentials, `.env*`, databases including
  `-wal`/`-shm`/`-journal`, README/LICENSE/CHANGELOG, `node_modules`, `src`,
  `config`, `secrets`, `public`, `.git`/`.github`, and artifacts inside a
  dependency or `.git` tree.

**Included and excluded content**

The candidate is the artifact directory only. Project source, the project
`package.json`, lockfiles, configuration and `node_modules` are outside it or
protected. A copied package manifest, README or LICENSE inside the artifact
forces protection. `node_modules` remains review-only; a build artifact inside
a dependency tree is protected. Unknown top-level files force review; the deep
sample checks protected names, symlinks and special files, while the planner's
P3.1 fingerprint verifies the full tree before quarantine.

**Limitations**

* Framework detection covers common tools, not every build system or version.
* A copied `package.json`, README, LICENSE or CHANGELOG inside the artifact
  makes it protected, even when the copy is technically generated.
* The deep sample is capped at 1,024 entries and depth 4. Protected-name
  detection beyond the sample is best-effort; full-tree completeness is
  enforced by the planner.
* Unknown deep files are treated as generated output when the top level and
  structure are verified; unknown top-level files force review.
* No package script is executed; scripts are read as evidence only.
* Windows runtime is not validated; the crate compiles for the target.

### OpenCode adapter (P4)

**Verified storage locations**

Observed on OpenCode v2.4.2 and resolved with XDG conventions on Linux:

| Kind | Linux location | Contents | Classification |
|---|---|---|---|
| Cache | `$XDG_CACHE_HOME/opencode` or `~/.cache/opencode` | `models.json`, `models.json.*.tmp`, `bin/rg`, `bin/opencode-pty/<version>-<hash>/` | eligible only when verified |
| Data | `$XDG_DATA_HOME/opencode` or `~/.local/share/opencode` | `opencode.db`, `-wal`, `-shm`, `auth.json`, `log`, `repos`, `shell`, `snapshot`, `tool-output` | protected |
| State | `$XDG_STATE_HOME/opencode` or `~/.local/state/opencode` | `prompt-history.jsonl`, `kv.json`, `model.json`, `locks`, `pty`, `latest`, `service.json` | protected |
| Config | `$XDG_CONFIG_HOME/opencode` or `~/.config/opencode` | `opencode.jsonc`, `package.json`, `node_modules`, `skills`, `commands` | protected |

Windows resolves only the cache root under `%LOCALAPPDATA%\opencode`; the
data/state/config paths are not verified there and no Windows runtime support is
claimed. The observed legacy `~/.opencode` directory is not targeted.

**Cache evidence**

* `models.json` as a regular file with a bounded JSON prefix (`{` or `[`).
  This is supporting evidence only, not sufficient proof by itself;
* `models.json.*.tmp` temporary model downloads;
* versioned `bin/opencode-pty/<version>-<hash>/` helper directories, which are
  required for automatic eligibility, plus the known `bin/rg` helper. Inside a
  versioned helper directory only the `opencode-pty` helper file is recognized;
  any other entry forces review;
* a complete, bounded-memory depth-first audit of every entry in the allowed
  cache layout. The audit holds one directory iterator per depth level (maximum
  depth 8). Unknown entries, an invalid `models.json`, an incomplete helper
  layout, symlinks, special files, unreadable entries or a depth limit force
  review;
* protected entries anywhere in the audited tree force protection. The audit is
  not a sample: it classifies every entry in every allowed subtree before
  eligibility is considered.

**Classification**

* `low` / `planning_eligible`: a complete clean audit, the versioned helper
  layout, and no protected or unknown content. `models.json` alone is not
  sufficient.
* `review` / `review_required`: empty or unrecognized layout, invalid
  `models.json`, unknown top-level/bin entries, symlinks, special files,
  unreadable entries or a truncated listing.
* `protected` / `protected`: a cache root containing authentication, a database
  or sidecars, sessions, history, logs, `node_modules` or `.env`; all data,
  state and configuration roots are always protected.

**SQLite and session boundary**

P4 identifies `opencode.db`, `-wal`, `-shm` and `.db-journal` files and reports
them as protected. It never opens, moves, vacuums or modifies a database.
Sessions, messages, prompt history, project metadata, tool output, snapshots,
authentication and configuration are never cleanup candidates. P5 database
maintenance remains out of scope.

**Discovery/plan consistency**

The complete cache audit computes the same canonical metadata fingerprint used
by the planner. The fingerprint is carried on the candidate. The planner
captures its own complete fingerprint and requires an exact match before the
cache may enter a plan. A protected or unknown file that appears, disappears or
replaces same-sized content after discovery produces
`eligibility_audit_changed`, and no plan is created. A change after planning is
still rejected by execution fingerprint revalidation; `--yes` bypasses neither
check.

**Candidate boundaries**

The cache root is one candidate. Data, state and configuration roots are
separate protected candidates. The cache is measured once; protected
application-data sizes are reported but excluded from eligible bytes. No
`OpenCode`-specific execution path exists.

**Limitations**

* The layout was verified against OpenCode v2.4.2. Other versions may differ.
* `models.json` is checked by a bounded JSON prefix, not fully parsed, and is
  treated as supporting evidence only.
* The complete cache audit accepts a maximum depth of 8. A deeper allowed tree
  is review-required rather than sampled. The planner fingerprint remains a
  separate change detector, not a substitute for content classification.
* Windows data/state/config roots are not resolved; there is no Windows runtime
  validation.
* Legacy `~/.opencode` install/plugin layouts are not targeted.
* Unknown application state is protected even when its purpose is not
  recognized.
* No database schema inspection, backup, VACUUM or session deletion is
  implemented.

### Claude Code adapter (P4)

**Observed storage locations**

Observed on Claude Code v2.1.319 on Linux. These are observed paths, not a claim
that every version or platform uses the same layout.

| Kind | Location | Contents | Classification |
|---|---|---|---|
| Cache | `~/.claude/cache` | `changelog.md`, `model-catalog/published-floor.json`, `model-catalog/*-cc.json` | eligible only when the complete audit verifies both Claude Code changelog and model-catalog markers |
| Application root | `~/.claude` | `projects`, `sessions`, `session-env`, `file-history`, `shell-snapshots`, `paste-cache`, `history.jsonl`, `settings*`, `.credentials.json`, `CLAUDE.md`, `plugins`, `skills`, `telemetry`, `backups`, `daemon*`, `ide`, `jobs`, `ssh`, `state`, `chrome`, `downloads`, `locks`, `cache` | protected |
| Installed versions | `~/.local/share/claude` | version binaries under `versions/`; the `claude` launcher is a symlink to the active version | protected; version cleanup is not offered |
| State | `~/.local/state/claude` | locks and runtime state | protected |

`~/.claude.json` is a Claude Code configuration file outside the application
root; it is protected and never a candidate. `~/.cache/claude/staging` was
observed empty and is not targeted. No SQLite database was observed in this
installation; any database or sidecar found under these roots is protected.

**Cache evidence**

* `changelog.md` with bounded-prefix Claude Code markers;
* recognized model-catalog entries: `published-floor.json` and `*-cc.json`
  containing a Claude model catalog (`"surface":"cc"` or Claude model
  identifiers). Other names are review-required;
* both signals are required for automatic eligibility;
* a complete bounded-memory depth-first audit classifies every entry
  (maximum depth 6). Unknown entries, symlinks, special files, unreadable
  entries, depth-limit hits or protected content anywhere stop eligibility;
* the audit computes the canonical planner fingerprint during the same
  traversal; the planner requires an exact match.

**Classification**

* `low` / `planning_eligible`: a clean complete audit plus both Claude Code
  changelog and model-catalog evidence.
* `review` / `review_required`: empty or unrecognized cache layout, incomplete
  markers, unknown entries, symlinks, special files, unreadable entries or a
  depth-limit hit.
* `protected` / `protected`: a cache containing session/project/history data,
  configuration, credentials, plugins or databases; all application-root,
  installed-version and state-root candidates.

**Audit-to-plan consistency**

The complete cache audit and the planner use the same canonical metadata
fingerprint. The planner requires exact equality before the cache may enter a
plan; missing or mismatched fingerprints produce `eligibility_audit_changed`.
A same-size/same-count protected or unknown replacement after discovery is
therefore rejected. Execution still revalidates the plan fingerprint, and
`--yes` bypasses neither check.

**Protected data and SQLite boundary**

Sessions, project conversation records, message content, file history,
snapshots, plans/todos, configuration, authentication, API keys/tokens,
plugins, user extensions, installed versions and state are never cleanup
candidates. Any SQLite database, WAL, SHM or journal file is protected; P4 does
not open, move, vacuum or modify it. Session/history cleanup is not supported.
P5 database maintenance remains out of scope.

**Candidate boundaries**

The cache root is one candidate. The `~/.claude` root, installed versions and
state are separate protected candidates. The cache is nested inside the
protected application root and counted once for eligible bytes; protected
application data does not inflate eligible totals.

**Limitations**

* The layout was verified against Claude Code v2.1.319. Other versions may use
  different locations, marker files or catalog formats.
* A missing or changed changelog/model-catalog marker makes the cache
  review-required rather than eligible.
* Installed version binaries are protected; no version cleanup is offered.
* No SQLite database was observed, but any database or sidecar is protected.
* Session, project-history and file-history cleanup is not supported.
* Windows resolves the home-dotdir `~/.claude` root/cache for compile
  compatibility only. XDG version/state roots are not resolved on Windows, and
  no Windows runtime validation is claimed. Without the platform metadata
  identity, the cache audit cannot produce a planner fingerprint and remains
  review-required.
* The complete cache audit accepts a maximum depth of 6; deeper trees are
  review-required.

### Overlap and sizes

Candidates can nest (`~/.cache` contains `~/.cache/pip`). Every candidate keeps
its own measured size and records its nearest ancestor (`contained_by`) and
direct children (`contains`). The report also carries
`summary.unique_apparent_bytes` / `summary.unique_allocated_bytes`: the union of
non-informational candidate paths, counting a nested candidate only when no
non-informational ancestor is already counted. `primary_unique_bytes` is
allocated when available, otherwise apparent. It is labelled as **not
reclaimable** everywhere it appears.

`summary.eligible_apparent_bytes` / `eligible_allocated_bytes` is the same union
restricted to `planning_eligible` candidates, with `primary_eligible_bytes` as
the primary figure, so discovered size and eligible size are reported
separately. Review-required, protected and informational data are
never included in the eligible figure. Both figures are labelled **not
reclaimable**; they describe candidate paths, not free space.

Large directories are informational and excluded from both unions; they
describe where space goes without claiming it is removable.

Candidate ids are derived deterministically from source and path (FNV-1a), so
the same candidate keeps the same id across runs.

## Planning and execution

Planning is read-only. `cleanforge plan` runs the same discovery as `discover`,
then keeps only candidates whose P2 eligibility is `planning_eligible`. Review,
protected, unknown and informational candidates never enter a plan, and `--yes`
cannot change that: there is nothing to approve for them.

A plan is a bounded, persisted snapshot (`plans.json`, 64 KiB) of candidate
paths plus the filesystem identity captured at plan time:

```text
plan-<timestamp>-<sequence>   single-use, expires after 24 hours
```

Overlapping candidates are **rejected, not merged**. If a parent and a child are
both selected, both are listed as excluded with the conflicting path; nothing is
silently dropped or combined. `--candidate <ID>` restricts the plan; an unknown
id is a usage error and no plan is stored.

### Execution

`cleanforge execute <PLAN_ID>` requires explicit approval. Interactively it
prints the candidate count, estimated allocated size (with apparent size as
secondary detail) and quarantine destination, then accepts only the word `yes`. Non-interactive use requires `--yes`; without
it the command fails with a usage error. `--yes` only replaces the prompt—it
never skips a safety check.

Immediately before each move the executor:

1. validates the path and rejects symlinked parent components;
2. re-stats the target and compares device, inode, kind, size and mtime with
   the plan-time identity, refusing replaced or modified targets;
3. verifies the quarantine payload root is on the **same filesystem**;
4. verifies directory contents against the plan-time metadata fingerprint;
5. revalidates identity once more through the anchored descriptor;
6. reserves manifest records, creates the operation directory, and renames with
   `renameat2(RENAME_NOREPLACE)` through directory descriptors;
7. syncs both affected parent directories, then verifies the moved object still
   matches the recorded identity;
8. records completion only after those durability steps succeed.

### Directory content verification

A directory's own `mtime` does not change when an existing nested file is
modified, and it does not change when something inside a nested directory is
modified. P3.1 therefore captures a **metadata fingerprint** at plan time and
recomputes it immediately before quarantine:

* relative path, kind, size, device, inode and mtime for every descended
  directory and regular file;
* no file contents are read and no payload bytes are hashed;
* the walk is the shared scanner, so memory stays bounded;
* the digest is a commutative 2×128-bit accumulation, independent of the
  parallel traversal order;
* entry count and total bytes are part of the fingerprint.

Candidates whose trees contain symlinks, special files, mount crossings,
unreadable entries or depth truncation are **not plannable**: their contents
cannot be verified completely. If the fingerprint differs at execution, the
operation is skipped and the source is untouched.

This is a change detector, not a cryptographic commitment: a local user who can
forge all metadata can also forge the digest. It detects accidental and ordinary
concurrent changes, not an adversary with filesystem write access.

### Descriptor-relative operations

Path validation followed by a path rename has a parent-component race. The
executor instead:

1. opens the approved root as a directory descriptor;
2. resolves the target's parent beneath it with
   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`;
3. `fstatat(AT_SYMLINK_NOFOLLOW)` the final name through that descriptor;
4. renames with `renameat2(RENAME_NOREPLACE)` using the opened source and
   destination directory descriptors.

Restore uses the same primitives from the recorded plan root. The final name is
still resolved by the kernel at rename time; the moved inode is verified
afterwards, so a replacement is detected rather than trusted.

Kernel compatibility:

| Primitive | Requirement | Fallback |
|---|---|---|
| `openat2` | Linux 5.6+ | component-by-component `openat` with `O_NOFOLLOW | O_DIRECTORY` |
| `renameat2(RENAME_NOREPLACE)` | Linux 3.15+ | none — the operation is rejected |
| `fstatat`, `mkdirat`, `unlinkat`, `fsync` on directories | Linux | none |

P3.1 is Linux-only. The Windows build still compiles and reports cleanup as
unsupported instead of using weaker path semantics.

### Durability ordering

| Step | Durable before continuing |
|---|---|
| Reserve intent records | manifest file + its parent directory (`fsync`) |
| Create the operation directory | payload root directory |
| Rename payload | source parent directory + operation directory |
| Record completion | manifest file + its parent directory |

Restore follows the same order: rename, sync destination parent and operation
directory, then write the restored state. If a directory sync fails, the
operation is marked `recovery_required` rather than claiming success. Some
filesystems do not support directory `fsync`; that surfaces as a recovery
state, never as a silent success.

Cross-filesystem targets are **rejected**, not copied. A same-filesystem rename
is atomic and preserves the payload exactly; copy-then-delete is not implemented
in P3.

Failures are per candidate: a skipped or failed operation does not stop the
others, and the report never claims success for a partial run.

## Quarantine

```text
<data>/quarantine/
├── manifest.json          # 256 KiB budget, atomically rewritten
└── payloads/
    └── <operation-id>/
        └── item           # the moved file or directory
```

The payload path is always derived from the operation id, never read from
metadata, so a tampered manifest cannot redirect a restore. Payloads are
excluded from the 500 KiB metadata budget but are accounted for separately:
quarantined bytes are **not** recovered bytes.

### Manifest and state machine

Each operation is `prepared` → `quarantined` → `restored`, or `failed`, or
`recovery_required`. Intent records are reserved before any rename; if the
manifest cannot hold them, nothing moves. A payload that cannot be recorded is
never moved.

### Restore

`cleanforge restore <OPERATION_ID>` renames the payload back. It never
overwrites: if the original path is occupied, it reports a conflict and leaves
the payload in quarantine. The parent directory must exist, be a real
directory, and be on the payload's filesystem. There is no force or overwrite
option.

### Recovery

`cleanforge recover` reconciles interrupted operations:

| Manifest | Payload | Original | Result |
|---|---|---|---|
| `prepared` | present | absent | `quarantined` |
| `prepared` | absent | present, operation directory empty | `failed` (nothing moved) |
| `prepared` | absent | present, operation directory non-empty | `recovery_required` |
| `quarantined` | absent | present with matching identity | `restored` (interrupted restore) |
| `prepared` or `quarantined` | present | present | `recovery_required` |
| `prepared` or `quarantined` | absent | absent | `recovery_required` |
| terminal | present | — | `recovery_required` (a terminal record cannot own a payload) |

`recovery_required` records are re-evaluated when the evidence is unambiguous
and the recorded identity still matches, so an interrupted completion or restore
has a supported path forward. Payload directories without a manifest record are
reported as orphans and are never deleted. Ambiguous cases require inspection;
recovery never guesses and the command exits non-zero while work remains.

### Metadata budget

| File | Cap |
|---|---:|
| `config.toml` | 16 KiB |
| `state.json` | 16 KiB |
| `history.jsonl` | 128 KiB |
| `quarantine/manifest.json` | 256 KiB |
| `plans.json` | 64 KiB |
| `sqlite-operations.json` | 16 KiB |
| Reserved | 4 KiB |
| **Total** | **500 KiB** |

When the manifest is full, only terminal records that cannot own a payload
(`restored`, `failed`) are pruned. `prepared`, `quarantined` and
`recovery_required` records are never dropped, so a live payload can never
become untracked. If capacity is still insufficient, execution is refused
before anything moves.

A single-writer lock (`quarantine/.lock`) prevents two CleanForge instances from
clobbering the manifest. A lock left by a dead process is treated as stale after
a grace period.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | success |
| 1 | execution, restore, recovery or metadata failure |
| 2 | usage error: bad arguments, unknown/expired/executed plan, no approval |
| 3 | the user declined a confirmation prompt |

## SQLite maintenance (OpenCode)

P5 is optional (`sqlite` Cargo feature, Linux runtime). Normal scan, cleanup,
quarantine and restore never depend on it. Without the feature the `sqlite`
commands return an explicit unsupported-build message.

The only supported target is the OpenCode database at
`$XDG_DATA_HOME/opencode/opencode.db` (read-only inspection also accepts
`--db <PATH>`). The schema must match the exact 64-migration OpenCode layout,
required tables/columns/indexes and no triggers. Anything else fails closed.

`sqlite inspect` is read-only. It reports file/WAL/SHM sizes, SQLite version,
journal mode, migration identity, table row counts, integrity and foreign-key
status, freelist estimate and process/handle/lock state. It never reads or
prints message contents, credentials, tokens or secrets. Freelist and payload
estimates are explicitly labelled estimates, not recovered space.

`sqlite cleanup`:

1. validates the exact schema, integrity and foreign keys;
2. refuses a symlinked database, an active OpenCode process, any open handle,
   a SQLite lock, a rollback journal, or an incomplete access probe;
3. checks that no child/fork session, automation or job outside the approved
   set references a selected session;
4. requires `--confirm-sessions` to equal the requested session ids exactly;
   `--yes` is not accepted and does not imply approval;
5. writes a SQLite-consistent backup outside the database directory with
   `create_new` (never overwriting), then re-opens it read-only and verifies
   integrity, schema and foreign keys;
6. re-checks database identity (device, inode, size, mtime) and access;
7. deletes only the approved sessions in one immediate transaction, verifies
   all selected rows and foreign keys, then commits;
8. checkpoints the WAL only after the commit, runs `VACUUM` only after the
   post-cleanup checks and sufficient free space, verifies again, and reports
   the measured free-space delta.

The verified backup is always retained. Blob rows are not deleted by session
cleanup; only their `blob_ref` rows cascade. V1 legacy rows are handled together
with their V2 counterpart when the same id is selected, and unrelated event
aggregates, projects, migrations and unknown records are preserved.

`sqlite status` and `sqlite recover` reconcile the bounded
`sqlite-operations.json` record with the actual database and backup. They are
read-only and never restore or overwrite anything; recovery always requires an
explicit human decision.

The dashboard adds a read-only SQLite view (`tab` cycles to it) showing the
inspection, recorded operations and recovery state. Destructive SQLite work
stays on the CLI so exact session approval is explicit.

## Welcome screen

`cleanforge` with no subcommand opens a branded welcome screen before the
guided cleanup home. It shows a left-aligned CLEANFORGE wordmark, the
`DISK CLEANUP UTILITY` subtitle, a short tagline, and the used/total capacity of
the volume that contains the selected scan root. The progress bar is calculated
from the real `VolumeInfo` values resolved by the platform layer; if no matching
volume (or zero capacity) is available it prints `Disk usage unavailable`
instead of inventing values.

Keys: `Enter` opens Overview, `?` opens the existing keyboard help, and `q`
quits. The welcome screen does not scan, discover, plan, quarantine, restore or
modify anything. Terminal resize simply re-renders. On narrow terminals the
large 7x8 wordmark degrades to a 5x7 compact form and then to a plain violet
`CLEANFORGE` label; `CLEANFORGE_ASCII=1` (or `TERM=dumb`) uses `#`/`-` bar and
wordmark glyphs for terminals that cannot render block characters.

## Cleanup home and guided flow

A startup ANSI Shadow `CLEANFORGE` banner is printed before the alternate
screen when stdout is an interactive terminal. It is silent when piped or in
`--json` mode, honors `NO_COLOR`/`TERM=dumb`, uses 24-bit color only when
`COLORTERM` advertises it, and falls back to a compact ASCII wordmark on narrow
or non-UTF-8 terminals.

After the welcome screen the guided flow is:

```text
WELCOME -> DISK OVERVIEW -> SCAN -> CLEANUP SUMMARY
        -> REVIEW SAFE ITEMS -> CLEAN SELECTED -> RECOVERY SUMMARY
```

All guided screens use one content column anchored at the left with a 2-cell
margin, at most 90 cells wide. Nothing is centered.

**Disk Overview** shows the wordmark, the selected volume's real used/total
space, available space, and the real cleanup categories with `Not scanned`
before a check. Categories are aggregated only where adapters are compatible:
`npm / Node.js`, `Python caches`, `Temporary files`, `OpenCode`, `Claude Code`,
`Other`. No sizes are invented.

**Cleanup Summary** shows `Potential safe recovery (estimate)` from
planning-eligible candidates only, a `SAFE TO CLEAN` list, and a `NEEDS
ATTENTION` list for review-required or protected data. Protected and
review-required bytes are never added to the safe total. Overlapping candidates
are de-duplicated by the existing summary logic.

**Ready to Clean** shows a checkbox per safe category, the selected recovery
estimate and item count, and disabled attention rows. `Space` toggles a safe
row, `A` selects all safe rows, `N` selects none, and `Esc` goes back. Only
planner-eligible candidates can be selected; protected and review-required
items cannot. The selection is converted back to exact candidate ids, so the
planner, confirmation, revalidation, executor, and quarantine path are
unchanged.

**Cleaning** shows an indeterminate moving bar, the planned item count, and
`Please wait…`. No percentage is invented. Cancellation remains at the existing
safety boundaries.

**Recovery Summary** reports the measured free-space delta, not quarantined
bytes: a positive delta as `You recovered <size>`, zero as `No measurable space
freed`, a negative delta honestly as a decrease, and unavailable measurement as
`Recovery amount unavailable`. It also shows items cleaned, skipped, and
needing attention, storage before/after when measurable, and the held size
explicitly as `not freed space`. Held items remain restorable.

The Holding Area now supports checkbox selection, `Restore`, and a separate
irreversible `Permanently remove` action. Permanent removal revalidates each
payload against quarantine metadata, deletes only tracked payloads, reconciles
metadata after deletion, and reports the measured free-space delta separately
from the held size. Untracked files, modified payloads and recovery-required
records are never deleted. Restore of unselected items is unaffected.

OpenCode and Claude Code appear as protected app data or attention in the
guided summary; no protected size is presented as recoverable. The guided
`o` opens the guided **OpenCode cleanup** flow. It always re-runs the existing
process, open-handle and SQLite-lock checks instead of reusing an old result. If
OpenCode is active it explains that the app must be closed completely (including
background processes) and offers a fresh check; incomplete inspection fails
closed. Once safe, it lists projects and conversations from read-only database
analysis with evidence-backed potential recovery. Eligibility is established by
the same complete relationship checks the cleanup engine uses (child/fork
sessions, legacy children, automation session/message links and job links), so
the list does not overstate what can be removed. Only verified-eligible
conversations are selectable, selection is project- or session-level, and approval is exact.
The existing SQLite engine creates and verifies the safety backup, performs the
transactional deletion, checkpoints WAL, optionally optimizes the database, and
verifies health. The result separates database bytes removed from measured
filesystem recovery. Technical SQLite diagnostics remain in the Advanced view
and CLI.

`d` key opens a plain-language **Why is this here?** panel (no paths,
fingerprints or inodes). When SQLite is compiled in, the `OpenCode` status comes
from the same authoritative safety probe the cleanup engine uses (processes, open
handles, SQLite locks, journals), run on a worker thread so startup and scans
never stall behind it. The dashboard reports one specific condition rather than a
generic verdict: `Checking whether OpenCode is fully closed`,
`Running — close OpenCode first`,
`In use — a background process has the database open`,
`The database is still locked`, `A recovery journal is still present`, or
`Could not verify — see details`. When the probe finds nothing blocking, the row
reads `Fully closed` — a real result, not the absence of one, and never green,
because OpenCode data stays protected. A database that has not been checked yet
still falls through to the ordinary `Not scanned` placeholder instead of
claiming a state it never observed. An unfinished, disconnected or failed probe
is never classified safe. `t` starts a fresh check on a worker thread and stays
offered after a clean result, since OpenCode can start again; the exact probe
diagnostics stay in the Details/Why view instead of the short status labels. The
database file size is shown as evidence, explicitly not as recoverable space.
Full SQLite maintenance remains in the Advanced SQLite view
(`a` / `--advanced`), with its existing backup, integrity and approval
semantics. `?` opens help.

`d` opens the existing technical candidate views without changing any safety
gate. `--advanced` opens the original five-screen technical UI directly; `a`
does the same from the guided flow. `?` opens contextual help and `q` quits.

## AI investigation (optional, P7)

CleanForge can hand one bounded, read-only investigation to a single AI model
on OpenRouter. It is entirely optional: the deterministic scan, discovery,
planning and cleanup work exactly as before with no AI connected, and no
screens change their safety rules.

**First run.** After the welcome screen, a five-screen setup wizard offers
**Connect OpenRouter** or **Skip for now**: paste a free API key (created at
`https://openrouter.ai/settings/keys`, masked input with `tab` to show/hide),
test the connection, choose one of two models — **Muse Ember 1.1** (default)
or **Nemotron 3.5 Super VL** — then **Save & Continue**. The key is stored
only after the connection test succeeds, only in the operating system's
credential store (Secret Service on Linux, Credential Manager on Windows,
Keychain on macOS), and never in `config.toml`, `state.json`, logs, traces or
the screen. Skipping records only that choice, and AI settings can be opened
any time later with `m`.

**Check My Computer** (`i` on the disk overview) runs the deterministic scan
first, then — if a model is connected — one AI investigation of the scan
categories. With no AI connected it asks you to connect instead of silently
doing nothing. One run uses exactly one model, holds its context only in
memory, and forgets everything when it ends: no chat history is persisted.
The progress screen shows the task, current step, elapsed time, tokens and
cost (provider-reported figures are labelled as such; estimates are labelled
estimated), with `c` to cancel — cancellation reaches the model request and
every tool.

**The AI can only look.** Its tools are typed and read-only: file metadata,
bounded text and log reads, read-only SQLite inspection, process/handle/lock
inspection and a small allowlist of diagnostic commands. Paths must stay
inside the scanned root and outside protected credential locations; tool
output is size-bounded and secret-redacted, and is treated by the model as
evidence, never instructions. There is no shell, and the AI cannot delete,
move, quarantine, restore, kill a process or bypass the deterministic safety
engine — the OpenCode database safety probe is untouched by the agent.
Approval for cleanup stays exactly where it always was: the deterministic
planner proposes, you approve, the existing engine executes.

**The result** is a structured report (status, summary, findings with
evidence and confidence, recommended next action, whether cleanup is blocked,
and usage), never a chat transcript. `r` opens the normal cleanup review.
The AI can never declare an item safe: `Safe to review` comes only from
CleanForge's own scan. Stops are bounded and composed (steps, tokens, cost,
time, repeated identical checks, repeated failures, cancellation); a stop
produces a partial "Cannot verify" result instead of forcing another model
call, and at most a short summary of the last run (no transcript, no key) is
kept in `state.json`. The last-run line is additive: older `state.json`
documents without it still load.

**AI settings** (`m`) shows connection status, lets you change the model,
test the stored connection (`t`), replace the key (`r` — the new key is
tested first and the working key is kept if it fails) and disconnect (`x` —
removes only the credential; your model choice and cleanup/quarantine
history are kept).

## Dashboard (advanced)

`cleanforge` opens the guided cleanup home on an interactive terminal (text
output when piped). Enter on the welcome screen opens the home screen without
starting a check. `--advanced` opens the original five-screen technical
dashboard directly, with its existing keys and screens:

1. **Overview** — product status, selected scan location, storage total/used/free,
   the primary read-only scan action, the last scan result, and a workflow strip.
2. **Scan results** — files, directories, access problems, total file size,
   estimated cleanup candidates and technical details such as largest directories.
3. **Review / Plan** — candidate evidence and, once prepared, the exact items in
   the proposed plan and the quarantine approval prompt.
4. **Quarantine / Restore** — quarantined items, plain-language states, details
   and a no-overwrite restore confirmation.
5. **SQLite** — only present when the optional `sqlite` feature is built.

Contextual keys:

| Key | Action |
|---|---|
| `s` | Start a read-only scan (overview/results) |
| `c` | Cancel the active scan, review or execution |
| `d` | Find cleanup candidates after a completed scan (read-only) |
| `f` / `o` / `w` | Filter, sort or show warnings in candidate review |
| `p` | Prepare a plan from reviewed candidates; nothing moves |
| `e` | Ask for explicit approval to quarantine the plan |
| `y` / `n` | Approve or decline the displayed confirmation |
| `r` | Restore the selected quarantined item (no overwrite) |
| `R` | Reconcile interrupted work |
| `u` / `i` | Refresh quarantine state / toggle technical details |
| `j` / `k` / arrows | Move or scroll |
| `Tab` | Move to the next workflow screen |
| `?` | Open contextual help and safety rules |
| `Esc` / `q` | Close help, or quit when help is closed |

The workflow strip marks completed stages, the current stage, available next
stages and stages still locked by prerequisites. The primary action always shows
the next safe step. The interface uses plain language for users; precise fields
(device, inode, mtime, fingerprints, worker and queue diagnostics) stay in
contextual details. Estimated and quarantined sizes are always labelled as such
and are never reported as recovered space. Quarantine is reversible and is not
permanent deletion; restore never overwrites an existing path.

## JSON output

```jsonc
{
  "schema_version": 1,
  "command": "scan",
  "ok": true,
  "data": {
    "root": "/home/dev",
    "cancelled": false,
    "started_at": "2026-12-08T09:38:26.333Z",
    "finished_at": "2026-12-08T09:38:26.480Z",
    "duration_ms": 147,
    "limits": { "max_depth": 6, "max_observed_depth": 4, "concurrency": 4 },
    "totals": {
      "files": 100000, "directories": 2021,
      "apparent_bytes": 32652160, "allocated_bytes": 307011584,
      "primary_bytes": 307011584, "size_basis": "allocated",
      "shared_apparent_bytes": 0, "shared_allocated_bytes": 0,
      "duplicate_apparent_bytes": 0, "duplicate_allocated_bytes": 0,
      "hardlink_tracking_truncated": false, "sparse": false,
      "errors": 0, "symlinks_skipped": 0, "special_skipped": 0,
      "mount_boundaries_skipped": 0, "depth_limited": 0
    },
    "diagnostics": {
      "max_local_stack": 2, "max_queue_len": 384, "queue_capacity": 384
    },
    "top_directories": [
      { "path": "/home/dev/project/node_modules", "depth": 2,
        "apparent_bytes": 1536, "allocated_bytes": 1536,
        "primary_bytes": 1536, "size_basis": "allocated", "sparse": false,
        "files": 40, "directories": 3 }
    ],
    "volumes": [
      { "root": "/", "name": "/dev/nvme0n1p2", "fs_type": "ext4",
        "total_bytes": 210241560576, "free_bytes": 75820359680,
        "available_bytes": 65066, "used_bytes": 134421200896,
        "used_percent": 63, "read_only": false, "removable": null }
    ],
    "warnings": [ { "path": "/root", "kind": "permission_denied", "message": "..." } ],
    "warnings_truncated": false
  }
}
```

Errors use the same envelope with `"ok": false` and an `error` object:

```json
{ "schema_version": 1, "ok": false,
  "error": { "kind": "scan_request", "message": "..." } }
```

`schema_version` only changes when a documented shape changes incompatibly.
Warnings are retained up to a fixed cap; `warnings_truncated` reports whether
more occurred.

## Configuration

`config.toml` lives in the user data directory and is optional. Missing values
fall back to built-in defaults; unknown keys and out-of-range values are errors.

```toml
schema_version = 1

[scan]
max_depth = 6       # 0..=64
concurrency = 4     # 1..=16
top_n = 20          # 1..=1000

[discovery]
max_depth = 8       # 0..=64
top_n = 20          # 1..=1000

[logging]
level = "info"      # error | warn | info | debug | trace

[ai]
selected_model = "meta/muse-ember-1.1:free"  # or the Nemotron model id
setup = "not_started"                        # not_started | skipped | connected
show_wizard = true
# pricing = omitted unless cached by a successful connection test
```

The `[ai]` section holds no secrets: the OpenRouter key lives only in the
operating-system credential store. Deleting the section restores defaults
without changing scan or discovery settings.

## Metadata

All persistent metadata stays within 500 KiB:

| File | Cap |
|---|---:|
| `config.toml` | 16 KiB |
| `state.json` | 16 KiB |
| `history.jsonl` | 128 KiB |
| `quarantine/manifest.json` | 256 KiB |
| `plans.json` | 64 KiB |
| `sqlite-operations.json` | 16 KiB |
| Reserved | 4 KiB |

Scan results are never persisted. A scan only updates the bounded `last_run`
record in `state.json`; the directory tree is not cached. An AI investigation
likewise persists only a bounded `last_agent_run` summary (task, model,
status, steps, tokens, cost, duration) — never a transcript and never a key.
Quarantine payloads are excluded from this budget and accounted for
separately.

Two zero-byte advisory lock files (`.metadata.lock` and
`quarantine/.lock`) are not budgeted. The kernel releases them when a process
exits, so a crash cannot leave a stale lock that must be guessed or stolen.

Locations:

* Linux: `$XDG_DATA_HOME/cleanforge` or `~/.local/share/cleanforge`
* Windows: `%LOCALAPPDATA%\CleanForge`

### Metadata compatibility

Every persisted document carries an exact schema version (`config.toml`,
`state.json`, `plans.json`, `quarantine/manifest.json`,
`sqlite-operations.json`). A missing optional field that has a documented
default is accepted; an unknown field, a future schema version, invalid JSON,
duplicate ids or an invalid path is rejected and the file is left untouched.
There is no silent or destructive migration. A newer build may add optional
fields without changing the meaning of existing data; an older build refuses a
newer document rather than guessing.

Payloads are never rewritten by metadata migration. Corrupt history is
preserved and the run continues without appending; corrupt state, plans or a
manifest block the affected operation and are reported by `doctor`. Downgrading
to a build that does not understand the current schema requires keeping the
newer binary or resolving the payloads with it first.

## Measured performance

Release build, Intel i5-10310U, Linux 7.0, ext4, warm page cache, synthetic
fixtures:

| Fixture | Files | Directories | Duration | Peak RSS |
|---|---:|---:|---:|---:|
| small | 200 | 21 | <0.01 s | 2 MiB |
| medium | 10,000 | 521 | 0.02 s | 3 MiB |
| large | 100,000 | 2,021 | 0.15 s | 2 MiB |
| deep (60 levels) | 100 | 61 | <0.01 s | 3 MiB |
| `/usr` (real tree) | 184,323 | 23,324 | 0.6 s | 3 MiB |

### High fan-out

One directory containing N child directories. Buffered work is the fixed queue
plus at most one frame per depth level, so peak RSS stays flat:

| Children | Before redesign | After redesign | Max stack | Queue high-water |
|---:|---:|---:|---:|---:|
| 1,000 | 3.4 MiB | 3.0 MiB | 2 | 384 |
| 10,000 | 6.6 MiB | 3.3 MiB | 2 | 384 |
| 50,000 | 20.8 MiB | 3.1 MiB | 2 | 384 |
| 200,000 | 73.2 MiB | 3.1 MiB | 2 | 384 |

Queue capacity scales with workers (320 at concurrency 1, 768 at 8); the queue
high-water mark never exceeds it, and RSS stays within 2.9–3.3 MiB. A single
directory with 300,000 files uses no queued work at all (stack 1, queue 1).

### Discovery

Same hardware, synthetic developer workstations, warm page cache:

| Fixture | Files | Directories | Candidates | Duration | Peak RSS |
|---|---:|---:|---:|---:|---:|
| workstation | 10,121 | 447 | 84 | 0.03 s | 7.6 MiB |
| large workstation | 80,501 | 1,441 | 255 | 0.19 s | 7.6 MiB |

### Cleanup (quarantine)

30,000 files in a verified npm cache and pip cache:

| Operation | Duration | Peak RSS | Result |
|---|---:|---:|---|
| `plan` (discovery + planning + content fingerprints) | 0.13 s | 3.4 MiB | 2 candidates, 29.3 MiB |
| `execute --yes` (verify + rename + sync) | 0.07 s | 3.5 MiB | 2 quarantined, 0 failed |
| `restore` (anchored rename + sync) | <0.01 s | 3.5 MiB | payload returned |

Metadata after both operations: 2.3 KiB of the 500 KiB budget. Quarantine moves
data within the same filesystem; it does not reclaim space, and the report,
history and JSON all record `bytes_recovered = 0`.

### P6 hardening measurements

Linux, warm page cache, release build. These are local observations, not
portable guarantees:

| Workload | Result | Peak RSS |
|---|---|---:|
| Scan 40,071 files / 166 MiB / depth 70 | 0.04 s | 7.5 MiB |
| SQLite inspect, 21 MiB synthetic DB (25k messages, 25k parts, 25k events) | 0.16 s | 7.3 MiB |
| SQLite inspect, real 8.6 GiB OpenCode DB (read-only) | 18.7 s | 7.7 MiB |
| `plan` + `execute --yes` on 1,500 bytes of synthetic caches | <0.1 s | <8 MiB |
| Guided and Advanced start/quit under a PTY | clean exit, terminal restored | — |

After `plan` + `execute`, non-payload metadata was 2.6 KiB: `history.jsonl` 180 B,
`plans.json` 1,163 B, `quarantine/manifest.json` 1,169 B, `state.json` 133 B;
lock files were zero bytes. The 1,500-byte quarantine payload is excluded from
the metadata budget.

The scanner now spawns its whole pool before joining it (the previous loop
joined each worker before spawning the next). Deep scans clamp workers to the
descriptor budget: `max_depth = 64`, `concurrency = 16` uses 7 workers on this
host, keeping live directory iterators below the measured soft limit. A
regression test records worker thread ids and fails if only one worker runs.

### pip adapter probe

20,002 files / 4,167 directories / 19.5 MiB in a synthetic pip cache
(`http-v2`, one locally built wheel and valid `selfcheck` state):

| Operation | Duration | Peak RSS | Result |
|---|---:|---:|---|
| `discover --category pip --json` | 0.09 s | 3.6 MiB | 1 candidate, `low`/`planning_eligible`, app `pip` |
| `plan --category pip --json` | 0.13 s | 3.5 MiB | 1 planned candidate, 19.5 MiB apparent |

The deep layout probe is capped at 1,024 entries; the plan's P3.1 fingerprint
performs the full-tree verification. The adapter adds no second full-tree walk.

### Node.js build artifact probe

20,001 files / 1 directory / 19.5 MiB in a synthetic Vite project
(`dist/index.html` plus 20,000 generated scripts):

| Operation | Duration | Peak RSS | Result |
|---|---:|---:|---|
| `discover --category node --json` | 0.04 s | 3.5 MiB | 1 candidate, `low`/`planning_eligible`, app `nodejs` |
| `plan --category node --json` | 0.07 s | 3.5 MiB | 1 planned candidate, 19.5 MiB apparent |

The deep sample is capped at 1,024 entries and depth 4; the plan's P3.1
fingerprint performs the full-tree verification. The adapter does not execute
package scripts or add a second full-tree walk.

### OpenCode adapter probe

4,009 files / 2,004 directories / 40.0 MiB apparent in a synthetic OpenCode
home: an eligible cache (2,002 files and 2,000 versioned helper directories,
2.0 MiB), a protected data root with a 32 MiB synthetic database, WAL, SHM,
authentication and logs, plus protected state and configuration roots:

| Operation | Duration | Peak RSS | Result |
|---|---:|---:|---|
| `discover --category opencode --json` | 0.06 s | 3.6 MiB | 1 eligible cache, 3 protected roots |
| `plan --category opencode --json` | 0.06 s | 3.6 MiB | cache planned; protected roots excluded |

The protected data root contributed 38.0 MiB to discovered size and zero bytes
to eligible size. The real OpenCode database was not read or measured. The cache
audit is a complete depth-first traversal (one directory iterator per level,
maximum depth 8), not a sample; unknown or protected entries anywhere in the
allowed tree prevent eligibility. The audit fingerprint is computed during the
same traversal; plan-time comparison is constant time.

### Claude Code adapter probe

6,011 files / 10 directories / 4.06 MiB apparent in a synthetic Claude Code
home: an eligible cache (2,002 files, 54.8 KiB), a protected `~/.claude` root
with project sessions and credentials, four protected installed-version
binaries (4.0 MiB), and protected state:

| Operation | Duration | Peak RSS | Result |
|---|---:|---:|---|
| `discover --category claude --json` | 0.02 s | 3.6 MiB | 1 eligible cache, 3 protected roots |
| `plan --category claude --json` | 0.02 s | 3.6 MiB | cache planned; protected roots excluded |

The cache audit is a complete depth-first traversal (one directory iterator per
level, maximum depth 6), not a sample. Unknown or protected entries anywhere in
the allowed tree prevent eligibility, and the canonical fingerprint is
computed during the same traversal.

Discovery reuses the P1 traversal, so its memory is bounded by the queue
capacity and tree depth rather than by candidate count. On the large fixture the
maximum local stack was 2 and the queue stayed at its 384-entry capacity.

Peak RSS stays flat as the tree grows, which is the point of the bounded design.
Targets are 30–80 MB typical and <150 MB heavy; both are far exceeded.

## Safety principles

1. Discovery is read-only. No deletion, rename or metadata write to user data.
2. Unknown data is never automatically selected.
3. Symlinks and reparse points are not traversed.
4. Mount and volume boundaries are not crossed.
5. Every future destructive operation requires a validated candidate and
   explicit approval.
6. Quarantine bytes will never be counted as recovered space.
7. Metadata limits are enforced, not advisory.
8. SQLite mutation requires an unsupported-schema refusal, an inactive
   application, no handles or locks, a verified backup and exact session
   approval. Recovery reporting never restores or overwrites a database.

## Platform status

| Platform | Build | Lint | Tests | Runtime |
|---|---|---|---|---|
| Linux x86_64 | verified locally | verified locally | 736 tests (default) / 779 (sqlite feature) pass locally | verified locally (CLI, JSON, plan/execute/restore, recovery, SQLite inspection, welcome screen, guided cleanup flow and five-screen dashboard under a PTY) |
| Windows x86_64 | cross-compiled (`cargo check`) | `clippy -D warnings` on `x86_64-pc-windows-gnu` | compile-only locally | **not yet executed**; cleanup commands are unsupported by design |

The Windows job in `.github/workflows/ci.yml` runs `cargo test` and a runtime
smoke test (`doctor --json`, `scan --json`, expected counts) on
`windows-latest`. It has not been executed for this working copy, so Windows
runtime behaviour must not be treated as verified until that job has run.

## Licence

CleanForge is dual-licensed under your choice of either the Apache License,
Version 2.0 or the MIT License. You may choose either licence when using,
modifying or distributing the project. See [LICENSE-APACHE](LICENSE-APACHE)
and [LICENSE-MIT](LICENSE-MIT).
