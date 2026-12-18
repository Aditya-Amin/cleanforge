//! Claude Code application adapter.
//!
//! Observed on Claude Code v2.1.319 on Linux:
//!
//! * `~/.claude` — sessions, project conversation records, file history,
//!   shell snapshots, paste cache, settings, credentials, plugins, skills,
//!   telemetry, backups and other application state;
//! * `~/.claude/cache` — a regenerable changelog and model catalog;
//! * `~/.local/share/claude` — installed Claude Code version binaries;
//! * `~/.local/state/claude` — locks and runtime state.
//!
//! Only `~/.claude/cache` can become planning-eligible, and only when a
//! complete audit verifies both the Claude Code changelog and valid model
//! catalog content. The `~/.claude` root, installed versions and state root
//! are always reported as protected. Sessions, project records, file history,
//! snapshots, configuration, credentials, plugins and databases are never
//! cleanup candidates.
//!
//! Model catalog recognition is filename-gated **and** content-validated
//! with bounded reads (complete regular files only; malformed, oversized,
//! symlinked, unreadable, mixed or unknown entries remain unknown/review):
//!
//! * `published-floor.json` — JSON object with numeric `version >= 1` and a
//!   `sources` object; metadata only, not strong catalog evidence by itself.
//! * `*-cc.json` — complete valid JSON containing `"surface":"cc"` or a
//!   `claude-*` model under `"models"`; contributes strong catalog evidence.
//! * `published-<32 hex>.json` — complete valid JSON hosted Claude catalog
//!   snapshot with numeric `version >= 1`, numeric `fetchedAt`/`staleAt`
//!   (`staleAt >= fetchedAt`), non-empty `etag`, `source == "hosted"`, and
//!   non-empty plausible base64 `documentBytes`; contributes strong catalog
//!   evidence.
//!
//! Recognition is evidence only, never authorization: a planning-eligible
//! candidate still requires explicit owner selection, plan approval,
//! quarantine confirmation and purge confirmation. CleanForge never purges
//! automatically.
//!
//! The complete cache audit computes the canonical planner fingerprint during
//! the same traversal. The planner requires an exact match before planning.

use std::io::Read as _;
use std::path::Path;

use crate::core::candidate::{
    CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk, CandidateSource,
    CleanupEligibility, Evidence, EvidenceKind,
};
use crate::core::scan::DirectorySummary;
use crate::discovery::adapters::{AdapterOutcome, origin_evidence, size_evidence};
use crate::discovery::env::LocatedPath;
use crate::discovery::verify;
use crate::plan::fingerprint::FingerprintAccumulator;
use crate::scanner::EntryKind;

/// Maximum changelog prefix read for Claude Code evidence.
const MAX_CHANGELOG_PREFIX_BYTES: u64 = 8 * 1024;
/// Maximum model-catalog prefix read for Claude markers.
/// Maximum catalog files inspected for strong evidence.
const MAX_CATALOG_READS: usize = 4;
/// Maximum bytes parsed for a model catalog file. Files larger than this
/// are left unrecognized and require review rather than being sampled.
const MAX_CATALOG_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum bytes parsed for the compact published-floor metadata file.
const MAX_FLOOR_FILE_BYTES: u64 = 64 * 1024;
/// Maximum depth of the complete cache audit.
const MAX_AUDIT_DEPTH: usize = 6;
/// Maximum names retained as evidence per audit category.
const MAX_AUDIT_EVIDENCE_NAMES: usize = 16;

/// Which protected Claude Code root is being reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataKind {
    /// `~/.claude`: sessions, projects, history, configuration, credentials, plugins.
    Root,
    /// `~/.local/share/claude`: installed version binaries.
    Versions,
    /// `~/.local/state/claude`: locks and runtime state.
    State,
}

impl DataKind {
    fn description(self) -> &'static str {
        match self {
            Self::Root => {
                "Claude Code application data (sessions, project conversation records, file history, snapshots, plans/todos, configuration, credentials, plugins, telemetry and backups)"
            }
            Self::Versions => {
                "Installed Claude Code version binaries; version cleanup is not supported"
            }
            Self::State => "Claude Code locks and runtime state",
        }
    }
}

/// Build a Claude Code cache candidate.
#[must_use]
#[allow(clippy::too_many_lines)] // explicit evidence assembly keeps the policy auditable
pub fn cache_candidate(located: &LocatedPath, summary: &DirectorySummary) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();
    if summary.apparent_bytes == 0 {
        return outcome;
    }

    let audit = audit_cache(path);
    let protected = audit.protected_count > 0;
    let strong = audit.changelog_strong && audit.catalog_strong;

    let mut evidence = vec![
        origin_evidence(located.origin, "Claude Code cache"),
        Evidence::new(
            EvidenceKind::Structure,
            "Claude Code cache root; every entry was classified by a complete bounded-memory traversal",
        ),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::Structure,
            "candidate covers only the Claude Code cache root; sessions, project records, file history, snapshots, configuration, credentials, plugins and installed versions are protected and outside this candidate",
        ),
        Evidence::new(
            EvidenceKind::Structure,
            format!(
                "complete cache audit: {} known file(s), {} known directory(ies), {} catalog JSON file(s)",
                audit.known_files, audit.known_dirs, audit.catalog_json_count
            ),
        ),
    ];

    if audit.changelog_present {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            if audit.changelog_strong {
                "changelog contains Claude Code markers"
            } else {
                "changelog does not contain verifiable Claude Code markers"
            },
        ));
    }
    if audit.model_catalog_present {
        evidence.push(Evidence::new(
            EvidenceKind::ProjectContext,
            if audit.catalog_strong {
                "model catalog contains Claude Code model markers"
            } else {
                "model catalog does not contain verifiable Claude Code markers"
            },
        ));
    }
    if !strong {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "automatic planning requires both a Claude Code changelog and a Claude-marked model catalog",
        ));
    }

    let mut risk = CandidateRisk::Review;
    let mut eligibility = CleanupEligibility::ReviewRequired;
    let confidence = if strong {
        CandidateConfidence::High
    } else {
        CandidateConfidence::Medium
    };

    if protected {
        mark_protected_names(
            &mut evidence,
            &mut risk,
            &mut eligibility,
            &audit.protected,
            audit.protected_count,
            "cache tree",
        );
    }

    if audit.unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "some cache entries could not be read; contents cannot be fully verified",
        ));
    }
    if audit.depth_limited {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "cache tree is deeper than the supported audit limit; contents cannot be fully verified",
        ));
    }
    if audit.unknown_count > 0 {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "unknown cache entries require review: {}",
                summarize_audit_names(&audit.unknown, audit.unknown_count)
            ),
        ));
    }
    if audit.symlink_count > 0 {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "cache tree contains symlinks whose targets cannot be verified: {}",
                summarize_audit_names(&audit.symlinks, audit.symlink_count)
            ),
        ));
    }
    if audit.special_count > 0 {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "cache tree contains special files that cannot be verified: {}",
                summarize_audit_names(&audit.special, audit.special_count)
            ),
        ));
    }

    let uncertain = audit.unreadable
        || audit.depth_limited
        || audit.unknown_count > 0
        || audit.symlink_count > 0
        || audit.special_count > 0
        || !audit.fingerprint_available;

    let audit_fingerprint = if !protected && !uncertain && strong {
        Some(audit.fingerprint.finish().canonical())
    } else {
        None
    };

    if !protected && !uncertain && strong {
        risk = CandidateRisk::Low;
        eligibility = CleanupEligibility::PlanningEligible;
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "complete cache audit classified every entry and supports automatic planning",
        ));
    } else if !protected {
        require_review(&mut risk, &mut eligibility);
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "classification requires review: cache layout or content is incomplete or uncertain",
        ));
    }

    let description = match eligibility {
        CleanupEligibility::PlanningEligible => {
            "Verified Claude Code cache (changelog and model catalog); regenerable"
        }
        CleanupEligibility::Protected => {
            "Claude Code cache location; protected application data prevents cleanup"
        }
        CleanupEligibility::ReviewRequired => {
            "Claude Code cache location; layout or content evidence requires review"
        }
    };

    outcome.push_with_audit_fingerprint(
        CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::ClaudeCodeCache,
            source: CandidateSource::ClaudeCode,
            apparent_size: summary.apparent_bytes,
            allocated_size: summary.allocated_bytes,
            file_count: Some(summary.files),
            directory_count: Some(summary.directories),
            description: description.to_owned(),
            evidence,
            risk,
            confidence,
            eligibility,
        },
        audit_fingerprint,
    );
    outcome
}

/// Build a protected Claude Code data, versions or state candidate.
#[must_use]
pub fn data_candidate(
    located: &LocatedPath,
    summary: &DirectorySummary,
    kind: DataKind,
) -> AdapterOutcome {
    let path = located.path.as_path();
    let mut outcome = AdapterOutcome::new();
    if summary.apparent_bytes == 0 {
        return outcome;
    }

    let (markers, unreadable, truncated) = inspect_data_markers(path, kind);
    let mut evidence = vec![
        origin_evidence(located.origin, "Claude Code application storage"),
        Evidence::new(EvidenceKind::Structure, kind.description()),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::ProtectedContent,
            "Claude Code application data is protected; sessions, conversation records, file history, snapshots, plans, configuration, credentials, plugins, installed versions and databases are never cleanup candidates",
        ),
    ];

    if !markers.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "recognized Claude Code markers: {}",
                summarize_names(&markers)
            ),
        ));
    }
    if markers
        .iter()
        .any(|name| name.to_ascii_lowercase().contains(".db"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "SQLite database or sidecar present; P4 does not move, modify or vacuum it",
        ));
    }
    if kind == DataKind::Root
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case(".credentials.json"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "credentials present; protected",
        ));
    }
    if kind == DataKind::Root
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("projects"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "project conversation records present; protected",
        ));
    }
    if kind == DataKind::Root
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("file-history"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "file history present; protected",
        ));
    }
    if unreadable {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "contents could not be fully inspected; protected regardless",
        ));
    }
    if truncated {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            "top-level listing was truncated; protected regardless",
        ));
    }

    outcome.push(CandidateDraft {
        path: path.to_path_buf(),
        category: CandidateCategory::ClaudeCodeData,
        source: CandidateSource::ClaudeCode,
        apparent_size: summary.apparent_bytes,
        allocated_size: summary.allocated_bytes,
        file_count: Some(summary.files),
        directory_count: Some(summary.directories),
        description: format!("{}; protected", kind.description()),
        evidence,
        risk: CandidateRisk::Protected,
        confidence: if markers.is_empty() {
            CandidateConfidence::Medium
        } else {
            CandidateConfidence::High
        },
        eligibility: CleanupEligibility::Protected,
    });
    outcome
}

fn read_prefix(path: &Path, limit: u64) -> Option<String> {
    let file = verify::open_regular(path)?;
    let mut buffer = Vec::new();
    file.take(limit).read_to_end(&mut buffer).ok()?;
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

fn changelog_is_strong(path: &Path) -> bool {
    let Some(text) = read_prefix(path, MAX_CHANGELOG_PREFIX_BYTES) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    lower.contains("claude code") && lower.contains("changelog")
}

/// Read a complete regular file only when it fits within `max_bytes`.
///
/// Uses the shared no-follow regular-file opener and rejects growth past the
/// bound, so malformed/oversized catalog files are never sampled as if they
/// were fully verified.
fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let file = verify::open_regular(path)?;
    let metadata = file.metadata().ok()?;
    if metadata.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= max_bytes).then_some(bytes)
}

fn read_bounded_json(path: &Path, max_bytes: u64) -> Option<serde_json::Value> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    serde_json::from_slice(&bytes).ok()
}

fn is_cc_catalog_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("-cc.json") && lower.len() > "-cc.json".len()
}

fn is_published_floor_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("published-floor.json")
}

/// `published-<32 hexadecimal characters>.json` as written by the hosted
/// Claude model-catalog cache. The filename is only a narrow gate; content
/// validation below is mandatory.
fn is_published_hash_catalog_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(hash) = lower
        .strip_prefix("published-")
        .and_then(|rest| rest.strip_suffix(".json"))
    else {
        return false;
    };
    hash.len() == 32 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Compact published-floor metadata: `{"version":N,"sources":{...}}`.
fn floor_catalog_is_valid(path: &Path) -> bool {
    let Some(serde_json::Value::Object(map)) = read_bounded_json(path, MAX_FLOOR_FILE_BYTES) else {
        return false;
    };
    map.get("version")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|version| version >= 1)
        && map.get("sources").is_some_and(serde_json::Value::is_object)
}

/// Local `*-cc.json` model catalog: valid complete JSON containing the
/// Claude `surface: cc` marker or a `claude-*` model entry under `models`.
fn cc_catalog_is_valid(path: &Path) -> bool {
    let Some(value) = read_bounded_json(path, MAX_CATALOG_FILE_BYTES) else {
        return false;
    };
    let Ok(compact) = serde_json::to_string(&value) else {
        return false;
    };
    compact.contains("\"surface\":\"cc\"")
        || (compact.contains("\"claude-") && compact.contains("\"models\""))
}

fn is_plausible_base64(value: &str) -> bool {
    if value.len() < 4 || !value.len().is_multiple_of(4) {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'=' {
        return false;
    }
    let mut padding = 0_usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'=' {
            padding += 1;
            if padding > 2 || index < bytes.len().saturating_sub(2) {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && *byte != b'+' && *byte != b'/' {
            return false;
        }
    }
    true
}

/// Hosted published Claude model catalog cache:
/// `{"version":2,"fetchedAt":...,"staleAt":...,"etag":"...",
///   "source":"hosted","documentBytes":"<base64>",...}`.
fn hosted_published_catalog_is_valid(path: &Path) -> bool {
    let Some(serde_json::Value::Object(map)) = read_bounded_json(path, MAX_CATALOG_FILE_BYTES)
    else {
        return false;
    };
    let version_ok = map
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|version| version >= 1);
    let fetched = map.get("fetchedAt").and_then(serde_json::Value::as_u64);
    let stale = map.get("staleAt").and_then(serde_json::Value::as_u64);
    let timestamps_ok = fetched
        .zip(stale)
        .is_some_and(|(fetched, stale)| stale >= fetched);
    let etag_ok = map
        .get("etag")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|etag| !etag.is_empty());
    let source_ok = map.get("source").and_then(serde_json::Value::as_str) == Some("hosted");
    let document_ok = map
        .get("documentBytes")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_plausible_base64);
    version_ok && timestamps_ok && etag_ok && source_ok && document_ok
}

fn is_claude_protected_name(name: &str) -> bool {
    if verify::is_protected_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    matches!(
        lower.as_str(),
        ".claude.json"
            | ".credentials.json"
            | "credentials.json"
            | "auth.json"
            | "settings.json"
            | "claude.md"
            | "history.jsonl"
            | "projects"
            | "sessions"
            | "session-env"
            | "file-history"
            | "shell-snapshots"
            | "paste-cache"
            | "plugins"
            | "skills"
            | "telemetry"
            | "backups"
            | "daemon"
            | "daemon.log"
            | "ide"
            | "jobs"
            | "ssh"
            | "state"
            | "chrome"
            | "downloads"
            | "locks"
            | "versions"
            | "mcp-needs-auth-cache.json"
            | ".last-cleanup"
            | ".last-update-result.json"
            | "node_modules"
    ) || lower.starts_with("settings.")
        || lower.contains("credential")
        || lower.contains("secret")
        || lower.ends_with("auth.json")
        || Path::new(&lower)
            .extension()
            .is_some_and(|extension| matches!(extension.to_str(), Some("jsonl" | "log")))
}

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent audit signals
struct CacheAudit {
    changelog_present: bool,
    changelog_strong: bool,
    model_catalog_present: bool,
    catalog_json_count: usize,
    catalog_strong: bool,
    catalog_reads: usize,
    known_files: usize,
    known_dirs: usize,
    protected: Vec<String>,
    protected_count: usize,
    unknown: Vec<String>,
    unknown_count: usize,
    symlinks: Vec<String>,
    symlink_count: usize,
    special: Vec<String>,
    special_count: usize,
    fingerprint: FingerprintAccumulator,
    fingerprint_available: bool,
    unreadable: bool,
    depth_limited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditContext {
    Root,
    ModelCatalog,
}

#[allow(clippy::too_many_lines)] // one explicit depth-first audit loop
fn audit_cache(path: &Path) -> CacheAudit {
    let mut audit = CacheAudit {
        fingerprint_available: true,
        ..CacheAudit::default()
    };
    let Ok(root_entries) = std::fs::read_dir(path) else {
        audit.unreadable = true;
        return audit;
    };
    let mut stack: Vec<(std::fs::ReadDir, AuditContext)> = vec![(root_entries, AuditContext::Root)];

    while let Some((mut entries, context)) = stack.pop() {
        let Some(next) = entries.next() else {
            continue;
        };
        let Ok(entry) = next else {
            audit.unreadable = true;
            continue;
        };

        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_path = entry.path();
        let relative_path = entry_path.strip_prefix(path).unwrap_or(&entry_path);
        let relative = relative_path.display().to_string();
        let Ok(file_type) = entry.file_type() else {
            audit.unreadable = true;
            stack.push((entries, context));
            continue;
        };

        if file_type.is_symlink() {
            record_name(&mut audit.symlinks, &mut audit.symlink_count, relative);
            stack.push((entries, context));
            continue;
        }

        if file_type.is_file() || file_type.is_dir() {
            let Ok(metadata) = entry.metadata() else {
                audit.unreadable = true;
                stack.push((entries, context));
                continue;
            };
            if let Some(identity) = crate::platform::file_identity(&metadata) {
                let kind = if file_type.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Directory
                };
                let size = if file_type.is_file() {
                    metadata.len()
                } else {
                    0
                };
                audit
                    .fingerprint
                    .observe(relative_path, kind, size, &identity);
            } else {
                audit.fingerprint_available = false;
            }
        }

        if file_type.is_dir() {
            if is_claude_protected_name(&name) {
                record_name(&mut audit.protected, &mut audit.protected_count, relative);
            } else {
                let next_context = if context == AuditContext::Root && name == "model-catalog" {
                    audit.model_catalog_present = true;
                    audit.known_dirs = audit.known_dirs.saturating_add(1);
                    Some(AuditContext::ModelCatalog)
                } else {
                    record_name(&mut audit.unknown, &mut audit.unknown_count, relative);
                    None
                };
                if let Some(next_context) = next_context {
                    if stack.len() > MAX_AUDIT_DEPTH {
                        audit.depth_limited = true;
                    } else {
                        match std::fs::read_dir(entry_path) {
                            Ok(child_entries) => {
                                stack.push((entries, context));
                                stack.push((child_entries, next_context));
                                continue;
                            }
                            Err(_) => audit.unreadable = true,
                        }
                    }
                }
            }
            stack.push((entries, context));
            continue;
        }

        if file_type.is_file() {
            if is_claude_protected_name(&name) {
                record_name(&mut audit.protected, &mut audit.protected_count, relative);
            } else {
                let known = match (context, name.as_str()) {
                    (AuditContext::Root, "changelog.md") => {
                        audit.changelog_present = true;
                        audit.changelog_strong = changelog_is_strong(&entry_path);
                        true
                    }
                    (AuditContext::ModelCatalog, json) => {
                        if is_published_floor_file(json) {
                            if audit.catalog_reads >= MAX_CATALOG_READS {
                                false
                            } else {
                                audit.catalog_reads = audit.catalog_reads.saturating_add(1);
                                if floor_catalog_is_valid(&entry_path) {
                                    audit.catalog_json_count =
                                        audit.catalog_json_count.saturating_add(1);
                                    true
                                } else {
                                    false
                                }
                            }
                        } else if is_cc_catalog_file(json) {
                            if audit.catalog_reads >= MAX_CATALOG_READS {
                                false
                            } else {
                                audit.catalog_reads = audit.catalog_reads.saturating_add(1);
                                if cc_catalog_is_valid(&entry_path) {
                                    audit.catalog_json_count =
                                        audit.catalog_json_count.saturating_add(1);
                                    audit.catalog_strong = true;
                                    true
                                } else {
                                    false
                                }
                            }
                        } else if is_published_hash_catalog_file(json) {
                            if audit.catalog_reads >= MAX_CATALOG_READS {
                                false
                            } else {
                                audit.catalog_reads = audit.catalog_reads.saturating_add(1);
                                if hosted_published_catalog_is_valid(&entry_path) {
                                    audit.catalog_json_count =
                                        audit.catalog_json_count.saturating_add(1);
                                    audit.catalog_strong = true;
                                    true
                                } else {
                                    false
                                }
                            }
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if known {
                    audit.known_files = audit.known_files.saturating_add(1);
                } else {
                    record_name(&mut audit.unknown, &mut audit.unknown_count, relative);
                }
            }
            stack.push((entries, context));
            continue;
        }

        record_name(&mut audit.special, &mut audit.special_count, relative);
        stack.push((entries, context));
    }

    audit
}

fn inspect_data_markers(path: &Path, kind: DataKind) -> (Vec<String>, bool, bool) {
    let Ok(listing) = verify::list_names(path, verify::MAX_LISTED_ENTRIES) else {
        return (Vec::new(), true, false);
    };
    let mut markers = Vec::new();
    for name in listing.names {
        if data_marker(kind, &name) {
            markers.push(name);
        }
    }
    (markers, false, listing.truncated)
}

fn data_marker(kind: DataKind, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match kind {
        DataKind::Root => {
            matches!(
                lower.as_str(),
                "projects"
                    | "sessions"
                    | "session-env"
                    | "file-history"
                    | "shell-snapshots"
                    | "history.jsonl"
                    | "paste-cache"
                    | "settings.json"
                    | ".credentials.json"
                    | "claude.md"
                    | "plugins"
                    | "skills"
                    | "telemetry"
                    | "backups"
                    | "daemon"
                    | "daemon.log"
                    | "ide"
                    | "jobs"
                    | "ssh"
                    | "state"
                    | "chrome"
                    | "downloads"
                    | "cache"
                    | "locks"
                    | "mcp-needs-auth-cache.json"
                    | ".last-cleanup"
                    | ".last-update-result.json"
            ) || lower.starts_with("settings.")
        }
        DataKind::Versions => lower
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.'),
        DataKind::State => lower == "locks",
    }
}

fn require_review(risk: &mut CandidateRisk, eligibility: &mut CleanupEligibility) {
    if *risk == CandidateRisk::Low {
        *risk = CandidateRisk::Review;
    }
    if *eligibility == CleanupEligibility::PlanningEligible {
        *eligibility = CleanupEligibility::ReviewRequired;
    }
}

fn mark_protected_names(
    evidence: &mut Vec<Evidence>,
    risk: &mut CandidateRisk,
    eligibility: &mut CleanupEligibility,
    names: &[String],
    total: usize,
    location: &str,
) {
    if total == 0 {
        return;
    }
    *risk = CandidateRisk::Protected;
    *eligibility = CleanupEligibility::Protected;
    evidence.push(Evidence::new(
        EvidenceKind::ProtectedContent,
        format!(
            "{location} contains protected entries: {}",
            summarize_audit_names(names, total)
        ),
    ));
}

fn record_name(names: &mut Vec<String>, count: &mut usize, name: String) {
    *count = count.saturating_add(1);
    if names.len() < MAX_AUDIT_EVIDENCE_NAMES {
        names.push(name);
    }
}

fn summarize_names(names: &[String]) -> String {
    const SHOWN: usize = 4;
    let mut text = names
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        use std::fmt::Write as _;
        let _ignored = write!(text, " (+{} more)", names.len() - SHOWN);
    }
    text
}

fn summarize_audit_names(names: &[String], total: usize) -> String {
    const SHOWN: usize = 4;
    let mut text = names
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if total > SHOWN {
        use std::fmt::Write as _;
        let _ignored = write!(text, " (+{} more)", total - SHOWN);
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{DataKind, cache_candidate, data_candidate};
    use crate::core::candidate::{
        CandidateApplication, CandidateCategory, CandidateRisk, CleanupEligibility,
    };
    use crate::core::scan::DirectorySummary;
    use crate::discovery::env::{LocatedPath, PathOrigin};

    fn summary(path: &Path) -> DirectorySummary {
        DirectorySummary {
            path: path.to_path_buf(),
            depth: 0,
            apparent_bytes: 100,
            allocated_bytes: Some(100),
            files: 3,
            directories: 1,
        }
    }

    fn located(path: &Path) -> LocatedPath {
        LocatedPath {
            path: path.to_path_buf(),
            origin: PathOrigin::PlatformDefault,
        }
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, bytes).expect("write file");
    }

    fn cache(root: &Path) {
        write(
            &root.join("changelog.md"),
            b"# Changelog\n\n## 2.1.319\n- Fixed Claude Code sessions\n",
        );
        write(
            &root.join("model-catalog/published-floor.json"),
            br#"{"version":1,"sources":{}}"#,
        );
        write(
            &root.join("model-catalog/catalog-cc.json"),
            br#"{"version":2,"catalog":{"surface":"cc","config":{"models":[{"id":"claude-opus-5-5"}]}}}"#,
        );
    }

    #[test]
    fn verified_cache_is_planning_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::ClaudeCodeCache);
        assert_eq!(
            candidate.application,
            Some(CandidateApplication::ClaudeCode)
        );
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(candidate.audit_fingerprint.is_some());
    }

    #[test]
    fn changelog_only_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path().join("changelog.md"),
            b"# Changelog\nClaude Code\n",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn catalog_only_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path().join("model-catalog/catalog-cc.json"),
            br#"{"catalog":{"surface":"cc"}}"#,
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn unknown_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        write(&dir.path().join("notes.txt"), b"user");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("notes.txt"))
        );
    }

    #[test]
    fn protected_cache_content_is_protected() {
        for name in [
            ".credentials.json",
            "settings.json",
            "history.jsonl",
            "projects",
            "sessions",
            "file-history",
            "plugins",
            "state.db",
            ".env.local",
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            cache(dir.path());
            write(&dir.path().join(name), b"secret");

            let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
            let candidate = &outcome.candidates[0];
            assert_eq!(
                candidate.risk,
                CandidateRisk::Protected,
                "{name} must be protected"
            );
            assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        }
    }

    #[test]
    fn protected_file_beyond_the_old_sample_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        for index in 0..1_100 {
            write(
                &dir.path()
                    .join(format!("model-catalog/catalog-{index}-cc.json")),
                br#"{"catalog":{"surface":"cc"}}"#,
            );
        }
        write(
            &dir.path().join("model-catalog/zzz-credentials.json"),
            b"{}",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn unknown_file_beyond_the_old_sample_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        for index in 0..1_100 {
            write(
                &dir.path()
                    .join(format!("model-catalog/catalog-{index}-cc.json")),
                br#"{"catalog":{"surface":"cc"}}"#,
            );
        }
        write(&dir.path().join("model-catalog/zzz-user.bin"), b"user");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn unknown_entry_beyond_the_old_sample_depth_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        write(&dir.path().join("model-catalog/nested/auth.json"), b"{}");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_cache_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        std::os::unix::fs::symlink("/tmp", dir.path().join("link")).expect("symlink");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn special_cache_entries_require_review() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        let _socket = UnixListener::bind(dir.path().join("socket")).expect("socket");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn empty_cache_is_not_a_candidate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut empty = summary(dir.path());
        empty.apparent_bytes = 0;
        assert!(
            cache_candidate(&located(dir.path()), &empty)
                .candidates
                .is_empty()
        );
    }

    #[test]
    fn unrecognized_cache_root_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("random/file"), b"x");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn application_root_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("projects/project/session.jsonl"), b"{}");
        write(&dir.path().join("file-history/session/file@v1"), b"x");
        write(&dir.path().join(".credentials.json"), b"{}");
        write(&dir.path().join("settings.json"), b"{}");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::Root);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::ClaudeCodeData);
        assert_eq!(
            candidate.application,
            Some(CandidateApplication::ClaudeCode)
        );
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("project conversation"))
        );
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("credentials"))
        );
    }

    #[test]
    fn versions_root_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("2.1.319"), b"binary");
        write(&dir.path().join("2.1.316"), b"binary");

        let outcome = data_candidate(
            &located(dir.path()),
            &summary(dir.path()),
            DataKind::Versions,
        );
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("Installed Claude Code version"))
        );
    }

    #[test]
    fn state_root_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("locks"), b"lock");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::State);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
    }

    #[test]
    fn empty_application_root_is_not_a_candidate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut empty = summary(dir.path());
        empty.apparent_bytes = 0;
        assert!(
            data_candidate(&located(dir.path()), &empty, DataKind::Root)
                .candidates
                .is_empty()
        );
    }

    #[test]
    fn path_origin_is_carried_into_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        let outcome = cache_candidate(
            &LocatedPath {
                path: PathBuf::from(dir.path()),
                origin: PathOrigin::Configuration,
            },
            &summary(dir.path()),
        );
        assert!(
            outcome.candidates[0].evidence.iter().any(
                |evidence| evidence.kind == crate::core::candidate::EvidenceKind::Configuration
            )
        );
    }

    fn published_hash_name() -> &'static str {
        "published-dd94e277e34558eba94e4802d7a10c69.json"
    }

    fn valid_hosted_catalog() -> &'static str {
        r#"{"version":2,"fetchedAt":1796819316634,"staleAt":1796822761636,"etag":"\"112e4ab8621a83e18078ec03a7231407\"","source":"hosted","documentBytes":"e30=","sidecar":{},"rootId":"claude-code-release-signing-key"}"#
    }

    #[test]
    fn valid_hosted_published_catalog_is_recognized() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path().join("changelog.md"),
            b"# Changelog\n- Claude Code fix\n",
        );
        write(
            &dir.path().join("model-catalog").join(published_hash_name()),
            valid_hosted_catalog().as_bytes(),
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(candidate.audit_fingerprint.is_some());
        assert!(
            !candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("unknown cache entries"))
        );
    }

    #[test]
    fn valid_hosted_catalog_completes_verified_claude_cache() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        write(
            &dir.path().join("model-catalog").join(published_hash_name()),
            valid_hosted_catalog().as_bytes(),
        );
        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("3 catalog JSON file(s)"))
        );
    }

    #[test]
    fn malformed_hosted_published_catalog_requires_review() {
        for content in [
            b"{not json".as_slice(),
            br#"{"version":2,"fetchedAt":1,"staleAt":2,"etag":"x","source":"cdn","documentBytes":"e30="}"#.as_slice(),
            br#"{"version":2,"fetchedAt":1,"staleAt":2,"etag":"x","source":"hosted","documentBytes":"not base64!"}"#.as_slice(),
            br#"{"version":2,"fetchedAt":9,"staleAt":2,"etag":"x","source":"hosted","documentBytes":"e30="}"#.as_slice(),
            br#"{"version":2,"fetchedAt":1,"staleAt":2,"source":"hosted","documentBytes":"e30="}"#.as_slice(),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            cache(dir.path());
            write(
                &dir.path().join("model-catalog").join(published_hash_name()),
                content,
            );
            let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
            let candidate = &outcome.candidates[0];
            assert_eq!(candidate.risk, CandidateRisk::Review);
            assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
            assert!(
                candidate
                    .evidence
                    .iter()
                    .any(|evidence| evidence.detail.contains("unknown cache entries")),
                "malformed hosted catalog must be reported unknown"
            );
        }
    }

    #[test]
    fn unrelated_json_and_non_hash_published_files_are_rejected() {
        for name in [
            "random.json",
            "published-not-a-hash.json",
            "published-0123456789abcdef0123456789abcdeg.json",
            "session.json",
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            cache(dir.path());
            write(
                &dir.path().join("model-catalog").join(name),
                valid_hosted_catalog().as_bytes(),
            );
            let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
            let candidate = &outcome.candidates[0];
            assert_eq!(
                candidate.risk,
                CandidateRisk::Review,
                "{name} must not be recognized"
            );
            assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
            assert!(
                candidate
                    .evidence
                    .iter()
                    .any(|evidence| evidence.detail.contains("unknown cache entries"))
            );
        }
    }

    #[test]
    fn malformed_floor_and_cc_catalogs_are_not_recognized() {
        for (name, content) in [
            (
                "published-floor.json",
                b"{\"version\":1,\"sources\":[]}".as_slice(),
            ),
            ("published-floor.json", b"{bad".as_slice()),
            ("published-floor.json", b"{\"foo\":1}".as_slice()),
            ("catalog-cc.json", b"{bad".as_slice()),
            ("catalog-cc.json", b"{\"hello\":\"world\"}".as_slice()),
            (
                "catalog-cc.json",
                br#"{"catalog":{"surface":"other"}}"#.as_slice(),
            ),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            cache(dir.path());
            write(&dir.path().join("model-catalog").join(name), content);
            let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
            let candidate = &outcome.candidates[0];
            assert!(
                candidate.eligibility != CleanupEligibility::PlanningEligible,
                "{name} with invalid content must stay conservative"
            );
        }
    }

    #[test]
    fn recognized_catalog_with_mixed_content_stays_review_required() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        write(
            &dir.path().join("model-catalog").join(published_hash_name()),
            valid_hosted_catalog().as_bytes(),
        );
        write(&dir.path().join("notes.txt"), b"user content");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn oversized_catalog_is_not_sampled_as_safe() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        let mut content = valid_hosted_catalog().as_bytes().to_vec();
        content.extend(std::iter::repeat_n(b' ', 1024 * 1024));
        write(
            &dir.path().join("model-catalog").join(published_hash_name()),
            &content,
        );
        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_hosted_catalog_is_not_recognized() {
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        let target = dir.path().join("hosted-real.json");
        write(&target, valid_hosted_catalog().as_bytes());
        std::os::unix::fs::symlink(
            &target,
            dir.path().join("model-catalog").join(published_hash_name()),
        )
        .expect("symlink");
        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_hosted_catalog_is_not_accepted_as_safe() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temp dir");
        cache(dir.path());
        let path = dir.path().join("model-catalog").join(published_hash_name());
        write(&path, valid_hosted_catalog().as_bytes());
        let original = std::fs::metadata(&path).expect("meta").permissions();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        std::fs::set_permissions(&path, original).expect("restore perms");
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn floor_only_metadata_is_not_strong_catalog_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path().join("changelog.md"),
            b"# Changelog\n- Claude Code fix\n",
        );
        write(
            &dir.path().join("model-catalog/published-floor.json"),
            br#"{"version":1,"sources":{}}"#,
        );
        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn protected_entries_remain_protected_even_with_recognized_catalog() {
        for name in [
            ".credentials.json",
            "settings.json",
            "history.jsonl",
            "sessions",
            "projects",
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            cache(dir.path());
            write(
                &dir.path().join("model-catalog").join(published_hash_name()),
                valid_hosted_catalog().as_bytes(),
            );
            write(&dir.path().join(name), b"protected");
            let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
            let candidate = &outcome.candidates[0];
            assert_eq!(candidate.risk, CandidateRisk::Protected, "{name}");
            assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        }
    }
}
