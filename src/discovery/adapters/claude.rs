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
//! complete audit verifies both the Claude Code changelog and a model catalog
//! containing Claude model markers. The `~/.claude` root, installed versions
//! and state root are always reported as protected. Sessions, project records,
//! file history, snapshots, configuration, credentials, plugins and databases
//! are never cleanup candidates.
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
const MAX_CATALOG_PREFIX_BYTES: u64 = 8 * 1024;
/// Maximum catalog files inspected for strong evidence.
const MAX_CATALOG_READS: usize = 4;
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

fn catalog_is_strong(path: &Path) -> bool {
    let Some(text) = read_prefix(path, MAX_CATALOG_PREFIX_BYTES) else {
        return false;
    };
    let compact: String = text
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    compact.contains("\"surface\":\"cc\"")
        || (compact.contains("\"claude-") && compact.contains("\"models\""))
}

fn is_catalog_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "published-floor.json"
        || (lower.ends_with("-cc.json") && lower.len() > "-cc.json".len())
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
                    (AuditContext::ModelCatalog, json) if is_catalog_file(json) => {
                        audit.catalog_json_count = audit.catalog_json_count.saturating_add(1);
                        if audit.catalog_reads < MAX_CATALOG_READS {
                            audit.catalog_reads = audit.catalog_reads.saturating_add(1);
                            audit.catalog_strong |= catalog_is_strong(&entry_path);
                        }
                        true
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
}
