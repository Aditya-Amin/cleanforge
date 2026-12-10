//! `OpenCode` application adapter.
//!
//! `OpenCode` stores four application-specific locations on Linux:
//!
//! * `$XDG_CACHE_HOME/opencode` (or `~/.cache/opencode`) — regenerable model
//!   metadata and downloaded helper binaries;
//! * `$XDG_DATA_HOME/opencode` (or `~/.local/share/opencode`) — sessions,
//!   messages, project metadata, tool output, snapshots, authentication and the
//!   SQLite database with its WAL/SHM sidecars;
//! * `$XDG_STATE_HOME/opencode` (or `~/.local/state/opencode`) — prompt history,
//!   locks and PTY state;
//! * `$XDG_CONFIG_HOME/opencode` (or `~/.config/opencode`) — configuration,
//!   plugins and credentials.
//!
//! Only the cache root can become planning-eligible, and only when its
//! `OpenCode`-specific layout is verified. The data, state and configuration
//! roots are always reported as protected; sessions, history and databases are
//! never cleanup candidates. No database is opened, moved or modified.
//!
//! The cache layout observed on `OpenCode` v2.4.2 is `models.json`, temporary
//! `models.json.*.tmp` downloads, and `bin/` containing the `rg` helper and
//! versioned `opencode-pty/<version>-<hash>/` directories. A directory merely
//! named `opencode` is not accepted.
//!
//! Eligibility requires a complete, bounded-memory traversal of the cache tree:
//! every entry in the allowed layout is classified, and unknown or protected
//! entries anywhere downgrade the candidate. The audit holds one directory
//! iterator per depth level (maximum depth 8); a deeper tree is review-required.
//! `models.json` prefix validation is supporting evidence only; automatic
//! planning also requires the versioned helper layout.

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

/// Maximum prefix read from `models.json` to confirm it is JSON.
const MAX_MODELS_PREFIX_BYTES: u64 = 4 * 1024;
/// Maximum depth of the complete cache audit.
const MAX_AUDIT_DEPTH: usize = 8;
/// Maximum names retained as evidence per audit category.
const MAX_AUDIT_EVIDENCE_NAMES: usize = 16;

/// Which protected `OpenCode` root is being reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataKind {
    /// Sessions, messages, project metadata, databases and authentication.
    Data,
    /// Prompt history, locks and PTY state.
    State,
    /// Configuration, plugins and credentials.
    Config,
}

impl DataKind {
    /// Stable identifier used in evidence.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::State => "state",
            Self::Config => "config",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Data => {
                "OpenCode application data (sessions, messages, project metadata, tool output, authentication and SQLite databases)"
            }
            Self::State => "OpenCode state (prompt history, locks and PTY state)",
            Self::Config => "OpenCode configuration, plugins and credentials",
        }
    }
}

/// Build an `OpenCode` cache candidate.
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
    let bin_strong = audit.pty && audit.pty_versions > 0;
    // A JSON prefix is one piece of evidence, not proof. Automatic planning
    // requires the OpenCode-specific versioned helper layout.
    let strong = bin_strong;

    let mut evidence = vec![
        origin_evidence(located.origin, "OpenCode cache"),
        Evidence::new(
            EvidenceKind::Structure,
            "OpenCode cache root; every entry was classified by a complete bounded-memory traversal",
        ),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::Structure,
            "candidate covers only the OpenCode cache root; sessions, history, databases, authentication, logs and configuration are protected and outside this candidate",
        ),
        Evidence::new(
            EvidenceKind::Structure,
            format!(
                "complete cache audit: {} known file(s), {} known directory(ies)",
                audit.known_files, audit.known_dirs
            ),
        ),
    ];

    if audit.models_present {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            if audit.models_valid {
                "models.json is a JSON model index"
            } else {
                "models.json prefix is not a JSON object or array"
            },
        ));
    }
    if audit.temporary_models > 0 {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "temporary model download files present: {}",
                audit.temporary_models
            ),
        ));
    }
    if audit.bin_present {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!(
                "bin contains ripgrep: {}, opencode-pty: {}, versioned PTY helpers: {}",
                audit.rg, audit.pty, audit.pty_versions
            ),
        ));
    }
    if !strong {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            if audit.models_present {
                "models.json alone is not sufficient proof; the versioned OpenCode helper layout was not verified"
            } else {
                "no recognized OpenCode cache layout was fully verified"
            },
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
        || !audit.fingerprint_available
        || (audit.models_present && !audit.models_valid);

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
            "Verified OpenCode cache (model index and helper binaries); regenerable"
        }
        CleanupEligibility::Protected => {
            "OpenCode cache location; protected application data prevents cleanup"
        }
        CleanupEligibility::ReviewRequired => {
            "OpenCode cache location; layout or content evidence requires review"
        }
    };

    outcome.push_with_audit_fingerprint(
        CandidateDraft {
            path: path.to_path_buf(),
            category: CandidateCategory::OpenCodeCache,
            source: CandidateSource::OpenCode,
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

/// Build a protected `OpenCode` data, state or configuration candidate.
///
/// These roots are reported for visibility and size accounting only. They are
/// never planning-eligible; no database, WAL, SHM, journal, session, message,
/// history or configuration file is moved or modified.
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
        origin_evidence(located.origin, "OpenCode application storage"),
        Evidence::new(EvidenceKind::Structure, kind.description()),
        size_evidence(summary),
        Evidence::new(
            EvidenceKind::ProtectedContent,
            "OpenCode application data is protected; sessions, messages, history, databases, SQLite sidecars, credentials and configuration are never cleanup candidates",
        ),
    ];

    if !markers.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKind::Structure,
            format!("recognized OpenCode markers: {}", summarize_names(&markers)),
        ));
    }
    if kind == DataKind::Data
        && markers
            .iter()
            .any(|name| name.to_ascii_lowercase().contains(".db"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "SQLite database or sidecar present; P4 does not move, modify or vacuum it",
        ));
    }
    if kind == DataKind::Data
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("auth.json"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "authentication data present",
        ));
    }
    if kind == DataKind::State
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("prompt-history.jsonl"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "prompt history present; never a cleanup candidate",
        ));
    }
    if kind == DataKind::Config
        && markers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("opencode.jsonc"))
    {
        evidence.push(Evidence::new(
            EvidenceKind::ProtectedContent,
            "configuration present; protected",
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
        category: CandidateCategory::OpenCodeData,
        source: CandidateSource::OpenCode,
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

fn models_prefix_valid(path: &Path) -> bool {
    let Some(file) = verify::open_regular(path) else {
        return false;
    };
    let mut buffer = Vec::new();
    if file
        .take(MAX_MODELS_PREFIX_BYTES)
        .read_to_end(&mut buffer)
        .is_err()
    {
        return false;
    }
    let text = String::from_utf8_lossy(&buffer);
    let trimmed = text.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

fn is_temporary_models_file(name: &str) -> bool {
    name.starts_with("models.json.")
        && Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tmp"))
}

fn is_versioned_helper_dir(name: &str) -> bool {
    let Some((version, suffix)) = name.split_once('-') else {
        return false;
    };
    if suffix.is_empty()
        || !suffix
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return false;
    }
    let mut parts = version.split('.');
    let (Some(major), Some(minor), Some(patch)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [major, minor, patch]
        .iter()
        .all(|part| !part.is_empty() && part.chars().all(|character| character.is_ascii_digit()))
}

fn is_opencode_protected_name(name: &str) -> bool {
    if verify::is_protected_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    matches!(
        lower.as_str(),
        "auth.json"
            | "opencode.db"
            | "opencode.db-wal"
            | "opencode.db-shm"
            | "opencode.db-journal"
            | "opencode-next.db"
            | "opencode-next.db-wal"
            | "opencode-next.db-shm"
            | "opencode-next.db-journal"
            | "session"
            | "sessions"
            | "history"
            | "messages"
            | "project"
            | "projects"
            | "repos"
            | "shell"
            | "snapshot"
            | "snapshots"
            | "tool-output"
            | "log"
            | "logs"
            | "pty"
            | "locks"
            | "kv.json"
            | "model.json"
            | "prompt-history.jsonl"
            | "service.json"
            | "opencode.json"
            | "opencode.jsonc"
            | "opencode.jsonc.backup"
            | "opencode.jsonc.bak"
            | "cli.json"
            | "config.json"
            | "node_modules"
    ) || Path::new(&lower)
        .extension()
        .is_some_and(|extension| matches!(extension.to_str(), Some("log" | "jsonl")))
}

/// Result of a complete, depth-first audit of the cache tree.
///
/// The traversal holds one open directory iterator per depth level, so memory
/// is bounded by the audit depth rather than by entry count. Every entry in an
/// allowed subtree is classified; unknown entries stop eligibility instead of
/// being sampled.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent audit signals
struct CacheAudit {
    models_present: bool,
    models_valid: bool,
    temporary_models: usize,
    bin_present: bool,
    rg: bool,
    pty: bool,
    pty_versions: usize,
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
    Bin,
    Pty,
    Version,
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
            // Stop reading a directory that cannot be read further.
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
            if is_opencode_protected_name(&name) {
                record_name(&mut audit.protected, &mut audit.protected_count, relative);
            } else {
                let next_context = match (context, name.as_str()) {
                    (AuditContext::Root, "bin") => {
                        audit.bin_present = true;
                        audit.known_dirs = audit.known_dirs.saturating_add(1);
                        Some(AuditContext::Bin)
                    }
                    (AuditContext::Bin, "opencode-pty") => {
                        audit.pty = true;
                        audit.known_dirs = audit.known_dirs.saturating_add(1);
                        Some(AuditContext::Pty)
                    }
                    (AuditContext::Pty, version) if is_versioned_helper_dir(version) => {
                        audit.pty_versions = audit.pty_versions.saturating_add(1);
                        audit.known_dirs = audit.known_dirs.saturating_add(1);
                        Some(AuditContext::Version)
                    }
                    _ => {
                        record_name(&mut audit.unknown, &mut audit.unknown_count, relative);
                        None
                    }
                };
                if let Some(next_context) = next_context {
                    if stack.len() > MAX_AUDIT_DEPTH {
                        audit.depth_limited = true;
                    } else {
                        match std::fs::read_dir(entry.path()) {
                            Ok(child_entries) => {
                                // Push the parent first, then the child: the
                                // child is processed next, so sibling frames do
                                // not accumulate.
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
            if is_opencode_protected_name(&name) {
                record_name(&mut audit.protected, &mut audit.protected_count, relative);
            } else {
                let known = match (context, name.as_str()) {
                    (AuditContext::Root, "models.json") => {
                        audit.models_present = true;
                        audit.models_valid = models_prefix_valid(&entry.path());
                        true
                    }
                    (AuditContext::Root, temporary) if is_temporary_models_file(temporary) => {
                        audit.temporary_models = audit.temporary_models.saturating_add(1);
                        true
                    }
                    (AuditContext::Bin, "rg") => {
                        audit.rg = true;
                        true
                    }
                    (AuditContext::Version, "opencode-pty") => true,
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
        DataKind::Data => matches!(
            lower.as_str(),
            "opencode.db"
                | "opencode.db-wal"
                | "opencode.db-shm"
                | "opencode.db-journal"
                | "opencode-next.db"
                | "opencode-next.db-wal"
                | "opencode-next.db-shm"
                | "opencode-next.db-journal"
                | "auth.json"
                | "log"
                | "repos"
                | "shell"
                | "snapshot"
                | "tool-output"
                | "session"
                | "sessions"
                | "history"
                | "messages"
                | "project"
                | "projects"
        ),
        DataKind::State => matches!(
            lower.as_str(),
            "prompt-history.jsonl" | "kv.json" | "model.json" | "locks" | "pty" | "latest"
        ),
        DataKind::Config => matches!(
            lower.as_str(),
            "opencode.json"
                | "opencode.jsonc"
                | "opencode.jsonc.backup"
                | "opencode.jsonc.bak"
                | "cli.json"
                | "service.json"
                | "package.json"
                | "package-lock.json"
                | "node_modules"
                | "commands"
                | "skills"
                | "plugins"
                | "themes"
                | "agents"
                | "tools"
        ),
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

    #[test]
    fn models_only_cache_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::OpenCodeCache);
        assert_eq!(candidate.application, Some(CandidateApplication::OpenCode));
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("models.json"))
        );
    }

    #[test]
    fn bin_helpers_are_planning_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("bin/rg"), b"rg");
        write(
            &dir.path()
                .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
            b"helper",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("versioned PTY helpers"))
        );
    }

    #[test]
    fn opencode_pty_alone_is_planning_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(
            &dir.path()
                .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
            b"helper",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    fn write_version(cache: &Path, index: usize, extra: Option<&str>) {
        let version = format!("0.6.{index}-{index:016x}");
        let base = cache.join(format!("bin/opencode-pty/{version}"));
        write(&base.join("opencode-pty"), b"bin");
        if let Some(name) = extra {
            write(&base.join(name), b"extra");
        }
    }

    #[test]
    fn many_known_versions_remain_planning_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("bin/rg"), b"rg");
        for index in 0..1_100 {
            write_version(dir.path(), index, None);
        }

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Low);
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
    }

    #[test]
    fn protected_file_beyond_the_old_sample_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("bin/rg"), b"rg");
        for index in 0..1_100 {
            let extra = (index == 1_099).then_some("auth.json");
            write_version(dir.path(), index, extra);
        }

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
    }

    #[test]
    fn unknown_file_beyond_the_old_sample_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("bin/rg"), b"rg");
        for index in 0..1_100 {
            let extra = (index == 1_099).then_some("user-data.bin");
            write_version(dir.path(), index, extra);
        }

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn unknown_entry_beyond_the_old_sample_depth_is_not_eligible() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
        write(
            &dir.path()
                .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
            b"bin",
        );
        write(
            &dir.path()
                .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/nested/auth.json"),
            b"{}",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn temporary_model_downloads_are_recognized() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
        write(
            &dir.path().join("models.json.625584.1794157095551.tmp"),
            b"temp",
        );
        write(&dir.path().join("bin/rg"), b"rg");
        write(
            &dir.path()
                .join("bin/opencode-pty/0.6.0-3a781ac5ff8bc189/opencode-pty"),
            b"bin",
        );

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.eligibility, CleanupEligibility::PlanningEligible);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("temporary model download"))
        );
    }

    #[test]
    fn unknown_top_level_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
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
    fn unknown_bin_layout_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
        write(&dir.path().join("bin/unknown-helper"), b"x");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn invalid_models_json_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), b"not-json");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn protected_cache_content_is_protected() {
        for name in [
            "auth.json",
            "opencode.db",
            "opencode.db-wal",
            "sessions",
            "history",
            "node_modules",
            ".env.local",
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            write(&dir.path().join("models.json"), br#"{"models":[]}"#);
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

    #[cfg(unix)]
    #[test]
    fn symlinked_cache_entries_require_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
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
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
        let _socket = UnixListener::bind(dir.path().join("socket")).expect("socket");

        let outcome = cache_candidate(&located(dir.path()), &summary(dir.path()));
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Review);
        assert_eq!(candidate.eligibility, CleanupEligibility::ReviewRequired);
    }

    #[test]
    fn truncated_top_level_listing_requires_review() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
        for index in 0..crate::discovery::verify::MAX_LISTED_ENTRIES + 5 {
            write(&dir.path().join(format!("file{index}")), b"x");
        }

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
        let outcome = cache_candidate(&located(dir.path()), &empty);
        assert!(outcome.candidates.is_empty());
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
    fn data_root_with_database_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("opencode.db"), b"sqlite");
        write(&dir.path().join("opencode.db-wal"), b"wal");
        write(&dir.path().join("opencode.db-shm"), b"shm");
        write(&dir.path().join("auth.json"), b"{}");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::Data);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.category, CandidateCategory::OpenCodeData);
        assert_eq!(candidate.application, Some(CandidateApplication::OpenCode));
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(candidate.eligibility, CleanupEligibility::Protected);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("SQLite"))
        );
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("authentication"))
        );
    }

    #[test]
    fn state_root_with_prompt_history_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("prompt-history.jsonl"), b"{}");
        write(&dir.path().join("kv.json"), b"{}");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::State);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("prompt history"))
        );
    }

    #[test]
    fn config_root_with_configuration_is_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("opencode.jsonc"), b"{}");
        write(&dir.path().join("node_modules/pkg/index.js"), b"x");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::Config);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| evidence.detail.contains("configuration"))
        );
    }

    #[test]
    fn unknown_application_state_is_still_protected() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("unrecognized-state"), b"x");

        let outcome = data_candidate(&located(dir.path()), &summary(dir.path()), DataKind::Data);
        let candidate = &outcome.candidates[0];
        assert_eq!(candidate.risk, CandidateRisk::Protected);
        assert_eq!(
            candidate.confidence,
            crate::core::candidate::CandidateConfidence::Medium
        );
    }

    #[test]
    fn empty_application_root_is_not_a_candidate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut empty = summary(dir.path());
        empty.apparent_bytes = 0;
        let outcome = data_candidate(&located(dir.path()), &empty, DataKind::Data);
        assert!(outcome.candidates.is_empty());
    }

    #[test]
    fn path_origin_is_carried_into_evidence() {
        let dir = tempfile::tempdir().expect("temp dir");
        write(&dir.path().join("models.json"), br#"{"models":[]}"#);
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
