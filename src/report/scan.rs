//! Scan reporting: a stable JSON document and human-readable text.
//!
//! The JSON shape is versioned by the envelope's `schema_version` and is built
//! from explicit DTOs. Internal scanner structs are never serialized directly,
//! so refactoring the engine cannot silently change the automation contract.

use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;

use crate::core::scan::{DirectorySummary, ScanSummary, ScanWarning};
use crate::platform::VolumeInfo;
use crate::report::format_bytes;
use crate::time::format_rfc3339_millis;

/// Everything the `scan` command reports.
#[derive(Debug, Clone)]
pub struct ScanReport {
    /// Traversal result.
    pub summary: ScanSummary,
    /// Volumes discovered on the host.
    pub volumes: Vec<VolumeInfo>,
}

/// Machine-readable scan document.
#[derive(Debug, Clone, Serialize)]
pub struct ScanJson {
    /// Absolute root that was scanned.
    pub root: String,
    /// Whether traversal stopped early.
    pub cancelled: bool,
    /// RFC 3339 start timestamp.
    pub started_at: String,
    /// RFC 3339 finish timestamp.
    pub finished_at: String,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Effective traversal limits.
    pub limits: LimitsJson,
    /// Aggregate totals.
    pub totals: TotalsJson,
    /// Bounded-work diagnostics.
    pub diagnostics: DiagnosticsJson,
    /// Largest directories, largest first.
    pub top_directories: Vec<DirectoryJson>,
    /// Volumes with capacity information.
    pub volumes: Vec<VolumeJson>,
    /// Retained warnings.
    pub warnings: Vec<WarningJson>,
    /// Whether warnings were dropped by the retention cap.
    pub warnings_truncated: bool,
}

/// Traversal limits actually used.
#[derive(Debug, Clone, Serialize)]
pub struct LimitsJson {
    /// Requested maximum depth.
    pub max_depth: u32,
    /// Deepest depth reached.
    pub max_observed_depth: u32,
    /// Worker count.
    pub concurrency: usize,
}

/// Aggregate scan totals. All sizes are bytes.
#[derive(Debug, Clone, Serialize)]
pub struct TotalsJson {
    /// Regular files counted.
    pub files: u64,
    /// Directories processed including the root.
    pub directories: u64,
    /// Sum of apparent file sizes (secondary; identity/compatibility).
    pub apparent_bytes: u64,
    /// Sum of allocated blocks, `null` when unavailable.
    pub allocated_bytes: Option<u64>,
    /// Primary reporting size: allocated when available, else apparent.
    pub primary_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Apparent bytes of multi-link files (shared data).
    pub shared_apparent_bytes: u64,
    /// Allocated bytes of multi-link files when all were reported.
    pub shared_allocated_bytes: Option<u64>,
    /// Duplicate hard-link bytes omitted from the primary total.
    pub duplicate_apparent_bytes: u64,
    /// Duplicate hard-link allocated bytes omitted, when all were reported.
    pub duplicate_allocated_bytes: Option<u64>,
    /// Whether the bounded hard-link set filled up.
    pub hardlink_tracking_truncated: bool,
    /// Whether apparent size is far above allocated size.
    pub sparse: bool,
    /// Non-fatal problems.
    pub errors: u64,
    /// Symlinks not followed.
    pub symlinks_skipped: u64,
    /// Special files skipped.
    pub special_skipped: u64,
    /// Directories on another filesystem not entered.
    pub mount_boundaries_skipped: u64,
    /// Directories not entered because of the depth limit.
    pub depth_limited: u64,
}

/// Bounded-work diagnostics: proves that traversal buffering does not scale
/// with directory fan-out.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsJson {
    /// Deepest local frame stack on any worker.
    pub max_local_stack: u32,
    /// High-water mark of the shared work queue.
    pub max_queue_len: u32,
    /// Capacity of the shared work queue.
    pub queue_capacity: u32,
}

/// One directory in the ranking.
#[derive(Debug, Clone, Serialize)]
pub struct DirectoryJson {
    /// Absolute path.
    pub path: String,
    /// Depth below the root.
    pub depth: u32,
    /// Apparent bytes below the directory (secondary).
    pub apparent_bytes: u64,
    /// Allocated bytes below the directory, when available.
    pub allocated_bytes: Option<u64>,
    /// Primary reporting size: allocated when available, else apparent.
    pub primary_bytes: u64,
    /// `allocated` or `apparent`.
    pub size_basis: &'static str,
    /// Whether apparent size is far above allocated size.
    pub sparse: bool,
    /// Files below the directory.
    pub files: u64,
    /// Directories below the directory.
    pub directories: u64,
}

/// One volume.
#[derive(Debug, Clone, Serialize)]
pub struct VolumeJson {
    /// Mount point or drive root.
    pub root: String,
    /// Device or label.
    pub name: Option<String>,
    /// Filesystem type.
    pub fs_type: Option<String>,
    /// Total capacity.
    pub total_bytes: u64,
    /// Unallocated bytes.
    pub free_bytes: u64,
    /// Bytes available to the current user.
    pub available_bytes: u64,
    /// Used bytes.
    pub used_bytes: u64,
    /// Integer percentage used.
    pub used_percent: u32,
    /// Whether mounted read-only.
    pub read_only: bool,
    /// Whether removable, where known.
    pub removable: Option<bool>,
}

/// One retained warning.
#[derive(Debug, Clone, Serialize)]
pub struct WarningJson {
    /// Affected path.
    pub path: String,
    /// Stable category identifier.
    pub kind: &'static str,
    /// Human-readable detail.
    pub message: String,
}

impl ScanReport {
    /// Build the JSON DTO.
    #[must_use]
    pub fn to_json(&self) -> ScanJson {
        let summary = &self.summary;
        ScanJson {
            root: summary.root.display().to_string(),
            cancelled: summary.cancelled,
            started_at: format_rfc3339_millis(summary.started_unix_ms),
            finished_at: format_rfc3339_millis(summary.finished_unix_ms),
            duration_ms: summary.duration_ms,
            limits: LimitsJson {
                max_depth: summary.max_depth,
                max_observed_depth: summary.max_observed_depth,
                concurrency: summary.concurrency,
            },
            totals: TotalsJson {
                files: summary.files,
                directories: summary.directories,
                apparent_bytes: summary.apparent_bytes,
                allocated_bytes: summary.allocated_bytes,
                primary_bytes: summary.primary_bytes(),
                size_basis: crate::core::scan::size_basis(summary.allocated_bytes),
                shared_apparent_bytes: summary.shared_apparent_bytes,
                shared_allocated_bytes: summary.shared_allocated_bytes,
                duplicate_apparent_bytes: summary.duplicate_apparent_bytes,
                duplicate_allocated_bytes: summary.duplicate_allocated_bytes,
                hardlink_tracking_truncated: summary.hardlink_tracking_truncated,
                sparse: summary.is_sparse(),
                errors: summary.errors,
                symlinks_skipped: summary.symlinks_skipped,
                special_skipped: summary.special_skipped,
                mount_boundaries_skipped: summary.mount_boundaries_skipped,
                depth_limited: summary.depth_limited,
            },
            diagnostics: DiagnosticsJson {
                max_local_stack: summary.max_local_stack,
                max_queue_len: summary.max_queue_len,
                queue_capacity: summary.queue_capacity,
            },
            top_directories: summary.top_directories.iter().map(directory_json).collect(),
            volumes: self.volumes.iter().map(volume_json).collect(),
            warnings: summary.warnings.iter().map(warning_json).collect(),
            warnings_truncated: summary.warnings_truncated(),
        }
    }
}

fn directory_json(directory: &DirectorySummary) -> DirectoryJson {
    DirectoryJson {
        path: directory.path.display().to_string(),
        depth: directory.depth,
        apparent_bytes: directory.apparent_bytes,
        allocated_bytes: directory.allocated_bytes,
        primary_bytes: directory.primary_bytes(),
        size_basis: crate::core::scan::size_basis(directory.allocated_bytes),
        sparse: directory.is_sparse(),
        files: directory.files,
        directories: directory.directories,
    }
}

fn volume_json(volume: &VolumeInfo) -> VolumeJson {
    VolumeJson {
        root: volume.root.display().to_string(),
        name: volume.name.clone(),
        fs_type: volume.fs_type.clone(),
        total_bytes: volume.total_bytes,
        free_bytes: volume.free_bytes,
        available_bytes: volume.available_bytes,
        used_bytes: volume.used_bytes,
        used_percent: volume.used_percent(),
        read_only: volume.read_only,
        removable: volume.removable,
    }
}

fn warning_json(warning: &ScanWarning) -> WarningJson {
    WarningJson {
        path: warning.path.display().to_string(),
        kind: warning.kind.as_str(),
        message: warning.message.clone(),
    }
}

/// Render the human-readable scan summary.
#[must_use]
#[allow(clippy::too_many_lines)] // linear report layout, splitting hurts readability
pub fn format_scan(report: &ScanReport, top_limit: usize) -> String {
    let summary = &report.summary;
    let mut text = String::new();

    let _ignored = writeln!(text, "CleanForge scan");
    let _ignored = writeln!(text, "  root               {}", summary.root.display());
    let _ignored = writeln!(
        text,
        "  status             {}",
        if summary.cancelled {
            "cancelled (partial results)"
        } else {
            "complete"
        }
    );
    let _ignored = writeln!(
        text,
        "  duration           {}",
        format_duration(summary.duration_ms)
    );
    let _ignored = writeln!(text, "  files              {}", summary.files);
    let _ignored = writeln!(text, "  directories        {}", summary.directories);
    match summary.allocated_bytes {
        Some(bytes) => {
            let _ignored = writeln!(
                text,
                "  on-disk size       {} allocated (primary)",
                format_bytes(bytes)
            );
            let _ignored = writeln!(
                text,
                "  apparent size      {} (secondary)",
                format_bytes(summary.apparent_bytes)
            );
        }
        None => {
            let _ignored = writeln!(
                text,
                "  on-disk size       {} apparent (allocation unavailable)",
                format_bytes(summary.apparent_bytes)
            );
        }
    }
    if summary.shared_apparent_bytes > 0 {
        let _ignored = writeln!(
            text,
            "  shared hard links  {} apparent; excluded from candidate estimates",
            format_bytes(summary.shared_apparent_bytes)
        );
    }
    if summary.duplicate_apparent_bytes > 0 {
        let _ignored = writeln!(
            text,
            "  deduplicated       {} apparent counted once",
            format_bytes(summary.duplicate_apparent_bytes)
        );
    }
    if summary.hardlink_tracking_truncated {
        let _ignored = writeln!(
            text,
            "  warning            hard-link tracking limit reached; totals may count some shared data more than once"
        );
    }
    if summary.is_sparse() {
        let _ignored = writeln!(
            text,
            "  sparse warning     apparent size is much larger than allocated size; allocated is used for reporting"
        );
    }
    let _ignored = writeln!(
        text,
        "  depth              {} reached (limit {})",
        summary.max_observed_depth, summary.max_depth
    );
    let _ignored = writeln!(text, "  symlinks skipped   {}", summary.symlinks_skipped);
    let _ignored = writeln!(
        text,
        "  mount boundaries   {} not crossed",
        summary.mount_boundaries_skipped
    );
    let _ignored = writeln!(text, "  warnings           {}", summary.errors);
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Volumes");
    if report.volumes.is_empty() {
        let _ignored = writeln!(text, "  (no volumes reported by the platform)");
    } else {
        for volume in &report.volumes {
            let _ignored = writeln!(
                text,
                "  {:<20} {:<8} {:>10} total  {:>10} used  {:>10} free",
                truncate(&volume.root.display().to_string(), 20),
                volume.fs_type.as_deref().unwrap_or("-"),
                format_bytes(volume.total_bytes),
                format_bytes(volume.used_bytes),
                format_bytes(volume.available_bytes)
            );
        }
    }
    let _ignored = writeln!(text);

    let _ignored = writeln!(text, "Largest directories");
    if summary.top_directories.is_empty() {
        let _ignored = writeln!(text, "  (no directories below the scan root)");
    } else {
        for (index, directory) in summary.top_directories.iter().take(top_limit).enumerate() {
            let note = if directory.is_sparse() {
                format!(
                    "  [sparse: {} apparent]",
                    format_bytes(directory.apparent_bytes)
                )
            } else {
                String::new()
            };
            let _ignored = writeln!(
                text,
                "  {:>2}. {:>10}{}  {}",
                index + 1,
                format_bytes(directory.primary_bytes()),
                note,
                directory.path.display()
            );
        }
        if summary.top_directories.len() > top_limit {
            let _ignored = writeln!(
                text,
                "      ... {} more (use --top to show more)",
                summary.top_directories.len() - top_limit
            );
        }
    }

    if !summary.warnings.is_empty() {
        let _ignored = writeln!(text);
        let _ignored = writeln!(text, "Warnings");
        for warning in summary.warnings.iter().take(10) {
            let _ignored = writeln!(
                text,
                "  [{}] {}: {}",
                warning.kind.as_str(),
                warning.path.display(),
                warning.message
            );
        }
        if summary.warnings_truncated() {
            let _ignored = writeln!(
                text,
                "  ... {} warnings not shown",
                summary.errors - u64::try_from(summary.warnings.len()).unwrap_or(0)
            );
        }
    }

    text
}

fn format_duration(millis: u64) -> String {
    if millis < 1_000 {
        format!("{millis} ms")
    } else {
        let seconds = millis / 1_000;
        let remainder = millis % 1_000;
        format!("{seconds}.{remainder:03} s")
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut truncated: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    truncated.push('…');
    truncated
}

/// Render a single warning line for diagnostics.
#[must_use]
pub fn format_warning(warning: &ScanWarning) -> String {
    format!(
        "[{}] {}: {}",
        warning.kind.as_str(),
        warning.path.display(),
        warning.message
    )
}

/// Whether a path is the volume root that contains it, used by tests.
#[must_use]
pub fn is_volume_root(path: &Path, volume: &VolumeInfo) -> bool {
    path == volume.root
}

#[cfg(test)]
mod tests {
    use super::{ScanReport, format_duration, format_scan, truncate};
    use crate::core::scan::{
        CancellationToken, DirectorySummary, NoopSink, ScanRequest, ScanWarning, ScanWarningKind,
    };
    use crate::platform::{self, VolumeInfo};
    use std::path::PathBuf;

    fn report() -> ScanReport {
        let dir = tempfile::tempdir().expect("temp dir");
        let request = ScanRequest::new(dir.path());
        let summary = crate::scanner::scan(
            platform::current().as_ref(),
            &request,
            &NoopSink,
            &CancellationToken::new(),
        )
        .expect("scan");
        ScanReport {
            summary,
            volumes: vec![VolumeInfo {
                root: PathBuf::from("/"),
                name: Some("/dev/root".to_owned()),
                fs_type: Some("ext4".to_owned()),
                total_bytes: 1_000,
                free_bytes: 400,
                available_bytes: 300,
                used_bytes: 600,
                read_only: false,
                removable: None,
            }],
        }
    }

    #[test]
    fn json_carries_every_documented_field() {
        let mut report = report();
        report.summary.files = 3;
        report.summary.apparent_bytes = 9;
        report.summary.top_directories.push(DirectorySummary {
            path: PathBuf::from("/tmp/x"),
            depth: 1,
            apparent_bytes: 9,
            allocated_bytes: Some(8),
            files: 3,
            directories: 0,
        });
        report.summary.errors = 1;
        report.summary.warnings.push(ScanWarning {
            path: PathBuf::from("/tmp/bad"),
            kind: ScanWarningKind::PermissionDenied,
            message: "denied".to_owned(),
        });

        let json = serde_json::to_value(report.to_json()).expect("serialize");
        assert_eq!(json["root"], report.summary.root.display().to_string());
        assert_eq!(json["totals"]["files"], 3);
        assert_eq!(json["totals"]["apparent_bytes"], 9);
        assert_eq!(json["top_directories"][0]["apparent_bytes"], 9);
        assert_eq!(json["volumes"][0]["used_percent"], 60);
        assert!(json["diagnostics"]["max_local_stack"].is_u64());
        assert!(json["diagnostics"]["max_queue_len"].is_u64());
        assert!(json["diagnostics"]["queue_capacity"].is_u64());
        assert_eq!(json["warnings"][0]["kind"], "permission_denied");
        assert_eq!(json["warnings_truncated"], false);
        assert!(json["started_at"].is_string());
        assert!(json["finished_at"].is_string());
    }

    #[test]
    fn json_marked_cancelled_when_summary_says_so() {
        let mut report = report();
        report.summary.cancelled = true;
        assert!(report.to_json().cancelled);
    }

    #[test]
    fn text_output_includes_the_important_sections() {
        let text = format_scan(&report(), 10);
        assert!(text.contains("CleanForge scan"));
        assert!(text.contains("Volumes"));
        assert!(text.contains("Largest directories"));
        assert!(text.contains("apparent size"));
    }

    #[test]
    fn duration_formatting_is_stable() {
        assert_eq!(format_duration(0), "0 ms");
        assert_eq!(format_duration(999), "999 ms");
        assert_eq!(format_duration(1_000), "1.000 s");
        assert_eq!(format_duration(12_345), "12.345 s");
    }

    #[test]
    fn truncation_keeps_short_values() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 4), "abc…");
    }
}
