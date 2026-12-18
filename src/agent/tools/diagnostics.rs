//! Filesystem and log diagnostics: the read-only core of the investigation.
//!
//! Every tool here resolves its path through [`ToolContext::resolve`] first,
//! so the roots, the protected-name lists and the traversal rules apply before
//! a single byte is opened. Reads are bounded by [`ToolLimits`]; nothing in
//! this module can write, move or delete anything.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::time::SystemTime;

use serde_json::json;

use super::{PermissionClass, Tool, ToolContext, ToolError, ToolInvocation};

/// Build the filesystem and log tools.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![
        fs_stat(),
        read_file(),
        list_directory(),
        read_log(),
        measure_directory(),
        claude_storage_summary(),
    ]
}

/// Outcome of a bounded recursive measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasureOutcome {
    /// Total apparent bytes of regular files (never symlink targets).
    pub bytes: u64,
    /// Regular files counted.
    pub files: u64,
    /// Subdirectories counted (excluding the root itself).
    pub dirs: u64,
    /// Immediate-child subtree bytes, largest first (`name`, `bytes`, `is_dir`).
    pub children: Vec<(String, u64, bool)>,
    /// Whether the entry/depth budget was hit (totals are partial).
    pub truncated: bool,
}

/// Entry budget for one measurement walk.
const MEASURE_BUDGET: usize = 20_000;
/// Depth budget below the measured root.
const MEASURE_MAX_DEPTH: usize = 5;

/// Recursively measure a directory tree: total apparent bytes, file and
/// folder counts, and per-immediate-child subtree totals (largest
/// first, at most 8). Bounded by entry budget and depth; symlinks are
/// never followed, and (on Unix) entries on another device/filesystem
/// are skipped, so a mount escape cannot inflate or leak the walk.
/// Returns `None` when `root` is not an existing directory.
#[must_use]
pub fn measure_tree(root: &std::path::Path) -> Option<MeasureOutcome> {
    let root_meta = fs::symlink_metadata(root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    let mut outcome = MeasureOutcome {
        bytes: 0,
        files: 0,
        dirs: 0,
        children: Vec::new(),
        truncated: false,
    };
    let mut seen = 0usize;
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        if seen >= MEASURE_BUDGET {
            outcome.truncated = true;
            break;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            let (bytes, files, dirs, truncated) = walk_subtree(
                &entry.path(),
                1,
                &mut seen,
                #[cfg(unix)]
                root_dev,
            );
            outcome.bytes = outcome.bytes.saturating_add(bytes);
            outcome.files = outcome.files.saturating_add(files);
            outcome.dirs = outcome.dirs.saturating_add(dirs).saturating_add(1);
            outcome.truncated = outcome.truncated || truncated;
            outcome.children.push((name, bytes, true));
        } else if kind.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if entry.metadata().is_ok_and(|meta| meta.dev() != root_dev) {
                    continue;
                }
            }
            if let Ok(meta) = entry.metadata() {
                let len = meta.len();
                outcome.bytes = outcome.bytes.saturating_add(len);
                outcome.files = outcome.files.saturating_add(1);
                outcome.children.push((name, len, false));
            }
        }
        seen = seen.saturating_add(1);
    }
    outcome
        .children
        .sort_by_key(|(_, bytes, _)| std::cmp::Reverse(*bytes));
    outcome.children.truncate(8);
    Some(outcome)
}

/// Returns `(bytes, files, dirs, truncated)` for a subtree.
fn walk_subtree(
    dir: &std::path::Path,
    depth: usize,
    seen: &mut usize,
    #[cfg(unix)] root_dev: u64,
) -> (u64, u64, u64, bool) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut truncated = depth > MEASURE_MAX_DEPTH;
    if truncated {
        return (0, 0, 0, true);
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0, 0, false);
    };
    for entry in entries.flatten() {
        if *seen >= MEASURE_BUDGET {
            truncated = true;
            break;
        }
        *seen = seen.saturating_add(1);
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            let (sub_bytes, sub_files, sub_dirs, sub_truncated) = walk_subtree(
                &entry.path(),
                depth + 1,
                seen,
                #[cfg(unix)]
                root_dev,
            );
            bytes = bytes.saturating_add(sub_bytes);
            files = files.saturating_add(sub_files);
            dirs = dirs.saturating_add(sub_dirs).saturating_add(1);
            truncated = truncated || sub_truncated;
        } else if kind.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if entry.metadata().is_ok_and(|meta| meta.dev() != root_dev) {
                    continue;
                }
            }
            if let Ok(meta) = entry.metadata() {
                bytes = bytes.saturating_add(meta.len());
                files = files.saturating_add(1);
            }
        }
    }
    (bytes, files, dirs, truncated)
}

/// `measure_directory` tool: recursive size measurement for one
/// validated directory (the `fs_stat` entry-size trap does not apply).
fn measure_directory() -> Tool {
    Tool::new(
        "measure_directory",
        "Recursively measure a directory: total bytes, file/folder counts and its largest immediate children. Bounded walk, never follows symlinks. Read-only.",
        json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": path_schema()
            }
        }),
        PermissionClass::ReadOnly,
        "Measuring a folder",
        |invocation, context| {
            use std::fmt::Write as _;
            let path = context.resolve(&path_argument(invocation)?)?;
            let outcome = measure_tree(&path).ok_or(ToolError::InvalidArguments(
                "that path is not a folder".to_owned(),
            ))?;
            let mut out = format!(
                "total: {} bytes ({} files, {} folders)\n",
                outcome.bytes, outcome.files, outcome.dirs
            );
            if !outcome.children.is_empty() {
                out.push_str("largest inside:\n");
                for (name, bytes, is_dir) in &outcome.children {
                    let _ignored = writeln!(
                        out,
                        "  {name}: {bytes} bytes{}",
                        if *is_dir { " (folder)" } else { "" }
                    );
                }
            }
            if outcome.truncated {
                out.push_str("(walk capped; totals are a lower bound)\n");
            }
            Ok(out)
        },
    )
}

/// Bounded read-only summary of Claude Code storage under a root:
/// session record files (`projects/**/*.jsonl`), the history file, and
/// the regenerable cache directory. Metadata only — contents are never
/// opened. Claude Code session storage is file-backed (JSONL), not
/// SQLite, so no database diagnostic is invented for it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClaudeStorage {
    /// Session record (.jsonl) files found under projects/.
    pub session_files: usize,
    /// Total bytes of those files.
    pub session_bytes: u64,
    /// `history.jsonl` bytes, when present.
    pub history_bytes: Option<u64>,
    /// Cache directory bytes (bounded walk).
    pub cache_bytes: u64,
    /// Whether any walk hit the entry budget.
    pub truncated: bool,
}

/// Locate `~/.claude` under the first root that has one and summarise it.
#[must_use]
pub fn summarize_claude_storage(roots: &[std::path::PathBuf]) -> Option<ClaudeStorage> {
    let claude_root = roots
        .iter()
        .map(|root| root.join(".claude"))
        .find(|candidate| candidate.is_dir())?;
    let mut summary = ClaudeStorage::default();
    let (files, bytes, truncated) = walk_limited(&claude_root.join("projects"), 2_000);
    summary.session_files = files;
    summary.session_bytes = bytes;
    summary.truncated = truncated;
    if let Ok(meta) = fs::metadata(claude_root.join("history.jsonl"))
        && meta.is_file()
    {
        summary.history_bytes = Some(meta.len());
    }
    let (_files, cache_bytes, cache_truncated) = walk_limited(&claude_root.join("cache"), 2_000);
    summary.cache_bytes = cache_bytes;
    summary.truncated = summary.truncated || cache_truncated;
    Some(summary)
}

/// Bounded recursive file count/byte walk (symlinks skipped, depth
/// and entry budget capped). With `jsonl_only`, only `.jsonl` files
/// count (Claude session records); otherwise every regular file counts
/// (cache trees).
fn walk_limited(dir: &std::path::Path, budget: usize) -> (usize, u64, bool) {
    let jsonl_only = dir.ends_with("projects");
    let (mut files, mut bytes, mut truncated) = (0usize, 0u64, false);
    walk_count(
        dir,
        0,
        budget,
        jsonl_only,
        &mut files,
        &mut bytes,
        &mut truncated,
    );
    (files, bytes, truncated)
}

fn walk_count(
    dir: &std::path::Path,
    depth: usize,
    budget: usize,
    jsonl_only: bool,
    files: &mut usize,
    bytes: &mut u64,
    truncated: &mut bool,
) {
    if depth > 3 || *truncated {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *files >= budget {
            *truncated = true;
            return;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            walk_count(
                &entry.path(),
                depth + 1,
                budget,
                jsonl_only,
                files,
                bytes,
                truncated,
            );
        } else if kind.is_file()
            && (!jsonl_only || entry.file_name().to_string_lossy().ends_with(".jsonl"))
            && let Ok(meta) = entry.metadata()
        {
            *files = files.saturating_add(1);
            *bytes = bytes.saturating_add(meta.len());
        }
    }
}

/// Deterministic evidence entries for the result screen (App enrichment).
#[must_use]
pub fn claude_diagnostic_entries(
    roots: &[std::path::PathBuf],
) -> Vec<crate::agent::report::EvidenceEntry> {
    use crate::agent::report::EvidenceEntry;
    let Some(summary) = summarize_claude_storage(roots) else {
        return Vec::new();
    };
    let mut entries = vec![EvidenceEntry {
        tool: "claude_storage".to_owned(),
        text: format!(
            "session files: {} ({} bytes)",
            summary.session_files, summary.session_bytes
        ),
    }];
    if let Some(history) = summary.history_bytes {
        entries.push(EvidenceEntry {
            tool: "claude_storage".to_owned(),
            text: format!("history file: {history} bytes"),
        });
    }
    entries.push(EvidenceEntry {
        tool: "claude_storage".to_owned(),
        text: format!("cache: {} bytes", summary.cache_bytes),
    });
    entries
}

/// `claude_storage_summary` tool.
fn claude_storage_summary() -> Tool {
    Tool::new(
        "claude_storage_summary",
        "Summarise Claude Code storage read-only: session record files, history file and cache sizes under ~/.claude. Metadata only, never contents. Claude sessions are file-backed (JSONL), not SQLite.",
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        PermissionClass::ReadOnly,
        "Checking Claude Code storage",
        |_invocation: &ToolInvocation, context: &ToolContext| {
            let summary =
                summarize_claude_storage(context.roots()).ok_or(ToolError::Unsupported)?;
            let mut out = format!(
                "session files: {} ({} bytes)\n",
                summary.session_files, summary.session_bytes
            );
            if let Some(history) = summary.history_bytes {
                use std::fmt::Write as _;
                let _ignored = writeln!(out, "history file: {history} bytes");
            }
            {
                use std::fmt::Write as _;
                let _ignored = writeln!(out, "cache: {} bytes", summary.cache_bytes);
            }
            if summary.truncated {
                out.push_str("(counts capped; storage is larger than this check walks)\n");
            }
            Ok(out)
        },
    )
}

/// `path` argument shared by every filesystem tool.
fn path_schema() -> serde_json::Value {
    json!({
        "type": "string",
        "description": "Absolute path to inspect",
        "maxLength": 4096
    })
}

fn path_argument(invocation: &ToolInvocation) -> Result<String, ToolError> {
    invocation
        .path_argument()
        .map(str::to_owned)
        .ok_or_else(|| ToolError::InvalidArguments("the `path` argument is required".to_owned()))
}

/// Tool that reports metadata about one path.
fn fs_stat() -> Tool {
    Tool::new(
        "fs_stat",
        "Report the type, size and last-modified age of a file or folder. Read-only.",
        json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {"path": path_schema()}
        }),
        PermissionClass::ReadOnly,
        "Checking a file or folder",
        |invocation, context| {
            let path = context.resolve(&path_argument(invocation)?)?;
            let metadata =
                fs::metadata(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            let kind = if metadata.is_dir() {
                "folder"
            } else if metadata.is_file() {
                "file"
            } else {
                "special"
            };
            Ok(format!(
                "path: {}\ntype: {}\nsize: {} bytes\nmodified: {}\n",
                path.display(),
                kind,
                metadata.len(),
                relative_age(metadata.modified().ok())
            ))
        },
    )
}

/// Tool that reads a bounded slice of a text file.
fn read_file() -> Tool {
    Tool::new(
        "read_file",
        "Read the beginning of a text file (logs, reports, manifests). Refuses binary files. Read-only.",
        json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": path_schema(),
                "max_bytes": {
                    "type": "integer",
                    "description": "How much to read at most; capped by CleanForge"
                }
            }
        }),
        PermissionClass::ReadOnly,
        "Reading a file",
        |invocation, context| {
            let path = context.resolve(&path_argument(invocation)?)?;
            let metadata =
                fs::metadata(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            if metadata.is_dir() {
                return Err(ToolError::InvalidArguments(
                    "that path is a folder; use list_directory instead".to_owned(),
                ));
            }
            let requested = invocation
                .arguments
                .get("max_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(context.limits().max_read_bytes);
            let limit = requested.min(context.limits().max_read_bytes);
            if metadata.len() > limit {
                return Err(ToolError::TooLarge { limit });
            }
            let mut file =
                fs::File::open(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            let mut buffer = Vec::new();
            (&mut file)
                .take(limit.saturating_add(1))
                .read_to_end(&mut buffer)
                .map_err(|source| ToolError::Io(source.to_string()))?;
            if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > limit {
                return Err(ToolError::TooLarge { limit });
            }
            if buffer.iter().take(8192).any(|byte| *byte == 0) {
                return Err(ToolError::Binary);
            }
            let text = String::from_utf8_lossy(&buffer);
            Ok(format!(
                "{} ({} bytes):\n{}",
                path.display(),
                buffer.len(),
                text
            ))
        },
    )
}

/// Tool that lists a folder, largest files first.
fn list_directory() -> Tool {
    Tool::new(
        "list_directory",
        "List the entries of a folder with sizes, largest first. Read-only.",
        json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": path_schema(),
                "limit": {"type": "integer", "description": "Maximum entries to return"}
            }
        }),
        PermissionClass::ReadOnly,
        "Listing a folder",
        |invocation, context| {
            let path = context.resolve(&path_argument(invocation)?)?;
            let metadata =
                fs::metadata(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            if !metadata.is_dir() {
                return Err(ToolError::InvalidArguments(
                    "that path is a file; use read_file instead".to_owned(),
                ));
            }
            let requested = invocation
                .arguments
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::try_from(context.limits().max_list_entries).unwrap_or(u64::MAX));
            let limit = usize::try_from(requested)
                .unwrap_or(usize::MAX)
                .min(context.limits().max_list_entries);

            let mut folders: Vec<String> = Vec::new();
            let mut files: Vec<(u64, String)> = Vec::new();
            let mut scanned = 0usize;
            let iteration_cap = limit.saturating_mul(4).max(1_000);
            let mut truncated = false;

            let entries =
                fs::read_dir(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            for entry in entries {
                if context.cancellation().is_cancelled() {
                    return Err(ToolError::Cancelled);
                }
                let entry = entry.map_err(|source| ToolError::Io(source.to_string()))?;
                scanned = scanned.saturating_add(1);
                if scanned > iteration_cap {
                    truncated = true;
                    break;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                match entry.metadata() {
                    Ok(metadata) if metadata.is_dir() => folders.push(name),
                    Ok(metadata) => files.push((metadata.len(), name)),
                    Err(_) => files.push((0, name)),
                }
            }

            folders.sort();
            files.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
            folders.truncate(limit);
            files.truncate(limit);

            let mut out = format!("folder: {}\n", path.display());
            for folder in &folders {
                let _ignored = writeln!(out, "  {folder}/");
            }
            for (size, name) in &files {
                let _ignored = writeln!(out, "  {name} — {size} bytes");
            }
            let _ignored = write!(
                out,
                "showing {} folder(s) and {} file(s)",
                folders.len(),
                files.len()
            );
            if truncated {
                out.push_str(" (the folder has more entries than this check returns)");
            }
            Ok(out)
        },
    )
}

/// Tool that tails a log file.
fn read_log() -> Tool {
    Tool::new(
        "read_log",
        "Read the last lines of a log file. Read-only.",
        json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": path_schema(),
                "lines": {"type": "integer", "description": "How many trailing lines to return"}
            }
        }),
        PermissionClass::ReadOnly,
        "Reading a log",
        |invocation, context| {
            let path = context.resolve(&path_argument(invocation)?)?;
            let metadata =
                fs::metadata(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            if metadata.is_dir() {
                return Err(ToolError::InvalidArguments(
                    "that path is a folder".to_owned(),
                ));
            }
            let requested = invocation
                .arguments
                .get("lines")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::try_from(context.limits().max_log_lines).unwrap_or(u64::MAX));
            let max_lines = usize::try_from(requested)
                .unwrap_or(usize::MAX)
                .min(context.limits().max_log_lines);

            let mut file =
                fs::File::open(&path).map_err(|source| ToolError::Io(source.to_string()))?;
            let window = context.limits().max_read_bytes;
            let start = metadata.len().saturating_sub(window);
            if start > 0 {
                file.seek(SeekFrom::Start(start))
                    .map_err(|source| ToolError::Io(source.to_string()))?;
            }
            let mut buffer = Vec::new();
            (&mut file)
                .take(window.saturating_add(1))
                .read_to_end(&mut buffer)
                .map_err(|source| ToolError::Io(source.to_string()))?;

            let text = String::from_utf8_lossy(&buffer);
            let lines: Vec<&str> = text.lines().collect();
            // A partial first line belongs to the byte before our window.
            let lines = if start > 0 && lines.len() > 1 {
                &lines[1..]
            } else {
                &lines[..]
            };
            let tail = &lines[lines.len().saturating_sub(max_lines)..];
            Ok(format!(
                "last {} line(s) of {}:\n{}",
                tail.len(),
                path.display(),
                tail.join("\n")
            ))
        },
    )
}

/// Describe how long ago a timestamp was, without pulling in a date crate.
fn relative_age(time: Option<SystemTime>) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    let Some(time) = time else {
        return "unknown".to_owned();
    };
    let Ok(elapsed) = SystemTime::now().duration_since(time) else {
        return "in the future".to_owned();
    };
    let seconds = elapsed.as_secs();
    if seconds < MINUTE {
        format!("{seconds} seconds ago")
    } else if seconds < HOUR {
        format!("{} minutes ago", seconds / MINUTE)
    } else if seconds < DAY {
        format!("{} hours ago", seconds / HOUR)
    } else if seconds < 30 * DAY {
        format!("{} days ago", seconds / DAY)
    } else if seconds < 365 * DAY {
        format!("{} months ago", seconds / (30 * DAY))
    } else {
        format!("{} years ago", seconds / (365 * DAY))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::time::Duration;

    use super::tools;
    use crate::agent::errors::ToolError;
    use crate::agent::hooks::PermissionDecision;
    use crate::agent::protocol::ToolCall;
    use crate::agent::redaction::Redactor;
    use crate::agent::tools::{ToolContext, ToolLimits, ToolRegistry};
    use crate::core::scan::CancellationToken;

    fn sandbox() -> (tempfile::TempDir, ToolContext, ToolRegistry) {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = ToolContext::new(
            vec![dir.path().to_path_buf()],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        (dir, context, registry)
    }

    fn call(name: &str, arguments: &serde_json::Value) -> ToolCall {
        ToolCall {
            id: "call-1".to_owned(),
            name: name.to_owned(),
            arguments: arguments.to_string(),
        }
    }

    fn run(
        registry: &ToolRegistry,
        context: &ToolContext,
        call: &ToolCall,
    ) -> Result<String, ToolError> {
        registry.execute(call, context, &PermissionDecision::Allow)
    }

    #[test]
    fn fs_stat_reports_metadata() {
        let (dir, context, registry) = sandbox();
        let file = dir.path().join("report.txt");
        fs::write(&file, "hello world").expect("write");
        let out = run(
            &registry,
            &context,
            &call(
                "fs_stat",
                &serde_json::json!({"path": file.display().to_string()}),
            ),
        )
        .expect("stat");
        assert!(out.contains("type: file"));
        assert!(out.contains("size: 11 bytes"));
        assert!(out.contains("modified:"));
    }

    #[test]
    fn read_file_reads_text_and_refuses_binary() {
        let (dir, context, registry) = sandbox();
        let text = dir.path().join("notes.txt");
        fs::write(&text, "line one\nline two\n").expect("write");
        let out = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": text.display().to_string()}),
            ),
        )
        .expect("read");
        assert!(out.contains("line one"));

        let binary = dir.path().join("blob.bin");
        fs::write(&binary, [0u8, 1, 2, 3, 0, 0]).expect("write");
        let outcome = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": binary.display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::Binary)));
    }

    #[test]
    fn read_file_refuses_oversized_files() {
        let (dir, context, registry) = sandbox();
        let big = dir.path().join("big.txt");
        fs::write(&big, vec![b'a'; 64 * 1024]).expect("write");
        let outcome = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": big.display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::TooLarge { .. })));
    }

    #[test]
    fn list_directory_lists_largest_first_and_bounds() {
        let (dir, context, registry) = sandbox();
        fs::write(dir.path().join("small.txt"), b"ab").expect("write");
        fs::write(dir.path().join("large.txt"), vec![b'x'; 4096]).expect("write");
        fs::create_dir(dir.path().join("sub")).expect("mkdir");
        let out = run(
            &registry,
            &context,
            &call(
                "list_directory",
                &serde_json::json!({"path": dir.path().display().to_string()}),
            ),
        )
        .expect("list");
        let large = out.find("large.txt").expect("large listed");
        let small = out.find("small.txt").expect("small listed");
        assert!(large < small, "largest file must come first: {out}");
        assert!(out.contains("sub/"));
        assert!(out.contains("showing"));
    }

    #[test]
    fn read_log_returns_the_tail() {
        let (dir, context, registry) = sandbox();
        let log = dir.path().join("app.log");
        let mut body = String::new();
        for index in 0..500 {
            let _ignored = writeln!(body, "entry {index}");
        }
        fs::write(&log, body).expect("write");
        let out = run(
            &registry,
            &context,
            &call(
                "read_log",
                &serde_json::json!({"path": log.display().to_string(), "lines": 5}),
            ),
        )
        .expect("log");
        assert!(out.contains("entry 499"));
        assert!(!out.contains("entry 0\n"), "only the tail is returned");
    }

    #[test]
    fn paths_outside_the_roots_are_refused() {
        let (_dir, context, registry) = sandbox();
        let outcome = run(
            &registry,
            &context,
            &call("fs_stat", &serde_json::json!({"path": "/etc/passwd"})),
        );
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));

        let outcome = run(
            &registry,
            &context,
            &call(
                "fs_stat",
                &serde_json::json!({"path": "/tmp/../etc/passwd"}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));

        let outcome = run(
            &registry,
            &context,
            &call("fs_stat", &serde_json::json!({"path": "relative/path"})),
        );
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));
    }

    #[test]
    fn protected_names_are_refused() {
        let (dir, context, registry) = sandbox();
        fs::write(dir.path().join("id_rsa"), "secret").expect("write");
        fs::write(dir.path().join("config.env"), "TOKEN=x").expect("write");
        let outcome = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": dir.path().join("id_rsa").display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));

        let outcome = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": dir.path().join("config.env").display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));
    }

    #[test]
    fn missing_paths_report_an_io_error_not_a_panic() {
        let (dir, context, registry) = sandbox();
        let outcome = run(
            &registry,
            &context,
            &call(
                "fs_stat",
                &serde_json::json!({"path": dir.path().join("absent.txt").display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::Io(_))));
    }

    #[test]
    fn wrong_kinds_are_reported_as_argument_errors() {
        let (dir, context, registry) = sandbox();
        let file = dir.path().join("a.txt");
        fs::write(&file, "x").expect("write");
        let outcome = run(
            &registry,
            &context,
            &call(
                "read_file",
                &serde_json::json!({"path": dir.path().display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::InvalidArguments(_))));

        let outcome = run(
            &registry,
            &context,
            &call(
                "list_directory",
                &serde_json::json!({"path": file.display().to_string()}),
            ),
        );
        assert!(matches!(outcome, Err(ToolError::InvalidArguments(_))));
    }

    #[test]
    fn relative_age_is_human_readable() {
        let now = std::time::SystemTime::now();
        assert_eq!(super::relative_age(Some(now)), "0 seconds ago");
        assert_eq!(
            super::relative_age(Some(now - Duration::from_mins(3))),
            "3 minutes ago"
        );
        assert_eq!(
            super::relative_age(Some(now - Duration::from_hours(50))),
            "2 days ago"
        );
        assert_eq!(super::relative_age(None), "unknown");
        assert_eq!(
            super::relative_age(Some(now + Duration::from_secs(60))),
            "in the future"
        );
    }

    #[test]
    fn claude_storage_summary_counts_session_files_without_contents() {
        let dir = tempfile::tempdir().expect("temp dir");
        let claude = dir.path().join(".claude");
        let projects = claude.join("projects").join("proj-a");
        std::fs::create_dir_all(&projects).expect("dirs");
        std::fs::write(projects.join("sess1.jsonl"), vec![b'x'; 100]).expect("write");
        std::fs::write(projects.join("sess2.jsonl"), vec![b'y'; 50]).expect("write");
        std::fs::write(projects.join("notes.txt"), vec![b'z'; 999]).expect("write");
        std::fs::write(claude.join("history.jsonl"), vec![b'h'; 25]).expect("write");
        let cache = claude.join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        std::fs::write(cache.join("changelog.md"), vec![b'c'; 10]).expect("write");

        let summary = super::summarize_claude_storage(&[dir.path().to_path_buf()])
            .expect("claude root found");
        assert_eq!(summary.session_files, 2);
        assert_eq!(summary.session_bytes, 150);
        assert_eq!(summary.history_bytes, Some(25));
        assert_eq!(summary.cache_bytes, 10);

        let entries = super::claude_diagnostic_entries(&[dir.path().to_path_buf()]);
        assert!(
            entries
                .iter()
                .any(|entry| entry.text.contains("session files: 2"))
        );
        assert!(entries.iter().all(|entry| entry.tool == "claude_storage"));
    }

    #[test]
    fn claude_storage_summary_is_unsupported_without_a_claude_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(super::summarize_claude_storage(&[dir.path().to_path_buf()]).is_none());
        assert_eq!(
            super::claude_diagnostic_entries(&[dir.path().to_path_buf()]),
            Vec::new()
        );
    }

    #[test]
    fn measure_tree_sums_recursively_and_skips_symlinks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("big");
        let nested = root.join("a").join("b");
        std::fs::create_dir_all(&nested).expect("dirs");
        std::fs::write(root.join("f1.bin"), vec![1u8; 100]).expect("f1");
        std::fs::write(nested.join("f2.bin"), vec![2u8; 50]).expect("f2");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hosts", root.join("escape")).expect("symlink");
        let outcome = super::measure_tree(&root).expect("measure");
        assert_eq!(outcome.bytes, 150, "symlink target must not be counted");
        assert_eq!(outcome.files, 2);
        assert_eq!(outcome.dirs, 2);
        assert!(!outcome.truncated);
        let a_child = outcome
            .children
            .iter()
            .find(|(name, _bytes, _is_dir)| name == "a")
            .expect("child a");
        assert_eq!(a_child.1, 50);
    }

    #[test]
    fn measure_tree_reports_truncation_at_depth_cap() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut deep = dir.path().to_path_buf();
        for index in 0..8 {
            deep = deep.join(format!("d{index}"));
        }
        std::fs::create_dir_all(&deep).expect("dirs");
        std::fs::write(deep.join("deep.bin"), vec![3u8; 10]).expect("deep file");
        let outcome = super::measure_tree(dir.path()).expect("measure");
        assert!(outcome.truncated, "depth cap must be reported");
        assert_ne!(outcome.children, Vec::new());
    }
}
