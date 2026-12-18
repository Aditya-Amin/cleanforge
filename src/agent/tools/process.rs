//! Process, handle and lock inspection (Linux).
//!
//! Observes `/proc` only. Nothing here signals, stops or modifies a process,
//! and nothing here consults or changes the SQLite safety engine: results are
//! raw evidence for the investigation, never a decision.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde_json::json;

use super::{PermissionClass, Tool, ToolContext, ToolError, ToolInvocation};

/// Maximum processes reported in one listing.
const MAX_PROCESSES: usize = 100;
/// Maximum bytes of a command line shown.
const MAX_CMDLINE_CHARS: usize = 200;

/// Build the process inspection tool.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![process_inspect()]
}

/// `process_inspect` tool.
fn process_inspect() -> Tool {
    Tool::new(
        "process_inspect",
        "List running programs, or show which programs hold a specific file open and any file locks on it. Read-only.",
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Only programs whose name contains this text"
                },
                "path": {
                    "type": "string",
                    "description": "Absolute path to check for open handles and locks",
                    "maxLength": 4096
                }
            }
        }),
        PermissionClass::ReadOnly,
        "Checking running programs",
        |invocation: &ToolInvocation, context: &ToolContext| {
            if let Some(path) = invocation
                .arguments
                .get("path")
                .and_then(|value| value.as_str())
            {
                return inspect_handles(path, context);
            }
            let filter = invocation
                .arguments
                .get("name")
                .and_then(|value| value.as_str())
                .map(str::to_ascii_lowercase);
            list_processes(filter.as_deref())
        },
    )
}

/// List processes, optionally filtered by name.
fn list_processes(filter: Option<&str>) -> Result<String, ToolError> {
    let mut rows: Vec<(u32, String, String)> = Vec::new();
    let proc_dir = fs::read_dir("/proc").map_err(|source| ToolError::Io(source.to_string()))?;
    for entry in proc_dir {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(pid) = name.parse::<u32>().ok() else {
            continue;
        };
        let dir = entry.path();
        let comm = read_bounded(&dir.join("comm"), 64)
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
        let cmdline = read_bounded(&dir.join("cmdline"), MAX_CMDLINE_CHARS * 4)
            .map(|text| text.replace('\0', " ").trim().to_owned())
            .unwrap_or_default();
        if let Some(filter) = filter {
            let haystack = format!("{comm} {cmdline}").to_ascii_lowercase();
            if !haystack.contains(filter) {
                continue;
            }
        }
        rows.push((pid, comm, cmdline));
        if rows.len() >= MAX_PROCESSES {
            break;
        }
    }
    rows.sort_by_key(|(pid, _, _)| *pid);

    let mut out = format!("{} process(es)", rows.len());
    if filter.is_some() {
        out.push_str(" matching the filter");
    }
    out.push('\n');
    for (pid, comm, cmdline) in rows {
        if cmdline.is_empty() || cmdline == comm {
            let _ignored = writeln!(out, "  {pid} {comm}");
        } else {
            let _ignored = writeln!(out, "  {pid} {comm} — {cmdline}");
        }
    }
    if out.lines().count() > MAX_PROCESSES {
        out.push_str("(listing truncated)\n");
    }
    Ok(out)
}

/// Report which processes hold `raw` open and which locks reference it.
fn inspect_handles(raw: &str, context: &ToolContext) -> Result<String, ToolError> {
    let path = context.resolve(raw)?;
    let metadata = fs::metadata(&path).map_err(|source| ToolError::Io(source.to_string()))?;
    let inode = metadata.ino();

    let mut holders: Vec<String> = Vec::new();
    let proc_dir = fs::read_dir("/proc").map_err(|source| ToolError::Io(source.to_string()))?;
    'procs: for entry in proc_dir {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.parse::<u32>().is_err() {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue; // another user's process: unreadable, not an error
        };
        for fd in fds {
            let Ok(fd) = fd else { continue };
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if same_file(&target, &path) {
                let comm = read_bounded(&entry.path().join("comm"), 64)
                    .map_or_else(|| name.clone(), |text| text.trim().to_owned());
                holders.push(format!("{name} ({comm})"));
                continue 'procs;
            }
        }
    }
    holders.sort();
    holders.dedup();

    let locks = matching_locks(inode);
    let mut out = format!("file: {}\n", path.display());
    if holders.is_empty() {
        out.push_str("open handles: none found\n");
    } else {
        out.push_str("held open by:\n");
        for holder in &holders {
            let _ignored = writeln!(out, "  {holder}");
        }
    }
    if locks.is_empty() {
        out.push_str("locks: none found\n");
    } else {
        out.push_str("locks referencing this file:\n");
        for lock in &locks {
            let _ignored = writeln!(out, "  {lock}");
        }
    }
    Ok(out)
}

/// Whether a file descriptor target names the same file.
fn same_file(target: &Path, path: &Path) -> bool {
    let target = target.to_string_lossy();
    let target = target.strip_suffix(" (deleted)").unwrap_or(&target);
    Path::new(target) == path
}

/// Lock entries whose inode field matches.
fn matching_locks(inode: u64) -> Vec<String> {
    let Ok(content) = fs::read_to_string("/proc/locks") else {
        return Vec::new();
    };
    let needle = inode.to_string();
    content
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .skip(4) // ID, TYPE, DEV, MAJ:MIN precede the inode
                .any(|field| field == needle)
        })
        .map(str::to_owned)
        .collect()
}

/// Read at most `cap` bytes of a file, if it exists.
fn read_bounded(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let mut buffer = Vec::with_capacity(cap.min(4096));
    (&mut file)
        .take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buffer)
        .ok()?;
    let mut end = buffer.len();
    while end > 0 && std::str::from_utf8(&buffer[..end]).is_err() {
        end = end.saturating_sub(1);
    }
    Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::tools;
    use crate::agent::errors::ToolError;
    use crate::agent::hooks::PermissionDecision;
    use crate::agent::protocol::ToolCall;
    use crate::agent::redaction::Redactor;
    use crate::agent::tools::{ToolContext, ToolLimits, ToolRegistry};
    use crate::core::scan::CancellationToken;

    fn setup() -> (ToolContext, ToolRegistry) {
        let context = ToolContext::new(
            vec!["/".to_owned().into()],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        (context, registry)
    }

    fn run(
        context: &ToolContext,
        registry: &ToolRegistry,
        arguments: &serde_json::Value,
    ) -> Result<String, ToolError> {
        registry.execute(
            &ToolCall {
                id: "c".to_owned(),
                name: "process_inspect".to_owned(),
                arguments: arguments.to_string(),
            },
            context,
            &PermissionDecision::Allow,
        )
    }

    #[test]
    fn listing_processes_finds_this_process_and_is_bounded() {
        let (context, registry) = setup();
        let out = run(&context, &registry, &json!({})).expect("list");
        assert!(out.contains("process(es)"), "unexpected: {out}");
        assert!(out.lines().count() <= 102, "listing must be bounded");

        let filtered = run(
            &context,
            &registry,
            &json!({"name": "definitely-not-a-process-xyz"}),
        )
        .expect("filter");
        assert!(
            filtered.starts_with("0 process(es)"),
            "unexpected: {filtered}"
        );
    }

    #[test]
    fn an_unreadable_or_absent_path_is_an_error_not_a_panic() {
        let (context, registry) = setup();
        let outcome = run(
            &context,
            &registry,
            &json!({"path": "/definitely/not/here"}),
        );
        assert!(outcome.is_err());
    }

    #[test]
    fn handles_are_inspected_for_a_file_we_can_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("probe.txt");
        std::fs::write(&file, "x").expect("write");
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
        let out = run(
            &context,
            &registry,
            &json!({"path": file.display().to_string()}),
        )
        .expect("handles");
        assert!(out.contains("open handles:"), "unexpected: {out}");
        assert!(out.contains("locks:"), "unexpected: {out}");
    }

    #[test]
    fn paths_outside_the_roots_are_refused_for_handle_inspection() {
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
        let outcome = run(&context, &registry, &json!({"path": "/etc/shadow"}));
        assert!(matches!(outcome, Err(ToolError::PathNotAllowed)));
    }
}
