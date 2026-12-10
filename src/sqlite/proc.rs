//! Linux process, open-handle and lock probes for SQLite maintenance.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::Serialize;

/// One process believed to own or use the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Process name only; command-line arguments and contents are not stored.
    pub name: String,
}

/// Result of one safety probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct AccessReport {
    /// An `OpenCode` process, open handle or SQLite lock was observed.
    pub active: bool,
    /// The probe could not inspect every relevant process.
    pub incomplete: bool,
    /// Processes holding or naming `OpenCode`.
    pub processes: Vec<ProcessInfo>,
    /// Human-readable lock descriptions.
    pub locks: Vec<String>,
    /// A rollback journal is present.
    pub journal_present: bool,
    /// Reasons mutation is unsafe.
    pub reasons: Vec<String>,
}

impl AccessReport {
    /// Whether mutation may proceed.
    #[must_use]
    pub fn safe_for_mutation(&self) -> bool {
        !self.active && !self.incomplete && !self.journal_present && self.reasons.is_empty()
    }
}

/// Safety probe abstraction so tests can supply a deterministic inactive state.
pub trait SafetyProbe {
    /// Inspect access to `db_path`.
    fn check(&self, db_path: &Path) -> AccessReport;
}

/// Real Linux probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProbe;

impl SafetyProbe for SystemProbe {
    fn check(&self, db_path: &Path) -> AccessReport {
        check(db_path)
    }
}

/// Match an `OpenCode` executable, including Node/Bun/Deno-launched CLIs.
///
/// Only executable arguments are examined. A path that merely contains
/// "opencode" (for example a database file passed to an editor) is not enough
/// to classify a process as the application.
fn command_is_opencode(cmdline: &[u8]) -> bool {
    let arguments: Vec<String> = cmdline
        .split(|byte| *byte == 0)
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .filter(|argument| !argument.is_empty())
        .collect();
    let Some(executable) = arguments.first() else {
        return false;
    };
    let name = basename(executable);
    if is_opencode_executable(&name) {
        return true;
    }
    let runtime = matches!(
        name.as_str(),
        "node" | "nodejs" | "bun" | "deno" | "electron"
    );
    runtime
        && arguments.iter().skip(1).take(2).any(|argument| {
            is_opencode_executable(&basename(argument)) || is_opencode_script(argument)
        })
}

fn is_opencode_script(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = basename(&lower);
    let script = std::path::Path::new(&name)
        .extension()
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("js")
                || extension.eq_ignore_ascii_case("mjs")
                || extension.eq_ignore_ascii_case("cjs")
        });
    script && (lower.contains("/@opencode/") || lower.contains("/opencode/"))
}

fn basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase()
}

fn is_opencode_executable(name: &str) -> bool {
    name == "opencode" || name == "opencode.exe" || name.starts_with("opencode-")
}

/// Inspect `OpenCode` processes, open handles, locks and rollback journals.
#[must_use]
#[allow(clippy::too_many_lines)] // one safety probe, ordered checks
pub fn check(db_path: &Path) -> AccessReport {
    let mut report = AccessReport::default();
    let Ok(current_uid) = current_uid() else {
        report.incomplete = true;
        report
            .reasons
            .push("cannot read the current user id".to_owned());
        return report;
    };

    let files = super::DatabaseFiles::new(db_path.to_path_buf());
    let paths = [files.database.clone(), files.wal.clone(), files.shm.clone()];
    let journal = files.journal.clone();
    report.journal_present = journal.exists();
    if report.journal_present {
        report
            .reasons
            .push("a SQLite rollback journal is present".to_owned());
    }

    let mut identities = Vec::new();
    for path in &paths {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            identities.push((metadata.ino(), metadata.dev(), path.clone()));
        }
    }

    let proc_root = Path::new("/proc");
    if !proc_root.is_dir() {
        report.incomplete = true;
        report
            .reasons
            .push("/proc is unavailable; process access cannot be verified".to_owned());
        return report;
    }

    let current = std::process::id();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        report.incomplete = true;
        report
            .reasons
            .push("cannot list /proc; process access cannot be verified".to_owned());
        return report;
    };

    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == current {
            continue;
        }
        let base = entry.path();
        let Some(uid) = read_uid(&base.join("status")) else {
            continue;
        };
        // A non-root process cannot normally open another user's database
        // (the data directory is private). Root can, so inspect every process
        // when running privileged instead of skipping other owners.
        if uid != current_uid && current_uid != 0 {
            continue;
        }
        let name = read_comm(&base.join("comm")).unwrap_or_else(|| format!("pid {pid}"));
        let lower_name = name.to_ascii_lowercase();
        let mut is_opencode = lower_name.contains("opencode");
        let mut handle_reason: Option<String> = None;
        if let Ok(fd_entries) = std::fs::read_dir(base.join("fd")) {
            for fd in fd_entries.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let same_file = std::fs::metadata(fd.path()).is_ok_and(|metadata| {
                    identities.iter().any(|(inode, device, _)| {
                        *inode == metadata.ino() && *device == metadata.dev()
                    })
                });
                if paths.contains(&target) || same_file {
                    handle_reason = Some(format!(
                        "process {pid} has an open handle on {}",
                        target.display()
                    ));
                    break;
                }
            }
        } else if is_opencode {
            report.incomplete = true;
            report.reasons.push(format!(
                "cannot inspect open handles of OpenCode process {pid}"
            ));
        }
        if std::fs::read(base.join("cmdline")).is_ok_and(|cmdline| command_is_opencode(&cmdline)) {
            is_opencode = true;
        }
        if is_opencode || handle_reason.is_some() {
            report.active = true;
            report.processes.push(ProcessInfo {
                pid,
                name: name.clone(),
            });
            if let Some(reason) = handle_reason {
                report.reasons.push(reason);
            } else {
                report
                    .reasons
                    .push(format!("OpenCode process {pid} ({name}) is running"));
            }
        }
    }

    if let Ok(locks) = std::fs::read_to_string("/proc/locks") {
        for line in locks.lines() {
            let Some(inode) = parse_lock_inode(line) else {
                continue;
            };
            if let Some((_, _, path)) = identities.iter().find(|(known, _, _)| *known == inode) {
                report.active = true;
                report.locks.push(line.trim().to_owned());
                report.reasons.push(format!(
                    "SQLite lock held on {}",
                    path.file_name().map_or_else(
                        || "database file".to_owned(),
                        |name| name.to_string_lossy().into_owned()
                    )
                ));
            }
        }
    } else {
        report.incomplete = true;
        report
            .reasons
            .push("cannot read /proc/locks; lock state is unknown".to_owned());
    }

    report
}

fn current_uid() -> Result<u32, ()> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| ())
}

fn read_uid(status: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(status).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn read_comm(comm: &Path) -> Option<String> {
    let text = std::fs::read_to_string(comm).ok()?;
    Some(text.trim().to_owned())
}

fn parse_lock_inode(line: &str) -> Option<u64> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let device_inode = fields.get(5)?;
    let mut parts = device_inode.split(':');
    let _major = parts.next()?;
    let _minor = parts.next()?;
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{AccessReport, command_is_opencode, parse_lock_inode};

    #[test]
    fn lock_inode_is_parsed() {
        let line = "1: POSIX  ADVISORY  WRITE 1234 08:01:123456 0 EOF";
        assert_eq!(parse_lock_inode(line), Some(123_456));
        assert_eq!(parse_lock_inode("malformed"), None);
    }

    #[test]
    fn opencode_executables_are_recognized_without_path_false_positives() {
        assert!(command_is_opencode(b"opencode\0serve\0"));
        assert!(command_is_opencode(
            b"/home/dev/.local/bin/opencode.exe\0serve\0"
        ));
        assert!(command_is_opencode(
            b"/usr/bin/node\0/home/dev/@opencode/cli/bin/opencode\0"
        ));
        assert!(command_is_opencode(
            b"/usr/bin/node\0/home/dev/@opencode/cli/bin/cli.js\0"
        ));
        assert!(command_is_opencode(b"opencode-pty\0daemon\0"));
        assert!(!command_is_opencode(
            b"/usr/bin/python3\0script.py\0/home/dev/opencode/opencode.db\0"
        ));
        assert!(!command_is_opencode(b"/usr/bin/vim\0opencode.db\0"));
    }

    #[test]
    fn journal_or_incomplete_blocks_mutation() {
        let report = AccessReport::default();
        assert!(report.safe_for_mutation());
        let report = AccessReport {
            journal_present: true,
            ..AccessReport::default()
        };
        assert!(!report.safe_for_mutation());
        let report = AccessReport {
            incomplete: true,
            ..AccessReport::default()
        };
        assert!(!report.safe_for_mutation());
    }
}
