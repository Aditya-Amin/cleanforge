//! Linux process, open-handle and lock probes for SQLite maintenance.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// One process believed to own or use the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Process name only; command-line arguments and contents are not stored.
    pub name: String,
    /// Process start time in clock ticks since boot (`/proc/<pid>/stat`
    /// field 22). Together with the pid this guards against PID reuse:
    /// a recycled pid has a different start time. `0` when unknown
    /// (older records); such processes are never signalled.
    #[serde(default)]
    pub start_time: u64,
    /// Resolved executable path (`/proc/<pid>/exe`), when readable.
    #[serde(default)]
    pub exe: Option<String>,
    /// Whether this process was observed holding the database (or a
    /// sidecar) open.
    #[serde(default)]
    pub holds_database: bool,
    /// Whether this process was identified as OpenCode itself.
    #[serde(default)]
    pub is_opencode: bool,
}

impl ProcessInfo {
    /// Whether this process may be asked to shut down: it is OpenCode
    /// *and* verifiably holds the target database open. Name-only
    /// matches and unrelated handle holders are never signalled.
    #[must_use]
    pub fn eligible_for_shutdown(&self) -> bool {
        self.is_opencode && self.holds_database && self.start_time > 0 && self.pid > 1
    }
}

/// Outcome of a graceful/force shutdown attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownOutcome {
    /// Whether no eligible OpenCode process holds the database any more.
    pub stopped: bool,
    /// Plain-language result.
    pub message: String,
    /// Eligible processes still present after the attempt.
    pub remaining: Vec<ProcessInfo>,
}

/// Result of one safety probe.
#[allow(clippy::struct_excessive_bools)] // independent, fail-closed safety flags
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct AccessReport {
    /// An `OpenCode` process, open handle or SQLite lock was observed.
    pub active: bool,
    /// The probe could not inspect every relevant process.
    pub incomplete: bool,
    /// An `OpenCode` process itself was observed, not merely a handle holder.
    ///
    /// `active` alone cannot distinguish the application from some other
    /// process that happens to hold the database open; callers that need to
    /// tell the user `close OpenCode` must use this flag instead.
    pub opencode_running: bool,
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
        let held_target = holds_database_target(&base, &identities, &paths);
        let mut handle_reason: Option<String> = None;
        if std::fs::read_dir(base.join("fd")).is_ok() {
            if let Some(target) = &held_target {
                handle_reason = Some(format!(
                    "process {pid} has an open handle on {}",
                    target.display()
                ));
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
        if is_opencode {
            report.opencode_running = true;
        }
        if is_opencode || handle_reason.is_some() {
            report.active = true;
            report.processes.push(ProcessInfo {
                pid,
                name: name.clone(),
                start_time: read_start_time(&base),
                exe: read_exe(&base),
                holds_database: held_target.is_some(),
                is_opencode,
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

/// First open fd of `base` (/proc/<pid>) pointing at one of the tracked
/// database files, by path or by device+inode identity.
fn holds_database_target(
    base: &Path,
    identities: &[(u64, u64, PathBuf)],
    paths: &[PathBuf],
) -> Option<PathBuf> {
    let fd_entries = std::fs::read_dir(base.join("fd")).ok()?;
    for fd in fd_entries.flatten() {
        let Ok(target) = std::fs::read_link(fd.path()) else {
            continue;
        };
        let same_file = std::fs::metadata(fd.path()).is_ok_and(|metadata| {
            identities
                .iter()
                .any(|(inode, device, _)| *inode == metadata.ino() && *device == metadata.dev())
        });
        if paths.contains(&target) || same_file {
            return Some(target);
        }
    }
    None
}

fn read_start_time(base: &Path) -> u64 {
    std::fs::read_to_string(base.join("stat")).map_or(0, |text| parse_start_time(&text))
}

/// Parse start time (field 22) from `/proc/<pid>/stat` content. The comm
/// field in parentheses may contain spaces, so parse after the last `)`.
fn parse_start_time(stat: &str) -> u64 {
    let Some(close) = stat.rfind(')') else {
        return 0;
    };
    // Fields after comm start at field 3; starttime is field 22,
    // i.e. index 19 in the post-comm field list.
    stat[close + 1..]
        .split_whitespace()
        .nth(19)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0)
}

fn read_exe(base: &Path) -> Option<String> {
    let target = std::fs::read_link(base.join("exe")).ok()?;
    let text = target.to_string_lossy().into_owned();
    Some(text.strip_suffix(" (deleted)").unwrap_or(&text).to_owned())
}

fn database_identities(db_path: &Path) -> (Vec<(u64, u64, PathBuf)>, Vec<PathBuf>) {
    let files = super::DatabaseFiles::new(db_path.to_path_buf());
    let paths = vec![files.database.clone(), files.wal.clone(), files.shm.clone()];
    let mut identities = Vec::new();
    for path in &paths {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            identities.push((metadata.ino(), metadata.dev(), path.clone()));
        }
    }
    (identities, paths)
}

/// Revalidate a shutdown target immediately before signalling it: same
/// pid start time (PID-reuse guard), same executable, still OpenCode,
/// still holding the database, owned by the current user.
fn validate_shutdown_target(expected: &ProcessInfo, db_path: &Path) -> Result<(), String> {
    if expected.pid <= 1 || expected.pid == std::process::id() {
        return Err("refusing to signal that process".to_owned());
    }
    if expected.start_time == 0 {
        return Err("process identity is unverified; not signalling".to_owned());
    }
    let base = Path::new("/proc").join(expected.pid.to_string());
    if read_start_time(&base) != expected.start_time {
        return Err("process identity changed (pid reuse?); not signalling".to_owned());
    }
    if let Some(uid) = read_uid(&base.join("status"))
        && let Ok(current) = current_uid()
        && uid != current
        && current != 0
    {
        return Err("process belongs to another user; not signalling".to_owned());
    }
    if let Some(expected_exe) = &expected.exe {
        let now_exe =
            read_exe(&base).ok_or_else(|| "cannot verify the process executable".to_owned())?;
        if basename(&now_exe) != basename(expected_exe) {
            return Err("process executable changed; not signalling".to_owned());
        }
    }
    let name = read_comm(&base.join("comm")).unwrap_or_default();
    let is_opencode = name.to_ascii_lowercase().contains("opencode")
        || std::fs::read(base.join("cmdline")).is_ok_and(|cmdline| command_is_opencode(&cmdline));
    if !is_opencode {
        return Err("process is no longer identified as OpenCode".to_owned());
    }
    let (identities, paths) = database_identities(db_path);
    if holds_database_target(&base, &identities, &paths).is_none() {
        return Err("process no longer holds the database open".to_owned());
    }
    Ok(())
}

/// A pidfd pins the identity of one process: signals sent through it can
/// never reach a recycled PID. Closed on drop.
struct PidFd(std::os::fd::RawFd);

impl Drop for PidFd {
    #[allow(unsafe_code)] // closing the pidfd exactly once
    fn drop(&mut self) {
        // SAFETY: the fd was opened by pidfd_open and is closed once here.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Open a pidfd for `pid`. Refuses (with a plain reason) when the kernel
/// does not support pidfd — there is deliberately **no** `kill(2)`
/// fallback, because a PID race would then be unresolvable.
#[allow(unsafe_code)] // documented pidfd_open syscall wrapper
fn open_pidfd(pid: u32) -> Result<PidFd, String> {
    let pid = i32::try_from(pid).map_err(|_| "process id is out of range".to_owned())?;
    // SAFETY: syscall with a fixed, documented argument set; the result is
    // checked before the fd is used.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL) => {
                "this system cannot pin a process identity (pidfd unavailable); \
                 refusing to send a signal"
                    .to_owned()
            }
            Some(libc::ESRCH) => "the process has already exited".to_owned(),
            Some(code) => format!("cannot pin the process identity (errno {code})"),
            None => "cannot pin the process identity".to_owned(),
        });
    }
    let fd = i32::try_from(fd).map_err(|_| "unexpected pidfd value".to_owned())?;
    Ok(PidFd(fd))
}

/// Send `signal` through a pinned pidfd.
#[allow(unsafe_code)] // documented pidfd_send_signal syscall wrapper
fn send_via_pidfd(fd: &PidFd, signal: libc::c_int) -> Result<(), String> {
    // SAFETY: `fd.0` is an open pidfd; a null siginfo with flags 0 is the
    // documented form. The return value is checked.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.0,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        Err(match error.raw_os_error() {
            Some(libc::ESRCH) => "the process has already exited".to_owned(),
            Some(libc::EPERM) => "not permitted to signal that process".to_owned(),
            Some(code) => format!("signal failed (errno {code})"),
            None => "signal failed".to_owned(),
        })
    }
}

/// Graceful (SIGTERM) or force (SIGKILL) signal after revalidation.
///
/// The pidfd is opened *first* (pinning the PID), then the process is
/// revalidated through `/proc`, then the fixed signal is sent through the
/// pinned fd. Any mismatch closes the fd and refuses.
fn signal_validated(expected: &ProcessInfo, db_path: &Path, force: bool) -> Result<(), String> {
    let fd = open_pidfd(expected.pid)?;
    validate_shutdown_target(expected, db_path)?;
    let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
    send_via_pidfd(&fd, signal)
}

/// Whether this kernel supports pidfd (used to skip the controlled
/// subprocess test on very old kernels instead of failing it).
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
fn pidfd_supported() -> bool {
    open_pidfd(std::process::id()).is_ok()
}

/// Bounded wait after signalling: poll until no eligible process holds
/// the database or the deadline passes.
fn wait_until_stopped(db_path: &Path, timeout: std::time::Duration) -> Vec<ProcessInfo> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining: Vec<ProcessInfo> = check(db_path)
            .processes
            .into_iter()
            .filter(ProcessInfo::eligible_for_shutdown)
            .collect();
        if remaining.is_empty() || std::time::Instant::now() >= deadline {
            return remaining;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
}

/// OpenCode CLI version this build has been audited against.
pub const AUDITED_OPENCODE_VERSION: &str = "2.4.2";

/// Parse `opencode --version` output ("opencode v2.4.2" or "2.4.2").
fn parse_cli_version(output: &str) -> Option<String> {
    let token = output.split_whitespace().last()?;
    let version = token.strip_prefix('v').unwrap_or(token);
    let mut parts = version.split('.');
    let valid = parts.next().is_some_and(|part| !part.is_empty())
        && parts.next().is_some()
        && parts.next().is_some();
    valid.then(|| version.to_owned())
}

/// The installed CLI's version, when `opencode --version` can be run.
///
/// This is a read-only version query: it never opens the database.
#[must_use]
pub fn opencode_cli_version() -> Option<String> {
    let output = std::process::Command::new("opencode")
        .arg("--version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_cli_version(&String::from_utf8_lossy(&output.stdout))
}

/// Refuse an OpenCode version this build was not audited for. Only
/// applies when the CLI answers; the migration-set gate in `schema`
/// remains authoritative when it does not.
///
/// # Errors
///
/// Returns a plain-language refusal for a different installed version.
pub fn check_opencode_cli_version() -> Result<(), String> {
    let Some(version) = opencode_cli_version() else {
        return Ok(());
    };
    if version == AUDITED_OPENCODE_VERSION {
        Ok(())
    } else {
        Err(format!(
            "OpenCode {version} is installed, but CleanForge has only been audited \
             for OpenCode {AUDITED_OPENCODE_VERSION}. Update CleanForge before \
             cleaning this database. Nothing was changed."
        ))
    }
}

/// Ask the OpenCode background service to stop gracefully (`opencode
/// service stop`), with a bounded wait. Returns an error when the CLI is
/// missing, fails or does not finish in time; the caller then falls back
/// to signalling the verified database holders.
///
/// # Errors
///
/// Returns a plain message when the CLI cannot be run, exits non-zero
/// or does not finish within ten seconds.
pub fn stop_opencode_service() -> Result<(), String> {
    let mut child = std::process::Command::new("opencode")
        .args(["service", "stop"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot run `opencode service stop`: {error}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!(
                    "`opencode service stop` exited with {}",
                    status
                        .code()
                        .map_or_else(|| "a signal".to_owned(), |code| format!("status {code}"))
                ));
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("`opencode service stop` did not finish in time".to_owned());
            }
            Err(error) => return Err(format!("cannot observe `opencode service stop`: {error}")),
        }
    }
}

/// Ask eligible OpenCode processes holding `db_path` to shut down, then
/// wait (bounded) for the database handle to be released.
///
/// Graceful mode first tries the native `opencode service stop`; only if
/// that fails or leaves verified holders does it fall back to pidfd
/// SIGTERM. `force` is never automatic: it sends SIGKILL only, after the
/// caller's explicit force confirmation.
#[must_use]
pub fn shutdown_opencode_with(
    db_path: &Path,
    targets: &[ProcessInfo],
    force: bool,
    timeout: std::time::Duration,
    stop_service: &dyn Fn() -> Result<(), String>,
) -> ShutdownOutcome {
    let eligible: Vec<&ProcessInfo> = targets
        .iter()
        .filter(|process| process.eligible_for_shutdown())
        .collect();
    if eligible.is_empty() {
        let remaining = wait_until_stopped(db_path, std::time::Duration::ZERO);
        let stopped = remaining.is_empty();
        return ShutdownOutcome {
            stopped,
            message: if stopped {
                "OpenCode is not holding the database open.".to_owned()
            } else {
                "No verifiable OpenCode process holding the database was found.".to_owned()
            },
            remaining,
        };
    }
    // B5: graceful close asks the application's own service to stop
    // first; only if verified holders remain do we fall back to pidfd
    // signals. Force stop never goes through the service.
    let mut service_note: Option<String> = None;
    let mut remaining = if force {
        Vec::new()
    } else {
        match stop_service() {
            Ok(()) => {
                let after = wait_until_stopped(db_path, std::time::Duration::from_secs(3));
                if after.is_empty() {
                    return ShutdownOutcome {
                        stopped: true,
                        message:
                            "OpenCode has closed through its own service stop. Database handle released."
                                .to_owned(),
                        remaining: after,
                    };
                }
                after
            }
            Err(error) => {
                service_note = Some(error);
                wait_until_stopped(db_path, std::time::Duration::ZERO)
            }
        }
    };
    if !force && remaining.is_empty() {
        // Service stop reported failure but the holders are gone anyway.
        return ShutdownOutcome {
            stopped: true,
            message: "OpenCode has closed. Database handle released.".to_owned(),
            remaining,
        };
    }

    let mut signalled = 0_usize;
    let mut errors: Vec<String> = Vec::new();
    for target in &eligible {
        match signal_validated(target, db_path, force) {
            Ok(()) => signalled += 1,
            Err(error) => errors.push(format!("pid {}: {error}", target.pid)),
        }
    }
    if signalled == 0 {
        let mut message = format!(
            "Nothing was signalled: {}",
            errors.join("; ").chars().take(240).collect::<String>()
        );
        if let Some(note) = &service_note {
            message.push_str(" (service stop: ");
            message.push_str(note);
            message.push(')');
        }
        return ShutdownOutcome {
            stopped: false,
            message,
            remaining: wait_until_stopped(db_path, std::time::Duration::ZERO),
        };
    }
    remaining = wait_until_stopped(db_path, timeout);
    let stopped = remaining.is_empty();
    let mut message = if stopped {
        "OpenCode has closed. Database handle released.".to_owned()
    } else if force {
        "OpenCode is still running after force stop; maintenance stays blocked.".to_owned()
    } else {
        "OpenCode is still running after the graceful close request. \
         You can force stop it from here if you are sure."
            .to_owned()
    };
    if let Some(note) = &service_note {
        message.push_str(" (service stop: ");
        message.push_str(note);
        message.push(')');
    }
    ShutdownOutcome {
        stopped,
        message,
        remaining,
    }
}

/// Convenience wrapper using the real `opencode service stop`.
#[must_use]
pub fn shutdown_opencode(
    db_path: &Path,
    targets: &[ProcessInfo],
    force: bool,
    timeout: std::time::Duration,
) -> ShutdownOutcome {
    shutdown_opencode_with(db_path, targets, force, timeout, &stop_opencode_service)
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
    use super::{
        AccessReport, ProcessInfo, command_is_opencode, parse_lock_inode, parse_start_time,
        validate_shutdown_target,
    };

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
    fn start_time_parses_field_22_after_comm_with_spaces() {
        // comm "(my app)" contains a space; fields after ')' start at
        // field 3 (state). Field 22 must land on 987654.
        let stat = "123 (my app) S 1 123 123 0 -1 4194304 100 0 0 0 5 2 0 0 \
                    20 0 1 0 987654 100000 50";
        assert_eq!(parse_start_time(stat), 987_654);
        assert_eq!(parse_start_time("garbage"), 0);
    }

    #[test]
    fn shutdown_eligibility_requires_opencode_handle_and_identity() {
        let base = ProcessInfo {
            pid: 4242,
            name: "opencode".to_owned(),
            start_time: 99,
            exe: Some("/usr/bin/opencode".to_owned()),
            holds_database: true,
            is_opencode: true,
        };
        assert!(base.eligible_for_shutdown());
        // Name-only match without a verified handle: never signalled.
        assert!(
            !ProcessInfo {
                holds_database: false,
                ..base.clone()
            }
            .eligible_for_shutdown()
        );
        // Unrelated handle holder: never signalled.
        assert!(
            !ProcessInfo {
                is_opencode: false,
                ..base.clone()
            }
            .eligible_for_shutdown()
        );
        // No start-time identity (PID-reuse risk): never signalled.
        assert!(
            !ProcessInfo {
                start_time: 0,
                ..base
            }
            .eligible_for_shutdown()
        );
    }

    #[test]
    fn validate_rejects_unverifiable_targets_without_signalling() {
        let db = std::path::Path::new("/tmp/no-such-opencode-test.db");
        let wrong_pid = ProcessInfo {
            pid: 999_999,
            name: "opencode".to_owned(),
            start_time: 1,
            exe: None,
            holds_database: true,
            is_opencode: true,
        };
        assert!(validate_shutdown_target(&wrong_pid, db).is_err());
        let no_identity = ProcessInfo {
            start_time: 0,
            ..wrong_pid
        };
        assert!(validate_shutdown_target(&no_identity, db).is_err());
    }

    #[test]
    fn cli_version_parsing_accepts_both_forms() {
        assert_eq!(
            super::parse_cli_version("opencode v2.4.2\n"),
            Some("2.4.2".to_owned())
        );
        assert_eq!(super::parse_cli_version("2.4.2"), Some("2.4.2".to_owned()));
        assert_eq!(super::parse_cli_version("garbage"), None);
        assert_eq!(super::parse_cli_version("opencode"), None);
    }

    #[test]
    fn pidfd_signal_refuses_an_unknown_process_without_panicking() {
        let result = super::signal_validated(
            &ProcessInfo {
                pid: 999_999,
                name: "opencode".to_owned(),
                start_time: 1,
                exe: None,
                holds_database: true,
                is_opencode: true,
            },
            std::path::Path::new("/tmp/no-such-opencode-test.db"),
            false,
        );
        assert!(result.is_err(), "no signal may be sent to a missing pid");
    }

    #[cfg(unix)]
    #[test]
    fn validated_sleep_holding_db_can_be_gracefully_signalled() {
        if !super::pidfd_supported() {
            eprintln!("skipped: kernel does not provide pidfd");
            return;
        }
        // Controlled subprocess: bash execs sleep with argv0
        // "opencode", holding the db file open via stdout. Real
        // process, real /proc identity, real SIGTERM — nothing else
        // is touched. (GNU sleep refuses a renamed copy via argv0
        // checks, hence exec -a.)
        if !std::path::Path::new("/bin/bash").exists() {
            return; // unit tests above cover the logic on bash-less hosts
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let db = dir.path().join("opencode.db");
        std::fs::write(&db, b"db").expect("db file");
        let holder = std::fs::OpenOptions::new()
            .write(true)
            .open(&db)
            .expect("open db");
        let spawn_gate = crate::quarantine::lock::test_spawn_guard();
        let mut child = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg("exec -a opencode sleep 60")
            .stdout(holder)
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn holder");
        let pid = child.id();
        let cleanup = |child: &mut std::process::Child| {
            let _ = child.kill();
            let _ = child.wait();
        };
        let info = super::check(&db)
            .processes
            .into_iter()
            .find(|process| process.pid == pid);
        drop(spawn_gate);
        let Some(info) = info else {
            cleanup(&mut child);
            panic!("holder process not discovered by probe");
        };
        assert!(info.is_opencode, "comm/exe identify opencode: {info:?}");
        assert!(info.holds_database, "stdout fd holds the db: {info:?}");
        assert!(info.eligible_for_shutdown(), "{info:?}");
        assert_eq!(
            super::validate_shutdown_target(&info, &db),
            Ok(()),
            "identity revalidates"
        );
        super::signal_validated(&info, &db, false).expect("SIGTERM");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(_status)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                other => {
                    cleanup(&mut child);
                    panic!("holder did not exit after SIGTERM: {other:?}");
                }
            }
        }
        assert!(
            super::check(&db)
                .processes
                .iter()
                .all(|process| !process.eligible_for_shutdown()),
            "no eligible holder remains"
        );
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
