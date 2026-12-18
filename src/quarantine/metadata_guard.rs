//! Filesystem metadata checks for quarantine coordination files.
//!
//! These checks protect against accidental corruption, symlink substitution by
//! less-privileged local users, and permissive ownership/mode drift. They do
//! NOT authenticate against a malicious user who can already rewrite the
//! metadata directory and its files; see `docs/P26.2_SECURITY.md`.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

/// Current effective uid on Unix, or `None` on platforms without POSIX uid
/// metadata in Rust's standard library.
#[must_use]
#[allow(clippy::unnecessary_wraps)] // None on non-Unix platforms without a POSIX uid check.
pub(crate) fn expected_owner_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        #[allow(unsafe_code)] // documented libc geteuid query
        let uid = unsafe { libc::geteuid() };
        Some(uid)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Whether metadata refers to a symlink or Windows reparse point (junction,
/// mount point, or other reparse tag). On Unix this is `is_symlink`; on
/// Windows it also checks `FILE_ATTRIBUTE_REPARSE_POINT`.
#[must_use]
pub(crate) fn is_reparse_or_symlink(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_type().is_symlink()
            || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Human-readable Unix mode for diagnostics.
#[cfg(unix)]
#[must_use]
pub(crate) fn mode_string(metadata: &Metadata) -> String {
    format!("{:04o}", metadata.permissions().mode() & 0o7777)
}

/// Validate that an opened metadata file is a private regular file owned by
/// `expected_uid` (when provided on Unix).
///
/// # Errors
///
/// Returns a human-readable reason when the type, owner, permissions or link
/// count are not acceptable.
pub(crate) fn validate_private_regular_file(
    metadata: &Metadata,
    expected_uid: Option<u32>,
) -> Result<(), String> {
    if is_reparse_or_symlink(metadata) {
        return Err("symlink/reparse point is not a regular private file".to_owned());
    }
    if !metadata.is_file() {
        return Err("not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        let expected = expected_uid.ok_or_else(|| "expected owner uid unavailable".to_owned())?;
        if metadata.uid() != expected {
            return Err(format!(
                "owner uid {} does not match current effective uid {expected}",
                metadata.uid()
            ));
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "permissions {mode:04o} allow group/other access; owner-only mode (0600 or stricter) is required"
            ));
        }
        if metadata.nlink() != 1 {
            return Err(format!(
                "hard-link count {} is not 1; shared/replaced metadata file refused",
                metadata.nlink()
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_uid;
    }
    Ok(())
}

/// Open an existing file without following a final symlink/reparse point.
///
/// On Windows the standard library does not expose an `O_NOFOLLOW` equivalent
/// here; callers must pre-check `symlink_metadata` and native runtime
/// reparse-point behavior remains NOT VERIFIED unless the Windows suite ran.
///
/// # Errors
///
/// Returns the underlying I/O error.
pub(crate) fn open_existing_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

/// Open or create the private lock file without following symlinks.
///
/// # Errors
///
/// Returns the underlying I/O error.
pub(crate) fn open_lock_file_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

/// Read a bounded private regular file with no-follow open and identity
/// revalidation between the metadata probe and the opened descriptor.
///
/// # Errors
///
/// Returns a human-readable error when the path is a symlink/special file,
/// ownership/permissions are wrong, identity changes during open, or the
/// bounded read fails.
pub(crate) fn read_private_file(
    path: &Path,
    cap: u64,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let before = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{label} cannot be inspected: {error}")),
    };
    validate_private_regular_file(&before, expected_owner_uid())
        .map_err(|reason| format!("{label} metadata refused: {reason}"))?;

    let file = open_existing_nofollow(path)
        .map_err(|error| format!("{label} cannot be opened without following links: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("{label} descriptor metadata unavailable: {error}"))?;
    validate_private_regular_file(&opened, expected_owner_uid())
        .map_err(|reason| format!("{label} descriptor metadata refused: {reason}"))?;
    #[cfg(unix)]
    {
        if opened.dev() != before.dev() || opened.ino() != before.ino() {
            return Err(format!(
                "{label} identity changed between inspection and open; inspect again"
            ));
        }
    }
    if opened.len() > cap {
        return Err(format!(
            "{label} is {} bytes, above the {cap}-byte limit",
            opened.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{label} cannot be read: {error}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(format!("{label} exceeds the {cap}-byte limit"));
    }
    Ok(Some(bytes))
}

/// Security boundary shown in permission diagnostics.
pub const METADATA_SECURITY_BOUNDARY: &str = "Ownership/mode checks protect against accidental drift, symlink/reparse substitution and less-privileged local users. They do not authenticate metadata against a process running as the same OS user.";

/// One read-only metadata permission diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataPermissionCheck {
    pub target: String,
    pub path: String,
    pub exists: bool,
    pub file_type: String,
    pub owner_uid: Option<u32>,
    pub expected_owner_uid: Option<u32>,
    pub mode: Option<String>,
    pub status: String,
    pub mutation_blocked: bool,
    pub reason: String,
    pub remediation: Option<String>,
}

/// Read-only metadata ownership/permission report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataPermissionReport {
    pub read_only: bool,
    pub security_boundary: String,
    pub mutation_safety_summary: String,
    pub checks: Vec<MetadataPermissionCheck>,
    pub warnings: Vec<String>,
    pub blocking_issues: Vec<String>,
}

fn metadata_identity(metadata: &Metadata) -> (Option<String>, Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (Some(mode_string(metadata)), Some(metadata.uid()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        (None, None)
    }
}

fn missing_check(
    target: &str,
    path: &Path,
    expected_uid: Option<u32>,
    is_directory: bool,
) -> MetadataPermissionCheck {
    let (kind, reason, remediation) = if is_directory {
        (
            "missing",
            "directory is absent; it will be created with owner-only permissions on the first mutation",
            "No action is required; CleanForge does not create metadata directories during read-only diagnostics.",
        )
    } else {
        (
            "missing",
            "private file is absent; it will be created with owner-only permissions when needed",
            "No action is required for a missing coordination file; CleanForge does not create it during read-only diagnostics.",
        )
    };
    MetadataPermissionCheck {
        target: target.to_owned(),
        path: path.display().to_string(),
        exists: false,
        file_type: kind.to_owned(),
        owner_uid: None,
        expected_owner_uid: expected_uid,
        mode: None,
        status: "ok".to_owned(),
        mutation_blocked: false,
        reason: reason.to_owned(),
        remediation: Some(remediation.to_owned()),
    }
}

#[allow(clippy::too_many_lines, clippy::assigning_clones)]
fn inspect_directory_check(
    target: &str,
    path: &Path,
    expected_uid: Option<u32>,
) -> MetadataPermissionCheck {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return missing_check(target, path, expected_uid, true);
        }
        Err(error) => {
            return MetadataPermissionCheck {
                target: target.to_owned(),
                path: path.display().to_string(),
                exists: false,
                file_type: "unreadable".to_owned(),
                owner_uid: None,
                expected_owner_uid: expected_uid,
                mode: None,
                status: "blocked".to_owned(),
                mutation_blocked: true,
                reason: format!("directory cannot be inspected: {error}"),
                remediation: Some(
                    "Fix access to the parent metadata path manually; CleanForge does not change permissions automatically."
                        .to_owned(),
                ),
            };
        }
    };
    let (mode, owner_uid) = metadata_identity(&metadata);
    let mut check = MetadataPermissionCheck {
        target: target.to_owned(),
        path: path.display().to_string(),
        exists: true,
        file_type: if is_reparse_or_symlink(&metadata) {
            "symlink_or_reparse_point".to_owned()
        } else if metadata.is_dir() {
            "directory".to_owned()
        } else {
            "not_directory".to_owned()
        },
        owner_uid,
        expected_owner_uid: expected_uid,
        mode,
        status: "ok".to_owned(),
        mutation_blocked: false,
        reason: "safe metadata directory".to_owned(),
        remediation: None,
    };
    if is_reparse_or_symlink(&metadata) {
        check.status = "blocked".to_owned();
        check.mutation_blocked = true;
        check.reason =
            "metadata directory is a symlink or reparse point; CleanForge refuses to follow it"
                .to_owned();
        check.remediation = Some(
            "Manually replace the link with a real directory owned by the current user; CleanForge does not modify links or permissions automatically."
                .to_owned(),
        );
        return check;
    }
    if !metadata.is_dir() {
        check.status = "blocked".to_owned();
        check.mutation_blocked = true;
        check.reason = "metadata path exists but is not a directory".to_owned();
        check.remediation = Some(
            "Move the unexpected object away manually after inspection; CleanForge will not delete or replace it."
                .to_owned(),
        );
        return check;
    }
    #[cfg(unix)]
    {
        if let Some(expected) = expected_uid
            && metadata.uid() != expected
        {
            check.status = "blocked".to_owned();
            check.mutation_blocked = true;
            check.reason = format!(
                "owner uid {} does not match current effective uid {expected}",
                metadata.uid()
            );
            check.remediation = Some(
                "Correct ownership manually with OS administration tools; CleanForge does not chown metadata automatically."
                    .to_owned(),
            );
            return check;
        }
        let raw_mode = metadata.permissions().mode() & 0o7777;
        if raw_mode & 0o700 != 0o700 {
            check.status = "blocked".to_owned();
            check.mutation_blocked = true;
            check.reason = format!(
                "mode {raw_mode:04o} lacks owner rwx permissions; lock/ledger access will fail closed"
            );
            check.remediation = Some(format!(
                "If appropriate, run `chmod 700 {}` explicitly; CleanForge will not change permissions automatically.",
                path.display()
            ));
            return check;
        }
        if raw_mode & 0o077 != 0 {
            check.status = "warning".to_owned();
            check.mutation_blocked = false;
            check.reason = format!(
                "mode {raw_mode:04o} grants group/other access; warning only (directory mode drift does not by itself block mutation); owner-only 0700 is recommended"
            );
            check.remediation = Some(format!(
                "If appropriate, run `chmod 700 {}` explicitly; CleanForge will not change permissions automatically.",
                path.display()
            ));
        }
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        if check.status == "ok" {
            check.status = "not_verified".to_owned();
            check.reason = "directory exists and portable checks detected no link/reparse attribute; Windows ACL/SID validation is not implemented and native Windows runtime verification is required".to_owned();
            check.remediation = Some(
                "Review Windows ACLs manually and run the native Windows process suite; CleanForge does not change ACLs automatically."
                    .to_owned(),
            );
        }
    }
    let _ = expected_uid;
    check
}

#[allow(clippy::assigning_clones)]
fn inspect_file_check(
    target: &str,
    path: &Path,
    expected_uid: Option<u32>,
) -> MetadataPermissionCheck {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return missing_check(target, path, expected_uid, false);
        }
        Err(error) => {
            return MetadataPermissionCheck {
                target: target.to_owned(),
                path: path.display().to_string(),
                exists: false,
                file_type: "unreadable".to_owned(),
                owner_uid: None,
                expected_owner_uid: expected_uid,
                mode: None,
                status: "blocked".to_owned(),
                mutation_blocked: true,
                reason: format!("coordination file cannot be inspected: {error}"),
                remediation: Some(
                    "Fix parent directory access manually and inspect again; CleanForge does not change permissions automatically."
                        .to_owned(),
                ),
            };
        }
    };
    let (mode, owner_uid) = metadata_identity(&metadata);
    let file_type = if is_reparse_or_symlink(&metadata) {
        "symlink_or_reparse_point"
    } else if metadata.is_file() {
        "regular_file"
    } else {
        "not_regular_file"
    };
    let mut check = MetadataPermissionCheck {
        target: target.to_owned(),
        path: path.display().to_string(),
        exists: true,
        file_type: file_type.to_owned(),
        owner_uid,
        expected_owner_uid: expected_uid,
        mode,
        status: "ok".to_owned(),
        mutation_blocked: false,
        reason: "private regular coordination file".to_owned(),
        remediation: None,
    };
    if let Err(reason) = validate_private_regular_file(&metadata, expected_uid) {
        check.status = "blocked".to_owned();
        check.mutation_blocked = true;
        check.reason = reason;
        check.remediation = Some(
            "Ensure this path is a regular private file owned by the current user (Unix mode 0600 or stricter); fix manually after inspection. CleanForge will not repair or chmod it automatically."
                .to_owned(),
        );
        return check;
    }
    #[cfg(windows)]
    {
        check.status = "not_verified".to_owned();
        check.reason = "regular file detected; Windows ACL/SID and reparse-point runtime enforcement is not implemented/verified".to_owned();
        check.remediation = Some(
            "Review Windows ACLs manually and run the native Windows process suite; CleanForge does not change ACLs automatically."
                .to_owned(),
        );
    }
    check
}

/// Read-only metadata ownership/permission diagnostic for quarantine
/// coordination paths. It never creates directories, locks, ledgers, archives,
/// or changes permissions.
#[must_use]
pub fn inspect_metadata_permissions(layout: &super::QuarantineLayout) -> MetadataPermissionReport {
    inspect_metadata_permissions_with_expected_owner(layout, expected_owner_uid())
}

pub(crate) fn inspect_metadata_permissions_with_expected_owner(
    layout: &super::QuarantineLayout,
    expected_uid: Option<u32>,
) -> MetadataPermissionReport {
    let quarantine = layout.data_root.join("quarantine");
    let checks = vec![
        inspect_directory_check("data_root", &layout.data_root, expected_uid),
        inspect_directory_check("quarantine_directory", &quarantine, expected_uid),
        inspect_file_check("mutation_lock", &quarantine.join(".lock"), expected_uid),
        inspect_file_check(
            "reservation_ledger",
            &quarantine.join("reservations.json"),
            expected_uid,
        ),
        inspect_file_check(
            "reservation_archive",
            &quarantine.join("reservations-archive.json"),
            expected_uid,
        ),
    ];
    let mut warnings = Vec::new();
    let mut blocking_issues = Vec::new();
    for check in &checks {
        match check.status.as_str() {
            "blocked" => blocking_issues.push(format!("{}: {}", check.target, check.reason)),
            "warning" | "not_verified" => {
                warnings.push(format!("{}: {}", check.target, check.reason));
            }
            _ => {}
        }
    }
    let mutation_safety_summary = if blocking_issues.is_empty() && warnings.is_empty() {
        "No ownership/permission issue detected for quarantine metadata. This diagnostic is read-only and changed nothing.".to_owned()
    } else if blocking_issues.is_empty() {
        "No blocking ownership/permission issue detected. Warnings do not block mutation and are not changed automatically; review them explicitly.".to_owned()
    } else {
        "Mutation is blocked (or will fail closed at filesystem access) by the listed metadata issues; no data is changed by this diagnostic and CleanForge will not modify permissions automatically.".to_owned()
    };
    MetadataPermissionReport {
        read_only: true,
        security_boundary: METADATA_SECURITY_BOUNDARY.to_owned(),
        mutation_safety_summary,
        checks,
        warnings,
        blocking_issues,
    }
}

/// Inspect a directory without modifying it; return ownership/mode warnings.
#[must_use]
pub(crate) fn directory_security_warnings(path: &Path, label: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return warnings,
        Err(error) => {
            warnings.push(format!("{label} cannot be inspected: {error}"));
            return warnings;
        }
    };
    if is_reparse_or_symlink(&metadata) {
        warnings.push(format!(
            "{label} is a symlink/reparse point; mutation is blocked because CleanForge refuses to follow metadata directory substitution"
        ));
        return warnings;
    }
    if !metadata.is_dir() {
        warnings.push(format!("{label} is not a directory"));
        return warnings;
    }
    #[cfg(unix)]
    {
        if let Some(expected) = expected_owner_uid()
            && metadata.uid() != expected
        {
            warnings.push(format!(
                "{label} owner uid {} does not match current effective uid {expected}",
                metadata.uid()
            ));
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            warnings.push(format!(
                "{label} mode {mode:04o} grants group/other access; warning only (directory mode drift does not by itself block mutation); owner-only 0700 is recommended; CleanForge does not change permissions automatically; run `cleanforge quarantine permissions` for the read-only diagnostic"
            ));
        }
        if mode & 0o700 != 0o700 {
            warnings.push(format!(
                "{label} mode {mode:04o} is missing owner rwx permissions; mutation will fail closed at filesystem access and CleanForge does not change permissions automatically"
            ));
        }
    }
    #[cfg(not(unix))]
    {
        warnings.push(format!(
            "{label} ACL/owner/reparse-point checks are not implemented in portable Rust; native Windows runtime verification is required"
        ));
    }
    warnings
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ownership_mismatch_is_detected_without_privileged_chown() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("private");
        std::fs::write(&path, b"x").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let metadata = std::fs::symlink_metadata(&path).expect("metadata");
        let current = expected_owner_uid().expect("uid");
        validate_private_regular_file(&metadata, Some(current)).expect("valid owner");
        let error = validate_private_regular_file(&metadata, Some(current.wrapping_add(1)))
            .expect_err("wrong owner must fail");
        assert!(error.contains("owner uid"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn permissive_mode_and_symlink_are_rejected() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("private");
        std::fs::write(&path, b"x").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = read_private_file(&path, 1024, "test").expect_err("permissive mode fail");
        assert!(error.contains("permissions"), "{error}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        read_private_file(&path, 1024, "test").expect("secure file reads");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let error = read_private_file(&link, 1024, "test").expect_err("symlink fail");
        assert!(error.contains("metadata refused"), "{error}");
    }

    #[test]
    fn permission_diagnostic_reports_wrong_owner_as_blocking() {
        let temp = tempfile::tempdir().expect("temp");
        let layout = crate::quarantine::QuarantineLayout::new(temp.path().join("data"));
        std::fs::create_dir_all(layout.data_root.join("quarantine")).expect("dirs");
        let current = expected_owner_uid().expect("uid");
        let report = inspect_metadata_permissions_with_expected_owner(
            &layout,
            Some(current.wrapping_add(1)),
        );
        assert!(report.read_only);
        assert!(
            report
                .blocking_issues
                .iter()
                .any(|issue| issue.contains("owner uid"))
        );
        assert!(report.mutation_safety_summary.contains("blocked"));
        let data_root = report
            .checks
            .iter()
            .find(|check| check.target == "data_root")
            .expect("data root check");
        assert!(data_root.mutation_blocked);
        assert!(data_root.reason.contains("owner uid"));
    }

    #[test]
    fn permission_diagnostic_covers_missing_private_and_unreadable_cases() {
        let temp = tempfile::tempdir().expect("temp");
        let layout = crate::quarantine::QuarantineLayout::new(temp.path().join("data"));
        let missing = inspect_metadata_permissions(&layout);
        assert_eq!(missing.blocking_issues.len(), 0);
        assert_eq!(missing.warnings.len(), 0);
        assert!(missing.checks.iter().all(|check| !check.exists));
        assert!(!layout.data_root.exists());

        std::fs::create_dir_all(layout.data_root.join("quarantine")).expect("dirs");
        std::fs::set_permissions(&layout.data_root, std::fs::Permissions::from_mode(0o700))
            .expect("chmod data root");
        std::fs::set_permissions(
            layout.data_root.join("quarantine"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
        let private = inspect_metadata_permissions(&layout);
        assert_eq!(private.blocking_issues.len(), 0);
        assert_eq!(private.warnings.len(), 0);
        let quarantine = private
            .checks
            .iter()
            .find(|check| check.target == "quarantine_directory")
            .expect("quarantine check");
        assert_eq!(quarantine.status, "ok");
        assert_eq!(quarantine.mode.as_deref(), Some("0700"));

        std::fs::set_permissions(
            layout.data_root.join("quarantine"),
            std::fs::Permissions::from_mode(0o000),
        )
        .expect("chmod unreadable");
        let unreadable = inspect_metadata_permissions(&layout);
        assert!(
            unreadable
                .blocking_issues
                .iter()
                .any(|issue| issue.contains("quarantine_directory")),
            "{:?}",
            unreadable.blocking_issues
        );
        assert!(unreadable.mutation_safety_summary.contains("blocked"));
        std::fs::set_permissions(
            layout.data_root.join("quarantine"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("restore");
    }

    #[test]
    fn permission_diagnostic_reports_symlinked_directory_as_blocked() {
        let temp = tempfile::tempdir().expect("temp");
        let layout = crate::quarantine::QuarantineLayout::new(temp.path().join("data"));
        std::fs::create_dir_all(&layout.data_root).expect("data root");
        let target = temp.path().join("target-directory");
        std::fs::create_dir_all(&target).expect("target");
        std::os::unix::fs::symlink(&target, layout.data_root.join("quarantine"))
            .expect("symlink quarantine");
        let report = inspect_metadata_permissions(&layout);
        let check = report
            .checks
            .iter()
            .find(|check| check.target == "quarantine_directory")
            .expect("check");
        assert_eq!(check.status, "blocked");
        assert!(check.mutation_blocked);
        assert_eq!(check.file_type, "symlink_or_reparse_point");
        assert!(
            report
                .blocking_issues
                .iter()
                .any(|issue| issue.contains("symlink"))
        );
        assert!(target.is_dir(), "diagnostic must not follow/mutate target");
    }
}
