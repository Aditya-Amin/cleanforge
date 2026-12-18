//! SQLite-consistent verified backups.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

use super::{DatabaseFiles, IntegrityReport, SqliteError, schema, verify_connection};

/// Details of a completed backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupInfo {
    /// Backup file.
    pub path: String,
    /// Apparent file size.
    pub bytes: u64,
    /// Creation timestamp in milliseconds since the Unix epoch.
    pub created_at_unix_ms: u64,
    /// Integrity status.
    pub integrity_ok: bool,
    /// Whether the backup has the supported `OpenCode` schema.
    pub schema_supported: bool,
    /// Foreign-key violation count.
    pub foreign_key_violations: u64,
}

/// Read-only verification result for an existing backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupVerification {
    /// Backup file.
    pub path: String,
    /// Whether the file exists.
    pub exists: bool,
    /// Apparent file size.
    pub bytes: u64,
    /// Whether the backup opens and passes integrity checks.
    pub integrity_ok: bool,
    /// Whether the backup has the supported `OpenCode` schema.
    pub schema_supported: bool,
    /// Foreign-key violation count.
    pub foreign_key_violations: u64,
    /// Human-readable detail.
    pub detail: String,
}

impl BackupVerification {
    /// Whether the backup is valid for recovery.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.exists
            && self.integrity_ok
            && self.schema_supported
            && self.foreign_key_violations == 0
    }
}

/// Create a consistent backup outside the database directory.
///
/// The destination is never overwritten. The completed backup is opened
/// read-only and verified before it is accepted.
///
/// # Errors
///
/// Returns [`SqliteError`] when the destination is unsafe, space is
/// insufficient, the backup fails, or verification fails.
#[allow(clippy::too_many_lines)] // ordered backup publication sequence
pub fn create_backup(
    database: &Path,
    backup_dir: &Path,
    operation_id: &str,
) -> Result<BackupInfo, SqliteError> {
    if database.to_str().is_none() {
        return Err(SqliteError::Rejected(
            "database path must be valid UTF-8 for recovery metadata".to_owned(),
        ));
    }
    if !database.is_file() {
        return Err(SqliteError::Missing(database.to_path_buf()));
    }
    let db_parent = database
        .parent()
        .ok_or_else(|| SqliteError::Rejected("database has no parent directory".to_owned()))?;
    create_backup_dir(backup_dir).map_err(|source| SqliteError::Io {
        path: backup_dir.to_path_buf(),
        source,
    })?;
    let backup_dir_canonical = backup_dir
        .canonicalize()
        .map_err(|source| SqliteError::Io {
            path: backup_dir.to_path_buf(),
            source,
        })?;
    let db_parent_canonical = db_parent.canonicalize().map_err(|source| SqliteError::Io {
        path: db_parent.to_path_buf(),
        source,
    })?;
    if backup_dir_canonical.starts_with(&db_parent_canonical) {
        return Err(SqliteError::Backup(
            "backup destination must be outside the database directory".to_owned(),
        ));
    }

    let db_size = std::fs::metadata(database)
        .map_err(|source| SqliteError::Io {
            path: database.to_path_buf(),
            source,
        })?
        .len();
    let available = available_bytes(&backup_dir_canonical)?;
    if available < db_size.saturating_add(16 * 1024 * 1024) {
        return Err(SqliteError::Backup(format!(
            "insufficient backup space: need at least {} bytes, have {}",
            db_size.saturating_add(16 * 1024 * 1024),
            available
        )));
    }

    let safe_id: String = operation_id
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .collect();
    let name = format!(
        "opencode-{}-{}.db",
        crate::time::now_unix_millis(),
        if safe_id.is_empty() {
            "backup"
        } else {
            &safe_id
        }
    );
    let path = backup_dir_canonical.join(name);
    if path.exists() {
        return Err(SqliteError::Backup(format!(
            "backup already exists: {}",
            path.display()
        )));
    }
    let temp = backup_dir_canonical.join(format!(
        ".{}.{}.tmp",
        path.file_name().map_or_else(
            || "backup".to_owned(),
            |name| name.to_string_lossy().into_owned()
        ),
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let created = options.open(&temp).map_err(|source| {
        if source.kind() == std::io::ErrorKind::AlreadyExists {
            SqliteError::Backup(format!(
                "backup temporary file already exists: {}",
                temp.display()
            ))
        } else {
            SqliteError::Io {
                path: temp.clone(),
                source,
            }
        }
    })?;
    drop(created);

    let result = copy_database(database, &temp);
    if let Err(error) = result {
        remove_backup_files(&temp);
        return Err(error);
    }

    // Publish only after the bytes are durable and verified. A crash before
    // the final rename leaves a hidden temp file, never a plausible-looking
    // partial backup at the final name.
    if let Err(source) = std::fs::File::open(&temp).and_then(|file| file.sync_all()) {
        remove_backup_files(&temp);
        return Err(SqliteError::Io {
            path: temp.clone(),
            source,
        });
    }

    let verification = match verify_backup(&temp) {
        Ok(verification) => verification,
        Err(error) => {
            remove_backup_files(&temp);
            return Err(error);
        }
    };
    if !verification.is_valid() {
        remove_backup_files(&temp);
        return Err(SqliteError::Backup(format!(
            "backup verification failed: {}",
            verification.detail
        )));
    }

    if let Err(source) = crate::platform::rename_noreplace(&temp, &path) {
        remove_backup_files(&temp);
        return Err(SqliteError::Backup(format!(
            "cannot publish backup {}: {source}",
            path.display()
        )));
    }
    if let Err(source) =
        std::fs::File::open(&backup_dir_canonical).and_then(|directory| directory.sync_all())
    {
        remove_backup_files(&path);
        return Err(SqliteError::Io {
            path: backup_dir_canonical,
            source,
        });
    }

    Ok(BackupInfo {
        path: path.display().to_string(),
        bytes: verification.bytes,
        created_at_unix_ms: crate::time::now_unix_millis(),
        integrity_ok: verification.integrity_ok,
        schema_supported: verification.schema_supported,
        foreign_key_violations: verification.foreign_key_violations,
    })
}

fn copy_database(database: &Path, destination: &Path) -> Result<(), SqliteError> {
    let source = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    source.busy_timeout(Duration::from_secs(5))?;
    let mut destination_conn = Connection::open_with_flags(
        destination,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )?;
    {
        let backup = rusqlite::backup::Backup::new(&source, &mut destination_conn)?;
        backup.run_to_completion(5, Duration::from_millis(50), None)?;
    }
    destination_conn.close().map_err(|(_, error)| error)?;
    source.close().map_err(|(_, error)| error)?;
    Ok(())
}

/// Verify an existing backup without modifying it.
///
/// # Errors
///
/// Returns [`SqliteError`] when the file cannot be opened read-only.
pub fn verify_backup(path: &Path) -> Result<BackupVerification, SqliteError> {
    let exists = path.is_file();
    if !exists {
        return Ok(BackupVerification {
            path: path.display().to_string(),
            exists: false,
            bytes: 0,
            integrity_ok: false,
            schema_supported: false,
            foreign_key_violations: 0,
            detail: "backup file does not exist".to_owned(),
        });
    }
    let bytes = DatabaseFiles::size(path);
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA query_only=ON")?;
    let integrity: IntegrityReport = verify_connection(&connection)?;
    let schema_supported = schema::validate(&connection).is_ok();
    let detail = if integrity.ok && schema_supported && integrity.foreign_key_violations == 0 {
        "backup verified".to_owned()
    } else {
        format!(
            "integrity: {}, schema: {}, foreign-key violations: {}",
            integrity.status,
            if schema_supported {
                "supported"
            } else {
                "unsupported"
            },
            integrity.foreign_key_violations
        )
    };
    Ok(BackupVerification {
        path: path.display().to_string(),
        exists: true,
        bytes,
        integrity_ok: integrity.ok,
        schema_supported,
        foreign_key_violations: integrity.foreign_key_violations,
        detail,
    })
}

fn remove_backup_files(path: &Path) {
    let mut candidates = vec![path.to_path_buf()];
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut value = path.as_os_str().to_os_string();
        value.push(suffix);
        candidates.push(PathBuf::from(value));
    }
    for candidate in candidates {
        let _removed = std::fs::remove_file(candidate);
    }
}

fn create_backup_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

fn available_bytes(path: &Path) -> Result<u64, SqliteError> {
    crate::platform::current()
        .available_bytes(path)
        .ok_or_else(|| {
            SqliteError::Backup(format!(
                "cannot determine free space for {}",
                path.display()
            ))
        })
}

/// Public helper for tests and status reporting.
#[must_use]
pub fn free_bytes(path: &Path) -> Option<u64> {
    available_bytes(path).ok()
}

/// Convenience wrapper returning the database file's size.
#[must_use]
pub fn database_size(path: &Path) -> u64 {
    DatabaseFiles::size(path)
}

/// Path to a backup file inside `dir` (used only for reporting).
#[must_use]
pub fn backup_path(dir: &Path) -> PathBuf {
    dir.to_path_buf()
}

/// The whole-disk block device behind a path (Linux), when resolvable.
///
/// `/sys/dev/block/<major>:<minor>` resolves to the device node's sysfs
/// directory; the first component after `/block/` is the physical disk
/// (`nvme0n1`, `sda`, …) that partitions and their filesystems share.
#[cfg(target_os = "linux")]
fn whole_disk(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let device = std::fs::metadata(path).ok()?.dev();
    let (major, minor) = (libc::major(device), libc::minor(device));
    let link = format!("/sys/dev/block/{major}:{minor}");
    let target = std::fs::canonicalize(link).ok()?;
    let text = target.to_string_lossy();
    let after = text.split("/block/").nth(1)?;
    let disk = after.split('/').next()?;
    if disk.is_empty() {
        return None;
    }
    Some(disk.to_owned())
}

#[cfg(not(target_os = "linux"))]
fn whole_disk(_path: &Path) -> Option<String> {
    None
}

/// Whether the database and the backup directory live on the same
/// physical disk. `None` means it could not be established.
#[must_use]
pub fn same_physical_disk(database: &Path, backup_dir: &Path) -> Option<bool> {
    let db_disk = whole_disk(database)?;
    let backup_disk = whole_disk(backup_dir)?;
    Some(db_disk == backup_disk)
}

/// Plain-language warning when a backup shares the database's drive.
///
/// A backup on the same drive protects against mistakes, not against
/// drive failure. Printed before approval so the owner can choose an
/// external destination when one is available.
#[must_use]
pub fn same_disk_warning(database: &Path, backup_dir: &Path) -> Option<String> {
    match same_physical_disk(database, backup_dir) {
        Some(true) => Some(
            "This backup is on the same drive as the database. It protects against \
             mistakes, not against drive failure."
                .to_owned(),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{create_backup, verify_backup};
    use crate::sqlite::SqliteError;

    #[test]
    fn backup_outside_database_directory_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let database = dir.path().join("opencode.db");
        std::fs::write(&database, b"not sqlite").expect("write");
        let error = create_backup(&database, dir.path(), "op-test").expect_err("must reject");
        assert!(matches!(error, SqliteError::Backup(_)));
    }

    #[test]
    fn missing_backup_is_not_valid() {
        let dir = tempfile::tempdir().expect("temp dir");
        let verification = verify_backup(&dir.path().join("missing.db")).expect("verify");
        assert!(!verification.exists);
        assert!(!verification.is_valid());
    }
}
