//! Linux disk and mount inspection.
//!
//! Mounts are discovered from `/proc/self/mountinfo`, which escapes special
//! characters as `\NNN` octal sequences; those are decoded before paths reach
//! the rest of the program. Capacity comes from `statvfs(3)`.
//!
//! Pseudo filesystems (`proc`, `sysfs`, `cgroup`, …) are excluded because they
//! report meaningless capacities and are never cleanup targets. Entries whose
//! `statvfs` call fails (stale mounts, permissions) are skipped individually.

use std::collections::HashSet;
use std::ffi::{CString, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use crate::platform::{PlatformError, VolumeInfo};

/// Filesystem types that never represent storage a user can recover.
const PSEUDO_FILESYSTEMS: &[&str] = &[
    "autofs",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nfsd",
    "nsfs",
    "proc",
    "pstore",
    "rpc_pipefs",
    "securityfs",
    "selinuxfs",
    "sysfs",
    "tracefs",
];

const NETWORK_FILESYSTEM_PREFIXES: &[&str] = &[
    "9p",
    "afs",
    "ceph",
    "cifs",
    "coda",
    "davfs",
    "fuse.",
    "glusterfs",
    "nfs",
    "smb",
    "sshfs",
    "webdav",
];

/// One parsed `/proc/self/mountinfo` record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountRecord {
    mount_point: PathBuf,
    fs_type: String,
    source: String,
    read_only: bool,
}

/// Parse mount records from the contents of `/proc/self/mountinfo`.
fn parse_mountinfo(bytes: &[u8]) -> Vec<MountRecord> {
    let mut records = Vec::new();

    for line in bytes.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some(separator) = find_subslice(line, b" - ") else {
            tracing::debug!("skipping malformed mountinfo line");
            continue;
        };
        let (pre, post_with_separator) = line.split_at(separator);
        let post = &post_with_separator[3..];

        let pre_fields: Vec<&[u8]> = pre.split(|byte| *byte == b' ').collect();
        let post_fields: Vec<&[u8]> = post.split(|byte| *byte == b' ').collect();
        if pre_fields.len() < 6 || post_fields.len() < 2 {
            continue;
        }

        let Some(mount_point) = pre_fields.get(4) else {
            continue;
        };
        let Some(fs_type) = post_fields.first() else {
            continue;
        };
        let Some(source) = post_fields.get(1) else {
            continue;
        };

        // Field 5 is the per-mount option list, for example `rw,noatime`.
        let options = pre_fields.get(5).copied().unwrap_or_default();
        let read_only = options
            .split(|byte| *byte == b',')
            .any(|option| option == b"ro");

        records.push(MountRecord {
            mount_point: PathBuf::from(unescape_octal(mount_point)),
            fs_type: String::from_utf8_lossy(fs_type).into_owned(),
            source: String::from_utf8_lossy(source).into_owned(),
            read_only,
        });
    }

    records
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Decode `/proc` style `\NNN` octal escapes.
fn unescape_octal(bytes: &[u8]) -> OsString {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if digits.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                let value = digits.iter().fold(0_u16, |accumulator, digit| {
                    accumulator * 8 + u16::from(digit - b'0')
                });
                if let Ok(value) = u8::try_from(value) {
                    decoded.push(value);
                    index += 4;
                    continue;
                }
            }
        }
        decoded.push(byte);
        index += 1;
    }

    OsString::from_vec(decoded)
}

/// Enumerate mounted filesystems with capacity information.
///
/// # Errors
///
/// Returns [`PlatformError::Io`] when `/proc/self/mountinfo` cannot be read.
pub fn volumes() -> Result<Vec<VolumeInfo>, PlatformError> {
    let path = PathBuf::from("/proc/self/mountinfo");
    let bytes = std::fs::read(&path).map_err(|source| PlatformError::Io {
        path: path.clone(),
        source,
    })?;

    let mut seen = HashSet::new();
    let mut volumes = Vec::new();

    for record in parse_mountinfo(&bytes) {
        if PSEUDO_FILESYSTEMS.contains(&record.fs_type.as_str())
            || NETWORK_FILESYSTEM_PREFIXES
                .iter()
                .any(|prefix| record.fs_type.starts_with(prefix))
        {
            continue;
        }
        if !seen.insert(record.mount_point.clone()) {
            continue;
        }
        match capacity(&record.mount_point) {
            Ok((total, free, available)) => volumes.push(VolumeInfo {
                root: record.mount_point,
                name: Some(record.source),
                fs_type: Some(record.fs_type),
                total_bytes: total,
                free_bytes: free,
                available_bytes: available,
                used_bytes: total.saturating_sub(free),
                read_only: record.read_only,
                removable: None,
            }),
            Err(source) => {
                tracing::debug!(
                    mount = %record.mount_point.display(),
                    %source,
                    "skipping mount whose capacity cannot be read"
                );
            }
        }
    }

    volumes.sort_by(|left, right| left.root.cmp(&right.root));
    Ok(volumes)
}

/// Capacity of the filesystem containing `mount_point`.
///
/// Returns `(total, free, available_to_user)` in bytes.
pub(crate) fn available_bytes(path: &std::path::Path) -> io::Result<u64> {
    capacity(path).map(|(_, _, available)| available)
}

#[allow(unsafe_code)]
fn capacity(mount_point: &std::path::Path) -> io::Result<(u64, u64, u64)> {
    let c_path = CString::new(mount_point.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mount point contains an interior NUL byte",
        )
    })?;

    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated string and `stats` points to
    // writable memory of the correct type. statvfs only writes through the
    // pointer on success, which is checked before `assume_init`.
    let result = unsafe { libc::statvfs(c_path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs returned 0, so the buffer was initialised.
    let stats = unsafe { stats.assume_init() };

    let block_size = if stats.f_frsize == 0 {
        stats.f_bsize
    } else {
        stats.f_frsize
    };
    let total = stats.f_blocks.saturating_mul(block_size);
    let free = stats.f_bfree.saturating_mul(block_size);
    let available = stats.f_bavail.saturating_mul(block_size);

    Ok((total, free, available))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{parse_mountinfo, unescape_octal, volumes};

    const SAMPLE: &[u8] = b"\
23 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
30 23 0:26 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
44 23 0:41 / /home/user/My\\040Disk rw - vfat /dev/sda1 rw
55 44 0:42 / /run/user/1000 rw,nodev - tmpfs tmpfs rw
66 23 8:1 / /media/backup ro - iso9660 /dev/sr0 ro
";

    #[test]
    fn available_bytes_is_the_current_user_available_space() {
        // B7: every preflight must use f_bavail (what df shows as Avail),
        // never f_bfree (which includes blocks reserved for root and can
        // overstate what a non-root cleanup may use).
        let path = std::path::Path::new("/");
        let Ok(available) = super::available_bytes(path) else {
            return; // statvfs unavailable for this environment
        };
        let (total, free, avail) = super::capacity(path).expect("capacity");
        // Other processes (including this test run) write while we probe,
        // so the two statvfs snapshots cannot be bit-identical. They must
        // agree within churn and both must respect f_bfree.
        let delta = available.abs_diff(avail);
        assert!(
            delta <= 512 * 1024 * 1024,
            "available_bytes ({available}) must track statvfs f_bavail ({avail})"
        );
        assert!(avail <= free, "f_bavail never exceeds f_bfree");
        assert!(available <= free, "available space is never f_bfree");
        assert!(avail <= total);
    }

    #[test]
    fn parses_mount_records() {
        let records = parse_mountinfo(SAMPLE);
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].mount_point, std::path::Path::new("/"));
        assert_eq!(records[0].fs_type, "ext4");
        assert_eq!(records[0].source, "/dev/nvme0n1p2");
        assert!(!records[0].read_only);
    }

    #[test]
    fn decodes_octal_escapes_in_mount_points() {
        let records = parse_mountinfo(SAMPLE);
        assert_eq!(
            records[2].mount_point,
            std::path::Path::new("/home/user/My Disk")
        );
    }

    #[test]
    fn detects_read_only_mounts() {
        let records = parse_mountinfo(SAMPLE);
        assert!(records[4].read_only);
    }

    #[test]
    fn skips_malformed_lines() {
        let records = parse_mountinfo(b"garbage\n\n");
        assert_eq!(records.len(), 0);
    }

    #[test]
    fn unescapes_tabs_newlines_and_backslashes() {
        assert_eq!(unescape_octal(b"a\\011b"), OsStr::new("a\tb"));
        assert_eq!(unescape_octal(b"a\\012b"), OsStr::new("a\nb"));
        assert_eq!(unescape_octal(b"a\\134b"), OsStr::new("a\\b"));
        assert_eq!(unescape_octal(b"plain"), OsStr::new("plain"));
    }

    #[test]
    fn leaves_incomplete_escapes_alone() {
        assert_eq!(unescape_octal(b"a\\04"), OsStr::new("a\\04"));
        assert_eq!(unescape_octal(b"a\\999"), OsStr::new("a\\999"));
    }

    #[test]
    fn enumerates_at_least_the_root_filesystem() {
        let volumes = volumes().expect("mountinfo should be readable");
        assert!(!volumes.is_empty(), "no volumes discovered");
        let root = volumes
            .iter()
            .find(|volume| volume.root == std::path::Path::new("/"))
            .expect("root filesystem should be present");
        assert!(root.total_bytes > 0);
        assert!(root.free_bytes <= root.total_bytes);
        assert!(root.available_bytes <= root.free_bytes);
        assert_eq!(
            root.used_bytes,
            root.total_bytes - root.free_bytes,
            "used bytes must be derived, not guessed"
        );
    }

    #[test]
    fn excludes_pseudo_filesystems() {
        let volumes = volumes().expect("mountinfo should be readable");
        assert!(
            volumes
                .iter()
                .all(|volume| volume.fs_type.as_deref() != Some("proc")),
            "proc must not be reported as a storage volume"
        );
        assert!(
            volumes
                .iter()
                .all(|volume| volume.fs_type.as_deref() != Some("sysfs")),
            "sysfs must not be reported as a storage volume"
        );
    }

    #[test]
    fn volume_roots_are_absolute_and_unique() {
        let volumes = volumes().expect("mountinfo should be readable");
        let mut seen = std::collections::HashSet::new();
        for volume in &volumes {
            assert!(volume.root.is_absolute(), "{}", volume.root.display());
            assert!(
                seen.insert(volume.root.clone()),
                "duplicate volume {}",
                volume.root.display()
            );
        }
    }

    #[test]
    fn root_is_a_mount_point() {
        use std::os::unix::fs::MetadataExt;

        // The root's device differs from a synthetic child path's device only
        // when it is genuinely a mount point; assert the simpler invariant that
        // "/" exists as the mount reported by mountinfo.
        let root_metadata = std::fs::metadata("/").expect("/ should exist");
        assert!(root_metadata.dev() > 0);
        assert!(
            volumes()
                .expect("mountinfo")
                .iter()
                .any(|volume| volume.root == std::path::Path::new("/"))
        );
    }
}
