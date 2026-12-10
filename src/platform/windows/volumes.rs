//! Windows disk and volume inspection.
//!
//! Volumes are derived from the logical-drive mask. Network drives are skipped
//! deliberately: querying a disconnected share can block for a long time, and a
//! storage utility must not hang while merely listing capacity.
//!
//! There is no allocated-size API in the standard library, so allocated size is
//! reported as `None` on Windows rather than guessed from apparent size.

use std::io;
use std::path::PathBuf;

use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};

use crate::platform::{PlatformError, VolumeInfo};

// `GetDriveTypeW` return values from `Win32_System_WindowsProgramming`. They are
// stable ABI constants, declared here so the dependency feature list stays
// minimal.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;

/// `FILE_READ_ONLY_VOLUME` from `Win32_System_SystemServices`.
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

/// Enumerate logical volumes with capacity information.
///
/// # Errors
///
/// Returns [`PlatformError::Io`] only when the drive mask cannot be read.
pub fn volumes() -> Result<Vec<VolumeInfo>, PlatformError> {
    let mask = drive_mask()?;
    let mut volumes = Vec::new();

    for index in 0..26_u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let Some(letter) = u8::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(b'A'))
            .map(char::from)
        else {
            continue;
        };
        let root = format!("{letter}:\\");

        match describe_volume(&root) {
            Ok(Some(volume)) => volumes.push(volume),
            Ok(None) => {
                tracing::debug!(root, "skipping unusable volume");
            }
            Err(error) => {
                tracing::debug!(root, %error, "skipping volume whose capacity cannot be read");
            }
        }
    }

    Ok(volumes)
}

/// Drive bitmask from `GetLogicalDrives`.
#[allow(unsafe_code)]
fn drive_mask() -> Result<u32, PlatformError> {
    // SAFETY: GetLogicalDrives takes no arguments and has no preconditions.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err(PlatformError::Io {
            path: PathBuf::from("GetLogicalDrives"),
            source: io::Error::last_os_error(),
        });
    }
    Ok(mask)
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Describe one drive root, or `None` when it has no usable filesystem.
#[allow(unsafe_code)]
fn describe_volume(root: &str) -> io::Result<Option<VolumeInfo>> {
    let root_wide = wide(root);

    // SAFETY: the argument is a NUL-terminated UTF-16 string that outlives the
    // call.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if drive_type == DRIVE_NO_ROOT_DIR {
        return Ok(None);
    }
    // Never touch network shares during an automatic listing.
    if drive_type == DRIVE_REMOTE {
        tracing::debug!(root, "skipping network volume");
        return Ok(None);
    }

    let (mut available, mut total, mut free) = (0_u64, 0_u64, 0_u64);
    // SAFETY: all three out-pointers refer to initialised u64 storage.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            root_wide.as_ptr(),
            std::ptr::from_mut(&mut available),
            std::ptr::from_mut(&mut total),
            std::ptr::from_mut(&mut free),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if total == 0 {
        // Empty card readers and similar devices report zero capacity.
        return Ok(None);
    }

    let mut label = [0_u16; 64];
    let mut fs_name = [0_u16; 32];
    let mut flags = 0_u32;
    // SAFETY: buffers are sized consistently with the lengths passed, and all
    // pointers are valid for the duration of the call.
    let info_ok = unsafe {
        GetVolumeInformationW(
            root_wide.as_ptr(),
            label.as_mut_ptr(),
            u32::try_from(label.len()).unwrap_or(0),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::from_mut(&mut flags),
            fs_name.as_mut_ptr(),
            u32::try_from(fs_name.len()).unwrap_or(0),
        )
    };

    let (label, fs_type) = if info_ok == 0 {
        (None, None)
    } else {
        (Some(trim_nul(&label)), Some(trim_nul(&fs_name)))
    };

    Ok(Some(VolumeInfo {
        root: PathBuf::from(root),
        name: label.filter(|value| !value.is_empty()),
        fs_type: fs_type.filter(|value| !value.is_empty()),
        total_bytes: total,
        free_bytes: free,
        available_bytes: available,
        used_bytes: total.saturating_sub(free),
        read_only: flags & FILE_READ_ONLY_VOLUME != 0,
        removable: Some(matches!(drive_type, DRIVE_REMOVABLE | DRIVE_CDROM)),
    }))
}

fn trim_nul(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
#[cfg(test)]
mod tests {
    use super::{describe_volume, trim_nul, volumes};

    #[test]
    fn trims_at_the_first_nul() {
        let buffer = [u16::from(b'C'), u16::from(b':'), 0, u16::from(b'X')];
        assert_eq!(trim_nul(&buffer), "C:");
    }

    #[test]
    fn handles_a_buffer_without_a_nul() {
        let buffer = [u16::from(b'A'), u16::from(b'B')];
        assert_eq!(trim_nul(&buffer), "AB");
    }

    #[test]
    fn enumerates_volumes_with_consistent_totals() {
        let volumes = volumes().expect("drive mask should be readable");
        for volume in &volumes {
            assert!(volume.total_bytes > 0, "{}", volume.root.display());
            assert!(volume.free_bytes <= volume.total_bytes);
            assert!(volume.available_bytes <= volume.free_bytes);
            assert_eq!(volume.used_bytes, volume.total_bytes - volume.free_bytes);
        }
    }

    #[test]
    fn describes_the_system_drive() {
        let system_root = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let root = format!("{system_root}\\");
        let volume = describe_volume(&root).expect("system drive should be readable");
        assert!(volume.is_some(), "system drive should describe");
    }
}
