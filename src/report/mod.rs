//! Report formatting.
//!
//! Only pure presentation lives here so the controller and both front ends
//! render sizes and results identically. Nothing in this module touches the
//! filesystem.

pub mod cleanup;
pub mod discover;
pub mod formatter;
pub mod scan;
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub mod sqlite;

pub use cleanup::{
    PlanJson, execution_json, format_execution, format_history, format_plan,
    format_quarantine_list, format_quarantine_operation, format_recovery, format_restore,
    history_json, operation_json, quarantine_json, recovery_json, restore_json,
};
pub use discover::{DiscoveryJson, format_discovery};
pub use formatter::format_bytes;
pub use scan::{ScanReport, format_scan};
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub use sqlite::{format_cleanup_outcome, format_cleanup_plan, format_inspection, format_status};
