//! CleanForge — safe storage recovery for developer workstations.
//!
//! The crate is a single binary package during the foundation milestones. The
//! module tree follows the layered architecture in the engineering PRD:
//! CLI/TUI → application controller → shared core → platform and application
//! adapters.
//!
//! Only the modules required by the current milestone exist. Later milestones
//! add `scanner`, `core`, `adapters`, `quarantine`, `database` and `tui`.

// `unsafe` is denied by default. The single Windows file-replace call in
// `metadata::storage` carries a local `#[allow(unsafe_code)]` because atomic
// replacement of an existing file is not expressible in std on Windows.
#![deny(unsafe_code)]
// Tests use `expect`/`unwrap` deliberately: a failing assertion should fail
// loudly, and test code is not shipped.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod agent;
pub mod app;
pub mod banner;
pub mod cli;
pub mod core;
pub mod discovery;
pub mod error;
pub mod executor;
pub mod metadata;
pub mod plan;
pub mod platform;
pub mod quarantine;
pub mod report;
pub mod safety;
pub mod scanner;
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub mod sqlite;
pub mod time;
pub mod tui;

/// Application version taken from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the machine-readable output and on-disk schemas this build writes.
///
/// Bumped only when a documented schema changes in a backwards-incompatible
/// way. Consumers of `--json` output rely on this value.
pub const SCHEMA_VERSION: u32 = 1;

/// Human-readable product name.
pub const PRODUCT_NAME: &str = "CleanForge";

#[cfg(test)]
mod tests {
    #[test]
    fn declared_metadata_limits_match_the_documented_budget() {
        assert_eq!(
            crate::metadata::limits::declared_total(),
            crate::metadata::limits::METADATA_TOTAL_MAX
        );
    }
}
