//! Shared domain models.
//!
//! The scanner milestone contributes read-only result semantics here:
//! [`scan`] holds the request, summary, event and cancellation types that both
//! the CLI and the TUI consume. Candidate discovery adds [`candidate`].

pub mod candidate;
pub mod scan;
