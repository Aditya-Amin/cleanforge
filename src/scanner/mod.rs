//! Read-only filesystem scanner.
//!
//! The scanner produces evidence, never mutations: it does not open files,
//! delete anything, or follow links. See [`engine`] for the traversal algorithm
//! and [`crate::core::scan`] for the result semantics.

pub mod collector;
pub mod engine;
pub mod topn;

pub use collector::{
    DirectoryAggregate, DirectoryCollector, EntryKind, EntryMetadata, EntryObserver, NoopCollector,
    NoopObserver,
};
pub use engine::{scan, scan_observed, scan_with};
pub use topn::TopDirectories;
