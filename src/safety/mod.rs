//! Safety primitives.
//!
//! The scanner and executor milestones add permission checks, process guards
//! and approval records here. This milestone provides the path boundary that
//! every later destructive operation must pass through.

pub mod path_validation;

pub use path_validation::{PathValidationError, ValidatedPath, ensure_within, validate};
