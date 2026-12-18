//! Optional OpenRouter investigation agent (P7).
//!
//! CleanForge can hand a *bounded, read-only* investigation to a single model
//! that runs on OpenRouter. The agent is deliberately small and strictly
//! subordinate to the rest of the program:
//!
//! * **One model, one run.** A run is ephemeral: the message context, tool
//!   results and usage counters exist only while the run lives and are
//!   released when it ends. Nothing about a conversation is persisted.
//! * **Read-only tools.** [`tools::ToolRegistry`] only ever executes tools
//!   whose permission class is read-only, and every tool call is re-checked by
//!   the permission policy inside the loop. There is no shell, no deletion and
//!   no path into the safety engine.
//! * **Structured stops.** [`conditions::StopConditions`] are composed with OR
//!   semantics exactly like the SDK's `stopWhen` helpers, and a stop that
//!   fires while tool calls are pending means those calls are *not* executed.
//! * **Observational UI.** The loop emits typed [`events::AgentEvent`]s; the
//!   dashboard only ever reads them.
//!
//! Module map:
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`config`] | run limits, model ids, persisted AI settings |
//! | [`credentials`] | OpenRouter key in OS credential storage |
//! | [`conditions`] | stop conditions and their evaluation points |
//! | [`events`] | typed streaming events for the UI |
//! | [`hooks`] | lifecycle hooks, including the permission decision |
//! | [`protocol`] | OpenRouter wire types and SSE decoding |
//! | [`provider`] | HTTP transport, retries, usage and cost extraction |
//! | [`redaction`] | secret removal from anything that reaches a human |
//! | [`report`] | the structured result of a run |
//! | [`runner`] | the agent loop (`callModel` equivalent) |
//! | [`tools`] | the typed read-only tool registry |
//! | [`ui_spec`] | validated generative-UI specification for results |
//! | [`usage`] | per-request and per-run token/cost accounting |

pub mod conditions;
pub mod config;
pub mod credentials;
pub mod errors;
pub mod events;
pub mod hooks;
pub mod protocol;
pub mod provider;
pub mod redaction;
pub mod report;
pub mod runner;
pub mod tools;
pub mod ui_spec;
pub mod usage;

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Monotonic source of run identifiers.
static NEXT_RUN: AtomicU64 = AtomicU64::new(1);

/// Identifier of one agent run.
///
/// Carried by every event so the dashboard can never mix two runs together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct RunId(u64);

impl RunId {
    /// Allocate the next run identifier for this process.
    #[must_use]
    pub fn next() -> Self {
        Self(NEXT_RUN.fetch_add(1, Ordering::Relaxed))
    }

    /// The numeric value, for persistence.
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }

    /// Rebuild an identifier from a persisted value.
    #[must_use]
    pub const fn from_raw(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "run-{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::RunId;

    #[test]
    fn run_identifiers_are_unique_and_monotonic() {
        let first = RunId::next();
        let second = RunId::next();
        assert_ne!(first, second);
        let parse = |id: RunId| {
            id.to_string()
                .strip_prefix("run-")
                .expect("run prefix")
                .parse::<u64>()
                .expect("numeric run id")
        };
        assert!(parse(second) > parse(first));
    }
}
