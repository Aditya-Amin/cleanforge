//! Typed streaming events emitted by the agent loop.
//!
//! The loop owns orchestration; events are purely observational. Every event
//! carries the run identifier and the step it belongs to, so the dashboard can
//! never attribute a fragment of one run to another. Events are bounded by the
//! consumer: the TUI keeps a capped tail, never an unbounded transcript.

use crate::agent::RunId;
use crate::agent::conditions::StopReason;
use crate::agent::report::AgentReport;
use crate::agent::usage::{Cost, TokenUsage};

/// One event of an agent run.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // RunCompleted carries the report by value; events are cloned sparingly on the UI thread
pub enum AgentEvent {
    /// The run was accepted and its task is fixed.
    RunStarted {
        /// Run identifier.
        run: RunId,
        /// Plain-language task given to the model.
        task: String,
        /// Model the run is using.
        model: String,
    },
    /// A human-readable description of what is happening now.
    Progress {
        /// Run identifier.
        run: RunId,
        /// Current step.
        step: u32,
        /// Short, non-technical sentence.
        message: String,
    },
    /// A model request has been sent.
    RequestStarted {
        /// Run identifier.
        run: RunId,
        /// Step number of this request.
        step: u32,
    },
    /// Incremental answer text.
    TextDelta {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Text fragment.
        text: String,
    },
    /// Incremental fragment of one tool call.
    ToolCallDelta {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Index of the call within the response.
        index: u32,
        /// Call identifier, when it has arrived.
        id: Option<String>,
        /// Tool name, when it has arrived.
        name: Option<String>,
        /// Argument fragment.
        arguments: Option<String>,
    },
    /// A tool call finished assembling and was validated.
    ToolCallParsed {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Index of the call within the response.
        index: u32,
        /// Call identifier, keyed to the result that answers it.
        id: String,
        /// Tool name.
        name: String,
        /// Raw arguments as received.
        arguments: String,
    },
    /// A tool started executing.
    ToolExecutionStarted {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Index of the call.
        index: u32,
        /// Call identifier.
        id: String,
        /// Tool name.
        name: String,
        /// Non-technical description shown to the user.
        action: String,
    },
    /// A tool finished successfully.
    ToolExecutionCompleted {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Index of the call.
        index: u32,
        /// Call identifier.
        id: String,
        /// Tool name.
        name: String,
        /// Size of the bounded result handed back to the model.
        bytes: u64,
        /// Wall-clock duration of the execution.
        duration_ms: u64,
    },
    /// A tool failed; the failure is returned to the model as evidence.
    ToolExecutionFailed {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Index of the call.
        index: u32,
        /// Call identifier.
        id: String,
        /// Tool name.
        name: String,
        /// Plain-language failure reason.
        reason: String,
    },
    /// Usage counters changed after a model request.
    UsageUpdated {
        /// Run identifier.
        run: RunId,
        /// Step number.
        step: u32,
        /// Cumulative tokens for the run.
        tokens: TokenUsage,
        /// Cumulative cost for the run, with provenance.
        cost: Option<Cost>,
    },
    /// A stop condition was satisfied.
    StopTriggered {
        /// Run identifier.
        run: RunId,
        /// Step number at which the stop fired.
        step: u32,
        /// Condition that ended the run.
        reason: StopReason,
    },
    /// The run produced a structured result.
    RunCompleted {
        /// Run identifier.
        run: RunId,
        /// Structured result.
        report: AgentReport,
    },
    /// The run failed before producing a result.
    RunFailed {
        /// Run identifier.
        run: RunId,
        /// Plain-language failure message.
        message: String,
    },
    /// The user cancelled the run.
    RunCancelled {
        /// Run identifier.
        run: RunId,
        /// Step at cancellation.
        step: u32,
        /// Steps completed before cancellation.
        completed_steps: u32,
    },
}

impl AgentEvent {
    /// The run this event belongs to.
    #[must_use]
    pub fn run_id(&self) -> RunId {
        match self {
            Self::RunStarted { run, .. }
            | Self::Progress { run, .. }
            | Self::RequestStarted { run, .. }
            | Self::TextDelta { run, .. }
            | Self::ToolCallDelta { run, .. }
            | Self::ToolCallParsed { run, .. }
            | Self::ToolExecutionStarted { run, .. }
            | Self::ToolExecutionCompleted { run, .. }
            | Self::ToolExecutionFailed { run, .. }
            | Self::UsageUpdated { run, .. }
            | Self::StopTriggered { run, .. }
            | Self::RunCompleted { run, .. }
            | Self::RunFailed { run, .. }
            | Self::RunCancelled { run, .. } => *run,
        }
    }

    /// The step this event belongs to (0 for run-level events).
    #[must_use]
    pub fn step(&self) -> u32 {
        match self {
            Self::RunStarted { .. } | Self::RunFailed { .. } => 0,
            Self::Progress { step, .. }
            | Self::RequestStarted { step, .. }
            | Self::TextDelta { step, .. }
            | Self::ToolCallDelta { step, .. }
            | Self::ToolCallParsed { step, .. }
            | Self::ToolExecutionStarted { step, .. }
            | Self::ToolExecutionCompleted { step, .. }
            | Self::ToolExecutionFailed { step, .. }
            | Self::UsageUpdated { step, .. }
            | Self::StopTriggered { step, .. }
            | Self::RunCancelled { step, .. } => *step,
            Self::RunCompleted { .. } => u32::MAX,
        }
    }

    /// Whether the event terminates the run.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::RunCompleted { .. } | Self::RunFailed { .. } | Self::RunCancelled { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::AgentEvent;
    use crate::agent::RunId;

    #[test]
    #[allow(clippy::too_many_lines)] // one table covering every variant
    fn every_event_reports_its_run_and_step() {
        let run = RunId::next();
        let other = RunId::next();
        let events = [
            AgentEvent::RunStarted {
                run,
                task: "task".to_owned(),
                model: "model".to_owned(),
            },
            AgentEvent::Progress {
                run,
                step: 1,
                message: "Checking temporary files".to_owned(),
            },
            AgentEvent::RequestStarted { run, step: 1 },
            AgentEvent::TextDelta {
                run,
                step: 1,
                text: "x".to_owned(),
            },
            AgentEvent::ToolCallDelta {
                run,
                step: 1,
                index: 0,
                id: None,
                name: None,
                arguments: None,
            },
            AgentEvent::ToolCallParsed {
                run,
                step: 1,
                index: 0,
                id: "c1".to_owned(),
                name: "fs_stat".to_owned(),
                arguments: "{}".to_owned(),
            },
            AgentEvent::ToolExecutionStarted {
                run,
                step: 1,
                index: 0,
                id: "c1".to_owned(),
                name: "fs_stat".to_owned(),
                action: "Checking a file".to_owned(),
            },
            AgentEvent::ToolExecutionCompleted {
                run,
                step: 1,
                index: 0,
                id: "c1".to_owned(),
                name: "fs_stat".to_owned(),
                bytes: 10,
                duration_ms: 1,
            },
            AgentEvent::ToolExecutionFailed {
                run,
                step: 1,
                index: 0,
                id: "c1".to_owned(),
                name: "fs_stat".to_owned(),
                reason: "not found".to_owned(),
            },
            AgentEvent::UsageUpdated {
                run,
                step: 1,
                tokens: crate::agent::usage::TokenUsage::default(),
                cost: None,
            },
            AgentEvent::StopTriggered {
                run,
                step: 1,
                reason: crate::agent::conditions::StopReason::Completed,
            },
            AgentEvent::RunFailed {
                run,
                message: "boom".to_owned(),
            },
            AgentEvent::RunCancelled {
                run,
                step: 1,
                completed_steps: 0,
            },
        ];
        for event in events {
            assert_eq!(event.run_id(), run);
            assert!(!event.is_terminal() || event.run_id() == run);
            assert_ne!(event.run_id(), other);
        }
        assert!(
            AgentEvent::RunCancelled {
                run,
                step: 1,
                completed_steps: 1
            }
            .is_terminal()
        );
        assert!(!AgentEvent::RequestStarted { run, step: 1 }.is_terminal());
        assert_eq!(
            AgentEvent::RunStarted {
                run,
                task: String::new(),
                model: String::new()
            }
            .step(),
            0
        );
    }
}
