//! Lifecycle hooks of one run.
//!
//! Hooks run at fixed points of the loop so that *policy* (the permission
//! decision) and *observation* (tests, diagnostics) live outside the loop
//! body. Hooks never drive the dashboard: the typed event stream does. Every
//! hook receives the run identifier and the step it belongs to.

use crate::agent::RunId;
use crate::agent::conditions::StopReason;
use crate::agent::protocol::{FinishReason, ToolCall};
use crate::agent::tools::PermissionClass;
use crate::agent::usage::{Cost, TokenUsage};

/// Which turn of the conversation a model call belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnKind {
    /// First model call of the run.
    Initial,
    /// Model call that follows tool results.
    Continue,
    /// Final call after a stop condition fired (not used for a forced extra
    /// turn: CleanForge stops instead of forcing one).
    Final,
}

/// Payload of [`AgentHooks::run_start`].
#[derive(Debug, Clone, Copy)]
pub struct RunStart<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Task given to the run.
    pub task: &'a str,
    /// Model the run uses.
    pub model: &'a str,
}

/// Payload of [`AgentHooks::before_model_call`].
#[derive(Debug, Clone, Copy)]
pub struct BeforeModelCall<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step number about to be requested.
    pub step: u32,
    /// Model being called.
    pub model: &'a str,
    /// Number of messages that will be sent.
    pub messages: usize,
    /// Number of tool definitions that will be sent.
    pub tools: usize,
    /// Which turn this is.
    pub turn: TurnKind,
}

/// Payload of [`AgentHooks::after_model_call`].
#[derive(Debug, Clone, Copy)]
pub struct AfterModelCall<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step number that just completed.
    pub step: u32,
    /// OpenRouter generation id, when the response carried one.
    pub response_id: Option<&'a str>,
    /// Wall-clock duration of the request.
    pub duration_ms: u64,
    /// Tokens reported for this request.
    pub usage: &'a TokenUsage,
    /// Cost reported or estimated for this request.
    pub cost: Option<Cost>,
    /// Finish reason of this response.
    pub finish: Option<&'a FinishReason>,
    /// Which turn this was.
    pub turn: TurnKind,
}

/// Payload of [`AgentHooks::before_tool_use`].
#[derive(Debug, Clone, Copy)]
pub struct BeforeToolUse<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step number.
    pub step: u32,
    /// Call about to execute.
    pub call: &'a ToolCall,
    /// Permission class of the tool.
    pub permission: PermissionClass,
}

/// Payload of [`AgentHooks::after_tool_use`].
#[derive(Debug, Clone, Copy)]
pub struct AfterToolUse<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step number.
    pub step: u32,
    /// Call that executed.
    pub call: &'a ToolCall,
    /// Size of the bounded result.
    pub output_bytes: usize,
    /// Wall-clock duration of the execution.
    pub duration_ms: u64,
}

/// Payload of [`AgentHooks::after_tool_use_failure`].
#[derive(Debug, Clone, Copy)]
pub struct AfterToolUseFailure<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step number.
    pub step: u32,
    /// Call that failed.
    pub call: &'a ToolCall,
    /// Plain-language failure reason.
    pub reason: &'a str,
}

/// Payload of [`AgentHooks::stop_reached`].
#[derive(Debug, Clone, Copy)]
pub struct StopReached<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Step at which the stop fired.
    pub step: u32,
    /// Condition that ended the run.
    pub reason: &'a StopReason,
}

/// Payload of [`AgentHooks::run_end`].
#[derive(Debug, Clone, Copy)]
pub struct RunEnd<'a> {
    /// Run identifier.
    pub run: RunId,
    /// Model calls made.
    pub steps: u32,
    /// Reason the run ended.
    pub reason: &'a StopReason,
}

/// Decision returned by [`AgentHooks::before_tool_use`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    /// Execute the call.
    Allow,
    /// Refuse the call; the reason is returned to the model as evidence.
    Deny {
        /// Why the call was refused.
        reason: String,
    },
}

/// Lifecycle hooks of the agent loop.
///
/// All methods have no-op defaults, so a caller implements only what it needs.
/// Implementations must be cheap: they run inline in the loop.
pub trait AgentHooks: Send {
    /// The run has started and its task is fixed.
    fn run_start(&mut self, _event: &RunStart<'_>) {}

    /// A model request is about to be sent.
    fn before_model_call(&mut self, _event: &BeforeModelCall<'_>) {}

    /// A model request completed.
    fn after_model_call(&mut self, _event: &AfterModelCall<'_>) {}

    /// A tool call is about to execute. Last decision wins.
    fn before_tool_use(&mut self, _event: &BeforeToolUse<'_>) -> PermissionDecision {
        PermissionDecision::Allow
    }

    /// A tool call completed.
    fn after_tool_use(&mut self, _event: &AfterToolUse<'_>) {}

    /// A tool call failed.
    fn after_tool_use_failure(&mut self, _event: &AfterToolUseFailure<'_>) {}

    /// A stop condition was satisfied.
    fn stop_reached(&mut self, _event: &StopReached<'_>) {}

    /// The run has ended, successfully or not.
    fn run_end(&mut self, _event: &RunEnd<'_>) {}
}

/// Hooks that record everything they see, for tests and diagnostics.
#[derive(Debug, Default)]
pub struct RecordingHooks {
    /// Count of model calls observed.
    pub model_calls: u32,
    /// Count of tool executions observed.
    pub tool_calls: u32,
    /// Count of tool failures observed.
    pub tool_failures: u32,
    /// Decisions returned by [`AgentHooks::before_tool_use`].
    pub decisions: Vec<PermissionDecision>,
    /// Stop reasons observed.
    pub stops: Vec<StopReason>,
    /// Whether the run end hook fired.
    pub ended: bool,
    /// Steps reported at run end.
    pub ended_steps: u32,
}

impl AgentHooks for RecordingHooks {
    fn before_model_call(&mut self, _event: &BeforeModelCall<'_>) {
        self.model_calls = self.model_calls.saturating_add(1);
    }

    fn before_tool_use(&mut self, event: &BeforeToolUse<'_>) -> PermissionDecision {
        let decision = if matches!(event.permission, PermissionClass::ReadOnly) {
            PermissionDecision::Allow
        } else {
            PermissionDecision::Deny {
                reason: "this action needs approval the investigation cannot request".to_owned(),
            }
        };
        self.decisions.push(decision.clone());
        decision
    }

    fn after_tool_use(&mut self, _event: &AfterToolUse<'_>) {
        self.tool_calls = self.tool_calls.saturating_add(1);
    }

    fn after_tool_use_failure(&mut self, _event: &AfterToolUseFailure<'_>) {
        self.tool_failures = self.tool_failures.saturating_add(1);
    }

    fn stop_reached(&mut self, event: &StopReached<'_>) {
        self.stops.push(event.reason.clone());
    }

    fn run_end(&mut self, event: &RunEnd<'_>) {
        self.ended = true;
        self.ended_steps = event.steps;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AgentHooks, BeforeToolUse, PermissionDecision, RecordingHooks, RunEnd, StopReached,
    };
    use crate::agent::RunId;
    use crate::agent::conditions::StopReason;
    use crate::agent::protocol::ToolCall;
    use crate::agent::tools::PermissionClass;

    fn call() -> ToolCall {
        ToolCall {
            id: "call-1".to_owned(),
            name: "fs_stat".to_owned(),
            arguments: "{}".to_owned(),
        }
    }

    #[test]
    fn default_hooks_are_no_ops() {
        struct Quiet;
        impl AgentHooks for Quiet {}
        let mut hooks = Quiet;
        hooks.run_start(&super::RunStart {
            run: RunId::next(),
            task: "task",
            model: "model",
        });
        assert_eq!(
            hooks.before_tool_use(&BeforeToolUse {
                run: RunId::next(),
                step: 1,
                call: &call(),
                permission: PermissionClass::ReadOnly,
            }),
            PermissionDecision::Allow
        );
    }

    #[test]
    fn recording_hooks_count_calls_failures_and_stops() {
        let mut hooks = RecordingHooks::default();
        hooks.before_model_call(&super::BeforeModelCall {
            run: RunId::next(),
            step: 1,
            model: "model",
            messages: 1,
            tools: 1,
            turn: super::TurnKind::Initial,
        });
        let call = call();
        assert_eq!(
            hooks.before_tool_use(&BeforeToolUse {
                run: RunId::next(),
                step: 1,
                call: &call,
                permission: PermissionClass::ReadOnly,
            }),
            PermissionDecision::Allow
        );
        hooks.after_tool_use(&super::AfterToolUse {
            run: RunId::next(),
            step: 1,
            call: &call,
            output_bytes: 4,
            duration_ms: 1,
        });
        hooks.after_tool_use_failure(&super::AfterToolUseFailure {
            run: RunId::next(),
            step: 1,
            call: &call,
            reason: "boom",
        });
        let reason = StopReason::Completed;
        hooks.stop_reached(&StopReached {
            run: RunId::next(),
            step: 1,
            reason: &reason,
        });
        hooks.run_end(&RunEnd {
            run: RunId::next(),
            steps: 1,
            reason: &reason,
        });

        assert_eq!(hooks.model_calls, 1);
        assert_eq!(hooks.tool_calls, 1);
        assert_eq!(hooks.tool_failures, 1);
        assert_eq!(hooks.stops, vec![StopReason::Completed]);
        assert!(hooks.ended);
        assert_eq!(hooks.ended_steps, 1);
    }

    #[test]
    fn approval_class_is_denied_by_default_policy() {
        let mut hooks = RecordingHooks::default();
        let call = call();
        let decision = hooks.before_tool_use(&BeforeToolUse {
            run: RunId::next(),
            step: 1,
            call: &call,
            permission: PermissionClass::RequiresApproval,
        });
        let PermissionDecision::Deny { reason } = decision else {
            panic!("approval class must be denied");
        };
        assert!(reason.contains("approval"));
        assert_eq!(hooks.decisions.len(), 1);
    }
}
