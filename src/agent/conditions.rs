//! Composable stop conditions for one run.
//!
//! Conditions follow the SDK's `stopWhen` shape: several conditions combined
//! with **OR** semantics — the first one that is satisfied ends the run. Each
//! condition is evaluated at a defined point, which is what makes "no pending
//! tool execution after a hard stop" enforceable rather than aspirational:
//!
//! | Condition | Checked |
//! |---|---|
//! | cancellation, timeout, max steps, max tokens, max cost | before every model call |
//! | usage limits and a terminal finish reason | after every model call, *before* any tool runs |
//! | cancellation, timeout, repeated identical call, consecutive tool failures | before every tool call |
//!
//! A stop reason is sticky: once recorded it is reported exactly once.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::agent::protocol::FinishReason;
use crate::agent::usage::{Cost, TokenUsage};

/// Why a run stopped.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StopReason {
    /// The model call budget was used.
    MaxSteps,
    /// The token budget was used.
    MaxTokens,
    /// The cost budget was used.
    MaxCost,
    /// The wall-clock budget was used.
    Timeout,
    /// The user cancelled the run.
    Cancelled,
    /// The model stopped for a reason that ends the run.
    FinishReason(FinishReason),
    /// The model asked for the identical tool call too many times.
    RepeatedToolCall {
        /// Name of the tool being repeated.
        name: String,
        /// Executions of this identical call already performed.
        times: u32,
    },
    /// Too many tool calls failed in a row.
    TooManyToolFailures {
        /// Consecutive failures observed.
        failures: u32,
    },
    /// The model produced a final answer.
    Completed,
}

impl StopReason {
    /// Plain-language sentence for the dashboard.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::MaxSteps => "the step limit was reached".to_owned(),
            Self::MaxTokens => "the token limit was reached".to_owned(),
            Self::MaxCost => "the cost limit was reached".to_owned(),
            Self::Timeout => "the time limit was reached".to_owned(),
            Self::Cancelled => "the check was cancelled".to_owned(),
            Self::FinishReason(reason) => format!("the model stopped ({})", reason.as_str()),
            Self::RepeatedToolCall { name, times } => {
                format!("the same {name} check was requested {times} times")
            }
            Self::TooManyToolFailures { failures } => {
                format!("{failures} checks failed in a row")
            }
            Self::Completed => "the investigation finished".to_owned(),
        }
    }

    /// Whether the reason ends the run before anything else can run.
    ///
    /// Every reason is treated this way by the loop; the flag exists so the UI
    /// can say "stopped early" instead of "finished".
    #[must_use]
    pub fn is_early(&self) -> bool {
        !matches!(self, Self::Completed)
    }
}

/// The stop conditions of one run, combined with OR semantics.
#[derive(Debug, Clone, PartialEq)]
pub struct StopConditions {
    /// Maximum number of model calls.
    pub max_steps: u32,
    /// Maximum total tokens across the run.
    pub max_tokens: u64,
    /// Maximum total cost in USD; `None` disables the condition.
    pub max_cost_usd: Option<f64>,
    /// Maximum wall-clock duration of the run.
    pub run_timeout: Duration,
    /// Maximum executions of one identical tool call.
    pub max_identical_tool_calls: u32,
    /// Maximum consecutive tool failures.
    pub max_consecutive_tool_failures: u32,
}

impl Default for StopConditions {
    fn default() -> Self {
        Self {
            max_steps: 20,
            max_tokens: 300_000,
            max_cost_usd: Some(1.0),
            run_timeout: Duration::from_secs(600),
            max_identical_tool_calls: 2,
            max_consecutive_tool_failures: 3,
        }
    }
}

/// Live counters a run checks its conditions against.
#[derive(Debug, Clone)]
pub struct RunBudget {
    conditions: StopConditions,
    started: Instant,
    steps: u32,
    tokens: TokenUsage,
    cost_usd: f64,
    identical_calls: HashMap<String, u32>,
    consecutive_failures: u32,
    stopped: Option<StopReason>,
}

impl RunBudget {
    /// Start counting from `started`.
    #[must_use]
    pub fn new(conditions: StopConditions, started: Instant) -> Self {
        Self {
            conditions,
            started,
            steps: 0,
            tokens: TokenUsage::default(),
            cost_usd: 0.0,
            identical_calls: HashMap::new(),
            consecutive_failures: 0,
            stopped: None,
        }
    }

    /// Time since the run started.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Model calls made so far.
    #[must_use]
    pub fn steps(&self) -> u32 {
        self.steps
    }

    /// Tokens counted so far.
    #[must_use]
    pub fn tokens(&self) -> TokenUsage {
        self.tokens
    }

    /// Cost counted so far in USD.
    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        self.cost_usd
    }

    /// Count one model call as started.
    pub fn record_step(&mut self) {
        self.steps = self.steps.saturating_add(1);
    }

    /// Fold one request's usage into the totals.
    pub fn record_usage(&mut self, tokens: &TokenUsage, cost: Option<Cost>) {
        self.tokens.merge(tokens);
        if let Some(cost) = cost {
            self.cost_usd += cost.usd;
        }
    }

    /// Evaluate everything that must hold **before** a model call.
    ///
    /// Returns the first satisfied condition; conditions are OR-combined. Once
    /// any condition has fired the reason is sticky and keeps being returned.
    #[must_use]
    pub fn before_model_call(&self, cancelled: bool) -> Option<StopReason> {
        if let Some(held) = &self.stopped {
            return Some(held.clone());
        }
        if cancelled {
            return Some(StopReason::Cancelled);
        }
        if self.elapsed() >= self.conditions.run_timeout {
            return Some(StopReason::Timeout);
        }
        if self.steps >= self.conditions.max_steps {
            return Some(StopReason::MaxSteps);
        }
        if self.tokens.total_tokens >= self.conditions.max_tokens {
            return Some(StopReason::MaxTokens);
        }
        if self.budget_exceeded() {
            return Some(StopReason::MaxCost);
        }
        if self.consecutive_failures >= self.conditions.max_consecutive_tool_failures {
            return Some(StopReason::TooManyToolFailures {
                failures: self.consecutive_failures,
            });
        }
        None
    }

    /// Evaluate everything that must hold **after** a model call and before
    /// any tool it requested may run.
    ///
    /// `tokens` and `cost` are the deltas of this request only. A stop found
    /// here is recorded on the budget, so it also gates every later tool call
    /// even if a caller forgets to act on the return value.
    pub fn after_model_call(
        &mut self,
        finish: Option<&FinishReason>,
        tokens: &TokenUsage,
        cost: Option<Cost>,
    ) -> Option<StopReason> {
        self.record_usage(tokens, cost);
        let reason = if self.elapsed() >= self.conditions.run_timeout {
            Some(StopReason::Timeout)
        } else if self.tokens.total_tokens >= self.conditions.max_tokens {
            Some(StopReason::MaxTokens)
        } else if self.budget_exceeded() {
            Some(StopReason::MaxCost)
        } else {
            finish
                .filter(|finish| finish.ends_run())
                .map(|finish| StopReason::FinishReason(finish.clone()))
        };
        if let Some(reason) = reason {
            self.stop(reason.clone());
            return Some(reason);
        }
        None
    }

    /// Evaluate everything that must hold before executing one tool call.
    ///
    /// `key` identifies the identical call (tool name plus canonical
    /// arguments) so a model that loops on the same call is stopped.
    #[must_use]
    pub fn before_tool(&self, key: &str, name: &str, cancelled: bool) -> Option<StopReason> {
        if let Some(held) = &self.stopped {
            return Some(held.clone());
        }
        if cancelled {
            return Some(StopReason::Cancelled);
        }
        if self.elapsed() >= self.conditions.run_timeout {
            return Some(StopReason::Timeout);
        }
        if self.consecutive_failures >= self.conditions.max_consecutive_tool_failures {
            return Some(StopReason::TooManyToolFailures {
                failures: self.consecutive_failures,
            });
        }
        let already = self.identical_calls.get(key).copied().unwrap_or(0);
        if already >= self.conditions.max_identical_tool_calls {
            return Some(StopReason::RepeatedToolCall {
                name: name.to_owned(),
                times: already,
            });
        }
        None
    }

    /// Record a stop so every later evaluation point returns it.
    pub fn stop(&mut self, reason: StopReason) {
        if self.stopped.is_none() {
            self.stopped = Some(reason);
        }
    }

    /// The recorded stop reason, if the run has already stopped.
    #[must_use]
    pub fn stopped(&self) -> Option<&StopReason> {
        self.stopped.as_ref()
    }

    /// Record the outcome of one executed tool call.
    pub fn record_tool_result(&mut self, key: &str, ok: bool) {
        let entry = self.identical_calls.entry(key.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
        if ok {
            self.consecutive_failures = 0;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        }
    }

    /// Consecutive tool failures observed.
    #[must_use]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    fn budget_exceeded(&self) -> bool {
        self.conditions
            .max_cost_usd
            .is_some_and(|limit| self.cost_usd >= limit)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{RunBudget, StopConditions, StopReason};
    use crate::agent::protocol::FinishReason;
    use crate::agent::usage::{Cost, CostSource, TokenUsage};

    fn conditions() -> StopConditions {
        StopConditions {
            max_steps: 2,
            max_tokens: 100,
            max_cost_usd: Some(0.5),
            run_timeout: Duration::from_secs(60),
            max_identical_tool_calls: 2,
            max_consecutive_tool_failures: 3,
        }
    }

    fn new_budget() -> RunBudget {
        RunBudget::new(conditions(), Instant::now())
    }

    fn tokens(total: u64) -> TokenUsage {
        TokenUsage {
            prompt_tokens: total,
            completion_tokens: 0,
            total_tokens: total,
        }
    }

    #[test]
    fn conditions_are_combined_with_or_semantics() {
        let mut budget = new_budget();
        // Satisfied by the step condition only.
        budget.record_step();
        budget.record_step();
        assert_eq!(budget.before_model_call(false), Some(StopReason::MaxSteps));
        // Cancellation wins regardless of the other counters.
        assert_eq!(
            RunBudget::new(conditions(), Instant::now()).before_model_call(true),
            Some(StopReason::Cancelled)
        );
    }

    #[test]
    fn token_and_cost_limits_stop_before_the_next_model_call() {
        let mut budget = new_budget();
        budget.record_usage(&tokens(99), None);
        assert_eq!(budget.before_model_call(false), None);
        budget.record_usage(&tokens(1), None);
        assert_eq!(budget.before_model_call(false), Some(StopReason::MaxTokens));

        let mut budget = new_budget();
        budget.record_usage(
            &TokenUsage::default(),
            Some(Cost {
                usd: 0.5,
                source: CostSource::Provider,
            }),
        );
        assert_eq!(budget.before_model_call(false), Some(StopReason::MaxCost));
    }

    #[test]
    fn a_hard_limit_after_a_model_call_blocks_pending_tools() {
        let mut budget = new_budget();
        let reason = budget.after_model_call(Some(&FinishReason::ToolCalls), &tokens(100), None);
        assert_eq!(reason, Some(StopReason::MaxTokens));
        // Sticky: every later tool gate reports the same stop, so no pending
        // tool call can execute after a hard stop.
        assert_eq!(
            budget.before_tool("fs_stat:/tmp", "fs_stat", false),
            Some(StopReason::MaxTokens)
        );
        assert_eq!(budget.stopped(), Some(&StopReason::MaxTokens));
        assert_eq!(budget.before_model_call(false), Some(StopReason::MaxTokens));
    }

    #[test]
    fn terminal_finish_reasons_end_the_run_but_normal_ones_do_not() {
        let mut budget = new_budget();
        assert_eq!(
            budget.after_model_call(Some(&FinishReason::ContentFilter), &tokens(1), None),
            Some(StopReason::FinishReason(FinishReason::ContentFilter))
        );

        let mut budget = new_budget();
        assert_eq!(
            budget.after_model_call(Some(&FinishReason::ToolCalls), &tokens(1), None),
            None
        );

        // A clean stop is terminal too: the model is done, so nothing else
        // may run. The runner reports it as a completed investigation.
        let mut budget = new_budget();
        assert_eq!(
            budget.after_model_call(Some(&FinishReason::Stop), &tokens(1), None),
            Some(StopReason::FinishReason(FinishReason::Stop))
        );

        // A reason this build does not know is *not* terminal on its own:
        // the loop still decides by whether tool calls were issued.
        let mut budget = new_budget();
        assert_eq!(
            budget.after_model_call(
                Some(&FinishReason::Unknown("provider_quirk".to_owned())),
                &tokens(1),
                None
            ),
            None
        );
    }

    #[test]
    fn repeated_identical_calls_stop_the_run() {
        let mut budget = new_budget();
        let key = "read_file:/home/user/.cache/x";
        assert!(
            budget.before_tool(key, "read_file", false).is_none(),
            "the first identical call is allowed"
        );
        budget.record_tool_result(key, true);
        assert!(
            budget.before_tool(key, "read_file", false).is_none(),
            "the second identical call is allowed"
        );
        budget.record_tool_result(key, true);

        assert_eq!(
            budget.before_tool(key, "read_file", false),
            Some(StopReason::RepeatedToolCall {
                name: "read_file".to_owned(),
                times: 2
            })
        );
        // A different call is unaffected.
        assert!(
            budget
                .before_tool("fs_stat:/other", "fs_stat", false)
                .is_none()
        );
    }

    #[test]
    fn consecutive_failures_stop_the_run_and_success_resets_them() {
        let mut budget = new_budget();
        for index in 0..3 {
            let key = format!("read_file:/missing-{index}");
            assert!(
                budget.before_tool(&key, "read_file", false).is_none(),
                "failures only stop the run once the limit is hit"
            );
            budget.record_tool_result(&key, false);
        }
        assert_eq!(
            budget.before_tool("fs_stat:/x", "fs_stat", false),
            Some(StopReason::TooManyToolFailures { failures: 3 })
        );

        let mut budget = new_budget();
        budget.record_tool_result("a", false);
        budget.record_tool_result("b", false);
        budget.record_tool_result("c", true);
        assert_eq!(budget.consecutive_failures(), 0);
    }

    #[test]
    fn timeout_stops_every_evaluation_point() {
        let started = Instant::now()
            .checked_sub(Duration::from_secs(120))
            .expect("an instant in the past");
        let budget = RunBudget::new(conditions(), started);
        assert_eq!(budget.before_model_call(false), Some(StopReason::Timeout));
        assert_eq!(
            budget.before_tool("k", "t", false),
            Some(StopReason::Timeout)
        );
        let mut budget = budget;
        assert_eq!(
            budget.after_model_call(Some(&FinishReason::Stop), &tokens(1), None),
            Some(StopReason::Timeout)
        );
    }

    #[test]
    fn early_and_completed_reasons_are_distinguishable() {
        assert!(StopReason::Cancelled.is_early());
        assert!(StopReason::MaxSteps.is_early());
        assert!(!StopReason::Completed.is_early());
        assert_eq!(
            StopReason::Completed.message(),
            "the investigation finished"
        );
        assert_eq!(
            StopReason::RepeatedToolCall {
                name: "fs_stat".to_owned(),
                times: 2
            }
            .message(),
            "the same fs_stat check was requested 2 times"
        );
    }

    #[test]
    fn default_conditions_are_bounded() {
        let defaults = StopConditions::default();
        assert!(defaults.max_steps > 0);
        assert!(defaults.max_tokens > 0);
        assert!(defaults.run_timeout > Duration::ZERO);
        assert!(defaults.max_identical_tool_calls > 0);
        assert!(defaults.max_consecutive_tool_failures > 0);
        assert!(defaults.max_cost_usd.is_some());
    }
}
