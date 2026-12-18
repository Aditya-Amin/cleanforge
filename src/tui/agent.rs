//! AI investigation state for the dashboard: the first-run setup wizard,
//! the AI settings screen and one agent run.
//!
//! This module is state only — it never renders and never touches the
//! network on the UI thread. All credential and provider work happens in
//! [`AgentService`] implementations on worker threads, exactly like the
//! scan and `OpenCode` services. The API key exists only inside those
//! workers and the OS credential store; no state here ever holds a stored
//! key (the wizard holds the *typed* key only until it is validated and
//! stored, and never renders it unmasked unless the user asks to see it).

use std::path::PathBuf;
#[cfg(test)]
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::agent::RunId;
use crate::agent::config::{AiSettings, MODEL_CHOICES, ModelChoice, SetupState};
use crate::agent::credentials::{CredentialStore, KeyringStore};
use crate::agent::events::AgentEvent;
use crate::agent::hooks::AgentHooks;
use crate::agent::provider::{ConnectionOutcome, ModelAvailability, ModelProbe, Provider};
use crate::agent::redaction::Redactor;
use crate::agent::report::{AgentReport, ResultStatus};
use crate::agent::runner::{AgentRunner, RunRequest};
use crate::agent::tools::{ToolContext, ToolLimits, ToolRegistry};
use ratatui::text::Line;

use crate::agent::ui_spec::{UiComponent, UiSpec};
use crate::agent::usage::{Cost, ModelPricing, TokenUsage};
use crate::core::scan::CancellationToken;

/// URL where the user creates an OpenRouter key (shown as plain text).
pub const KEYS_URL: &str = "https://openrouter.ai/settings/keys";

/// Maximum characters accepted in the key field.
const MAX_KEY_CHARS: usize = 512;
/// Events retained for the details view; older ones are dropped.
const MAX_RETAINED_EVENTS: usize = 500;

/// Result of one connection test.
///
/// `outcome` describes **credential authentication only**: `Success`
/// means the (typed or stored) key works, whatever the models say.
/// Per-model availability rides separately in `models`, probed
/// independently for every offered model with the same key.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionTestResult {
    /// Authentication outcome for the key.
    pub outcome: ConnectionOutcome,
    /// Pricing for the requested model, when it is available and
    /// reported pricing.
    pub pricing: Option<ModelPricing>,
    /// Per-model availability probes (empty when authentication failed
    /// or no probe ran).
    pub models: Vec<ModelProbe>,
}

/// Everything a worker needs to run one investigation.
///
/// Deliberately contains no secret: the worker reads the key from the
/// credential store itself, so a job can be logged or inspected safely.
#[derive(Clone)]
pub struct AgentJob {
    /// Task shown to the user and the model.
    pub task: String,
    /// Deterministic scan summary given to the model as facts.
    pub context: String,
    /// OpenRouter model identifier (fixed for the run).
    pub model: String,
    /// Human label of the model.
    pub model_label: String,
    /// Whether the deterministic planner found reviewable items.
    pub has_reviewable_candidates: bool,
    /// Per-request output cap, when set.
    pub max_tokens_per_request: Option<u32>,
    /// Cached pricing for cost estimates.
    pub pricing: Option<ModelPricing>,
    /// Roots tools may look inside.
    pub roots: Vec<PathBuf>,
    /// OpenCode database to inspect read-only, when known.
    pub opencode_database: Option<PathBuf>,
}

impl std::fmt::Debug for AgentJob {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentJob")
            .field("task", &self.task)
            .field("model", &self.model)
            .field("roots", &self.roots)
            .finish_non_exhaustive()
    }
}

/// One running investigation, as seen by the dashboard.
pub struct AgentSession {
    /// Typed loop events.
    pub events: Receiver<AgentEvent>,
    /// The final report, sent once by the worker.
    pub report: Receiver<AgentReport>,
    /// Cancellation handle shared with the loop and its tools.
    pub cancellation: CancellationToken,
    /// Worker handle.
    pub handle: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for AgentSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentSession")
            .field("cancellation", &self.cancellation)
            .finish_non_exhaustive()
    }
}

/// Boundary between the dashboard and OpenRouter.
///
/// The dashboard depends on this trait so tests can drive the wizard, the
/// settings screen and a run without a network, a keyring or a real key.
pub trait AgentService: Send + Sync {
    /// Whether a credential is stored and could be used.
    fn credential_available(&self) -> bool;

    /// Store a validated key, replacing any previous one.
    ///
    /// # Errors
    ///
    /// Returns a plain-language message when the store refuses the write.
    /// Messages never contain the key.
    fn store_credential(&self, secret: &str) -> Result<(), String>;

    /// Remove the stored key, if any.
    ///
    /// # Errors
    ///
    /// Returns a plain-language message when the store cannot be reached.
    fn delete_credential(&self) -> Result<(), String>;

    /// Test a key (or the stored key when `key` is `None`) against the
    /// selected model, on a worker thread. The returned receiver yields
    /// exactly one result.
    fn test_connection(&self, key: Option<String>, model: String)
    -> Receiver<ConnectionTestResult>;

    /// Start one investigation run on a worker thread.
    ///
    /// # Errors
    ///
    /// Returns a message when the worker could not be started at all.
    /// Failures inside the run are reported as events and a report.
    fn start(&self, job: AgentJob) -> Result<AgentSession, String>;
}

/// Service used when no `AppContext` is attached (tests, advanced embeds).
#[derive(Debug, Default)]
pub struct UnavailableAgentService;

impl AgentService for UnavailableAgentService {
    fn credential_available(&self) -> bool {
        false
    }

    fn store_credential(&self, _secret: &str) -> Result<(), String> {
        Err("AI setup is not available in this session.".to_owned())
    }

    fn delete_credential(&self) -> Result<(), String> {
        Err("AI setup is not available in this session.".to_owned())
    }

    fn test_connection(
        &self,
        _key: Option<String>,
        _model: String,
    ) -> Receiver<ConnectionTestResult> {
        let (sender, receiver) = mpsc::channel();
        let _sent = sender.send(ConnectionTestResult {
            outcome: ConnectionOutcome::Failed(
                "AI setup is not available in this session.".to_owned(),
            ),
            pricing: None,
            models: Vec::new(),
        });
        receiver
    }

    fn start(&self, _job: AgentJob) -> Result<AgentSession, String> {
        Err("AI investigation is not available in this session.".to_owned())
    }
}

/// Production service: keyring + OpenRouter provider, all on worker threads.
#[derive(Debug, Default)]
pub struct ThreadedAgentService;

impl ThreadedAgentService {
    /// Create the service.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn open_store() -> Result<KeyringStore, String> {
        KeyringStore::open().map_err(|error| error.to_string())
    }
}

impl AgentService for ThreadedAgentService {
    fn credential_available(&self) -> bool {
        Self::open_store().is_ok_and(|store| store.has_secret())
    }

    fn store_credential(&self, secret: &str) -> Result<(), String> {
        Self::open_store()?
            .write(secret)
            .map_err(|error| error.to_string())
    }

    fn delete_credential(&self) -> Result<(), String> {
        Self::open_store()?
            .delete()
            .map_err(|error| error.to_string())
    }

    fn test_connection(
        &self,
        key: Option<String>,
        model: String,
    ) -> Receiver<ConnectionTestResult> {
        let (sender, receiver) = mpsc::channel();
        let fallback = sender.clone();
        let spawned = std::thread::Builder::new()
            .name("cleanforge-ai-test".to_owned())
            .spawn(move || {
                let result = guarded_connection_test(|| test_on_worker(key, &model));
                let _sent = sender.send(result);
            });
        if spawned.is_err() {
            let _sent = fallback.send(ConnectionTestResult {
                outcome: ConnectionOutcome::Network,
                pricing: None,
                models: Vec::new(),
            });
        }
        receiver
    }

    fn start(&self, job: AgentJob) -> Result<AgentSession, String> {
        let (events_sender, events) = mpsc::channel();
        let (report_sender, report) = mpsc::channel();
        let cancellation = CancellationToken::new();
        let worker_token = cancellation.clone();
        let spawned = std::thread::Builder::new()
            .name("cleanforge-agent".to_owned())
            .spawn(move || {
                let started = std::time::SystemTime::now();
                let started_ms = started
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |span| {
                        u64::try_from(span.as_millis()).unwrap_or(u64::MAX)
                    });
                let key = Self::open_store()
                    .and_then(|store| store.read().map_err(|error| error.to_string()));
                let task = job.task.clone();
                let model = job.model.clone();
                let model_label = job.model_label.clone();
                let final_report = match key {
                    Ok(secret) => match guarded_agent_run(|| {
                        run_on_worker(job, secret, worker_token, &events_sender)
                    }) {
                        Ok(report) => report,
                        Err(detail) => {
                            let run = RunId::next();
                            let message = format!("The AI check failed unexpectedly: {detail}");
                            let _sent = events_sender.send(AgentEvent::RunStarted {
                                run,
                                task: task.clone(),
                                model: model_label.clone(),
                            });
                            let _sent = events_sender.send(AgentEvent::RunFailed {
                                run,
                                message: message.clone(),
                            });
                            failure_report(&task, &model, message, started_ms, run)
                        }
                    },
                    Err(message) => {
                        let run = RunId::next();
                        let _sent = events_sender.send(AgentEvent::RunStarted {
                            run,
                            task: job.task.clone(),
                            model: job.model_label.clone(),
                        });
                        let message = format!("The stored AI key could not be read: {message}");
                        let _sent = events_sender.send(AgentEvent::RunFailed {
                            run,
                            message: message.clone(),
                        });
                        AgentReport {
                            run,
                            task: job.task.clone(),
                            model: job.model.clone(),
                            summary: message,
                            findings: Vec::new(),
                            status: ResultStatus::CannotVerify,
                            next_action: String::new(),
                            stop: crate::agent::conditions::StopReason::FinishReason(
                                crate::agent::protocol::FinishReason::Error,
                            ),
                            steps: 0,
                            usage: crate::agent::usage::RunUsage::default(),
                            duration_ms: 0,
                            started_unix_ms: started_ms,
                            parse_ok: false,
                            raw_final_text: String::new(),
                            evidence: Vec::new(),
                            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
                        }
                    }
                };
                let _sent = report_sender.send(final_report);
            });
        match spawned {
            Ok(handle) => Ok(AgentSession {
                events,
                report,
                cancellation,
                handle: Some(handle),
            }),
            Err(error) => Err(format!("cannot start the AI worker: {error}")),
        }
    }
}

/// Run one connection test on the current (worker) thread.
///
/// Authenticates the key once, then probes every offered model
/// independently with that same key. `model` is the currently selected
/// model, used only to pick which probe's pricing to surface.
fn test_on_worker(key: Option<String>, model: &str) -> ConnectionTestResult {
    let secret = match key {
        Some(secret) => secret,
        None => match ThreadedAgentService::open_store()
            .and_then(|store| store.read().map_err(|error| error.to_string()))
        {
            Ok(secret) => secret,
            Err(_) => {
                return ConnectionTestResult {
                    outcome: ConnectionOutcome::Failed(
                        "No stored key could be read. Add a key first.".to_owned(),
                    ),
                    pricing: None,
                    models: Vec::new(),
                };
            }
        },
    };
    let provider = Provider::openrouter(secret);
    let ids: Vec<&str> = MODEL_CHOICES.iter().map(|choice| choice.id).collect();
    let report = provider.connection_report(&ids);
    let pricing = report
        .models
        .iter()
        .find(|probe| probe.id == model && probe.state == ModelAvailability::Available)
        .and_then(|probe| probe.pricing);
    ConnectionTestResult {
        outcome: report.auth,
        pricing,
        models: report.models,
    }
}

/// Run one investigation on the current (worker) thread.
fn run_on_worker(
    job: AgentJob,
    secret: String,
    cancellation: CancellationToken,
    events: &mpsc::Sender<AgentEvent>,
) -> AgentReport {
    // The key is registered for redaction and dropped with the provider at
    // the end of the run; it is never sent to the model or stored here.
    let mut redactor = Redactor::new();
    redactor.register(&secret);
    let provider = Provider::openrouter(secret);
    let AgentJob {
        task,
        context,
        model,
        has_reviewable_candidates,
        max_tokens_per_request,
        pricing,
        roots,
        opencode_database,
        ..
    } = job;
    let tool_context = ToolContext::new(
        roots,
        redactor,
        ToolLimits::default(),
        cancellation,
        opencode_database,
    );
    let registry = ToolRegistry::diagnostic();
    let mut hooks = QuietHooks;
    let request = RunRequest {
        task,
        context,
        has_reviewable_candidates,
        max_tokens_per_request,
        model,
    };
    let mut runner = AgentRunner::new(
        &provider,
        &registry,
        &tool_context,
        &mut hooks,
        events,
        crate::agent::conditions::StopConditions::default(),
    )
    .with_pricing(pricing);
    runner.run(&request)
}

/// No-op hooks for production runs (the event stream drives the UI).
#[derive(Debug)]
struct QuietHooks;

impl AgentHooks for QuietHooks {}

/// Plain-language label for a connection test outcome.
///
/// Never includes the key, headers or a raw response body.
#[must_use]
pub fn outcome_label(outcome: &ConnectionOutcome) -> String {
    match outcome {
        ConnectionOutcome::Success { .. } => "Connection successful".to_owned(),
        ConnectionOutcome::InvalidKey => "Invalid API key".to_owned(),
        ConnectionOutcome::InsufficientCredits => "Insufficient credits".to_owned(),
        ConnectionOutcome::ModelUnavailable => "Model unavailable".to_owned(),
        ConnectionOutcome::ModelUnverified => {
            "Could not verify the model — check your connection and try again".to_owned()
        }
        ConnectionOutcome::Network => "Network error".to_owned(),
        ConnectionOutcome::Failed(message) => {
            let mut text: String = message.chars().take(160).collect();
            if message.chars().count() > 160 {
                text.push('…');
            }
            format!("Connection failed: {text}")
        }
    }
}

/// Reduce a panic payload to a short, secret-free diagnostic line.
///
/// Panic messages from our own code and from `ureq` never contain the API
/// key (it travels only in a header), but defence in depth: anything that
/// mentions an `sk-or-` token is replaced wholesale, and the result is
/// length-capped so it can never wreck the settings layout.
fn sanitize_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    let text = if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        return "unknown panic".to_owned();
    };
    if text.contains("sk-or-") {
        return "unknown panic".to_owned();
    }
    let mut out: String = text.chars().take(160).collect();
    if text.chars().count() > 160 {
        out.push('…');
    }
    out
}

/// Run a connection test, converting a worker panic into an ordinary
/// failure outcome instead of a crashed thread.
///
/// Secondary containment only: the root-cause fix is selecting the TLS
/// provider that is actually compiled in. This guard exists so that any
/// future library panic on the worker becomes a readable settings error
/// with the previous key untouched, never a dead thread or a torn screen.
fn guarded_connection_test<F>(work: F) -> ConnectionTestResult
where
    F: FnOnce() -> ConnectionTestResult,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
        Ok(result) => result,
        Err(payload) => ConnectionTestResult {
            outcome: ConnectionOutcome::Failed(format!(
                "the connection check failed unexpectedly: {}",
                sanitize_panic_message(&*payload)
            )),
            pricing: None,
            models: Vec::new(),
        },
    }
}

/// Run an investigation, converting a worker panic into an error detail
/// the caller turns into a failed report.
fn guarded_agent_run<F>(work: F) -> Result<AgentReport, String>
where
    F: FnOnce() -> AgentReport,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .map_err(|payload| sanitize_panic_message(&*payload))
}

/// Build the "Cannot verify" report used when a run never really started.
fn failure_report(
    task: &str,
    model: &str,
    message: String,
    started_unix_ms: u64,
    run: RunId,
) -> AgentReport {
    AgentReport {
        run,
        task: task.to_owned(),
        model: model.to_owned(),
        summary: message,
        findings: Vec::new(),
        status: ResultStatus::CannotVerify,
        next_action: String::new(),
        stop: crate::agent::conditions::StopReason::FinishReason(
            crate::agent::protocol::FinishReason::Error,
        ),
        steps: 0,
        usage: crate::agent::usage::RunUsage::default(),
        duration_ms: 0,
        started_unix_ms,
        parse_ok: false,
        raw_final_text: String::new(),
        evidence: Vec::new(),
        final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
    }
}

/// User-facing summary of a test result for one model: authentication
/// first, then that model's own availability. A working key with an
/// unavailable model is reported as exactly that — the key is fine.
#[must_use]
pub fn connection_message(result: &ConnectionTestResult, model_id: &str) -> String {
    if !result.outcome.is_success() {
        return outcome_label(&result.outcome);
    }
    let label = MODEL_CHOICES
        .iter()
        .find(|choice| choice.id == model_id)
        .map_or(model_id, |choice| choice.label);
    match result
        .models
        .iter()
        .find(|probe| probe.id == model_id)
        .map(|probe| probe.state)
    {
        Some(ModelAvailability::Unavailable) => {
            format!("Key works, but {label} is unavailable. Choose another model.")
        }
        Some(ModelAvailability::Unverified) => {
            format!("Key works — could not verify {label} right now.")
        }
        _ => "Connection successful".to_owned(),
    }
}

/// One in-flight connection test and its latest outcome.
#[derive(Debug, Default)]
pub struct ConnectionTester {
    receiver: Option<Receiver<ConnectionTestResult>>,
    result: Option<ConnectionTestResult>,
}

impl ConnectionTester {
    /// A tester with nothing running.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a test is currently running.
    #[must_use]
    pub fn is_testing(&self) -> bool {
        self.receiver.is_some()
    }

    /// The latest completed result, when there is one.
    #[must_use]
    pub fn result(&self) -> Option<&ConnectionTestResult> {
        self.result.as_ref()
    }

    /// Start a test through the service.
    pub fn start(&mut self, service: &dyn AgentService, key: Option<String>, model: &str) {
        self.result = None;
        self.receiver = Some(service.test_connection(key, model.to_owned()));
    }

    /// Abandon a running test: its late result is discarded.
    pub fn cancel(&mut self) {
        self.receiver = None;
    }

    /// Collect a finished test without blocking.
    ///
    /// Returns the result when it arrived on this poll.
    pub fn poll(&mut self) -> Option<ConnectionTestResult> {
        let receiver = self.receiver.as_ref()?;
        match receiver.try_recv() {
            Ok(result) => {
                self.receiver = None;
                self.result = Some(result.clone());
                Some(result)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.receiver = None;
                let result = ConnectionTestResult {
                    outcome: ConnectionOutcome::Network,
                    pricing: None,
                    models: Vec::new(),
                };
                self.result = Some(result.clone());
                Some(result)
            }
        }
    }
}

/// What the wizard asks the app to do after a key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    /// Stay in the wizard.
    Stay,
    /// The user skipped setup without connecting.
    Skipped,
    /// The user closed the wizard without connecting or skipping
    /// (only from the reopened wizard: settings stay untouched).
    Cancelled,
    /// The key was validated and stored; persist AI settings now.
    Saved,
    /// The wizard's final screen was confirmed; close it.
    Finished,
}

/// One screen of the first-run setup wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupScreen {
    /// Connect OpenRouter / Skip for now.
    Intro,
    /// API key entry and connection test.
    Key,
    /// Model radio selection.
    Model,
    /// Review and Save & Continue.
    Review,
    /// Connected confirmation.
    Ready,
}

/// State of the five-screen first-run setup wizard.
///
/// The typed key lives here only while the wizard is open. It is stored
/// (via the service) only after a successful connection test with exactly
/// the text currently in the field, and is cleared on close.
#[derive(Debug)]
pub struct AiSetupState {
    screen: SetupScreen,
    /// Whether the wizard was opened from settings rather than first run.
    reopened: bool,
    key_input: String,
    show_key: bool,
    tester: ConnectionTester,
    /// The exact key text that passed its test, when it did.
    validated_key: Option<String>,
    /// Pricing returned for the validated test, when available.
    validated_pricing: Option<ModelPricing>,
    /// Key text the running test was started with.
    testing_key: String,
    /// Model the running test was started with.
    testing_model: String,
    /// Model the validated test ran against.
    validated_model: Option<String>,
    /// Latest per-model availability probes from a completed test.
    model_probes: Vec<ModelProbe>,
    model_cursor: usize,
    error: Option<String>,
}

impl AiSetupState {
    /// Open the wizard with the currently preferred model preselected.
    #[must_use]
    pub fn new(selected_model: &str, reopened: bool) -> Self {
        let model_cursor = MODEL_CHOICES
            .iter()
            .position(|choice| choice.id == selected_model)
            .unwrap_or(0);
        Self {
            screen: SetupScreen::Intro,
            reopened,
            key_input: String::new(),
            show_key: false,
            tester: ConnectionTester::new(),
            validated_key: None,
            validated_pricing: None,
            testing_key: String::new(),
            testing_model: String::new(),
            validated_model: None,
            model_probes: Vec::new(),
            model_cursor,
            error: None,
        }
    }

    /// Current screen.
    #[must_use]
    pub fn screen(&self) -> SetupScreen {
        self.screen
    }

    /// Whether the key is currently shown instead of masked.
    #[must_use]
    pub fn show_key(&self) -> bool {
        self.show_key
    }

    /// Masked (or shown) rendering of the key field.
    #[must_use]
    pub fn key_display(&self) -> String {
        key_display(&self.key_input, self.show_key)
    }

    /// Model under the radio cursor.
    #[must_use]
    pub fn selected_model(&self) -> &ModelChoice {
        &MODEL_CHOICES[self.model_cursor.min(MODEL_CHOICES.len() - 1)]
    }

    /// Radio cursor index.
    #[must_use]
    pub fn model_cursor(&self) -> usize {
        self.model_cursor
    }

    /// Current error or test outcome line, when there is one.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Connection tester (for the "Connecting…" indicator).
    #[must_use]
    pub fn tester(&self) -> &ConnectionTester {
        &self.tester
    }

    /// Whether the current key text has passed a connection test.
    #[must_use]
    pub fn is_validated(&self) -> bool {
        self.validated_key.as_deref() == Some(self.key_input.as_str()) && !self.key_input.is_empty()
    }

    /// Pricing fetched by the successful test, if any.
    #[must_use]
    pub fn validated_pricing(&self) -> Option<ModelPricing> {
        self.validated_pricing
    }

    /// Collect a finished connection test without blocking.
    pub fn poll(&mut self) {
        if let Some(result) = self.tester.poll() {
            if !result.models.is_empty() {
                self.model_probes.clone_from(&result.models);
            }
            if result.outcome.is_success() && self.testing_key == self.key_input {
                // Validation is about the credential: a working key is
                // saved even if this particular model is unavailable
                // (the message says so, and the model screen shows the
                // per-model states so another can be chosen).
                self.validated_key = Some(self.key_input.clone());
                self.validated_model = Some(self.testing_model.clone());
                self.validated_pricing = result.pricing;
                self.error = Some(connection_message(&result, self.selected_model().id));
            } else {
                self.validated_key = None;
                self.error = Some(connection_message(&result, self.selected_model().id));
            }
            self.testing_key.clear();
            self.testing_model.clear();
        }
    }

    /// Latest per-model availability probes, when a test has completed.
    #[must_use]
    pub fn model_probes(&self) -> &[ModelProbe] {
        &self.model_probes
    }

    /// Model the validated test ran against, when it passed.
    #[must_use]
    pub fn validated_model(&self) -> Option<&str> {
        self.validated_model.as_deref()
    }

    /// Handle one key press.
    ///
    /// Returns what the app should do next; credential storage happens
    /// here (through the service) only after validation, so the app never
    /// needs to see the key.
    pub fn on_key(&mut self, key: KeyEvent, service: &dyn AgentService) -> SetupAction {
        match self.screen {
            SetupScreen::Intro => match key.code {
                KeyCode::Enter => {
                    self.screen = SetupScreen::Key;
                    self.error = None;
                    SetupAction::Stay
                }
                KeyCode::Char('s' | 'S') => SetupAction::Skipped,
                KeyCode::Esc => {
                    if self.reopened {
                        SetupAction::Cancelled
                    } else {
                        SetupAction::Skipped
                    }
                }
                _ => SetupAction::Stay,
            },
            SetupScreen::Key => self.on_key_screen(key, service),
            SetupScreen::Model => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.model_cursor = (self.model_cursor + 1) % MODEL_CHOICES.len();
                    SetupAction::Stay
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.model_cursor =
                        (self.model_cursor + MODEL_CHOICES.len() - 1) % MODEL_CHOICES.len();
                    SetupAction::Stay
                }
                KeyCode::Enter => {
                    self.screen = SetupScreen::Review;
                    SetupAction::Stay
                }
                KeyCode::Esc => {
                    self.screen = SetupScreen::Key;
                    SetupAction::Stay
                }
                _ => SetupAction::Stay,
            },
            SetupScreen::Review => match key.code {
                KeyCode::Enter => self.save(service),
                KeyCode::Esc => {
                    self.screen = SetupScreen::Model;
                    SetupAction::Stay
                }
                _ => SetupAction::Stay,
            },
            SetupScreen::Ready => match key.code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') => SetupAction::Finished,
                _ => SetupAction::Stay,
            },
        }
    }

    fn on_key_screen(&mut self, key: KeyEvent, service: &dyn AgentService) -> SetupAction {
        match key.code {
            KeyCode::Tab => {
                self.show_key = !self.show_key;
                SetupAction::Stay
            }
            KeyCode::Backspace => {
                self.key_input.pop();
                self.validated_key = None;
                self.validated_model = None;
                SetupAction::Stay
            }
            KeyCode::Enter => {
                if self.is_validated() {
                    self.screen = SetupScreen::Model;
                    self.error = None;
                    return SetupAction::Stay;
                }
                if self.key_input.trim().is_empty() {
                    self.error = Some("Paste your OpenRouter API key first.".to_owned());
                    return SetupAction::Stay;
                }
                if self.tester.is_testing() {
                    return SetupAction::Stay;
                }
                self.testing_key = self.key_input.clone();
                self.testing_model
                    .clone_from(&self.selected_model().id.to_owned());
                self.tester.start(
                    service,
                    Some(self.key_input.clone()),
                    self.selected_model().id,
                );
                self.error = None;
                SetupAction::Stay
            }
            KeyCode::Esc => {
                self.tester.cancel();
                self.screen = SetupScreen::Intro;
                SetupAction::Stay
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                if self.key_input.chars().count() < MAX_KEY_CHARS {
                    self.key_input.push(character);
                    self.validated_key = None;
                    self.validated_model = None;
                }
                SetupAction::Stay
            }
            _ => SetupAction::Stay,
        }
    }

    fn save(&mut self, service: &dyn AgentService) -> SetupAction {
        if !self.is_validated() {
            self.error =
                Some("Test the connection first. A key is only saved after it works.".to_owned());
            self.screen = SetupScreen::Key;
            return SetupAction::Stay;
        }
        match service.store_credential(&self.key_input) {
            Ok(()) => {
                self.key_input.clear();
                self.validated_key = None;
                self.error = None;
                self.screen = SetupScreen::Ready;
                SetupAction::Saved
            }
            Err(message) => {
                self.error = Some(message);
                SetupAction::Stay
            }
        }
    }
}

/// Render the key field: masked unless the user asked to see it.
#[must_use]
pub fn key_display(input: &str, show: bool) -> String {
    if show {
        input.to_owned()
    } else {
        "•".repeat(input.chars().count())
    }
}

/// Pre-rendered lines for the finished result screen.
#[derive(Debug, Clone, PartialEq)]
pub enum CachedLines {
    /// One scrolling column.
    Single(Vec<Line<'static>>),
    /// Wide-terminal layout: shared header plus two columns.
    Two {
        /// Title + summary lines across the full width.
        header: Vec<Line<'static>>,
        /// Left column lines (disk, warnings, recommendation, usage).
        left: Vec<Line<'static>>,
        /// Right column lines (findings, technical evidence).
        right: Vec<Line<'static>>,
    },
}

/// Column widths for the two-column layout at `width` (>= 120):
/// returns `(left, gap, right)`.
#[must_use]
pub fn two_column_widths(width: u16) -> (u16, u16, u16) {
    let total = u32::from(width);
    let left = (total * 38 / 100).clamp(30, 60);
    let gap = 2u32;
    let right = total.saturating_sub(left + gap);
    (
        u16::try_from(left).unwrap_or(u16::MAX),
        u16::try_from(gap).unwrap_or(2),
        u16::try_from(right).unwrap_or(0),
    )
}

/// Simple Mode lines: branded header, plain heading, then the spec's
/// components in priority order with technical detail collapsed.
/// Usage/model detail never appears here (Technical Mode only).
fn build_simple_lines(spec: &UiSpec, width: u16) -> Vec<Line<'static>> {
    use super::components::render_component;
    let width_usize = usize::from(width.max(8));
    let brand = "CLEANFORGE";
    let tag = "SCAN RESULTS";
    let pad = width_usize
        .saturating_sub(brand.chars().count() + tag.chars().count())
        .max(1);
    let mut lines = vec![Line::from(vec![
        ratatui::text::Span::styled(
            brand.to_owned(),
            ratatui::style::Style::default()
                .fg(super::ui::theme::ACCENT)
                .add_modifier(ratatui::style::Modifier::BOLD),
        ),
        ratatui::text::Span::raw(" ".repeat(pad)),
        ratatui::text::Span::styled(
            tag.to_owned(),
            ratatui::style::Style::default().fg(super::ui::theme::MUTED),
        ),
    ])];
    lines.push(Line::from(ratatui::text::Span::styled(
        spec.title.clone(),
        ratatui::style::Style::default()
            .fg(super::ui::theme::TEXT)
            .add_modifier(ratatui::style::Modifier::BOLD),
    )));
    for component in &spec.components {
        match component {
            UiComponent::UsagePanel { .. } | UiComponent::ProgressPanel { .. } => {}
            UiComponent::SummaryPanel { .. } => {
                lines.push(Line::from(""));
                let rendered = render_component(component, width, false);
                // Status + at most two summary lines in Simple Mode.
                lines.extend(rendered.into_iter().take(3));
            }
            _ => {
                lines.push(Line::from(""));
                lines.extend(render_component(component, width, false));
            }
        }
    }
    lines
}

fn build_result_lines(spec: &UiSpec, width: u16, expanded: bool) -> CachedLines {
    use super::components::{render_component, render_spec};
    if !expanded {
        return CachedLines::Single(build_simple_lines(spec, width));
    }
    if width < 120 {
        return CachedLines::Single(render_spec(spec, width, expanded));
    }
    let (left_w, _gap, right_w) = two_column_widths(width);
    let mut header = vec![Line::from(ratatui::text::Span::styled(
        spec.title.clone(),
        ratatui::style::Style::default()
            .fg(super::ui::theme::ACCENT)
            .add_modifier(ratatui::style::Modifier::BOLD),
    ))];
    let mut left: Vec<Line<'static>> = Vec::new();
    let mut right: Vec<Line<'static>> = Vec::new();
    for component in &spec.components {
        match component {
            UiComponent::SummaryPanel { .. } => {
                header.push(Line::from(""));
                header.extend(render_component(component, width, expanded));
            }
            UiComponent::DiskUsageCard { .. }
            | UiComponent::WarningPanel { .. }
            | UiComponent::RecommendationPanel { .. }
            | UiComponent::UsagePanel { .. } => {
                if !left.is_empty() {
                    left.push(Line::from(""));
                }
                left.extend(render_component(component, left_w, expanded));
            }
            _ => {
                if !right.is_empty() {
                    right.push(Line::from(""));
                }
                right.extend(render_component(component, right_w, expanded));
            }
        }
    }
    CachedLines::Two {
        header,
        left,
        right,
    }
}

/// Phase of one agent run in the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentPhase {
    /// No run has been started (or the last one was cleared).
    Idle,
    /// A run is in flight.
    Running,
    /// A run finished; its report is available.
    Finished,
}

/// Dashboard state for one investigation run.
///
/// Events are observational: every field here is derived from the typed
/// event stream, capped so a long run cannot grow memory without bound.
/// Secrets cannot appear: the runner redacts before emitting.
#[derive(Debug)]
pub struct AgentRunState {
    phase: AgentPhase,
    task: String,
    model_label: String,
    started: Option<Instant>,
    elapsed: Duration,
    current_step: u32,
    progress: String,
    last_action: String,
    tokens: TokenUsage,
    cost: Option<Cost>,
    events: Vec<AgentEvent>,
    show_details: bool,
    cancelling: bool,
    report: Option<AgentReport>,
    ui_spec: Option<UiSpec>,
    disk: Option<crate::agent::ui_spec::DiskUsage>,
    recovery: Option<crate::agent::ui_spec::RecoverySummary>,
    scroll: usize,
    lines_cache: std::cell::RefCell<(u16, bool, CachedLines)>,
    session: Option<AgentSession>,
    active_run: Option<RunId>,
    terminal_seen: bool,
}

impl Default for AgentRunState {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentRunState {
    /// An idle run state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: AgentPhase::Idle,
            task: String::new(),
            model_label: String::new(),
            started: None,
            elapsed: Duration::ZERO,
            current_step: 0,
            progress: String::new(),
            last_action: String::new(),
            tokens: TokenUsage::default(),
            cost: None,
            events: Vec::new(),
            show_details: false,
            cancelling: false,
            report: None,
            ui_spec: None,
            disk: None,
            recovery: None,
            scroll: 0,
            lines_cache: std::cell::RefCell::new((0, false, CachedLines::Single(Vec::new()))),
            session: None,
            active_run: None,
            terminal_seen: false,
        }
    }

    /// Current phase.
    #[must_use]
    pub fn phase(&self) -> AgentPhase {
        self.phase
    }

    /// Whether a run is in flight.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.phase == AgentPhase::Running
    }

    /// Whether background work needs periodic redraws.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.is_running()
    }

    /// Task label of the current or last run.
    #[must_use]
    pub fn task(&self) -> &str {
        &self.task
    }

    /// Model label of the current or last run.
    #[must_use]
    pub fn model_label(&self) -> &str {
        &self.model_label
    }

    /// Wall-clock elapsed of the current or last run.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Step in progress (or last completed step).
    #[must_use]
    pub fn current_step(&self) -> u32 {
        self.current_step
    }

    /// Steps completed so far.
    #[must_use]
    pub fn completed_steps(&self) -> u32 {
        self.events
            .iter()
            .map(AgentEvent::step)
            .filter(|step| *step != u32::MAX)
            .max()
            .unwrap_or(0)
    }

    /// Latest plain-language progress line.
    #[must_use]
    pub fn progress(&self) -> &str {
        &self.progress
    }

    /// Latest tool action line.
    #[must_use]
    pub fn last_action(&self) -> &str {
        &self.last_action
    }

    /// Cumulative tokens of the run so far.
    #[must_use]
    pub fn tokens(&self) -> TokenUsage {
        self.tokens
    }

    /// Cumulative cost so far, with provenance.
    #[must_use]
    pub fn cost(&self) -> Option<Cost> {
        self.cost
    }

    /// Whether the details expansion is showing.
    #[must_use]
    pub fn show_details(&self) -> bool {
        self.show_details
    }

    /// Toggle the details expansion.
    pub fn toggle_details(&mut self) {
        self.show_details = !self.show_details;
    }

    /// Retained events for the details view (bounded).
    #[must_use]
    pub fn events(&self) -> &[AgentEvent] {
        &self.events
    }

    /// The finished report, when the run has ended.
    #[must_use]
    pub fn report(&self) -> Option<&AgentReport> {
        self.report.as_ref()
    }

    /// Recompose the finished spec including measured disk usage.
    pub fn enrich_disk(&mut self, disk: crate::agent::ui_spec::DiskUsage) {
        self.disk = Some(disk);
        self.recompose();
    }

    /// Recompose the finished spec including planner-approved recovery
    /// totals (supplied by the TUI layer from the deterministic summary;
    /// the agent report alone never carries recoverable amounts).
    pub fn enrich_recovery(&mut self, recovery: crate::agent::ui_spec::RecoverySummary) {
        self.recovery = Some(recovery);
        self.recompose();
    }

    /// Append deterministic diagnostic evidence (database/storage
    /// measurements computed by Rust, independent of model tool use)
    /// and recompose the spec. Capped like runner-collected evidence.
    pub fn enrich_evidence(&mut self, mut entries: Vec<crate::agent::report::EvidenceEntry>) {
        if entries.is_empty() {
            return;
        }
        let Some(report) = self.report.clone() else {
            return;
        };
        // Rebuild the stored report with appended evidence so the spec
        // composition (and any later recompose) sees the full set.
        let mut report = report;
        for entry in entries.drain(..) {
            if report.evidence.len() < crate::agent::report::MAX_EVIDENCE_ENTRIES {
                report.evidence.push(entry);
            }
        }
        self.report = Some(report.clone());
        self.ui_spec = Some(UiSpec::from_report_full(
            &report,
            self.disk.clone(),
            self.recovery.clone(),
        ));
        *self.lines_cache.borrow_mut() = (0, false, CachedLines::Single(Vec::new()));
    }

    fn recompose(&mut self) {
        if let Some(report) = self.report.clone() {
            self.ui_spec = Some(UiSpec::from_report_full(
                &report,
                self.disk.clone(),
                self.recovery.clone(),
            ));
            *self.lines_cache.borrow_mut() = (0, false, CachedLines::Single(Vec::new()));
        }
    }

    /// Rendered lines for the finished spec at this width/expansion,
    /// cached: scrolling reuses them instead of rebuilding (and
    /// re-wrapping) every component on every keypress. Recomputed only
    /// when the width, expansion, or spec changes.
    pub fn result_lines(&self, width: u16, expanded: bool) -> std::cell::RefMut<'_, CachedLines> {
        let mut cache = self.lines_cache.borrow_mut();
        if cache.0 != width || cache.1 != expanded {
            let lines = match &self.ui_spec {
                Some(spec) => build_result_lines(spec, width, expanded),
                None => CachedLines::Single(Vec::new()),
            };
            *cache = (width, expanded, lines);
        }
        std::cell::RefMut::map(cache, |slot: &mut (u16, bool, CachedLines)| &mut slot.2)
    }

    /// The validated UI specification for the finished report.
    #[must_use]
    pub fn ui_spec(&self) -> Option<&UiSpec> {
        self.ui_spec.as_ref()
    }

    /// Result scroll offset (the renderer clamps it to the screen).
    #[must_use]
    pub fn scroll(&self) -> usize {
        self.scroll
    }

    /// Scroll the result by `delta` lines, bounded.
    pub fn scroll_by(&mut self, delta: i32) {
        let next = i64::try_from(self.scroll).unwrap_or(0) + i64::from(delta);
        self.scroll = usize::try_from(next.clamp(0, 1000)).unwrap_or(0);
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelling(&self) -> bool {
        self.cancelling
    }

    /// Attach a freshly started session.
    pub fn attach(&mut self, session: AgentSession, task: &str, model_label: &str) {
        self.phase = AgentPhase::Running;
        task.clone_into(&mut self.task);
        model_label.clone_into(&mut self.model_label);
        self.started = Some(Instant::now());
        self.elapsed = Duration::ZERO;
        self.current_step = 0;
        "Starting the investigation".clone_into(&mut self.progress);
        self.last_action.clear();
        self.tokens = TokenUsage::default();
        self.cost = None;
        self.events.clear();
        self.show_details = false;
        self.cancelling = false;
        self.report = None;
        self.ui_spec = None;
        self.disk = None;
        self.recovery = None;
        self.scroll = 0;
        *self.lines_cache.borrow_mut() = (0, false, CachedLines::Single(Vec::new()));
        self.active_run = None;
        self.terminal_seen = false;
        self.session = Some(session);
    }

    /// Request cancellation of the running investigation.
    ///
    /// The token reaches the provider request, the stream reader and every
    /// tool; the runner then ends the run as cancelled.
    pub fn cancel(&mut self) {
        if !self.is_running() {
            return;
        }
        self.cancelling = true;
        "Cancelling…".clone_into(&mut self.progress);
        if let Some(session) = &self.session {
            session.cancellation.cancel();
        }
    }

    /// Clear back to idle (for example before a new run).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Drain finished events and the report without blocking.
    ///
    /// Returns the report exactly once, when the run first finishes.
    pub fn poll(&mut self) -> Option<AgentReport> {
        if self.phase != AgentPhase::Running {
            return None;
        }
        if let Some(started) = self.started {
            self.elapsed = started.elapsed();
        }
        self.session.as_ref()?;
        // Drain first, then apply: applying borrows `self` mutably while the
        // session reference is borrowed.
        let mut drained: Vec<AgentEvent> = Vec::new();
        let mut disconnected = false;
        if let Some(session) = self.session.as_ref() {
            loop {
                match session.events.try_recv() {
                    Ok(event) => drained.push(event),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        for event in drained {
            let terminal = event.is_terminal();
            self.apply(event);
            if terminal {
                self.terminal_seen = true;
            }
        }
        if !self.terminal_seen && !disconnected {
            return None;
        }
        let report = if let Some(session) = self.session.as_ref() {
            match session.report.try_recv() {
                Ok(report) => Some(report),
                Err(mpsc::TryRecvError::Empty) if !disconnected => None,
                Err(_) => Some(self.synthetic_failure()),
            }
        } else {
            None
        };
        let report = report?;
        if let Some(session) = self.session.take()
            && let Some(handle) = session.handle
        {
            let _ = handle.join();
        }
        self.phase = AgentPhase::Finished;
        self.ui_spec = Some(UiSpec::from_report(&report));
        self.report = Some(report.clone());
        Some(report)
    }

    fn synthetic_failure(&self) -> AgentReport {
        let run = self.active_run.unwrap_or_else(RunId::next);
        AgentReport {
            run,
            task: self.task.clone(),
            model: self.model_label.clone(),
            summary: "The investigation stopped unexpectedly.".to_owned(),
            findings: Vec::new(),
            status: ResultStatus::CannotVerify,
            next_action: String::new(),
            stop: crate::agent::conditions::StopReason::FinishReason(
                crate::agent::protocol::FinishReason::Error,
            ),
            steps: self.current_step,
            usage: crate::agent::usage::RunUsage {
                requests: Vec::new(),
                tokens: self.tokens,
                cost: self.cost,
            },
            duration_ms: u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX),
            started_unix_ms: 0,
            parse_ok: false,
            raw_final_text: String::new(),
            evidence: Vec::new(),
            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
        }
    }

    fn apply(&mut self, event: AgentEvent) {
        if let Some(active) = self.active_run
            && event.run_id() != active
        {
            return;
        }
        match &event {
            AgentEvent::RunStarted { run, .. } => {
                self.active_run = Some(*run);
            }
            AgentEvent::Progress { message, .. } => {
                self.progress.clone_from(message);
            }
            AgentEvent::RequestStarted { step, .. } => {
                self.current_step = *step;
            }
            AgentEvent::ToolExecutionStarted { action, .. } => {
                self.last_action.clone_from(action);
                self.progress.clone_from(action);
            }
            AgentEvent::UsageUpdated { tokens, cost, .. } => {
                self.tokens = *tokens;
                self.cost = *cost;
            }
            AgentEvent::RunCancelled {
                completed_steps, ..
            } => {
                self.current_step = *completed_steps;
                "Cancelled".clone_into(&mut self.progress);
            }
            _ => {}
        }
        self.events.push(event);
        if self.events.len() > MAX_RETAINED_EVENTS {
            let excess = self.events.len() - MAX_RETAINED_EVENTS;
            self.events.drain(0..excess);
        }
    }
}

/// Side effect the settings screen asks the app to persist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsEffect {
    /// Nothing to persist.
    None,
    /// AI settings changed; persist them.
    PersistAi,
    /// The credential was removed; persist the (now skipped) preference.
    Disconnected,
}

/// State of the AI settings screen.
#[derive(Debug)]
pub struct AiSettingsState {
    model_cursor: usize,
    tester: ConnectionTester,
    replacing: bool,
    key_input: String,
    show_key: bool,
    confirm_disconnect: bool,
    message: Option<String>,
    /// Key text a running replace-test was started with.
    testing_key: String,
    /// Pricing from the last successful stored-key test.
    fresh_pricing: Option<ModelPricing>,
    /// Latest per-model availability probes, when a test has completed.
    model_probes: Vec<ModelProbe>,
}

impl Default for AiSettingsState {
    fn default() -> Self {
        Self::new()
    }
}

impl AiSettingsState {
    /// A fresh settings screen state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            model_cursor: 0,
            tester: ConnectionTester::new(),
            replacing: false,
            key_input: String::new(),
            show_key: false,
            confirm_disconnect: false,
            message: None,
            testing_key: String::new(),
            fresh_pricing: None,
            model_probes: Vec::new(),
        }
    }

    /// Radio cursor index.
    #[must_use]
    pub fn model_cursor(&self) -> usize {
        self.model_cursor
    }

    /// Whether the replace-key field is open.
    #[must_use]
    pub fn replacing(&self) -> bool {
        self.replacing
    }

    /// Masked (or shown) replacement key field.
    #[must_use]
    pub fn key_display(&self) -> String {
        key_display(&self.key_input, self.show_key)
    }

    /// Whether disconnect confirmation is showing.
    #[must_use]
    pub fn confirm_disconnect(&self) -> bool {
        self.confirm_disconnect
    }

    /// Latest outcome line, when there is one.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Connection tester.
    #[must_use]
    pub fn tester(&self) -> &ConnectionTester {
        &self.tester
    }

    /// Whether a connection test is running.
    #[must_use]
    pub fn is_testing(&self) -> bool {
        self.tester.is_testing()
    }

    /// Latest per-model availability probes, when a test has completed.
    #[must_use]
    pub fn model_probes(&self) -> &[ModelProbe] {
        &self.model_probes
    }

    /// Abandon a running connection test.
    pub fn cancel_test(&mut self) {
        self.tester.cancel();
        self.testing_key.clear();
    }

    /// Sync the radio cursor with the persisted selection.
    pub fn sync_model(&mut self, selected_model: &str) {
        self.model_cursor = MODEL_CHOICES
            .iter()
            .position(|choice| choice.id == selected_model)
            .unwrap_or(0);
    }

    /// Collect a finished test; store a replacement key only after it
    /// passes, so a failed replacement never destroys a working key.
    pub fn poll(&mut self, service: &dyn AgentService, ai: &mut AiSettings) -> SettingsEffect {
        let Some(result) = self.tester.poll() else {
            return SettingsEffect::None;
        };
        if !result.models.is_empty() {
            self.model_probes.clone_from(&result.models);
        }
        self.message = Some(connection_message(&result, &ai.selected_model.clone()));
        if result.outcome.is_success() {
            let mut persist = false;
            if let Some(pricing) = result.pricing {
                ai.cache_pricing(pricing);
                self.fresh_pricing = Some(pricing);
                persist = true;
            }
            if self.replacing && self.testing_key == self.key_input && !self.key_input.is_empty() {
                return match service.store_credential(&self.key_input) {
                    Ok(()) => {
                        self.key_input.clear();
                        self.testing_key.clear();
                        self.replacing = false;
                        ai.setup = SetupState::Connected;
                        ai.show_wizard = false;
                        self.message = Some(format!(
                            "{} The new key is saved.",
                            connection_message(&result, &ai.selected_model.clone())
                        ));
                        SettingsEffect::PersistAi
                    }
                    Err(message) => {
                        self.message = Some(message);
                        SettingsEffect::None
                    }
                };
            }
            if self.replacing {
                // The field changed while testing: the outcome belongs to a
                // different key text, so nothing is stored.
                self.message =
                    Some("The key changed while testing. Test the current key again.".to_owned());
            } else if persist {
                self.testing_key.clear();
                return SettingsEffect::PersistAi;
            }
        } else if self.replacing {
            // A failed replacement keeps the previously stored key intact.
            self.message = Some(format!(
                "{} The saved key was not changed.",
                outcome_label(&result.outcome)
            ));
        }
        self.testing_key.clear();
        SettingsEffect::None
    }

    /// Handle one key press on the settings screen.
    pub fn on_key(
        &mut self,
        key: KeyEvent,
        service: &dyn AgentService,
        ai: &mut AiSettings,
    ) -> SettingsEffect {
        if self.replacing {
            return self.on_replace_key(key, service, ai);
        }
        if self.confirm_disconnect {
            return match key.code {
                KeyCode::Char('y' | 'Y') => {
                    self.confirm_disconnect = false;
                    match service.delete_credential() {
                        Ok(()) => {
                            // Preference and history stay; only the secret goes.
                            ai.setup = SetupState::Skipped;
                            self.message =
                                Some("Disconnected. Your model choice was kept.".to_owned());
                            SettingsEffect::Disconnected
                        }
                        Err(message) => {
                            self.message = Some(message);
                            SettingsEffect::None
                        }
                    }
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.confirm_disconnect = false;
                    SettingsEffect::None
                }
                _ => SettingsEffect::None,
            };
        }
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.model_cursor = (self.model_cursor + 1) % MODEL_CHOICES.len();
                SettingsEffect::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.model_cursor =
                    (self.model_cursor + MODEL_CHOICES.len() - 1) % MODEL_CHOICES.len();
                SettingsEffect::None
            }
            KeyCode::Enter => {
                let choice = MODEL_CHOICES[self.model_cursor.min(MODEL_CHOICES.len() - 1)].id;
                if ai.select_model(choice) {
                    self.message = Some(format!("Model: {}", ai.model_label()));
                    SettingsEffect::PersistAi
                } else {
                    SettingsEffect::None
                }
            }
            KeyCode::Char('t' | 'T') => {
                if self.tester.is_testing() {
                    return SettingsEffect::None;
                }
                self.tester.start(service, None, &ai.selected_model.clone());
                self.message = Some("Connecting…".to_owned());
                SettingsEffect::None
            }
            KeyCode::Char('r' | 'R') => {
                // 'r' replaces the key on this screen; plain navigation
                // back is Esc/q in the app's key dispatch.
                self.replacing = true;
                self.key_input.clear();
                self.show_key = false;
                self.message = None;
                SettingsEffect::None
            }
            KeyCode::Char('x' | 'X') => {
                self.confirm_disconnect = true;
                SettingsEffect::None
            }
            _ => SettingsEffect::None,
        }
    }

    fn on_replace_key(
        &mut self,
        key: KeyEvent,
        service: &dyn AgentService,
        ai: &AiSettings,
    ) -> SettingsEffect {
        match key.code {
            KeyCode::Tab => {
                self.show_key = !self.show_key;
                SettingsEffect::None
            }
            KeyCode::Backspace => {
                self.key_input.pop();
                SettingsEffect::None
            }
            KeyCode::Enter => {
                if self.key_input.trim().is_empty() {
                    self.message = Some("Paste the new key first.".to_owned());
                    return SettingsEffect::None;
                }
                if self.tester.is_testing() {
                    return SettingsEffect::None;
                }
                self.testing_key = self.key_input.clone();
                self.tester.start(
                    service,
                    Some(self.key_input.clone()),
                    &ai.selected_model.clone(),
                );
                self.message = Some("Connecting…".to_owned());
                SettingsEffect::None
            }
            KeyCode::Esc => {
                self.tester.cancel();
                self.replacing = false;
                self.key_input.clear();
                self.testing_key.clear();
                SettingsEffect::None
            }
            KeyCode::Char(character)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                if self.key_input.chars().count() < MAX_KEY_CHARS {
                    self.key_input.push(character);
                }
                SettingsEffect::None
            }
            _ => SettingsEffect::None,
        }
    }
}

/// Scripted service for tests: no network, no keyring.
#[cfg(test)]
type AgentScript = Arc<dyn Fn(RunId) -> (Vec<AgentEvent>, AgentReport) + Send + Sync>;

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct FakeAgentService {
    available: Arc<std::sync::Mutex<bool>>,
    stored: Arc<std::sync::Mutex<Option<String>>>,
    test_result: Arc<std::sync::Mutex<ConnectionTestResult>>,
    scripts: Arc<std::sync::Mutex<std::collections::VecDeque<AgentScript>>>,
    pub jobs: Arc<std::sync::Mutex<Vec<AgentJob>>>,
    pub store_calls: Arc<std::sync::Mutex<Vec<String>>>,
    pub delete_calls: Arc<std::sync::Mutex<u32>>,
    pub fail_store: Arc<std::sync::Mutex<bool>>,
}

#[cfg(test)]
impl FakeAgentService {
    /// A fake with the given stored-key state and test outcome.
    pub(crate) fn new(available: bool, stored: Option<&str>) -> Self {
        Self {
            available: Arc::new(std::sync::Mutex::new(available)),
            stored: Arc::new(std::sync::Mutex::new(stored.map(str::to_owned))),
            test_result: Arc::new(std::sync::Mutex::new(ConnectionTestResult {
                outcome: ConnectionOutcome::Success {
                    label: Some("test".to_owned()),
                    used: 0.0,
                    limit: None,
                    is_free_tier: true,
                },
                pricing: Some(ModelPricing {
                    prompt_usd_per_token: 0.0,
                    completion_usd_per_token: 0.0,
                }),
                models: MODEL_CHOICES
                    .iter()
                    .map(|choice| ModelProbe {
                        id: choice.id.to_owned(),
                        state: ModelAvailability::Available,
                        pricing: Some(ModelPricing {
                            prompt_usd_per_token: 0.0,
                            completion_usd_per_token: 0.0,
                        }),
                    })
                    .collect(),
            })),
            scripts: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            jobs: Arc::new(std::sync::Mutex::new(Vec::new())),
            store_calls: Arc::new(std::sync::Mutex::new(Vec::new())),
            delete_calls: Arc::new(std::sync::Mutex::new(0)),
            fail_store: Arc::new(std::sync::Mutex::new(false)),
        }
    }

    pub(crate) fn set_test_outcome(&self, outcome: ConnectionOutcome) {
        *self.test_result.lock().expect("test lock") = ConnectionTestResult {
            outcome,
            pricing: None,
            models: Vec::new(),
        };
    }

    /// Set per-model availability for the next test, keeping the current
    /// authentication outcome.
    pub(crate) fn set_test_models(&self, models: Vec<ModelProbe>) {
        self.test_result.lock().expect("test lock").models = models;
    }

    /// Build a probe for `model_id` with the given state (test helper).
    pub(crate) fn probe(model_id: &str, state: ModelAvailability) -> ModelProbe {
        ModelProbe {
            id: model_id.to_owned(),
            state,
            pricing: Some(ModelPricing {
                prompt_usd_per_token: 0.0,
                completion_usd_per_token: 0.0,
            }),
        }
    }

    pub(crate) fn push_script(&self, script: AgentScript) {
        self.scripts.lock().expect("scripts lock").push_back(script);
    }

    pub(crate) fn has_stored(&self) -> bool {
        self.stored.lock().expect("stored lock").is_some()
    }

    pub(crate) fn stored_key(&self) -> Option<String> {
        self.stored.lock().expect("stored lock").clone()
    }
}

#[cfg(test)]
impl AgentService for FakeAgentService {
    fn credential_available(&self) -> bool {
        *self.available.lock().expect("available lock")
    }

    fn store_credential(&self, secret: &str) -> Result<(), String> {
        self.store_calls
            .lock()
            .expect("store lock")
            .push(secret.to_owned());
        if *self.fail_store.lock().expect("fail lock") {
            return Err("the credential store is unavailable".to_owned());
        }
        *self.stored.lock().expect("stored lock") = Some(secret.to_owned());
        *self.available.lock().expect("available lock") = true;
        Ok(())
    }

    fn delete_credential(&self) -> Result<(), String> {
        *self.delete_calls.lock().expect("delete lock") += 1;
        *self.stored.lock().expect("stored lock") = None;
        *self.available.lock().expect("available lock") = false;
        Ok(())
    }

    fn test_connection(
        &self,
        _key: Option<String>,
        _model: String,
    ) -> Receiver<ConnectionTestResult> {
        let (sender, receiver) = mpsc::channel();
        let result = self.test_result.lock().expect("test lock").clone();
        let _sent = sender.send(result);
        receiver
    }

    fn start(&self, job: AgentJob) -> Result<AgentSession, String> {
        self.jobs.lock().expect("jobs lock").push(job);
        let script = self
            .scripts
            .lock()
            .expect("scripts lock")
            .pop_front()
            .expect("a scripted run");
        let (events_sender, events) = mpsc::channel();
        let (report_sender, report) = mpsc::channel();
        let cancellation = CancellationToken::new();
        let worker_token = cancellation.clone();
        let handle = std::thread::spawn(move || {
            let run = RunId::next();
            let (script_events, mut script_report) = script(run);
            for event in script_events {
                if worker_token.is_cancelled() && !event.is_terminal() {
                    let _sent = events_sender.send(AgentEvent::RunCancelled {
                        run,
                        step: 0,
                        completed_steps: 0,
                    });
                    script_report.status = ResultStatus::Cancelled;
                    break;
                }
                let _sent = events_sender.send(event);
                std::thread::sleep(Duration::from_millis(1));
            }
            let _sent = report_sender.send(script_report);
        });
        Ok(AgentSession {
            events,
            report,
            cancellation,
            handle: Some(handle),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::conditions::StopReason;
    use crate::agent::report::ResultStatus;
    use crate::agent::usage::RunUsage;
    use std::sync::Arc;

    fn key_event(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn type_key(wizard: &mut AiSetupState, service: &FakeAgentService, text: &str) {
        for character in text.chars() {
            wizard.on_key(key_event(KeyCode::Char(character)), service);
        }
    }

    #[test]
    fn wizard_skip_from_intro_closes_without_a_key() {
        let service = FakeAgentService::new(false, None);
        let mut wizard = AiSetupState::new(DEFAULT_MODEL, false);
        assert_eq!(wizard.screen(), SetupScreen::Intro);
        let action = wizard.on_key(key_event(KeyCode::Char('s')), &service);
        assert_eq!(action, SetupAction::Skipped);
        assert!(!service.has_stored());
    }

    const DEFAULT_MODEL: &str = crate::agent::config::DEFAULT_MODEL_ID;

    #[test]
    fn wizard_requires_a_successful_test_before_saving() {
        let service = FakeAgentService::new(false, None);
        let mut wizard = AiSetupState::new(DEFAULT_MODEL, false);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(wizard.screen(), SetupScreen::Key);
        type_key(&mut wizard, &service, "sk-or-v1-secretvalue");
        // Save is not reachable from the key screen; Enter tests instead.
        wizard.on_key(key_event(KeyCode::Enter), &service);
        wizard.poll();
        assert!(wizard.is_validated(), "error: {:?}", wizard.error());
        assert_eq!(wizard.error(), Some("Connection successful"));
        // Masked by default, never containing the secret.
        assert!(!wizard.key_display().contains("secretvalue"));
        wizard.on_key(key_event(KeyCode::Tab), &service);
        assert!(wizard.show_key());
        assert_eq!(wizard.key_display(), "sk-or-v1-secretvalue");
        // Editing after validation un-validates.
        wizard.on_key(key_event(KeyCode::Char('x')), &service);
        assert!(!wizard.is_validated());
    }

    #[test]
    fn wizard_failed_test_keeps_the_previous_credential() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        service.set_test_outcome(ConnectionOutcome::InvalidKey);
        let mut wizard = AiSetupState::new(DEFAULT_MODEL, true);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        type_key(&mut wizard, &service, "sk-or-v1-badkey");
        wizard.on_key(key_event(KeyCode::Enter), &service);
        wizard.poll();
        assert!(!wizard.is_validated());
        assert_eq!(wizard.error(), Some("Invalid API key"));
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-oldkey"));
        assert!(service.store_calls.lock().expect("lock").is_empty());
    }

    #[test]
    fn wizard_saves_only_after_validation_and_moves_to_ready() {
        let service = FakeAgentService::new(false, None);
        let mut wizard = AiSetupState::new(DEFAULT_MODEL, false);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        type_key(&mut wizard, &service, "sk-or-v1-goodkey");
        wizard.on_key(key_event(KeyCode::Enter), &service);
        wizard.poll();
        assert!(wizard.is_validated(), "error: {:?}", wizard.error());
        // Enter again advances to the model screen.
        wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(wizard.screen(), SetupScreen::Model);
        wizard.on_key(key_event(KeyCode::Char('j')), &service);
        assert_eq!(wizard.selected_model().id, MODEL_CHOICES[1].id);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(wizard.screen(), SetupScreen::Review);
        let action = wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(action, SetupAction::Saved);
        assert_eq!(wizard.screen(), SetupScreen::Ready);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-goodkey"));
        assert!(
            wizard.key_display().is_empty(),
            "typed key cleared after save"
        );
        let done = wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(done, SetupAction::Finished);
    }

    #[test]
    fn settings_replacement_stores_only_after_a_successful_test() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let mut state = AiSettingsState::new();
        state.on_key(key_event(KeyCode::Char('r')), &service, &mut ai);
        assert!(state.replacing());
        for character in "sk-or-v1-newkey".chars() {
            state.on_key(key_event(KeyCode::Char(character)), &service, &mut ai);
        }
        state.on_key(key_event(KeyCode::Enter), &service, &mut ai);
        let effect = state.poll(&service, &mut ai);
        assert_eq!(effect, SettingsEffect::PersistAi);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-newkey"));
        assert!(!state.replacing());
        assert_eq!(ai.setup, SetupState::Connected);
    }

    #[test]
    fn settings_failed_replacement_keeps_the_old_key() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        service.set_test_outcome(ConnectionOutcome::Network);
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let mut state = AiSettingsState::new();
        state.on_key(key_event(KeyCode::Char('r')), &service, &mut ai);
        for character in "sk-or-v1-badkey".chars() {
            state.on_key(key_event(KeyCode::Char(character)), &service, &mut ai);
        }
        state.on_key(key_event(KeyCode::Enter), &service, &mut ai);
        let effect = state.poll(&service, &mut ai);
        assert_eq!(effect, SettingsEffect::None);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-oldkey"));
        assert!(state.replacing(), "the user should be able to fix the key");
        assert!(state.message().expect("message").contains("Network error"));
    }

    #[test]
    fn settings_disconnect_removes_the_credential_but_keeps_the_model() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        ai.select_model(MODEL_CHOICES[1].id);
        let mut state = AiSettingsState::new();
        state.on_key(key_event(KeyCode::Char('x')), &service, &mut ai);
        assert!(state.confirm_disconnect());
        let effect = state.on_key(key_event(KeyCode::Char('y')), &service, &mut ai);
        assert_eq!(effect, SettingsEffect::Disconnected);
        assert!(!service.has_stored());
        assert_eq!(ai.setup, SetupState::Skipped);
        assert_eq!(ai.selected_model, MODEL_CHOICES[1].id, "preference kept");
    }

    #[test]
    fn outcome_labels_never_contain_a_key() {
        for outcome in [
            ConnectionOutcome::Success {
                label: Some("k".to_owned()),
                used: 0.0,
                limit: None,
                is_free_tier: false,
            },
            ConnectionOutcome::InvalidKey,
            ConnectionOutcome::InsufficientCredits,
            ConnectionOutcome::ModelUnavailable,
            ConnectionOutcome::ModelUnverified,
            ConnectionOutcome::Network,
            ConnectionOutcome::Failed("boom".to_owned()),
        ] {
            assert!(!outcome_label(&outcome).contains("sk-or"));
        }
        assert_eq!(
            outcome_label(&ConnectionOutcome::InvalidKey),
            "Invalid API key"
        );
    }

    fn scripted_report(run: RunId, status: ResultStatus) -> AgentReport {
        AgentReport {
            run,
            task: "Check".to_owned(),
            model: MODEL_CHOICES[0].id.to_owned(),
            summary: "Done.".to_owned(),
            findings: Vec::new(),
            status,
            next_action: String::new(),
            stop: StopReason::Completed,
            steps: 1,
            usage: RunUsage::default(),
            duration_ms: 1,
            started_unix_ms: 0,
            parse_ok: true,
            raw_final_text: String::new(),
            evidence: Vec::new(),
            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
        }
    }

    #[test]
    fn a_run_state_tracks_events_and_finishes_once() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-key"));
        service.push_script(Arc::new(|run| {
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Check".to_owned(),
                        model: MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::UsageUpdated {
                        run,
                        step: 1,
                        tokens: TokenUsage {
                            prompt_tokens: 10,
                            completion_tokens: 5,
                            total_tokens: 15,
                        },
                        cost: Some(Cost {
                            usd: 0.25,
                            source: crate::agent::usage::CostSource::Provider,
                        }),
                    },
                    AgentEvent::RunCompleted {
                        run,
                        report: scripted_report(run, ResultStatus::CannotVerify),
                    },
                ],
                scripted_report(run, ResultStatus::CannotVerify),
            )
        }));
        let session = service
            .start(AgentJob {
                task: "Check".to_owned(),
                context: String::new(),
                model: MODEL_CHOICES[0].id.to_owned(),
                model_label: MODEL_CHOICES[0].label.to_owned(),
                has_reviewable_candidates: false,
                max_tokens_per_request: None,
                pricing: None,
                roots: Vec::new(),
                opencode_database: None,
            })
            .expect("start");
        let mut state = AgentRunState::new();
        state.attach(session, "Check", MODEL_CHOICES[0].label);
        let mut finished = None;
        for _ in 0..200 {
            finished = state.poll().or(finished);
            if finished.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let report = finished.expect("finished report");
        assert_eq!(report.status, ResultStatus::CannotVerify);
        assert_eq!(state.phase(), AgentPhase::Finished);
        assert_eq!(state.tokens().total_tokens, 15);
        assert_eq!(state.cost().expect("cost").usd, 0.25);
        // A second poll does not report again.
        assert!(state.poll().is_none());
        let spec = state.ui_spec().expect("ui spec from the finished report");
        spec.validate().expect("spec valid");
        assert!(spec.components.iter().any(|component| matches!(
            component,
            crate::agent::ui_spec::UiComponent::UsagePanel { .. }
        )));
    }

    #[test]
    fn a_panicking_connection_test_becomes_an_ordinary_failure() {
        let result = guarded_connection_test(|| panic!("tls kaboom"));
        assert!(matches!(result.outcome, ConnectionOutcome::Failed(_)));
        let label = outcome_label(&result.outcome);
        assert!(label.contains("failed unexpectedly"), "{label}");
        assert!(label.contains("tls kaboom"), "{label}");
    }

    #[test]
    fn panic_diagnostics_never_carry_a_key_shaped_token() {
        let result = guarded_connection_test(|| panic!("bad header sk-or-v1-secretvalue here"));
        let label = outcome_label(&result.outcome);
        assert!(!label.contains("secretvalue"), "{label}");
        let detail = guarded_agent_run(|| panic!("sk-or-v1-secretvalue"));
        let detail = detail.expect_err("panic becomes an error detail");
        assert!(!detail.contains("secretvalue"), "{detail}");
    }

    #[test]
    fn a_panicking_agent_run_becomes_a_failed_report_detail() {
        let detail = guarded_agent_run(|| panic!("stream exploded"));
        assert_eq!(detail.expect_err("panic detail"), "stream exploded");
    }

    #[test]
    fn long_failure_messages_are_truncated_for_the_settings_screen() {
        let long = "x".repeat(500);
        let label = outcome_label(&ConnectionOutcome::Failed(long));
        assert!(label.chars().count() <= 180, "{}", label.chars().count());
        assert!(label.ends_with('…'), "{label}");
    }

    #[test]
    fn wizard_saves_a_working_key_even_when_the_selected_model_is_unavailable() {
        let service = FakeAgentService::new(false, None);
        service.set_test_models(vec![
            FakeAgentService::probe(
                crate::agent::config::MODEL_CHOICES[0].id,
                ModelAvailability::Unavailable,
            ),
            FakeAgentService::probe(
                crate::agent::config::MODEL_CHOICES[1].id,
                ModelAvailability::Available,
            ),
        ]);
        let mut wizard = AiSetupState::new(crate::agent::config::DEFAULT_MODEL_ID, false);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        type_key(&mut wizard, &service, "sk-or-v1-goodkey");
        wizard.on_key(key_event(KeyCode::Enter), &service);
        wizard.poll();
        // Authentication passed: the key is validated and saveable, while
        // the message honestly reports this model's availability.
        assert!(wizard.is_validated(), "error: {:?}", wizard.error());
        assert!(
            wizard.error().expect("message").contains("unavailable"),
            "{:?}",
            wizard.error()
        );
        assert_eq!(wizard.model_probes().len(), 2);
        // Choose the available model, then save: selection persists
        // independently and no key replacement/deletion is involved.
        wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(wizard.screen(), SetupScreen::Model);
        wizard.on_key(key_event(KeyCode::Char('j')), &service);
        wizard.on_key(key_event(KeyCode::Enter), &service);
        let action = wizard.on_key(key_event(KeyCode::Enter), &service);
        assert_eq!(action, SetupAction::Saved);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-goodkey"));
        assert_eq!(
            *service.delete_calls.lock().expect("lock"),
            0,
            "model selection must never delete the credential"
        );
    }

    #[test]
    fn settings_replacement_saves_an_authenticating_key_whose_model_is_down() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        service.set_test_models(vec![FakeAgentService::probe(
            crate::agent::config::MODEL_CHOICES[0].id,
            ModelAvailability::Unavailable,
        )]);
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let mut state = AiSettingsState::new();
        state.on_key(key_event(KeyCode::Char('r')), &service, &mut ai);
        for character in "sk-or-v1-newkey".chars() {
            state.on_key(key_event(KeyCode::Char(character)), &service, &mut ai);
        }
        state.on_key(key_event(KeyCode::Enter), &service, &mut ai);
        let effect = state.poll(&service, &mut ai);
        assert_eq!(effect, SettingsEffect::PersistAi);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-newkey"));
        assert!(state.message().expect("message").contains("unavailable"));
        assert_eq!(state.model_probes().len(), 1);
    }

    #[test]
    fn changing_model_in_settings_never_touches_the_credential() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-oldkey"));
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let mut state = AiSettingsState::new();
        state.on_key(key_event(KeyCode::Char('j')), &service, &mut ai);
        let effect = state.on_key(key_event(KeyCode::Enter), &service, &mut ai);
        assert_eq!(effect, SettingsEffect::PersistAi);
        assert_eq!(ai.selected_model, MODEL_CHOICES[1].id);
        assert_eq!(service.stored_key().as_deref(), Some("sk-or-v1-oldkey"));
        assert!(service.store_calls.lock().expect("lock").is_empty());
        assert_eq!(*service.delete_calls.lock().expect("lock"), 0);
    }

    #[test]
    fn connection_message_separates_auth_from_model_state() {
        let mut result = ConnectionTestResult {
            outcome: ConnectionOutcome::Success {
                label: None,
                used: 0.0,
                limit: None,
                is_free_tier: true,
            },
            pricing: None,
            models: vec![FakeAgentService::probe(
                MODEL_CHOICES[0].id,
                ModelAvailability::Available,
            )],
        };
        assert_eq!(
            connection_message(&result, MODEL_CHOICES[0].id),
            "Connection successful"
        );
        result.models[0].state = ModelAvailability::Unavailable;
        let message = connection_message(&result, MODEL_CHOICES[0].id);
        assert!(message.contains("Key works"), "{message}");
        assert!(message.contains("Muse Ember 1.1"), "{message}");
        result.outcome = ConnectionOutcome::InvalidKey;
        assert_eq!(
            connection_message(&result, MODEL_CHOICES[0].id),
            "Invalid API key"
        );
    }

    #[test]
    fn result_lines_are_cached_until_width_or_expansion_changes() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-key"));
        service.push_script(Arc::new(|run| {
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Check".to_owned(),
                        model: MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::RunCompleted {
                        run,
                        report: scripted_report(run, ResultStatus::CannotVerify),
                    },
                ],
                scripted_report(run, ResultStatus::CannotVerify),
            )
        }));
        let session = service
            .start(AgentJob {
                task: "Check".to_owned(),
                context: String::new(),
                model: MODEL_CHOICES[0].id.to_owned(),
                model_label: MODEL_CHOICES[0].label.to_owned(),
                has_reviewable_candidates: false,
                max_tokens_per_request: None,
                pricing: None,
                roots: Vec::new(),
                opencode_database: None,
            })
            .expect("start");
        let mut state = AgentRunState::new();
        state.attach(session, "Check", MODEL_CHOICES[0].label);
        for _ in 0..200 {
            state.poll();
            if state.report().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(state.report().is_some());
        let line_count = |lines: &CachedLines| match lines {
            CachedLines::Single(lines) => lines.len(),
            CachedLines::Two {
                header,
                left,
                right,
            } => header.len() + left.len() + right.len(),
        };
        let first = state.result_lines(80, false);
        let first_ptr = std::ptr::addr_of!(*first);
        let first_len = line_count(&first);
        assert!(
            matches!(*first, CachedLines::Single(_)),
            "80 cols is single-column"
        );
        drop(first);
        let second = state.result_lines(80, false);
        assert!(
            std::ptr::eq(first_ptr, std::ptr::addr_of!(*second)),
            "same width/expansion must reuse the cache"
        );
        drop(second);
        let wider = state.result_lines(120, false);
        assert!(
            matches!(*wider, CachedLines::Single(_)),
            "simple mode stays single-column at every width"
        );
        drop(wider);
        let expanded = state.result_lines(120, true);
        assert!(
            matches!(*expanded, CachedLines::Two { .. }),
            "technical mode uses two columns at wide widths"
        );
        assert!(
            line_count(&expanded) >= first_len,
            "expansion recomputes with at least as much content"
        );
    }

    /// Manual scroll-cost baseline:
    /// `cargo test --lib bench_result_lines -- --ignored --nocapture`
    #[test]
    #[ignore = "manual bench: cargo test --lib bench_result_lines -- --ignored --nocapture"]
    fn bench_result_lines_cached() {
        let service = FakeAgentService::new(true, Some("sk-or-v1-key"));
        service.push_script(Arc::new(|run| {
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Check".to_owned(),
                        model: MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::RunCompleted {
                        run,
                        report: scripted_report(run, ResultStatus::CannotVerify),
                    },
                ],
                scripted_report(run, ResultStatus::CannotVerify),
            )
        }));
        let session = service
            .start(AgentJob {
                task: "Check".to_owned(),
                context: String::new(),
                model: MODEL_CHOICES[0].id.to_owned(),
                model_label: MODEL_CHOICES[0].label.to_owned(),
                has_reviewable_candidates: false,
                max_tokens_per_request: None,
                pricing: None,
                roots: Vec::new(),
                opencode_database: None,
            })
            .expect("start");
        let mut state = AgentRunState::new();
        state.attach(session, "Check", MODEL_CHOICES[0].label);
        for _ in 0..200 {
            state.poll();
            if state.report().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let start = std::time::Instant::now();
        let mut total = 0usize;
        for _ in 0..200 {
            let cached = state.result_lines(100, false);
            total += match &*cached {
                CachedLines::Single(lines) => lines.len(),
                CachedLines::Two {
                    header,
                    left,
                    right,
                } => header.len() + left.len() + right.len(),
            };
        }
        eprintln!("result_lines x200 in {:?} ({total})", start.elapsed());
    }
}
