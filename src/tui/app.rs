//! Dashboard state machine.
//!
//! All behaviour lives here so state transitions are testable without a
//! terminal. Rendering reads the app immutably; the event loop only calls
//! [`App::on_key`] and [`App::poll`].

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Instant;

use crate::app::controller::AppContext;
use crate::core::scan::{CancellationToken, ScanRequest};
use crate::platform::VolumeInfo;
use crate::report::ScanReport;

use super::cleanup::{PlanState, QuarantineState};
use super::cleanup_summary::{CleanupSummary, summarize};
use super::discovery::DiscoveryState;
use super::progress::{ProgressTracker, ScanPhase, ScanProgress};
use super::sqlite::SqliteState;

/// Outcome sent from the scan thread.
pub type ScanOutcome = Result<ScanReport, String>;

/// One running scan, as seen by the dashboard.
#[derive(Debug)]
pub struct ScanSession {
    /// Live counters.
    pub progress: Arc<ScanProgress>,
    /// Cancellation handle for this run.
    pub cancellation: CancellationToken,
    /// Receives exactly one outcome.
    pub outcome: Receiver<ScanOutcome>,
    /// Worker handle, joined when the run finishes.
    pub handle: Option<std::thread::JoinHandle<()>>,
}

/// Starts scans. The dashboard depends on this boundary so tests can drive
/// state transitions without spawning threads or touching a filesystem.
pub trait ScanService: Send + Sync {
    /// Start a scan and return its session handle.
    ///
    /// # Errors
    ///
    /// Returns a message when a scan cannot be started at all.
    fn start(&self, request: ScanRequest) -> Result<ScanSession, String>;
}

impl<T: ScanService + ?Sized> ScanService for Arc<T> {
    fn start(&self, request: ScanRequest) -> Result<ScanSession, String> {
        (**self).start(request)
    }
}

/// Real implementation: one background thread per scan, using the same
/// controller and scanner as the CLI.
#[derive(Debug)]
pub struct ThreadedScanService {
    context: Arc<AppContext>,
}

impl ThreadedScanService {
    /// Wrap an application context.
    #[must_use]
    pub fn new(context: Arc<AppContext>) -> Self {
        Self { context }
    }
}

impl ScanService for ThreadedScanService {
    fn start(&self, request: ScanRequest) -> Result<ScanSession, String> {
        if let Err(error) = request.validate() {
            return Err(error.to_string());
        }

        let progress = Arc::new(ScanProgress::default());
        let cancellation = CancellationToken::new();
        let tracker = ProgressTracker::new(Arc::clone(&progress));
        let (sender, outcome) = mpsc::channel();

        let context = Arc::clone(&self.context);
        let token = cancellation.clone();
        let spawned = std::thread::Builder::new()
            .name("cleanforge-scan".to_owned())
            .spawn(move || {
                let result = context
                    .scan(&request, &tracker, &token)
                    .map_err(|error| error.to_string());
                // The receiver is gone if the dashboard closed; dropping the
                // result is correct then.
                let _sent = sender.send(result);
            });

        match spawned {
            Ok(handle) => Ok(ScanSession {
                progress,
                cancellation,
                outcome,
                handle: Some(handle),
            }),
            Err(error) => Err(format!("cannot start scan worker: {error}")),
        }
    }
}

/// What the dashboard is currently doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    /// No scan has run yet.
    Idle,
    /// A scan is running.
    Running {
        /// When the current run started.
        started: Instant,
    },
    /// A scan finished; `cancelled` distinguishes partial from complete.
    Finished {
        /// Whether the run was cancelled.
        cancelled: bool,
    },
    /// A scan could not be started or failed.
    Failed {
        /// Human-readable reason.
        message: String,
    },
}

impl ScanStatus {
    /// Short label for the header.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running { .. } => "scanning",
            Self::Finished { cancelled: true } => "cancelled",
            Self::Finished { cancelled: false } => "complete",
            Self::Failed { .. } => "failed",
        }
    }

    /// Whether a scan is running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }
}

/// Which dashboard view is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Product status, storage summary, primary action and guided workflow.
    Overview,
    /// Completed scan results and access diagnostics.
    Results,
    /// Candidate review and the proposed cleanup plan.
    Discovery,
    /// Quarantine manager and restore.
    Quarantine,
    /// Read-only SQLite inspection and recovery status.
    Sqlite,
    /// User-facing cleanup summary and confirmation.
    Summary,
    /// User-facing cleanup result.
    Outcome,
    /// Guided holding-area / put-back screen.
    Holding,
}

impl View {
    /// Short label for the header.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Results => "scan results",
            Self::Discovery => "review / plan",
            Self::Quarantine => "quarantine / restore",
            Self::Sqlite => "sqlite",
            Self::Summary => "cleanup summary",
            Self::Outcome => "cleanup result",
            Self::Holding => "holding area",
        }
    }
}

/// Dashboard state.
#[allow(clippy::struct_excessive_bools)] // independent presentation flags
pub struct App {
    service: Box<dyn ScanService>,
    volumes: Vec<VolumeInfo>,
    default_request: Result<ScanRequest, String>,
    status: ScanStatus,
    session: Option<ScanSession>,
    result: Option<ScanReport>,
    progress: Arc<ScanProgress>,
    selected: usize,
    cancel_requested: bool,
    view: View,
    discovery: DiscoveryState,
    plan: PlanState,
    quarantine: QuarantineState,
    sqlite: SqliteState,
    help_visible: bool,
    welcome: bool,
    advanced: bool,
    awaiting_cleanup_review: bool,
    awaiting_confirmation: bool,
    outcome_shown: bool,
    details_from: Option<View>,
    holding_from: Option<View>,
    notice: Option<String>,
    quit: bool,
}

impl std::fmt::Debug for App {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("App")
            .field("volumes", &self.volumes)
            .field("status", &self.status)
            .field("selected", &self.selected)
            .field("view", &self.view)
            .field("quit", &self.quit)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Create a dashboard in the idle state.
    #[must_use]
    pub fn new(
        service: Box<dyn ScanService>,
        volumes: Vec<VolumeInfo>,
        default_request: Result<ScanRequest, String>,
    ) -> Self {
        Self {
            service,
            volumes,
            default_request,
            status: ScanStatus::Idle,
            session: None,
            result: None,
            progress: Arc::new(ScanProgress::default()),
            selected: 0,
            cancel_requested: false,
            view: View::Overview,
            discovery: DiscoveryState::unavailable(),
            plan: PlanState::unavailable(),
            quarantine: QuarantineState::unavailable(),
            sqlite: SqliteState::empty(),
            help_visible: false,
            welcome: false,
            advanced: false,
            awaiting_cleanup_review: false,
            awaiting_confirmation: false,
            outcome_shown: false,
            details_from: None,
            holding_from: None,
            notice: None,
            quit: false,
        }
    }

    /// Attach cleanup state.
    #[must_use]
    pub fn with_cleanup(mut self, plan: PlanState, quarantine: QuarantineState) -> Self {
        self.plan = plan;
        self.quarantine = quarantine;
        self
    }

    /// Attach SQLite view state.
    #[must_use]
    pub fn with_sqlite(mut self, sqlite: SqliteState) -> Self {
        self.sqlite = sqlite;
        self
    }

    /// SQLite view state.
    #[must_use]
    pub fn sqlite(&self) -> &SqliteState {
        &self.sqlite
    }

    /// Plan state.
    #[must_use]
    pub fn plan(&self) -> &PlanState {
        &self.plan
    }

    /// Plan state, mutably.
    pub fn plan_mut(&mut self) -> &mut PlanState {
        &mut self.plan
    }

    /// Quarantine state.
    #[must_use]
    pub fn quarantine(&self) -> &QuarantineState {
        &self.quarantine
    }

    /// Quarantine state, mutably.
    pub fn quarantine_mut(&mut self) -> &mut QuarantineState {
        &mut self.quarantine
    }

    /// Attach the discovery state.
    #[must_use]
    pub fn with_discovery(mut self, discovery: DiscoveryState) -> Self {
        self.discovery = discovery;
        self
    }

    /// Active view.
    #[must_use]
    pub fn view(&self) -> View {
        self.view
    }

    #[cfg(test)]
    pub fn set_view(&mut self, view: View) {
        self.view = view;
    }

    /// Discovery state.
    #[must_use]
    pub fn discovery(&self) -> &DiscoveryState {
        &self.discovery
    }

    /// Mutable discovery state, for the event loop and tests.
    pub fn discovery_mut(&mut self) -> &mut DiscoveryState {
        &mut self.discovery
    }

    /// Switch to the next view.
    pub fn toggle_view(&mut self) {
        self.view = match self.view {
            View::Overview => View::Results,
            View::Results => View::Discovery,
            View::Discovery => View::Quarantine,
            View::Quarantine if self.sqlite.is_supported() => View::Sqlite,
            View::Quarantine | View::Sqlite | View::Summary | View::Outcome | View::Holding => {
                View::Overview
            }
        };
        if self.view == View::Quarantine {
            self.quarantine.refresh();
        }
        if self.view == View::Sqlite {
            self.sqlite.refresh();
        }
    }

    /// Whether the SQLite maintenance view is available in this build.
    #[must_use]
    pub fn sqlite_supported(&self) -> bool {
        self.sqlite.is_supported()
    }

    /// Whether the keyboard help screen is open.
    #[must_use]
    pub fn help_visible(&self) -> bool {
        self.help_visible
    }

    /// Show the branded welcome screen before the guided workflow.
    pub fn start_welcome(&mut self) {
        self.welcome = true;
        self.advanced = false;
        self.view = View::Overview;
    }

    /// Whether the original five-screen technical UI is active.
    #[must_use]
    pub fn advanced(&self) -> bool {
        self.advanced
    }

    /// Open the original five-screen technical UI.
    pub fn enter_advanced(&mut self) {
        self.welcome = false;
        self.advanced = true;
        self.details_from = None;
        self.view = View::Overview;
        self.notice = None;
    }

    /// Return to the guided flow.
    pub fn enter_guided(&mut self) {
        self.advanced = false;
        self.welcome = false;
        self.details_from = None;
        self.view = View::Overview;
        self.notice = None;
    }

    /// Whether the welcome screen is showing.
    #[must_use]
    pub fn welcome(&self) -> bool {
        self.welcome
    }

    /// Grouped, plain-language cleanup summary from the last discovery.
    #[must_use]
    pub fn cleanup_summary(&self) -> Option<CleanupSummary> {
        self.discovery.report().map(summarize)
    }

    fn start_cleanup_scan(&mut self) {
        if self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
        {
            return;
        }
        self.plan.reset();
        self.discovery.start();
        self.awaiting_cleanup_review = true;
        self.awaiting_confirmation = false;
        self.outcome_shown = false;
        self.view = View::Overview;
        self.notice = None;
    }

    fn start_cleanup_plan(&mut self) {
        let Some(report) = self.discovery.report().cloned() else {
            self.notice = Some("Scan your disk first.".to_owned());
            return;
        };
        let selected = super::cleanup_summary::safe_candidate_ids(&report);
        self.plan.build(&report, Some(&selected));
        self.awaiting_confirmation = true;
        self.outcome_shown = false;
        self.view = View::Summary;
        self.notice = None;
    }

    fn home_primary_action(&mut self) {
        if self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
        {
            return;
        }
        if self.discovery.report().is_some() {
            self.view = View::Summary;
            self.notice = None;
        } else {
            self.start_cleanup_scan();
        }
    }

    fn open_details(&mut self) {
        let from = self.view;
        if self.view == View::Holding {
            self.details_from = Some(View::Holding);
            self.view = View::Quarantine;
            return;
        }
        if self.discovery.report().is_some() {
            self.details_from = Some(from);
            self.view = View::Discovery;
            self.notice = None;
        } else if self.result().is_some() {
            self.details_from = Some(from);
            self.view = View::Results;
            self.notice = None;
        } else {
            self.notice = Some("Scan your disk first to see details.".to_owned());
        }
    }

    fn open_holding(&mut self) {
        if self.view != View::Holding {
            self.holding_from = Some(self.view);
        }
        self.view = View::Holding;
        self.quarantine.refresh();
        self.notice = None;
    }

    /// Whether any item is currently held and can be put back.
    #[must_use]
    pub fn has_held_items(&self) -> bool {
        self.quarantine
            .operations()
            .iter()
            .any(|operation| operation.state == crate::quarantine::OperationState::Quarantined)
    }

    /// Held item count and on-disk bytes.
    #[must_use]
    pub fn held_summary(&self) -> (usize, u64) {
        self.quarantine
            .operations()
            .iter()
            .filter(|operation| operation.state == crate::quarantine::OperationState::Quarantined)
            .fold((0_usize, 0_u64), |(count, bytes), operation| {
                (
                    count.saturating_add(1),
                    bytes.saturating_add(crate::core::scan::primary_bytes(
                        operation.actual_bytes.unwrap_or(operation.expected_bytes),
                        operation.actual_allocated_bytes,
                    )),
                )
            })
    }

    /// Latest user-facing guidance, when an action needs a prerequisite.
    #[must_use]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Volumes shown on the dashboard.
    #[must_use]
    pub fn volumes(&self) -> &[VolumeInfo] {
        &self.volumes
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> &ScanStatus {
        &self.status
    }

    /// Completed scan result, when one exists.
    #[must_use]
    pub fn result(&self) -> Option<&ScanReport> {
        self.result.as_ref()
    }

    /// Live progress counters.
    #[must_use]
    pub fn progress(&self) -> &Arc<ScanProgress> {
        &self.progress
    }

    /// Index of the highlighted directory.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Whether the dashboard should close.
    #[must_use]
    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Whether background work needs periodic redraws.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
            || self.plan.is_executing()
            || self.quarantine.is_restoring()
            || self.quarantine.is_recovering()
            || self.sqlite.is_running()
    }

    /// The request a start action would use.
    ///
    /// # Errors
    ///
    /// Returns the reason recorded at startup when no default request could be
    /// resolved (for example, a missing home directory).
    pub fn default_request(&self) -> Result<&ScanRequest, &str> {
        self.default_request.as_ref().map_err(String::as_str)
    }

    fn join_session(&mut self) {
        if let Some(session) = self.session.take()
            && let Some(handle) = session.handle
        {
            let _ = handle.join();
        }
    }

    /// Start a scan if none is running.
    pub fn start_scan(&mut self) {
        self.notice = None;
        if self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
        {
            return;
        }
        let request = match &self.default_request {
            Ok(request) => request.clone(),
            Err(message) => {
                self.status = ScanStatus::Failed {
                    message: message.clone(),
                };
                return;
            }
        };

        match self.service.start(request) {
            Ok(session) => {
                self.progress = Arc::clone(&session.progress);
                self.result = None;
                self.selected = 0;
                self.cancel_requested = false;
                self.status = ScanStatus::Running {
                    started: Instant::now(),
                };
                self.session = Some(session);
            }
            Err(message) => {
                self.status = ScanStatus::Failed { message };
            }
        }
    }

    /// Request cancellation of the running scan.
    pub fn cancel_scan(&mut self) {
        let Some(session) = &self.session else {
            return;
        };
        if !self.status.is_running() {
            return;
        }
        self.cancel_requested = true;
        session.cancellation.cancel();
        session.progress.mark_cancelled();
    }

    /// Collect finished work without blocking.
    pub fn poll(&mut self) {
        self.discovery.poll();
        self.plan.poll();
        self.quarantine.poll();
        self.sqlite.poll();

        if self.awaiting_cleanup_review && !self.discovery.status().is_running() {
            if self.discovery.report().is_some() {
                self.view = View::Summary;
            }
            self.awaiting_cleanup_review = false;
        }
        if self.awaiting_confirmation && !self.plan.status().is_running() {
            if self.plan.plan().is_some() && !self.plan.is_confirming() {
                self.plan.request_execution();
            }
            self.awaiting_confirmation = false;
        }
        if (self.view == View::Summary || (self.view == View::Overview && !self.advanced))
            && !self.outcome_shown
            && !self.plan.status().is_running()
        {
            let finished = self.plan.report().is_some()
                || (self.plan.plan().is_some() && self.plan.error().is_some());
            if finished {
                self.view = View::Outcome;
                self.outcome_shown = true;
            }
        }

        let received = self
            .session
            .as_ref()
            .map(|session| session.outcome.try_recv());

        match received {
            Some(Ok(Ok(report))) => {
                self.join_session();
                self.status = ScanStatus::Finished {
                    cancelled: report.summary.cancelled,
                };
                self.result = Some(report);
                if self.view == View::Overview {
                    self.view = View::Results;
                }
                self.clamp_selection();
            }
            Some(Ok(Err(message))) => {
                self.join_session();
                self.status = ScanStatus::Failed { message };
            }
            Some(Err(TryRecvError::Disconnected)) => self.join_session(),
            Some(Err(TryRecvError::Empty)) | None => {}
        }
    }

    /// Handle one key press.
    #[allow(clippy::too_many_lines)] // one ordered key dispatch table
    pub fn on_key(&mut self, key: crossterm::event::KeyEvent) {
        use crossterm::event::{KeyCode, KeyModifiers};

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            // First press asks the active run to stop; a second press (or one
            // when idle) closes the dashboard.
            let active = match self.view {
                _ if self.welcome => false,
                View::Overview => {
                    (self.status.is_running() && !self.cancel_requested)
                        || self.plan.is_confirming()
                        || self.plan.is_executing()
                        || self.discovery.status().is_running()
                }
                View::Results => self.status.is_running() && !self.cancel_requested,
                View::Discovery => {
                    self.plan.is_executing()
                        || self.plan.is_confirming()
                        || self.discovery.status().is_running()
                        || self.status.is_running()
                }
                View::Quarantine => self.quarantine.is_confirming_restore(),
                View::Sqlite => self.sqlite.is_running(),
                View::Summary => {
                    self.plan.is_confirming()
                        || self.plan.is_executing()
                        || self.discovery.status().is_running()
                }
                View::Outcome => false,
                View::Holding => {
                    self.quarantine.is_confirming_restore() || self.quarantine.is_restoring()
                }
            };
            if active {
                self.cancel_active();
            } else {
                self.quit = true;
            }
            return;
        }

        if self.help_visible {
            if matches!(key.code, KeyCode::Char('?' | 'q') | KeyCode::Esc) {
                self.help_visible = false;
            }
            return;
        }
        if self.welcome {
            match key.code {
                KeyCode::Enter => {
                    self.welcome = false;
                    self.view = View::Overview;
                }
                KeyCode::Char('?') => self.help_visible = true,
                KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Char('?') {
            self.help_visible = true;
            return;
        }
        if key.code == KeyCode::Esc
            && let Some(return_to) = self.details_from.take()
        {
            self.view = return_to;
            return;
        }
        if !self.advanced && self.view == View::Overview {
            if self.discovery.report().is_some() {
                match key.code {
                    KeyCode::Enter => {
                        if self.plan.is_confirming() {
                            self.notice = Some("Press y to confirm or n to cancel.".to_owned());
                        } else if self.plan.plan().is_some() {
                            self.plan.request_execution();
                        } else {
                            self.start_cleanup_plan();
                        }
                    }
                    KeyCode::Char('y') => self.approve_pending(),
                    KeyCode::Char('n') => self.decline_pending(),
                    KeyCode::Char('s') => self.start_cleanup_scan(),
                    KeyCode::Char('d') => self.open_details(),
                    KeyCode::Char('r') => self.open_holding(),
                    KeyCode::Char('a') => self.enter_advanced(),
                    KeyCode::Char('c') => self.cancel_active(),
                    KeyCode::Char('q') => {
                        if self.plan.is_executing() {
                            self.plan.cancel();
                        } else {
                            self.quit = true;
                        }
                    }
                    _ => {}
                }
            } else {
                match key.code {
                    KeyCode::Enter => self.home_primary_action(),
                    KeyCode::Char('s') => self.start_cleanup_scan(),
                    KeyCode::Char('d') => self.open_details(),
                    KeyCode::Char('r') => self.open_holding(),
                    KeyCode::Char('a') => self.enter_advanced(),
                    KeyCode::Char('c') => self.cancel_active(),
                    KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                    _ => {}
                }
            }
            return;
        }
        if !self.advanced && self.view == View::Summary {
            match key.code {
                KeyCode::Enter => {
                    if self.plan.is_confirming() {
                        self.notice = Some("Press y to confirm or n to cancel.".to_owned());
                    } else if self.plan.plan().is_some() {
                        self.plan.request_execution();
                    } else {
                        self.start_cleanup_plan();
                    }
                }
                KeyCode::Char('y') => self.approve_pending(),
                KeyCode::Char('n') => self.decline_pending(),
                KeyCode::Char('s') if !self.plan.is_confirming() && !self.plan.is_executing() => {
                    self.start_cleanup_scan();
                }
                KeyCode::Char('d') => self.open_details(),
                KeyCode::Char('a') => self.enter_advanced(),
                KeyCode::Char('c') => self.cancel_active(),
                KeyCode::Esc => {
                    if self.plan.is_confirming() || self.plan.is_executing() {
                        self.plan.cancel();
                    } else {
                        self.view = View::Overview;
                    }
                }
                KeyCode::Char('q') => {
                    if self.plan.is_executing() {
                        self.plan.cancel();
                    } else {
                        self.quit = true;
                    }
                }
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Holding {
            match key.code {
                KeyCode::Char('r') => self.quarantine.request_restore(),
                KeyCode::Char('y') => self.quarantine.approve_restore(),
                KeyCode::Char('n') => self.quarantine.decline_restore(),
                KeyCode::Char('j') | KeyCode::Down => self.quarantine.move_selection(1),
                KeyCode::Char('k') | KeyCode::Up => self.quarantine.move_selection(-1),
                KeyCode::Char('d') => self.open_details(),
                KeyCode::Esc => {
                    if self.quarantine.is_confirming_restore() {
                        self.quarantine.decline_restore();
                    } else {
                        self.view = self.holding_from.take().unwrap_or(View::Overview);
                    }
                }
                KeyCode::Char('q') => self.quit = true,
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Outcome {
            match key.code {
                KeyCode::Enter | KeyCode::Esc => {
                    self.plan.reset();
                    self.outcome_shown = false;
                    self.view = View::Overview;
                    self.notice = None;
                }
                KeyCode::Char('r') => self.open_holding(),
                KeyCode::Char('d') => self.open_details(),
                KeyCode::Char('a') => self.enter_advanced(),
                KeyCode::Char('q') => self.quit = true,
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') if self.view == View::Discovery && self.plan.is_executing() => {
                self.plan.cancel();
            }
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('g') if self.advanced => self.enter_guided(),
            KeyCode::Tab => self.toggle_view(),
            KeyCode::Char('d') => {
                if self.result().is_none() {
                    self.notice = Some("Start a read-only scan first (press s).".to_owned());
                    return;
                }
                self.view = View::Discovery;
                self.notice = None;
                if !self.status.is_running() && !self.plan.status().is_running() {
                    self.discovery.start();
                }
            }
            KeyCode::Char('s') if matches!(self.view, View::Overview | View::Results) => {
                self.start_scan();
            }
            KeyCode::Char('c') => self.cancel_active(),
            KeyCode::Char('f') if self.view == View::Discovery => self.discovery.cycle_filter(),
            KeyCode::Char('o') if self.view == View::Discovery => self.discovery.toggle_sort(),
            KeyCode::Char('w') if self.view == View::Discovery => self.discovery.toggle_warnings(),
            KeyCode::Char('p') if self.view == View::Discovery => {
                self.build_plan_from_discovery();
            }
            KeyCode::Char('e') if self.view == View::Discovery && self.plan.plan().is_none() => {
                self.notice = Some("Build a plan first (press p).".to_owned());
            }
            KeyCode::Char('e') if self.view == View::Discovery && self.plan.plan().is_some() => {
                self.plan.request_execution();
            }
            KeyCode::Char('y') => self.approve_pending(),
            KeyCode::Char('n') => self.decline_pending(),
            KeyCode::Char('i') if self.view == View::Quarantine => self.quarantine.toggle_details(),
            KeyCode::Char('r') if self.view == View::Quarantine => {
                self.quarantine.request_restore();
            }
            KeyCode::Char('R') if self.view == View::Quarantine => self.quarantine.recover(),
            KeyCode::Char('u') if self.view == View::Quarantine => self.quarantine.refresh(),
            KeyCode::Char('u') if self.view == View::Sqlite => self.sqlite.refresh(),
            KeyCode::Char('j') | KeyCode::Down => self.move_active_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_active_selection(-1),
            KeyCode::Home => match self.view {
                View::Overview | View::Results => self.selected = 0,
                View::Discovery => self.move_review_selection(-i32::MAX),
                View::Quarantine => self.quarantine.move_selection(-i32::MAX),
                View::Sqlite => self.sqlite.move_selection(-i32::MAX),
                View::Summary | View::Outcome | View::Holding => {}
            },
            KeyCode::End => match self.view {
                View::Overview | View::Results => {
                    self.selected = self.result_rows().saturating_sub(1);
                }
                View::Discovery => self.move_review_selection(i32::MAX),
                View::Quarantine => self.quarantine.move_selection(i32::MAX),
                View::Sqlite => self.sqlite.move_selection(i32::MAX),
                View::Summary | View::Outcome | View::Holding => {}
            },
            _ => {}
        }
    }

    fn cancel_active(&mut self) {
        match self.view {
            View::Overview if self.discovery.report().is_some() => {
                if self.plan.is_confirming() || self.plan.is_executing() {
                    self.plan.cancel();
                } else if self.discovery.status().is_running() {
                    self.discovery.cancel();
                } else {
                    self.cancel_scan();
                }
            }
            View::Overview | View::Results => self.cancel_scan(),
            View::Discovery => {
                if self.plan.is_executing() || self.plan.is_confirming() {
                    self.plan.cancel();
                } else {
                    self.discovery.cancel();
                }
            }
            View::Quarantine | View::Holding => self.quarantine.decline_restore(),
            View::Sqlite | View::Outcome => {}
            View::Summary => {
                if self.plan.is_confirming() || self.plan.is_executing() {
                    self.plan.cancel();
                }
            }
        }
    }

    fn move_active_selection(&mut self, delta: i32) {
        match self.view {
            View::Overview | View::Results => self.move_selection(delta),
            View::Discovery => self.move_review_selection(delta),
            View::Quarantine | View::Holding => self.quarantine.move_selection(delta),
            View::Sqlite => self.sqlite.move_selection(delta),
            View::Summary | View::Outcome => {}
        }
    }

    fn move_review_selection(&mut self, delta: i32) {
        if self.plan.plan().is_some()
            || self.plan.status().is_running()
            || self.plan.is_confirming()
            || self.plan.is_executing()
        {
            self.plan.move_selection(delta);
        } else {
            self.discovery.move_selection(delta);
        }
    }

    fn build_plan_from_discovery(&mut self) {
        if self.status.is_running() || self.discovery.status().is_running() {
            return;
        }
        let Some(report) = self.discovery.report() else {
            self.notice = Some("Find cleanup candidates first (press d).".to_owned());
            return;
        };
        tracing::debug!(
            candidates = report.candidates.len(),
            "building plan from discovery report"
        );
        self.notice = None;
        self.plan.build(report, None);
        tracing::debug!("plan build started on a worker thread");
        self.view = View::Discovery;
    }

    fn approve_pending(&mut self) {
        match self.view {
            View::Discovery | View::Summary
                if self.plan.is_confirming()
                    && !self.status.is_running()
                    && !self.discovery.status().is_running() =>
            {
                self.plan.approve();
            }
            View::Quarantine if self.quarantine.is_confirming_restore() => {
                self.quarantine.approve_restore();
            }
            _ => {}
        }
    }

    fn decline_pending(&mut self) {
        match self.view {
            View::Discovery | View::Summary => self.plan.cancel(),
            View::Quarantine => self.quarantine.decline_restore(),
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let rows = self.result_rows();
        if rows == 0 {
            self.selected = 0;
            return;
        }
        let next = i64::try_from(self.selected).unwrap_or(0) + i64::from(delta);
        let last = i64::try_from(rows - 1).unwrap_or(0);
        self.selected = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }

    fn clamp_selection(&mut self) {
        let rows = self.result_rows();
        self.selected = self.selected.min(rows.saturating_sub(1));
    }

    /// Number of rows the directory list currently shows.
    #[must_use]
    pub fn result_rows(&self) -> usize {
        self.result
            .as_ref()
            .map_or(0, |report| report.summary.top_directories.len())
    }

    /// Path of the highlighted directory, when one is highlighted.
    #[must_use]
    pub fn selected_path(&self) -> Option<&PathBuf> {
        self.result
            .as_ref()
            .and_then(|report| report.summary.top_directories.get(self.selected))
            .map(|directory| &directory.path)
    }

    /// Phase reported by the live progress tracker.
    #[must_use]
    pub fn progress_phase(&self) -> ScanPhase {
        self.progress.snapshot().phase
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::{App, ScanOutcome, ScanService, ScanSession, ScanStatus, View};
    use crate::core::scan::{
        CancellationToken, DirectorySummary, ProgressSink, ScanRequest, ScanSummary,
    };
    use crate::platform::VolumeInfo;
    use crate::report::ScanReport;
    use crate::tui::progress::{ProgressTracker, ScanProgress};

    /// Service stub: records requests and exposes the sender the test drives.
    #[derive(Debug)]
    struct FakeService {
        fail_with: Option<String>,
        requests: Mutex<Vec<ScanRequest>>,
        sender: Mutex<Option<Sender<ScanOutcome>>>,
        token: Mutex<Option<CancellationToken>>,
        progress: Arc<ScanProgress>,
    }

    impl FakeService {
        fn new() -> Self {
            Self {
                fail_with: None,
                requests: Mutex::new(Vec::new()),
                sender: Mutex::new(None),
                token: Mutex::new(None),
                progress: Arc::new(ScanProgress::default()),
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                fail_with: Some(message.to_owned()),
                ..Self::new()
            }
        }

        fn complete(&self, report: ScanReport) {
            let sender = self
                .sender
                .lock()
                .expect("lock")
                .take()
                .expect("scan should have started");
            sender.send(Ok(report)).expect("send outcome");
        }

        fn fail_scan(&self, message: &str) {
            let sender = self
                .sender
                .lock()
                .expect("lock")
                .take()
                .expect("scan should have started");
            sender.send(Err(message.to_owned())).expect("send outcome");
        }

        fn cancellation(&self) -> CancellationToken {
            self.token
                .lock()
                .expect("lock")
                .clone()
                .expect("scan should have started")
        }

        fn request_count(&self) -> usize {
            self.requests.lock().expect("lock").len()
        }

        fn emit(&self, event: crate::core::scan::ScanEvent<'_>) {
            ProgressTracker::new(Arc::clone(&self.progress)).on_event(event);
        }
    }

    impl ScanService for FakeService {
        fn start(&self, request: ScanRequest) -> Result<ScanSession, String> {
            if let Some(message) = &self.fail_with {
                return Err(message.clone());
            }
            self.requests.lock().expect("lock").push(request);

            let (sender, receiver) = std::sync::mpsc::channel();
            *self.sender.lock().expect("lock") = Some(sender);

            let cancellation = CancellationToken::new();
            *self.token.lock().expect("lock") = Some(cancellation.clone());

            Ok(ScanSession {
                progress: Arc::clone(&self.progress),
                cancellation,
                outcome: receiver,
                handle: None,
            })
        }
    }

    fn temp_request() -> ScanRequest {
        ScanRequest::new(std::env::temp_dir())
    }

    fn report(cancelled: bool, directories: &[(&str, u64)]) -> ScanReport {
        let mut summary = ScanSummary::empty(&temp_request());
        summary.cancelled = cancelled;
        summary.files = 3;
        summary.directories = u64::try_from(directories.len()).unwrap_or(0) + 1;
        summary.apparent_bytes = directories.iter().map(|(_, size)| size).sum();
        summary.top_directories = directories
            .iter()
            .map(|(path, size)| DirectorySummary {
                path: PathBuf::from(path),
                depth: 1,
                apparent_bytes: *size,
                allocated_bytes: Some(*size),
                files: 1,
                directories: 0,
            })
            .collect();
        ScanReport {
            summary,
            volumes: Vec::new(),
        }
    }

    fn volume() -> VolumeInfo {
        VolumeInfo {
            root: PathBuf::from("/"),
            name: Some("/dev/root".to_owned()),
            fs_type: Some("ext4".to_owned()),
            total_bytes: 1_000,
            free_bytes: 400,
            available_bytes: 300,
            used_bytes: 600,
            read_only: false,
            removable: None,
        }
    }

    fn app_with(fake: &Arc<FakeService>) -> App {
        App::new(
            Box::new(Arc::clone(fake)),
            vec![volume()],
            Ok(temp_request()),
        )
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn welcome_starts_without_scanning_and_enter_opens_overview() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_welcome();
        assert!(app.welcome());
        assert_eq!(app.view(), View::Overview);
        assert_eq!(app.status(), &ScanStatus::Idle);
        assert_eq!(fake.request_count(), 0, "welcome must not scan");

        app.on_key(key(KeyCode::Enter));
        assert!(!app.welcome());
        assert_eq!(app.view(), View::Overview);
        assert_eq!(fake.request_count(), 0, "enter opens Overview, not a scan");
        assert!(app.result().is_none());
    }

    #[test]
    fn welcome_enter_keeps_the_advanced_tab_workflow() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_welcome();
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.view(), View::Overview);
        app.on_key(key(KeyCode::Char('a')));
        assert!(app.advanced());
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view(), View::Results);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view(), View::Discovery);
        assert_eq!(fake.request_count(), 0);
    }

    #[test]
    fn welcome_help_uses_the_existing_help_overlay() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_welcome();
        app.on_key(key(KeyCode::Char('?')));
        assert!(app.help_visible());
        assert!(app.welcome(), "help overlays the welcome screen");
        app.on_key(key(KeyCode::Esc));
        assert!(!app.help_visible());
        assert!(app.welcome());
    }

    #[test]
    fn welcome_quit_and_unknown_keys_do_not_touch_data() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_welcome();
        app.on_key(key(KeyCode::Char('x')));
        assert!(app.welcome());
        assert!(!app.should_quit());
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit());
        assert_eq!(fake.request_count(), 0);
    }

    #[test]
    fn starts_idle_with_volumes() {
        let fake = Arc::new(FakeService::new());
        let app = app_with(&fake);
        assert_eq!(app.status(), &ScanStatus::Idle);
        assert_eq!(app.volumes().len(), 1);
        assert!(app.result().is_none());
        assert!(!app.should_quit());
    }

    #[test]
    fn starting_a_scan_moves_to_running() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        assert!(app.status().is_running());
        assert_eq!(app.status().label(), "scanning");
        assert_eq!(fake.request_count(), 1);
    }

    #[test]
    fn progress_snapshot_is_readable_while_running() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();

        fake.emit(crate::core::scan::ScanEvent::FileProcessed {
            path: std::path::Path::new("/tmp/f"),
            apparent_bytes: 7,
            allocated_bytes: Some(4),
        });

        let snapshot = app.progress().snapshot();
        assert_eq!(snapshot.files, 1);
        assert_eq!(snapshot.apparent_bytes, 7);
        assert_eq!(snapshot.phase, crate::tui::progress::ScanPhase::Running);
    }

    #[test]
    fn completion_stores_the_result() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        fake.complete(report(false, &[("/a", 10), ("/b", 20)]));
        app.poll();

        assert_eq!(app.status().label(), "complete");
        assert_eq!(app.result_rows(), 2);
        assert_eq!(app.result().expect("result").summary.files, 3);
        assert_eq!(
            app.selected_path().map(PathBuf::as_path),
            Some(std::path::Path::new("/a"))
        );
    }

    #[test]
    fn cancellation_is_forwarded_and_reported() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();

        app.on_key(key(KeyCode::Char('c')));
        assert!(fake.cancellation().is_cancelled());
        assert_eq!(
            app.progress_phase(),
            crate::tui::progress::ScanPhase::Cancelled
        );

        fake.complete(report(true, &[]));
        app.poll();
        assert_eq!(app.status().label(), "cancelled");
        assert!(app.result().expect("result").summary.cancelled);
    }

    #[test]
    fn a_failed_scan_is_reported_as_failed() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        fake.fail_scan("scanner exploded");
        app.poll();

        assert_eq!(
            app.status(),
            &ScanStatus::Failed {
                message: "scanner exploded".to_owned()
            }
        );
    }

    #[test]
    fn a_service_that_cannot_start_is_reported_as_failed() {
        let fake = Arc::new(FakeService::failing("no scan for you"));
        let mut app = app_with(&fake);
        app.start_scan();
        assert_eq!(app.status().label(), "failed");
    }

    #[test]
    fn missing_default_request_is_reported_instead_of_panicking() {
        let mut app = App::new(
            Box::new(Arc::new(FakeService::new())),
            Vec::new(),
            Err("HOME is not set".to_owned()),
        );
        app.start_scan();
        assert!(matches!(app.status(), ScanStatus::Failed { .. }));
    }

    #[test]
    fn starting_twice_does_not_start_two_scans() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        app.on_key(key(KeyCode::Char('s')));
        assert_eq!(fake.request_count(), 1);
    }

    #[test]
    fn quit_keys_close_the_dashboard() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit());

        let mut app = app_with(&fake);
        app.on_key(key(KeyCode::Esc));
        assert!(app.should_quit());
    }

    #[test]
    fn ctrl_c_cancels_a_running_scan_then_quits_when_idle() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();

        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        app.on_key(ctrl_c);
        assert!(fake.cancellation().is_cancelled());
        assert!(!app.should_quit(), "first ctrl-c cancels, not quits");

        app.on_key(ctrl_c);
        assert!(app.should_quit());
    }

    #[test]
    fn navigation_stays_within_bounds() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        fake.complete(report(false, &[("/a", 1), ("/b", 2), ("/c", 3)]));
        app.poll();

        assert_eq!(app.selected(), 0);
        app.on_key(key(KeyCode::Char('k')));
        assert_eq!(app.selected(), 0, "cannot move above the first row");

        app.on_key(key(KeyCode::Char('j')));
        app.on_key(key(KeyCode::Char('j')));
        assert_eq!(app.selected(), 2);
        assert_eq!(
            app.selected_path()
                .map(|path| path.to_string_lossy().into_owned()),
            Some("/c".to_owned())
        );

        app.on_key(key(KeyCode::Char('j')));
        assert_eq!(app.selected(), 2, "cannot move past the last row");

        app.on_key(key(KeyCode::End));
        assert_eq!(app.selected(), 2);
        app.on_key(key(KeyCode::Home));
        assert_eq!(app.selected(), 0);
    }

    #[test]
    fn a_new_scan_clears_the_previous_result() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.start_scan();
        fake.complete(report(false, &[("/a", 1)]));
        app.poll();
        assert!(app.result().is_some());

        app.start_scan();
        assert!(app.result().is_none());
    }

    #[test]
    fn help_is_modal_and_q_closes_help_before_quitting() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.on_key(key(KeyCode::Char('?')));
        assert!(app.help_visible());
        app.on_key(key(KeyCode::Char('q')));
        assert!(!app.help_visible());
        assert!(!app.should_quit());
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit());
    }

    #[test]
    fn tab_toggles_views() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.enter_advanced();
        assert_eq!(app.view(), View::Overview);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view(), View::Results);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view(), View::Discovery);
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.view(), View::Quarantine);
        app.on_key(key(KeyCode::Tab));
        if app.sqlite_supported() {
            assert_eq!(app.view(), View::Sqlite);
            app.on_key(key(KeyCode::Tab));
        }
        assert_eq!(app.view(), View::Overview);
    }

    #[test]
    fn discovery_key_switches_view_and_attempts_a_run() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.on_key(key(KeyCode::Char('d')));
        assert_eq!(app.view(), View::Overview);
        assert!(app.notice().is_some(), "scan prerequisite is explained");

        app.start_scan();
        fake.complete(report(false, &[("/a", 1)]));
        app.poll();
        app.on_key(key(KeyCode::Char('d')));
        assert_eq!(app.view(), View::Discovery);
        // The default discovery state is unavailable in this fixture, so the
        // attempt is reported rather than silently ignored.
        assert_eq!(app.discovery().status().label(), "failed");
    }

    #[test]
    fn scan_key_is_ignored_in_the_discovery_view() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.toggle_view();
        app.toggle_view();
        assert_eq!(app.view(), View::Discovery);
        app.on_key(key(KeyCode::Char('s')));
        assert_eq!(app.status(), &ScanStatus::Idle);
        assert_eq!(fake.request_count(), 0);
    }

    #[test]
    fn navigation_without_results_is_harmless() {
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.on_key(key(KeyCode::Char('j')));
        assert_eq!(app.selected(), 0);
        assert!(app.selected_path().is_none());
    }
}
