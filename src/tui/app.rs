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

use super::agent::{
    AgentJob, AgentRunState, AgentService, AiSettingsState, AiSetupState, SettingsEffect,
    SetupAction, UnavailableAgentService,
};
use super::cleanup::{PlanState, QuarantineState};
use super::cleanup_summary::{
    CleanupGroup, CleanupSummary, approved_review_totals, category_rows,
    review_candidate_ids_for_groups, safe_candidate_ids_for_groups, selected_totals, summarize,
};
use super::discovery::DiscoveryState;
#[cfg(all(target_os = "linux", feature = "sqlite"))]
use super::opencode::{OpenCodeState, Phase as OpenCodePhase};
use super::progress::{ProgressTracker, ScanPhase, ScanProgress};
use super::sqlite::SqliteState;
use crate::agent::config::{AiSettings, RunSummary, SetupState};
use crate::agent::report::AgentReport;
use crate::metadata::{Config as FileConfig, MetadataPaths, State as FileState};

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

/// Why a finished plan build produced no plan (empty or error).
///
/// Shown on a dedicated screen instead of silently returning to the
/// review screen. Selection and approvals are preserved behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanFailure {
    /// Human-readable message (planner error text, or the empty-plan explanation).
    pub message: String,
    /// Discovery-measured bytes the user had selected for this attempt.
    pub selected_bytes: u64,
    /// Bytes the planner excluded, at scan-time measurement.
    pub excluded_bytes: u64,
    /// Plain-language exclusion reasons with counts.
    pub excluded_summary: Vec<String>,
    /// One entry per excluded selected candidate (path, reason, scan bytes).
    pub items: Vec<(String, String, u64)>,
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

/// Why the `OpenCode` database is not currently verified as safe.
///
/// `None` means the safety probe positively proved the database is safe.
/// Any `Some` means mutation must stay blocked, including [`Self::Checking`]
/// and [`Self::Unverified`], so an unknown state is never read as safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenCodeBlocked {
    /// A fresh check has started and has not reported yet.
    Checking,
    /// An `OpenCode` process is alive.
    ProcessRunning,
    /// Another process has the database, WAL or SHM file open.
    BackgroundProcess,
    /// SQLite reports a lock on the database files.
    DatabaseLocked,
    /// A rollback journal is present.
    JournalPresent,
    /// The probe could not inspect everything it needs.
    Unverified,
}

impl OpenCodeBlocked {
    /// Short label for a category row.
    #[must_use]
    pub fn label(self, wide: bool) -> &'static str {
        match self {
            Self::Checking => {
                if wide {
                    "Checking whether OpenCode is fully closed"
                } else {
                    "Checking"
                }
            }
            Self::ProcessRunning => {
                if wide {
                    "OpenCode is running — kept safe"
                } else {
                    "Running"
                }
            }
            Self::BackgroundProcess => {
                if wide {
                    "In use — a background process has the database open"
                } else {
                    "In use"
                }
            }
            Self::DatabaseLocked => {
                if wide {
                    "The database is still locked"
                } else {
                    "Locked"
                }
            }
            Self::JournalPresent => {
                if wide {
                    "A recovery journal is still present"
                } else {
                    "Recovery pending"
                }
            }
            Self::Unverified => {
                if wide {
                    "Could not verify — see details"
                } else {
                    "Could not verify"
                }
            }
        }
    }

    /// One plain-language sentence for the Why/details panel.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Checking => "Checking whether OpenCode is fully closed.",
            Self::ProcessRunning => "OpenCode is still running. Close it, then check again.",
            Self::BackgroundProcess => "A background process is still using the database.",
            Self::DatabaseLocked => "The database is still locked.",
            Self::JournalPresent => {
                "A recovery journal is still present. The database may not have closed cleanly."
            }
            Self::Unverified => "CleanForge could not verify that the database is safe.",
        }
    }
}

/// State of the authoritative safety probe for the `OpenCode` database.
///
/// Keeping "not checked yet" distinct from "checked and safe" is what lets the
/// dashboard say nothing before a probe and confirm the result after one,
/// instead of claiming a database state it never observed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OpenCodeProbe {
    /// No check has finished yet.
    #[default]
    Unchecked,
    /// A check is in flight on a worker thread.
    Running,
    /// A check finished; `None` means the probe proved the database safe.
    Checked(Option<OpenCodeBlocked>),
}

/// Read-only `OpenCode` database status.
///
/// `blocked()` is the single source of truth: it is `None` only before a probe
/// runs, and a finished probe either names a specific blocker or reports the
/// database as proven safe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenCodeStatus {
    /// SQLite maintenance is compiled in.
    pub supported: bool,
    /// A database path was resolved.
    pub available: bool,
    /// Outcome of the authoritative safety probe.
    pub probe: OpenCodeProbe,
    /// Database file size when available.
    pub size: Option<u64>,
}

impl OpenCodeStatus {
    /// The blocker to show, or `None` when nothing has been checked yet.
    #[must_use]
    pub fn blocked(&self) -> Option<OpenCodeBlocked> {
        match self.probe {
            OpenCodeProbe::Running => Some(OpenCodeBlocked::Checking),
            OpenCodeProbe::Checked(blocked) => blocked,
            OpenCodeProbe::Unchecked => None,
        }
    }

    /// Whether the database exists and a probe is not already answering.
    ///
    /// A recheck is offered once there is something to check, including after
    /// a clean result: `OpenCode` can start again, so the verdict can change.
    #[must_use]
    pub fn recheckable(&self) -> bool {
        self.available && !self.is_checking()
    }

    /// Whether a probe is currently in flight.
    #[must_use]
    pub fn is_checking(&self) -> bool {
        matches!(self.probe, OpenCodeProbe::Running)
    }

    /// Whether a probe has finished and produced a verdict.
    #[must_use]
    pub fn is_checked(&self) -> bool {
        matches!(self.probe, OpenCodeProbe::Checked(_))
    }

    /// Whether the finished probe positively proved the database safe.
    #[must_use]
    pub fn is_proven_safe(&self) -> bool {
        matches!(self.probe, OpenCodeProbe::Checked(None))
    }
}

/// Classify a finished safety probe into a specific blocked condition.
///
/// Returns `None` only when the probe positively proved the database safe.
/// Every other combination — including an incomplete probe that found nothing
/// else — stays blocked as [`OpenCodeBlocked::Unverified`], so an unknown
/// state is never read as safe.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[must_use]
fn classify_opencode_access(report: &crate::sqlite::AccessReport) -> Option<OpenCodeBlocked> {
    if report.safe_for_mutation() {
        return None;
    }
    if report.opencode_running {
        return Some(OpenCodeBlocked::ProcessRunning);
    }
    if !report.locks.is_empty() {
        return Some(OpenCodeBlocked::DatabaseLocked);
    }
    if report.journal_present {
        return Some(OpenCodeBlocked::JournalPresent);
    }
    if report
        .reasons
        .iter()
        .any(|reason| reason.contains("open handle"))
    {
        return Some(OpenCodeBlocked::BackgroundProcess);
    }
    Some(OpenCodeBlocked::Unverified)
}

/// One in-flight background safety probe.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
struct OpenCodeCheck {
    receiver: std::sync::mpsc::Receiver<crate::sqlite::AccessReport>,
    handle: Option<std::thread::JoinHandle<()>>,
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
    /// User-facing review and selection screen.
    Review,
    /// Plain-language "Why is this here?" panel.
    Why,
    /// Guided `OpenCode` project/session cleanup.
    OpenCode,
    /// User-facing cleanup result.
    Outcome,
    /// Guided holding-area / put-back screen.
    Holding,
    /// AI connection, model and credential settings.
    AiSettings,
    /// AI investigation progress and structured result.
    Agent,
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
            Self::Review => "review cleanup",
            Self::Why => "why this is here",
            Self::OpenCode => "opencode cleanup",
            Self::Outcome => "recovery summary",
            Self::Holding => "holding area",
            Self::AiSettings => "ai settings",
            Self::Agent => "ai investigation",
        }
    }
}

/// Identity of a discovery report for summary caching.
type SummaryCacheKey = (PathBuf, usize, u64, bool);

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
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    opencode: OpenCodeState,
    help_visible: bool,
    welcome: bool,
    advanced: bool,
    awaiting_cleanup_review: bool,
    awaiting_confirmation: bool,
    /// Selected bytes (discovery measurement) for the in-flight plan build.
    pending_plan_bytes: u64,
    /// Finished build with no plan: shown instead of silently returning
    /// to Review.
    plan_failure: Option<PlanFailure>,
    /// Failure screen shows full paths (technical view) when true.
    plan_failure_paths: bool,
    /// Outcome screen shows per-item execution details when true.
    outcome_details: bool,
    outcome_shown: bool,
    details_from: Option<View>,
    holding_from: Option<View>,
    selected_groups: std::collections::BTreeSet<CleanupGroup>,
    /// Class B: candidate ids the user explicitly approved for cleanup
    /// review after seeing their evidence. Empty by default; approval
    /// never makes a candidate planning-eligible on its own — the
    /// planner revalidates it like everything else.
    approved_review_ids: std::collections::BTreeSet<String>,
    review_cursor: usize,
    opencode_status: OpenCodeStatus,
    /// Safety-storage location resolved when the holding area opens:
    /// (payload root, same filesystem as the scan root). Computed on
    /// open, never per frame.
    quarantine_location: Option<(PathBuf, bool)>,
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    opencode_check: Option<OpenCodeCheck>,
    opencode_reasons: Vec<String>,
    notice: Option<String>,
    quit: bool,
    ai: AiSettings,
    ai_setup: Option<AiSetupState>,
    ai_settings_screen: AiSettingsState,
    agent: AgentRunState,
    agent_service: Box<dyn AgentService>,
    metadata_paths: Option<MetadataPaths>,
    pending_ai_check: bool,
    ai_return_view: View,
    agent_review_cached: Option<bool>,
    summary_cache: std::cell::RefCell<Option<(SummaryCacheKey, CleanupSummary)>>,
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

/// Extract absolute-path tokens mentioned in finding text (bounded).
fn absolute_path_tokens(title: &str, detail: &str, evidence: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut scan = |text: &str| {
        for token in text.split_whitespace() {
            let cleaned = token.trim_matches(|c: char| {
                matches!(c, ',' | ';' | ':' | ')' | '(' | '"' | '\'' | '`')
            });
            if cleaned.starts_with('/')
                && let Ok(path) = cleaned.parse::<PathBuf>()
                && !out.contains(&path)
            {
                out.push(path);
            }
        }
    };
    scan(title);
    scan(detail);
    for line in evidence {
        scan(line);
    }
    out.truncate(16);
    out
}

/// Deterministic category/source for a validated AI finding directory.
fn classify_registered(
    name: &str,
    path: &std::path::Path,
) -> (
    crate::core::candidate::CandidateCategory,
    crate::core::candidate::CandidateSource,
) {
    use crate::core::candidate::{CandidateCategory, CandidateSource};
    let haystack = format!("{} {}", name, path.to_string_lossy()).to_ascii_lowercase();
    if haystack.contains("/tmp") || haystack.contains("temporary") {
        (CandidateCategory::Temp, CandidateSource::TempDirectories)
    } else if haystack.contains("playwright")
        || haystack.contains("test-result")
        || haystack.contains("test_result")
        || haystack.contains("appimage")
        || haystack.contains("squashfs")
        || haystack.contains("cache")
    {
        (CandidateCategory::Cache, CandidateSource::UserCache)
    } else if haystack.contains("node_modules") || haystack.contains("build") {
        (CandidateCategory::NodeBuild, CandidateSource::NodeArtifacts)
    } else {
        (
            CandidateCategory::LargeDirectory,
            CandidateSource::LargeDirectories,
        )
    }
}

fn truncate_title(title: &str) -> String {
    title.chars().take(120).collect()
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
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            opencode: OpenCodeState::unavailable(),
            help_visible: false,
            welcome: false,
            advanced: false,
            awaiting_cleanup_review: false,
            awaiting_confirmation: false,
            pending_plan_bytes: 0,
            plan_failure: None,
            plan_failure_paths: false,
            outcome_details: false,
            outcome_shown: false,
            details_from: None,
            holding_from: None,
            selected_groups: std::collections::BTreeSet::new(),
            approved_review_ids: std::collections::BTreeSet::new(),
            review_cursor: 0,
            opencode_status: OpenCodeStatus::default(),
            quarantine_location: None,
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            opencode_check: None,
            opencode_reasons: Vec::new(),
            notice: None,
            quit: false,
            ai: AiSettings::default(),
            ai_setup: None,
            ai_settings_screen: AiSettingsState::new(),
            agent: AgentRunState::new(),
            agent_service: Box::new(UnavailableAgentService),
            metadata_paths: None,
            pending_ai_check: false,
            ai_return_view: View::Overview,
            agent_review_cached: None,
            summary_cache: std::cell::RefCell::new(None),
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
        self.refresh_opencode_status();
        self
    }

    /// Attach the AI service, metadata paths and persisted AI preferences.
    #[must_use]
    pub fn with_ai(
        mut self,
        service: Box<dyn AgentService>,
        paths: MetadataPaths,
        ai: AiSettings,
    ) -> Self {
        self.agent_service = service;
        self.metadata_paths = Some(paths);
        self.ai = ai;
        self.ai_settings_screen.sync_model(&self.ai.selected_model);
        self
    }

    /// Whether an investigation could start right now: preferences ready
    /// and a credential actually stored.
    #[must_use]
    pub fn ai_connected(&self) -> bool {
        self.ai.is_ready() && self.agent_service.credential_available()
    }

    /// Whether the deterministic planner actually has reviewable items.
    ///
    /// The agent result screen only advertises its review action when
    /// this holds; AI findings alone never make it true.
    #[must_use]
    pub fn review_available(&self) -> bool {
        self.cleanup_summary()
            .is_some_and(|summary| summary.has_safe_items() || summary.review_items > 0)
    }

    /// Cached planner-review availability for the finished agent screen.
    ///
    /// Computed once when a run finishes: recomputing it per frame would
    /// re-summarise every discovery candidate on every keypress.
    #[must_use]
    pub fn agent_review_ready(&self) -> bool {
        self.agent_review_cached
            .unwrap_or_else(|| self.review_available())
    }

    /// Root the deterministic scan measured (discovery report first).
    fn scan_root(&self) -> Option<PathBuf> {
        self.discovery()
            .report()
            .map(|report| report.root.clone())
            .or_else(|| {
                self.default_request()
                    .ok()
                    .map(|request| request.root.clone())
            })
    }

    /// Measured disk usage for the volume containing the scan root.
    fn disk_usage_for_scan(&self) -> Option<crate::agent::ui_spec::DiskUsage> {
        let root = self.scan_root()?;
        let volume = self
            .volumes
            .iter()
            .filter(|volume| volume.total_bytes > 0 && root.starts_with(&volume.root))
            .max_by_key(|volume| volume.root.components().count())?;
        crate::agent::ui_spec::DiskUsage::from_volume(
            &volume.root,
            volume.used_bytes,
            volume.total_bytes,
            volume.available_bytes,
        )
    }

    /// Whether the OpenCode maintenance flow can be opened (a database
    /// was resolved for this build).
    #[must_use]
    pub fn opencode_maintenance_available(&self) -> bool {
        self.sqlite.database().is_some()
    }

    /// Whether a credential is stored (independent of model choice and
    /// of any single model's availability).
    #[must_use]
    pub fn credential_saved(&self) -> bool {
        self.agent_service.credential_available()
    }

    /// Persisted AI preferences.
    #[must_use]
    pub fn ai(&self) -> &AiSettings {
        &self.ai
    }

    /// Setup wizard state, when the wizard is open.
    #[must_use]
    pub fn ai_setup(&self) -> Option<&AiSetupState> {
        self.ai_setup.as_ref()
    }

    /// AI settings screen state.
    #[must_use]
    pub fn ai_settings_screen(&self) -> &AiSettingsState {
        &self.ai_settings_screen
    }

    /// Agent run state.
    #[must_use]
    pub fn agent_run(&self) -> &AgentRunState {
        &self.agent
    }

    /// Agent run state, mutably (tests).
    #[cfg(test)]
    pub(crate) fn agent_run_mut(&mut self) -> &mut AgentRunState {
        &mut self.agent
    }

    /// Whether the first-run wizard should open next.
    #[must_use]
    pub fn ai_setup_needed(&self) -> bool {
        self.ai.setup == SetupState::NotStarted && self.ai_setup.is_none()
    }

    /// Open the setup wizard (first run or reopened from settings).
    pub fn start_ai_setup(&mut self) {
        if self.ai_setup.is_none() {
            self.welcome = false;
            self.ai_setup = Some(AiSetupState::new(
                &self.ai.selected_model.clone(),
                self.ai.setup != SetupState::NotStarted,
            ));
        }
    }

    fn persist_ai(&self) {
        let Some(paths) = &self.metadata_paths else {
            return;
        };
        let mut config = FileConfig::load(&paths.config())
            .map(|(config, _source)| config)
            .unwrap_or_default();
        config.ai = self.ai.clone();
        let _saved = config.save(&paths.config());
    }

    fn persist_agent_run(&self, report: &AgentReport) {
        let Some(paths) = &self.metadata_paths else {
            return;
        };
        let summary = RunSummary {
            run: report.run.get(),
            task: report.task.clone(),
            model: report.model.clone(),
            status: report.status.label().to_owned(),
            steps: report.steps,
            tokens_in: report.usage.tokens.prompt_tokens,
            tokens_out: report.usage.tokens.completion_tokens,
            cost_usd: report.usage.cost.map(|cost| cost.usd),
            cost_source: match report.usage.cost {
                Some(cost) if cost.is_exact() => "provider".to_owned(),
                Some(_) => "estimated".to_owned(),
                None => String::new(),
            },
            duration_ms: report.duration_ms,
            at_unix_ms: report.started_unix_ms,
        };
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |span| {
                u64::try_from(span.as_millis()).unwrap_or(u64::MAX)
            });
        let mut state = FileState::load(&paths.state())
            .ok()
            .flatten()
            .unwrap_or_else(|| FileState::new(now_ms));
        state.last_agent_run = Some(summary);
        let _saved = state.save(&paths.state());
    }

    fn open_ai_settings(&mut self) {
        self.ai_return_view = self.view;
        self.ai_settings_screen.sync_model(&self.ai.selected_model);
        self.view = View::AiSettings;
        self.notice = None;
    }

    /// "Check My Computer": deterministic scan first, then one AI run.
    ///
    /// The scan always runs without AI. When it finishes, the AI
    /// investigation starts if a model is connected; otherwise the user
    /// gets a clear connect prompt instead of a silent nothing.
    fn start_ai_check(&mut self) {
        if self.agent.is_running() {
            self.view = View::Agent;
            self.notice = None;
            return;
        }
        if self.discovery.status().is_running() || self.status.is_running() {
            self.pending_ai_check = true;
            self.notice = Some("The AI check will start when the scan finishes.".to_owned());
            return;
        }
        if self.discovery.report().is_none() {
            self.pending_ai_check = true;
            self.start_cleanup_scan();
            return;
        }
        self.begin_ai_check_after_scan();
    }

    fn begin_ai_check_after_scan(&mut self) {
        self.awaiting_cleanup_review = false;
        if self.ai.is_ready() && self.agent_service.credential_available() {
            self.start_agent_run();
        } else if self.ai.setup == SetupState::NotStarted {
            self.notice = Some("Connect the AI to investigate these results.".to_owned());
            self.start_ai_setup();
        } else {
            self.notice = Some("Connect the AI to investigate these results.".to_owned());
            self.ai_return_view = View::Overview;
            self.ai_settings_screen.sync_model(&self.ai.selected_model);
            self.view = View::AiSettings;
        }
    }

    /// Register Rust-validated AI findings as review-required candidates.
    /// (helpers below)
    ///
    /// The model only suggests paths in prose evidence; Rust re-derives
    /// everything: scope resolution against the run's roots, recursive
    /// measurement, protected-location rejection, ancestor dedup against
    /// existing candidates, and a minimum meaningful size. Registered
    /// candidates are **review-required only** — never planning-eligible
    /// — so the planner's existing eligibility rules still decide, and
    /// unknown content can never become safe by model suggestion.
    #[allow(clippy::too_many_lines)] // one ordered validation pipeline per finding
    fn register_ai_findings(&mut self, report: &crate::agent::report::AgentReport) {
        use crate::core::candidate::{
            Candidate, CandidateConfidence, CandidateDraft, CandidateRisk, CleanupEligibility,
            Evidence, EvidenceKind,
        };
        const MIN_REGISTER_BYTES: u64 = 10 * 1024 * 1024;
        const MAX_REGISTERED: usize = 8;

        let Some(scan_root) = self.scan_root() else {
            return;
        };
        let mut roots = vec![scan_root];
        if let Ok(tmp) = std::env::temp_dir().canonicalize()
            && !roots.iter().any(|root| tmp.starts_with(root))
        {
            roots.push(tmp);
        }
        let canonical_roots: Vec<PathBuf> = roots
            .iter()
            .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()))
            .collect();
        let existing: Vec<PathBuf> = self
            .discovery()
            .report()
            .map(|current| {
                current
                    .candidates
                    .iter()
                    .map(|candidate| candidate.path().to_path_buf())
                    .collect()
            })
            .unwrap_or_default();

        let mut registered: Vec<Candidate> = Vec::new();
        let mut taken: Vec<PathBuf> = Vec::new();
        for finding in &report.findings {
            if registered.len() >= MAX_REGISTERED {
                break;
            }
            if finding.status == crate::agent::report::FindingStatus::CannotVerify
                || finding.evidence.is_empty()
            {
                continue;
            }
            for token in absolute_path_tokens(&finding.title, &finding.detail, &finding.evidence) {
                if registered.len() >= MAX_REGISTERED {
                    break;
                }
                let Ok(canonical) = token.canonicalize() else {
                    continue;
                };
                if !canonical.is_dir()
                    || !canonical_roots
                        .iter()
                        .any(|root| canonical.starts_with(root))
                {
                    continue;
                }
                let name = canonical
                    .file_name()
                    .map(|name| name.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if crate::discovery::verify::is_protected_location(&canonical)
                    || crate::discovery::verify::is_protected_name(&name)
                {
                    continue;
                }
                if existing
                    .iter()
                    .chain(&taken)
                    .any(|known| canonical.starts_with(known) || known.starts_with(&canonical))
                {
                    continue;
                }
                let Some(measured) = crate::agent::tools::diagnostics::measure_tree(&canonical)
                else {
                    continue;
                };
                if measured.truncated || measured.bytes < MIN_REGISTER_BYTES {
                    continue;
                }
                let (category, source) = classify_registered(&name, &canonical);
                let draft = CandidateDraft {
                    path: canonical.clone(),
                    category,
                    source,
                    apparent_size: measured.bytes,
                    allocated_size: None,
                    file_count: Some(measured.files),
                    directory_count: Some(measured.dirs),
                    description: format!(
                        "Found by AI investigation, verified by CleanForge: {}",
                        truncate_title(&finding.title)
                    ),
                    evidence: vec![
                        Evidence::new(
                            EvidenceKind::Structure,
                            "size measured by CleanForge recursive walk",
                        ),
                        Evidence::new(
                            EvidenceKind::Name,
                            "reported by AI investigation with evidence; needs your review",
                        ),
                    ],
                    risk: CandidateRisk::Review,
                    confidence: CandidateConfidence::Medium,
                    eligibility: CleanupEligibility::ReviewRequired,
                };
                if let Ok(mut candidate) = Candidate::build(draft) {
                    // Registration is the promotion evidence: Rust has
                    // scope-validated, protected-checked and fully
                    // re-measured this exact tree, so it is an actionable
                    // review-required candidate — unlike scanner-ranked
                    // large directories, which stay informational hints.
                    candidate.informational = false;
                    taken.push(canonical);
                    registered.push(candidate);
                }
            }
        }
        if !registered.is_empty() {
            self.discovery_mut().register_candidates(registered);
            self.summary_cache.borrow_mut().take();
        }
    }

    fn start_agent_run(&mut self) {
        use std::fmt::Write as _;
        let Some(report) = self.discovery.report().cloned() else {
            self.notice = Some("Scan your disk first.".to_owned());
            return;
        };
        let summary = self.cleanup_summary();
        let mut context = String::new();
        let _ignored = writeln!(context, "Scan root: {}", report.root.display());
        let _ignored = writeln!(
            context,
            "Candidates considered: {}",
            report.candidates.len()
        );
        if let Some(summary) = &summary {
            let _ignored = writeln!(
                context,
                "Safe to review: {} item(s), {} bytes. Needs review: {} item(s). Protected (never touch): {} item(s).",
                summary.safe_items,
                summary.safe_bytes,
                summary.review_items,
                summary.protected_items
            );
            for group in &summary.groups {
                if !group.is_empty() {
                    let _ignored = writeln!(
                        context,
                        "- {}: {} safe item(s) ({} bytes), {} review item(s), {} protected item(s)",
                        group.group.name(),
                        group.safe_items,
                        group.safe_bytes,
                        group.review_items,
                        group.protected_items
                    );
                }
            }
        }
        let task =
            "Investigate what is using space on this computer and explain the largest items."
                .to_owned();
        let job = AgentJob {
            task: task.clone(),
            context,
            model: self.ai.selected_model.clone(),
            model_label: self.ai.model_label().to_owned(),
            has_reviewable_candidates: summary.is_some_and(|summary| summary.has_safe_items()),
            max_tokens_per_request: None,
            pricing: self.ai.pricing(),
            roots: {
                let mut roots = vec![report.root.clone()];
                if let Ok(tmp) = std::env::temp_dir().canonicalize()
                    && !roots.iter().any(|root| tmp.starts_with(root))
                {
                    roots.push(tmp);
                }
                roots
            },
            opencode_database: self.sqlite.database().map(std::path::Path::to_path_buf),
        };
        let model_label = self.ai.model_label().to_owned();
        match self.agent_service.start(job) {
            Ok(session) => {
                self.agent_review_cached = None;
                self.agent.attach(session, &task, &model_label);
                self.view = View::Agent;
                self.notice = None;
            }
            Err(message) => {
                self.notice = Some(message);
            }
        }
    }

    /// Read-only `OpenCode` database status from the existing safety probe.
    #[must_use]
    pub fn opencode_status(&self) -> OpenCodeStatus {
        self.opencode_status
    }

    /// Exact technical reasons from the last safety probe (Details view).
    #[must_use]
    pub fn opencode_reasons(&self) -> &[String] {
        &self.opencode_reasons
    }

    /// Test hook: install a known `OpenCode` status without probing `/proc`.
    #[cfg(all(test, target_os = "linux", feature = "sqlite"))]
    pub(crate) fn set_opencode_probe_for_test(
        &mut self,
        status: OpenCodeStatus,
        reasons: Vec<String>,
    ) {
        self.opencode_status = status;
        self.opencode_reasons = reasons;
    }

    /// Refresh the read-only `OpenCode` status from a fresh background probe.
    ///
    /// The authoritative probe walks `/proc`, so it never runs on the UI
    /// thread: startup and a scan must not stall behind it. Until the worker
    /// reports, the status reads `Checking`.
    fn refresh_opencode_status(&mut self) {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            if self.sqlite.database().is_none() {
                self.opencode_status = OpenCodeStatus {
                    supported: true,
                    available: false,
                    ..OpenCodeStatus::default()
                };
                self.opencode_reasons.clear();
                self.opencode_check = None;
                return;
            }
            // A probe that is already running owns the answer; never race it.
            self.start_opencode_check();
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            self.opencode_status = OpenCodeStatus::default();
            self.opencode_reasons.clear();
        }
    }

    /// Start a fresh background safety probe — the "Check again" action.
    ///
    /// The authoritative probe walks `/proc`, so it runs on a worker thread.
    /// Until it reports, the status stays blocked as `Checking`; a probe that
    /// never reports leaves `Unverified`, never safe.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    fn start_opencode_check(&mut self) {
        if self.opencode_check.is_some() {
            return;
        }
        let Some(database) = self.sqlite.database().map(std::path::Path::to_path_buf) else {
            return;
        };
        self.opencode_status = OpenCodeStatus {
            supported: true,
            available: true,
            probe: OpenCodeProbe::Running,
            size: std::fs::metadata(&database)
                .ok()
                .map(|metadata| metadata.len()),
        };
        self.opencode_reasons.clear();
        let (sender, receiver) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let report = crate::sqlite::proc::check(&database);
            let _ = sender.send(report);
        });
        self.opencode_check = Some(OpenCodeCheck {
            receiver,
            handle: Some(handle),
        });
    }

    /// Collect a finished background safety probe without blocking.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    fn poll_opencode_check(&mut self) {
        let Some(check) = self.opencode_check.as_ref() else {
            return;
        };
        match check.receiver.try_recv() {
            Ok(report) => {
                self.opencode_status.probe =
                    OpenCodeProbe::Checked(classify_opencode_access(&report));
                self.opencode_reasons = report.reasons;
                if let Some(check) = self.opencode_check.take()
                    && let Some(handle) = check.handle
                {
                    let _ = handle.join();
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                // The probe stopped without a result: record a finished but
                // unverifiable check, never a safe one.
                self.opencode_status.probe =
                    OpenCodeProbe::Checked(Some(OpenCodeBlocked::Unverified));
                self.opencode_reasons = vec!["the safety check stopped unexpectedly".to_owned()];
                self.opencode_check = None;
            }
        }
    }

    /// Fresh `Check again` probe for the `OpenCode` database status.
    ///
    /// Runs the authoritative safety probe on a worker thread. Until it
    /// reports, the status reads `Checking`, never safe.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    pub fn check_opencode_again(&mut self) {
        if self.opencode_status.available {
            self.start_opencode_check();
            self.notice = None;
        }
    }

    /// SQLite view state.
    #[must_use]
    pub fn sqlite(&self) -> &SqliteState {
        &self.sqlite
    }

    /// Attach guided `OpenCode` cleanup state.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[must_use]
    pub fn with_opencode(mut self, opencode: OpenCodeState) -> Self {
        self.opencode = opencode;
        self
    }

    /// Guided `OpenCode` cleanup state.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[must_use]
    pub fn opencode(&self) -> &OpenCodeState {
        &self.opencode
    }

    fn open_opencode(&mut self) {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            self.opencode.start_check();
            self.view = View::OpenCode;
            self.notice = None;
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            self.notice = Some("This feature is not included in this version.".to_owned());
        }
    }

    #[allow(clippy::unused_self)]
    fn opencode_busy(&self) -> bool {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            self.opencode.is_busy()
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            false
        }
    }

    /// Plan state.
    #[must_use]
    pub fn plan(&self) -> &PlanState {
        &self.plan
    }

    /// Why the last plan build produced no plan, when shown.
    #[must_use]
    pub fn plan_failure(&self) -> Option<&PlanFailure> {
        self.plan_failure.as_ref()
    }

    /// Whether the failure screen shows full paths.
    #[must_use]
    pub fn plan_failure_paths(&self) -> bool {
        self.plan_failure_paths
    }

    /// Whether the outcome screen shows per-item execution details.
    #[must_use]
    pub fn outcome_details(&self) -> bool {
        self.outcome_details
    }

    /// Whether the last execution attempted items but moved none.
    #[must_use]
    pub fn nothing_was_moved(&self) -> bool {
        self.plan.outcome().is_some_and(|outcome| {
            outcome.report.quarantined() == 0 && !outcome.report.operations.is_empty()
        })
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
            View::Quarantine
            | View::Sqlite
            | View::Summary
            | View::Review
            | View::OpenCode
            | View::Why
            | View::Outcome
            | View::AiSettings
            | View::Agent
            | View::Holding => View::Overview,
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
        // Summarising walks every candidate; rendering calls this per
        // frame, so cache by report identity (root, candidate count,
        // finish time, cancelled flag — a report is immutable once made).
        let report = self.discovery.report()?;
        let key = (
            report.root.clone(),
            report.candidates.len(),
            report.finished_unix_ms,
            report.cancelled,
        );
        if let Ok(cache) = self.summary_cache.try_borrow()
            && let Some((cached_key, summary)) = cache.as_ref()
            && *cached_key == key
        {
            return Some(summary.clone());
        }
        let summary = summarize(report);
        if let Ok(mut cache) = self.summary_cache.try_borrow_mut() {
            *cache = Some((key, summary.clone()));
        }
        Some(summary)
    }

    fn start_cleanup_scan(&mut self) {
        if self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
        {
            return;
        }
        self.plan.reset();
        self.plan_failure = None;
        self.approved_review_ids.clear();
        self.refresh_opencode_status();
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
        let mut selected = safe_candidate_ids_for_groups(&report, &self.selected_groups);
        let approved: Vec<String> = self
            .approved_review_ids
            .iter()
            .filter(|id| {
                report
                    .candidates
                    .iter()
                    .any(|candidate| candidate.id.as_str() == id.as_str())
            })
            .cloned()
            .collect();
        for id in &approved {
            if !selected.contains(id) {
                selected.push(id.clone());
            }
        }
        if selected.is_empty() {
            self.notice = Some(
                "Select a safe category (space), or approve needs-review items (x).".to_owned(),
            );
            return;
        }
        // Snapshot the discovery-measured selected size so a failed
        // build can report selected vs accepted honestly.
        self.pending_plan_bytes = report
            .candidates
            .iter()
            .filter(|candidate| {
                selected
                    .iter()
                    .any(|id| id.as_str() == candidate.id.as_str())
            })
            .fold(0_u64, |total, candidate| {
                total.saturating_add(candidate.primary_size())
            });
        self.plan_failure = None;
        self.plan.build(&report, Some(&selected), &approved);
        self.awaiting_confirmation = true;
        self.outcome_shown = false;
        self.view = View::Review;
        self.notice = None;
    }

    fn init_review_selection(&mut self) {
        self.selected_groups.clear();
        if let Some(summary) = self.cleanup_summary() {
            for group in summary
                .groups
                .iter()
                .filter(|group| group.safe_items > 0 && group.safe_bytes > 0)
            {
                self.selected_groups.insert(group.group);
            }
        }
        self.review_cursor = 0;
    }

    /// Safe category groups currently selected for the next plan.
    #[must_use]
    pub fn selected_groups(&self) -> &std::collections::BTreeSet<CleanupGroup> {
        &self.selected_groups
    }

    /// Current review cursor row.
    #[must_use]
    pub fn review_cursor(&self) -> usize {
        self.review_cursor
    }

    /// Candidate ids the user explicitly approved for cleanup review.
    #[must_use]
    pub fn approved_review_ids(&self) -> &std::collections::BTreeSet<String> {
        &self.approved_review_ids
    }

    /// Whether the row at `index` has any user-approved review items.
    #[must_use]
    pub fn row_review_approved(&self, index: usize) -> bool {
        let (Some(summary), Some(report)) = (self.cleanup_summary(), self.discovery.report())
        else {
            return false;
        };
        let rows = category_rows(&summary);
        let Some(row) = rows.get(index) else {
            return false;
        };
        let groups: std::collections::BTreeSet<CleanupGroup> = row.groups.iter().copied().collect();
        review_candidate_ids_for_groups(report, &groups)
            .iter()
            .any(|id| self.approved_review_ids.contains(id))
    }

    /// Selected safe bytes and item count, plus explicitly approved
    /// needs-review bytes and count.
    #[must_use]
    pub fn selected_totals(&self) -> (u64, usize) {
        let safe = self.cleanup_summary().map_or((0, 0), |summary| {
            selected_totals(&summary, &self.selected_groups)
        });
        let review = self.discovery.report().map_or((0, 0), |report| {
            approved_review_totals(report, &self.approved_review_ids)
        });
        (
            safe.0.saturating_add(review.0),
            safe.1.saturating_add(review.1),
        )
    }

    /// Move the review cursor within the visible category rows.
    pub fn move_review_cursor(&mut self, delta: i32) {
        let rows = self
            .cleanup_summary()
            .map_or(0, |summary| category_rows(&summary).len());
        if rows == 0 {
            self.review_cursor = 0;
            return;
        }
        let next = i64::try_from(self.review_cursor).unwrap_or(0) + i64::from(delta);
        self.review_cursor =
            usize::try_from(next.clamp(0, i64::try_from(rows - 1).unwrap_or(0))).unwrap_or(0);
    }

    /// Toggle the safe category row at `index`.
    pub fn toggle_review_row(&mut self, index: usize) {
        let Some(summary) = self.cleanup_summary() else {
            return;
        };
        let rows = category_rows(&summary);
        let Some(row) = rows.get(index) else {
            return;
        };
        if !row.has_safe() {
            // Explain, don't silently ignore: protected or unverified
            // rows explain themselves when the user tries to select them.
            // Needs-review rows use the separate explicit `x` approval.
            self.notice = Some(if row.protected_items > 0 && row.review_items == 0 {
                "Kept safe: protected items can't be selected.".to_owned()
            } else if row.review_items > 0 {
                "Needs your review — press x to include after checking.".to_owned()
            } else {
                "Nothing eligible to select here.".to_owned()
            });
            return;
        }
        self.notice = None;
        let any_selected = row
            .groups
            .iter()
            .any(|group| self.selected_groups.contains(group));
        for group in row.groups {
            if any_selected {
                self.selected_groups.remove(group);
            } else {
                self.selected_groups.insert(*group);
            }
        }
        self.plan.reset();
    }

    /// Toggle explicit user approval for the needs-review items in the
    /// row at `index` (Class B).
    ///
    /// This is the only way review-required candidates can enter a
    /// cleanup plan: `space`/`A` select safe categories only, and the
    /// planner still revalidates every approved candidate plus the
    /// final confirmation. Protected candidates are never included.
    pub fn approve_review_row(&mut self, index: usize) {
        let (Some(summary), Some(report)) =
            (self.cleanup_summary(), self.discovery.report().cloned())
        else {
            return;
        };
        let rows = category_rows(&summary);
        let Some(row) = rows.get(index) else {
            return;
        };
        if row.review_items == 0 {
            self.notice = Some("Nothing here needs review.".to_owned());
            return;
        }
        let groups: std::collections::BTreeSet<CleanupGroup> = row.groups.iter().copied().collect();
        let ids = review_candidate_ids_for_groups(&report, &groups);
        if ids.is_empty() {
            self.notice =
                Some("These items can't be approved for cleanup — they stay kept safe.".to_owned());
            return;
        }
        let all_approved = ids.iter().all(|id| self.approved_review_ids.contains(id));
        if all_approved {
            for id in &ids {
                self.approved_review_ids.remove(id);
            }
            self.notice = None;
        } else {
            for id in &ids {
                self.approved_review_ids.insert(id.clone());
            }
            self.notice = Some(
                "Included for review — nothing is removed until you confirm. Press x again to undo."
                    .to_owned(),
            );
        }
        self.plan.reset();
    }

    /// Primary action from the Why/details screen for the cursor row:
    /// OpenCode rows open maintenance, safe/approved rows go to the
    /// cleanup review, needs-review rows explain the `x` approval.
    pub fn why_primary_action(&mut self) {
        let Some(summary) = self.cleanup_summary() else {
            return;
        };
        let rows = category_rows(&summary);
        let Some(row) = rows.get(self.review_cursor) else {
            return;
        };
        if row.name == "OpenCode" && self.opencode_maintenance_available() {
            self.open_opencode();
            return;
        }
        if row.has_safe() || !self.approved_review_ids.is_empty() {
            if self.selected_groups.is_empty() {
                let needs_init = row.has_safe();
                if needs_init {
                    self.init_review_selection();
                }
            }
            self.view = View::Review;
            self.plan.reset();
            self.notice = None;
        } else if row.review_items > 0 {
            self.notice = Some("Press x to approve these for review, then Enter.".to_owned());
        } else {
            self.notice = Some("Kept safe: nothing here can be cleaned.".to_owned());
        }
    }

    /// Select every safe category.
    pub fn select_all_safe(&mut self) {
        self.init_review_selection();
        self.plan.reset();
    }

    /// Clear the safe selection.
    pub fn select_none(&mut self) {
        self.selected_groups.clear();
        self.approved_review_ids.clear();
        self.plan.reset();
    }

    fn open_details(&mut self) {
        let from = self.view;
        if self.view == View::Holding {
            self.details_from = Some(View::Holding);
            self.view = View::Quarantine;
            return;
        }
        if !self.advanced {
            self.details_from = Some(from);
            self.view = View::Why;
            self.notice = None;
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
        self.quarantine_location = self.resolve_quarantine_location();
        self.notice = None;
    }

    /// Safety-storage payload root and whether it shares a filesystem
    /// with the scan root (so held bytes still occupy the same disk).
    fn resolve_quarantine_location(&self) -> Option<(PathBuf, bool)> {
        let payload_root = self.metadata_paths.as_ref()?.payload_root();
        #[cfg(unix)]
        let root = self.scan_root()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let dev_of = |path: &PathBuf| -> Option<u64> {
                let mut current = path.clone();
                loop {
                    if let Ok(metadata) = std::fs::metadata(&current) {
                        return Some(metadata.dev());
                    }
                    if !current.pop() {
                        return None;
                    }
                }
            };
            let same = match (dev_of(&payload_root), dev_of(&root)) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };
            Some((payload_root, same))
        }
        #[cfg(not(unix))]
        {
            Some((payload_root, true))
        }
    }

    /// Safety-storage location resolved on holding-area open.
    #[must_use]
    pub fn quarantine_location(&self) -> Option<&(PathBuf, bool)> {
        self.quarantine_location.as_ref()
    }

    /// Open the holding area from the cleanup outcome, with exactly the
    /// items this cleanup moved preselected for permanent freeing.
    fn open_holding_for_purge(&mut self) {
        let ids: Vec<String> = self
            .plan
            .outcome()
            .map(|outcome| {
                outcome
                    .report
                    .operations
                    .iter()
                    .filter_map(|operation| match &operation.status {
                        crate::executor::OperationStatus::Quarantined { operation_id, .. } => {
                            Some(operation_id.clone())
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.open_holding();
        // Leaving the holding area returns to the overview, not to the
        // (now consumed) outcome screen.
        self.holding_from = None;
        self.quarantine.select_ids(&ids);
        self.plan.reset();
        self.outcome_shown = false;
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
        let background = self.status.is_running()
            || self.discovery.status().is_running()
            || self.plan.status().is_running()
            || self.plan.is_executing()
            || self.quarantine.is_restoring()
            || self.quarantine.is_recovering()
            || self.quarantine.is_purging()
            || self.sqlite.is_running()
            || self.agent.is_busy()
            || self.ai_settings_screen.is_testing()
            || self
                .ai_setup
                .as_ref()
                .is_some_and(|wizard| wizard.tester().is_testing())
            || self.opencode_busy();
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            // The safety probe runs off-thread; keep redrawing so its answer
            // reaches the screen instead of waiting for the next key press.
            background || self.opencode_check.is_some()
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            background
        }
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
    #[allow(clippy::too_many_lines)] // one ordered poll sequence for every subsystem
    pub fn poll(&mut self) {
        self.discovery.poll();
        self.plan.poll();
        self.quarantine.poll();
        self.sqlite.poll();
        {
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            self.opencode.poll();
        }
        {
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            self.poll_opencode_check();
        }
        if let Some(wizard) = self.ai_setup.as_mut() {
            wizard.poll();
        }
        {
            let service: &dyn AgentService = &*self.agent_service;
            let effect = self.ai_settings_screen.poll(service, &mut self.ai);
            if matches!(
                effect,
                SettingsEffect::PersistAi | SettingsEffect::Disconnected
            ) {
                self.persist_ai();
            }
        }
        if let Some(report) = self.agent.poll() {
            self.agent_review_cached = Some(self.review_available());
            self.persist_agent_run(&report);
            if let Some(disk) = self.disk_usage_for_scan() {
                self.agent.enrich_disk(disk);
            }
            if let Some(summary) = self.cleanup_summary() {
                let categories = crate::tui::cleanup_summary::category_rows(&summary)
                    .into_iter()
                    .filter(|row| row.safe_bytes > 0)
                    .map(|row| (row.name.to_owned(), row.safe_bytes))
                    .collect();
                self.agent
                    .enrich_recovery(crate::agent::ui_spec::RecoverySummary {
                        safe_bytes: summary.safe_bytes,
                        categories,
                    });
            }
            // Deterministic database/storage diagnostics (Rust-measured,
            // independent of whether the model called the tools).
            #[allow(unused_mut)]
            let mut diagnostic_entries = Vec::new();
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            if let Some(database) = self.sqlite.database() {
                diagnostic_entries.extend(crate::agent::tools::sqlite_probe::diagnostic_entries(
                    database,
                ));
            }
            if let Some(root) = self.scan_root() {
                diagnostic_entries.extend(
                    crate::agent::tools::diagnostics::claude_diagnostic_entries(&[root]),
                );
            }
            self.agent.enrich_evidence(diagnostic_entries);
            self.register_ai_findings(&report);
        }
        if self.pending_ai_check
            && !self.discovery.status().is_running()
            && self.discovery.report().is_some()
        {
            self.pending_ai_check = false;
            self.begin_ai_check_after_scan();
        }

        if self.awaiting_cleanup_review && !self.discovery.status().is_running() {
            if self.discovery.report().is_some() {
                self.init_review_selection();
                self.view = View::Summary;
            }
            self.awaiting_cleanup_review = false;
        }
        if self.awaiting_confirmation && !self.plan.status().is_running() {
            self.awaiting_confirmation = false;
            if self.plan.plan().is_some() && !self.plan.is_confirming() {
                self.plan.request_execution();
            } else if !self.plan.is_confirming() {
                // The build finished without a plan: either every
                // selected candidate was excluded, or planning errored.
                // Never silently return to Review — show a dedicated
                // explanation with selection/approvals preserved.
                let message = self.plan.error().map_or_else(
                    || {
                        "CleanForge checked the selected items, but none of them \
                         could be safely cleaned right now."
                            .to_owned()
                    },
                    str::to_owned,
                );
                self.plan_failure = Some(PlanFailure {
                    message,
                    selected_bytes: self.pending_plan_bytes,
                    excluded_bytes: self.plan.excluded_bytes(),
                    excluded_summary: self.plan.excluded_summary().to_vec(),
                    items: self.plan.excluded_items().to_vec(),
                });
                self.view = View::Outcome;
                self.outcome_shown = true;
            }
        }
        if (self.view == View::Review
            || self.view == View::Summary
            || (self.view == View::Overview && !self.advanced))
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
                View::Summary => self.discovery.status().is_running(),
                View::Review => {
                    self.plan.is_confirming()
                        || self.plan.is_executing()
                        || self.plan.status().is_running()
                        || self.discovery.status().is_running()
                }
                View::OpenCode => self.opencode_busy(),
                View::Why | View::Outcome => false,
                View::Agent => self.agent.is_running(),
                View::AiSettings => self.ai_settings_screen.is_testing(),
                View::Holding => {
                    self.quarantine.is_confirming_restore()
                        || self.quarantine.is_restoring()
                        || self.quarantine.is_confirming_purge()
                        || self.quarantine.is_purging()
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
                    if self.ai_setup_needed() {
                        self.start_ai_setup();
                    }
                }
                KeyCode::Char('?') => self.help_visible = true,
                KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                _ => {}
            }
            return;
        }
        if self.ai_setup.is_some() {
            let action = {
                let service: &dyn AgentService = &*self.agent_service;
                self.ai_setup
                    .as_mut()
                    .map_or(SetupAction::Stay, |wizard| wizard.on_key(key, service))
            };
            match action {
                SetupAction::Stay => {}
                SetupAction::Skipped => {
                    if self.ai.setup == SetupState::NotStarted {
                        self.ai.setup = SetupState::Skipped;
                    }
                    self.ai.show_wizard = false;
                    self.persist_ai();
                    self.ai_setup = None;
                }
                SetupAction::Cancelled => {
                    self.ai_setup = None;
                }
                SetupAction::Saved => {
                    if let Some(wizard) = self.ai_setup.as_ref() {
                        let selected = wizard.selected_model().id;
                        self.ai.select_model(selected);
                        if wizard.validated_model() == Some(selected)
                            && let Some(pricing) = wizard.validated_pricing()
                        {
                            self.ai.cache_pricing(pricing);
                        }
                    }
                    self.ai.setup = SetupState::Connected;
                    self.ai.show_wizard = false;
                    self.ai_settings_screen.sync_model(&self.ai.selected_model);
                    self.persist_ai();
                    self.notice = Some("AI connected. Nothing has been run yet.".to_owned());
                }
                SetupAction::Finished => {
                    self.ai_setup = None;
                    self.view = View::Overview;
                }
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
            match key.code {
                KeyCode::Enter => {
                    if self.discovery.report().is_some() {
                        self.view = View::Summary;
                        self.notice = None;
                    } else {
                        self.start_cleanup_scan();
                    }
                }
                KeyCode::Char('s' | 'S') => self.start_cleanup_scan(),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                KeyCode::Char('d' | 'D') => self.open_details(),
                KeyCode::Char('r' | 'R') if self.nothing_was_moved() => {
                    self.start_cleanup_scan();
                }
                KeyCode::Char('r' | 'R') => self.open_holding(),
                #[cfg(all(target_os = "linux", feature = "sqlite"))]
                KeyCode::Char('t' | 'T') => self.check_opencode_again(),
                KeyCode::Char('a' | 'A') => self.enter_advanced(),
                KeyCode::Char('i' | 'I') => self.start_ai_check(),
                KeyCode::Char('m' | 'M') => self.open_ai_settings(),
                KeyCode::Char('c') => self.cancel_active(),
                KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Summary {
            match key.code {
                KeyCode::Enter => {
                    let can_review = self.cleanup_summary().is_some_and(|summary| {
                        summary.has_safe_items()
                            || summary.review_items > 0
                            || !self.approved_review_ids.is_empty()
                    });
                    if can_review {
                        if self.selected_groups.is_empty() {
                            self.init_review_selection();
                        }
                        self.view = View::Review;
                        self.plan.reset();
                        self.notice = None;
                    } else {
                        self.start_cleanup_scan();
                    }
                }
                KeyCode::Char('r' | 'R' | 's' | 'S') => self.start_cleanup_scan(),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                #[cfg(all(target_os = "linux", feature = "sqlite"))]
                KeyCode::Char('t' | 'T') => self.check_opencode_again(),
                KeyCode::Char('d' | 'D') => self.open_details(),
                KeyCode::Char('a' | 'A') => self.enter_advanced(),
                KeyCode::Char('i' | 'I') => self.start_ai_check(),
                KeyCode::Char('m' | 'M') => self.open_ai_settings(),
                KeyCode::Char('c') => self.cancel_active(),
                KeyCode::Esc => self.view = View::Overview,
                KeyCode::Char('q') => self.quit = true,
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Review {
            match key.code {
                KeyCode::Enter => {
                    if self.plan.is_confirming() {
                        self.notice = Some("Press y to confirm or n to cancel.".to_owned());
                    } else if self.plan.is_executing() || self.plan.status().is_running() {
                        self.notice = Some("Cleanup is already running.".to_owned());
                    } else if self.plan.plan().is_some() {
                        self.plan.request_execution();
                    } else {
                        self.start_cleanup_plan();
                    }
                }
                KeyCode::Char('y' | 'Y') => self.approve_pending(),
                KeyCode::Char('n' | 'N') => {
                    if self.plan.is_confirming() {
                        self.plan.decline();
                    } else if self.plan.is_executing() {
                        self.plan.cancel();
                    } else {
                        self.select_none();
                    }
                }
                KeyCode::Char('a' | 'A') => self.select_all_safe(),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                KeyCode::Char('x' | 'X') => self.approve_review_row(self.review_cursor),
                KeyCode::Char(' ') => self.toggle_review_row(self.review_cursor),
                KeyCode::Char('j') | KeyCode::Down => self.move_review_cursor(1),
                KeyCode::Char('k') | KeyCode::Up => self.move_review_cursor(-1),
                KeyCode::Char('d' | 'D') => self.open_details(),
                KeyCode::Char('c') => self.cancel_active(),
                KeyCode::Esc => {
                    if self.plan.is_confirming() || self.plan.is_executing() {
                        self.plan.cancel();
                    } else {
                        self.view = View::Summary;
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
        if !self.advanced && self.view == View::Why {
            match key.code {
                KeyCode::Enter => self.why_primary_action(),
                KeyCode::Char('x' | 'X') => self.approve_review_row(self.review_cursor),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                #[cfg(all(target_os = "linux", feature = "sqlite"))]
                KeyCode::Char('t' | 'T') => self.check_opencode_again(),
                KeyCode::Char('j') | KeyCode::Down => self.move_review_cursor(1),
                KeyCode::Char('k') | KeyCode::Up => self.move_review_cursor(-1),
                KeyCode::Esc => {
                    self.view = self.details_from.take().unwrap_or(View::Overview);
                }
                KeyCode::Char('q') => self.quit = true,
                _ => {}
            }
            return;
        }
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        if !self.advanced && self.view == View::OpenCode {
            match key.code {
                KeyCode::Esc => {
                    if self.opencode.shutdown_confirm().is_some() {
                        self.opencode.cancel_shutdown();
                    } else if !self.opencode.back() {
                        self.view = View::Overview;
                    }
                }
                KeyCode::Char('y' | 'Y') if self.opencode.shutdown_confirm().is_some() => {
                    self.opencode.confirm_shutdown();
                }
                KeyCode::Char('c' | 'C')
                    if matches!(self.opencode.phase(), OpenCodePhase::Blocked(_)) =>
                {
                    self.opencode.request_shutdown(false);
                }
                KeyCode::Char('f' | 'F')
                    if matches!(self.opencode.phase(), OpenCodePhase::Blocked(_)) =>
                {
                    self.opencode.request_shutdown(true);
                }
                KeyCode::Enter => match self.opencode.phase() {
                    OpenCodePhase::Blocked(_) => self.opencode.start_check(),
                    OpenCodePhase::Projects => self.opencode.open_project(),
                    OpenCodePhase::Sessions(_) => {
                        self.opencode.back();
                    }
                    OpenCodePhase::Review => self.opencode.approve(),
                    OpenCodePhase::Result(_) | OpenCodePhase::Error(_) => {
                        self.view = View::Overview;
                    }
                    _ => {}
                },
                KeyCode::Char(' ') => match self.opencode.phase() {
                    OpenCodePhase::Projects => self.opencode.toggle_project(),
                    OpenCodePhase::Sessions(_) => self.opencode.toggle_session(),
                    _ => {}
                },
                KeyCode::Char('a' | 'A') => self.opencode.select_all(),
                KeyCode::Char('n' | 'N') => {
                    if self.opencode.shutdown_confirm().is_some() {
                        self.opencode.cancel_shutdown();
                    } else {
                        self.opencode.select_none();
                    }
                }
                KeyCode::Char('r' | 'R') => {
                    if !self.opencode.review() {
                        self.notice = Some(
                            "Select conversations, or press V for database optimisation only."
                                .to_owned(),
                        );
                    }
                }
                KeyCode::Char('v' | 'V')
                    if matches!(self.opencode.phase(), OpenCodePhase::Review) =>
                {
                    self.opencode.toggle_vacuum();
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    if matches!(self.opencode.phase(), OpenCodePhase::Sessions(_)) {
                        self.opencode.move_session(1);
                    } else {
                        self.opencode.move_project(1);
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if matches!(self.opencode.phase(), OpenCodePhase::Sessions(_)) {
                        self.opencode.move_session(-1);
                    } else {
                        self.opencode.move_project(-1);
                    }
                }
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Holding {
            match key.code {
                KeyCode::Char('r') => self.quarantine.request_restore(),
                KeyCode::Char(' ') => self.quarantine.toggle_selected(),
                KeyCode::Char('a' | 'A') => self.quarantine.select_all(),
                KeyCode::Char('n' | 'N') => {
                    if self.quarantine.is_confirming_purge() {
                        self.quarantine.decline_purge();
                    } else if self.quarantine.is_confirming_restore() {
                        self.quarantine.decline_restore();
                    } else {
                        self.quarantine.select_none();
                    }
                }
                KeyCode::Char('p' | 'P') => {
                    if self.quarantine.selected_ids().is_empty() {
                        self.notice = Some(
                            "Select items with space (or A for all) before freeing space permanently."
                                .to_owned(),
                        );
                    } else {
                        self.quarantine.request_purge();
                    }
                }
                KeyCode::Char('y' | 'Y') => {
                    if self.quarantine.is_confirming_purge() {
                        self.quarantine.approve_purge();
                    } else {
                        self.quarantine.approve_restore();
                    }
                }
                KeyCode::Char('j') | KeyCode::Down => self.quarantine.move_selection(1),
                KeyCode::Char('k') | KeyCode::Up => self.quarantine.move_selection(-1),
                KeyCode::Char('d' | 'D') => self.open_details(),
                KeyCode::Esc => {
                    if self.quarantine.is_confirming_purge() {
                        self.quarantine.decline_purge();
                    } else if self.quarantine.is_confirming_restore() {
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
        if !self.advanced && self.view == View::AiSettings {
            let screen_busy =
                self.ai_settings_screen.replacing() || self.ai_settings_screen.confirm_disconnect();
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') if !screen_busy => {
                    self.view = self.ai_return_view;
                    self.notice = None;
                }
                _ => {
                    let service: &dyn AgentService = &*self.agent_service;
                    let effect = self.ai_settings_screen.on_key(key, service, &mut self.ai);
                    if matches!(
                        effect,
                        SettingsEffect::PersistAi | SettingsEffect::Disconnected
                    ) {
                        self.persist_ai();
                    }
                }
            }
            return;
        }
        if !self.advanced && self.view == View::Agent {
            match key.code {
                KeyCode::Char('c') => {
                    if self.agent.is_running() {
                        self.agent.cancel();
                    }
                }
                KeyCode::Char('d' | 'D') => self.agent.toggle_details(),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                KeyCode::Char('j') | KeyCode::Down => self.agent.scroll_by(1),
                KeyCode::Char('k') | KeyCode::Up => self.agent.scroll_by(-1),
                KeyCode::Char('r' | 'R') => {
                    if self.agent.report().is_some() && self.review_available() {
                        self.view = View::Summary;
                        self.notice = None;
                    } else if self.agent.report().is_some() {
                        self.notice =
                            Some("No safe cleanup items are ready to review right now.".to_owned());
                    }
                }
                KeyCode::Enter => {
                    if self.agent.is_running() {
                        self.agent.cancel();
                    } else if self.agent.report().is_some() && self.review_available() {
                        self.view = View::Summary;
                        self.notice = None;
                    } else {
                        self.view = View::Overview;
                        self.notice = None;
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => {
                    if self.agent.is_running() {
                        self.agent.cancel();
                    } else {
                        self.view = View::Overview;
                        self.notice = None;
                    }
                }
                _ => {}
            }
            return;
        }
        if !self.advanced && self.view == View::Outcome {
            match key.code {
                KeyCode::Char('d' | 'D') if self.plan_failure.is_some() => {
                    self.plan_failure_paths = !self.plan_failure_paths;
                }
                KeyCode::Enter | KeyCode::Esc if self.plan_failure.is_some() => {
                    // Back to Review with selection and approvals intact.
                    self.plan_failure = None;
                    self.plan_failure_paths = false;
                    self.plan.reset();
                    self.outcome_shown = false;
                    self.view = View::Review;
                    self.notice = None;
                }
                KeyCode::Char('r' | 'R') if self.plan_failure.is_some() => {
                    self.start_cleanup_scan();
                }
                KeyCode::Enter | KeyCode::Char('f' | 'F')
                    if self
                        .plan
                        .outcome()
                        .is_some_and(|outcome| outcome.report.quarantined() > 0) =>
                {
                    self.open_holding_for_purge();
                }
                KeyCode::Char('d' | 'D') => {
                    self.outcome_details = !self.outcome_details;
                }
                KeyCode::Enter | KeyCode::Esc if self.nothing_was_moved() => {
                    // Nothing moved: return to Review with the selection
                    // and approvals intact so the owner can rescan first.
                    self.plan.reset();
                    self.outcome_shown = false;
                    self.outcome_details = false;
                    self.view = View::Review;
                    self.notice = Some(
                        "Nothing was moved. Scan again to re-measure, then review.".to_owned(),
                    );
                }
                KeyCode::Enter | KeyCode::Esc => {
                    self.plan.reset();
                    self.outcome_shown = false;
                    self.outcome_details = false;
                    self.view = View::Overview;
                    self.notice = None;
                }
                KeyCode::Char('r' | 'R') if self.nothing_was_moved() => {
                    self.start_cleanup_scan();
                }
                KeyCode::Char('r' | 'R') => self.open_holding(),
                KeyCode::Char('s' | 'S') => self.start_cleanup_scan(),
                KeyCode::Char('o' | 'O') => self.open_opencode(),
                KeyCode::Char('a' | 'A') => self.enter_advanced(),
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
            KeyCode::Char('i') if matches!(self.view, View::Overview | View::Results) => {
                self.start_ai_check();
            }
            KeyCode::Char('m') if matches!(self.view, View::Overview | View::Results) => {
                self.open_ai_settings();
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
                View::Review | View::Why => self.review_cursor = 0,
                View::OpenCode
                | View::Summary
                | View::Outcome
                | View::Holding
                | View::AiSettings
                | View::Agent => {}
            },
            KeyCode::End => match self.view {
                View::Overview | View::Results => {
                    self.selected = self.result_rows().saturating_sub(1);
                }
                View::Discovery => self.move_review_selection(i32::MAX),
                View::Quarantine => self.quarantine.move_selection(i32::MAX),
                View::Sqlite => self.sqlite.move_selection(i32::MAX),
                View::Review | View::Why => {
                    let rows = self.cleanup_summary().map_or(0, |summary| {
                        super::cleanup_summary::category_rows(&summary).len()
                    });
                    self.review_cursor = rows.saturating_sub(1);
                }
                View::OpenCode
                | View::Summary
                | View::Outcome
                | View::Holding
                | View::AiSettings
                | View::Agent => {}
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
            View::Sqlite | View::Outcome | View::Why => {}
            View::Agent => self.agent.cancel(),
            View::AiSettings => self.ai_settings_screen.cancel_test(),
            View::OpenCode => {
                #[cfg(all(target_os = "linux", feature = "sqlite"))]
                self.opencode.poll();
            }
            View::Summary => {
                if self.discovery.status().is_running() {
                    self.discovery.cancel();
                }
            }
            View::Review => {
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
            View::Review | View::Why => self.move_review_cursor(delta),
            View::OpenCode | View::Summary | View::Outcome | View::AiSettings | View::Agent => {}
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
        self.plan.build(report, None, &[]);
        tracing::debug!("plan build started on a worker thread");
        self.view = View::Discovery;
    }

    fn approve_pending(&mut self) {
        match self.view {
            View::Discovery | View::Summary | View::Review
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
            View::Discovery | View::Summary | View::Review => self.plan.cancel(),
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
        // First run opens the AI setup wizard; skipping returns to Overview.
        assert!(app.ai_setup().is_some());
        app.on_key(key(KeyCode::Char('s')));
        assert!(app.ai_setup().is_none());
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
        assert_eq!(app.view(), View::Why);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.view(), View::Overview);

        app.start_scan();
        fake.complete(report(false, &[("/a", 1)]));
        app.poll();
        app.on_key(key(KeyCode::Char('d')));
        assert_eq!(app.view(), View::Discovery);
        app.enter_advanced();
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

    /// Every probe outcome maps to one specific, fail-closed condition.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn opencode_access_classification_is_fail_closed() {
        use super::{OpenCodeBlocked, classify_opencode_access};
        use crate::sqlite::AccessReport;

        // Safe state: nothing running, held, journaled or unknown.
        assert_eq!(classify_opencode_access(&AccessReport::default()), None);

        // OpenCode itself is alive.
        let running = AccessReport {
            active: true,
            opencode_running: true,
            reasons: vec!["OpenCode process 4242 (opencode) is running".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&running),
            Some(OpenCodeBlocked::ProcessRunning)
        );

        // A leftover open handle held by some other process.
        let handle = AccessReport {
            active: true,
            reasons: vec!["process 7 has an open handle on /data/opencode.db".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&handle),
            Some(OpenCodeBlocked::BackgroundProcess)
        );

        // A leftover lock on the database files.
        let locked = AccessReport {
            active: true,
            locks: vec!["1: POSIX  ADVISORY  WRITE 7 08:01:99 0 EOF".to_owned()],
            reasons: vec!["SQLite lock held on opencode.db".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&locked),
            Some(OpenCodeBlocked::DatabaseLocked)
        );

        // A leftover rollback journal.
        let journal = AccessReport {
            journal_present: true,
            reasons: vec!["a SQLite rollback journal is present".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&journal),
            Some(OpenCodeBlocked::JournalPresent)
        );

        // Incomplete probe with no other evidence: unknown, never safe.
        let incomplete = AccessReport {
            incomplete: true,
            reasons: vec!["cannot read /proc/locks; lock state is unknown".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&incomplete),
            Some(OpenCodeBlocked::Unverified)
        );

        // Probe error before any inspection happened: still not safe.
        let errored = AccessReport {
            incomplete: true,
            reasons: vec!["cannot read the current user id".to_owned()],
            ..AccessReport::default()
        };
        assert_eq!(
            classify_opencode_access(&errored),
            Some(OpenCodeBlocked::Unverified)
        );
    }

    /// A blocked status re-checks back to a proven-safe status.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn blocked_opencode_status_rechecks_to_safe() {
        use super::{OpenCodeProbe, OpenCodeStatus, classify_opencode_access};
        use crate::sqlite::AccessReport;

        let blocked = AccessReport {
            active: true,
            reasons: vec!["process 7 has an open handle on /data/opencode.db".to_owned()],
            ..AccessReport::default()
        };
        let cleared = AccessReport::default();

        assert!(classify_opencode_access(&blocked).is_some());
        assert_eq!(
            classify_opencode_access(&cleared),
            None,
            "a clean probe must recheck to safe"
        );

        // The stored status follows each fresh probe: blocked, then safe.
        let fake = Arc::new(FakeService::new());
        let mut app = app_with(&fake);
        app.opencode_status.probe = OpenCodeProbe::Checked(classify_opencode_access(&blocked));
        assert!(app.opencode_status().blocked().is_some());
        app.opencode_status.probe = OpenCodeProbe::Checked(classify_opencode_access(&cleared));
        assert_eq!(app.opencode_status().blocked(), None);
        assert!(
            app.opencode_status().is_proven_safe(),
            "a clean probe must be recorded as checked and safe"
        );
        assert!(
            !OpenCodeStatus::default().is_checked(),
            "an unchecked status must never read as checked"
        );
    }

    /// `t` starts a fresh worker probe and the status follows its answer.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    #[test]
    fn check_again_runs_a_fresh_worker_probe() {
        use super::{OpenCodeBlocked, OpenCodeProbe};
        use crate::tui::sqlite::SqliteState;

        let temp = tempfile::tempdir().expect("temp dir");
        let database = temp.path().join("opencode.db");
        std::fs::write(&database, b"placeholder").expect("database file");
        let metadata = crate::metadata::MetadataPaths::new(temp.path()).expect("metadata paths");

        let fake = Arc::new(FakeService::new());
        let mut app =
            app_with(&fake).with_sqlite(SqliteState::new(Some(database.clone()), metadata));

        // The first probe runs on a worker, so startup never blocks on `/proc`;
        // until it reports, the status reads `Checking`, never safe.
        assert_eq!(
            app.opencode_status().blocked(),
            Some(OpenCodeBlocked::Checking),
            "an unfinished check must never read as safe"
        );
        wait_for_opencode_check(&mut app);

        // The dashboard reports exactly what the authoritative probe says.
        let expected = super::classify_opencode_access(&crate::sqlite::proc::check(&database));
        assert_eq!(
            app.opencode_status().blocked(),
            expected,
            "{:?}",
            app.opencode_reasons()
        );

        // A stale blocked status is replaced by a fresh worker probe on `t`.
        app.opencode_status.probe = OpenCodeProbe::Checked(Some(OpenCodeBlocked::DatabaseLocked));
        app.on_key(key(KeyCode::Char('t')));
        assert_eq!(
            app.opencode_status().blocked(),
            Some(OpenCodeBlocked::Checking),
            "recheck must start a new probe, not keep the stale status"
        );
        assert!(
            app.opencode_status().blocked().is_some(),
            "an unfinished check must never read as safe"
        );
        wait_for_opencode_check(&mut app);

        // The dashboard now reports exactly what the authoritative probe says.
        let after = super::classify_opencode_access(&crate::sqlite::proc::check(&database));
        assert_eq!(
            app.opencode_status().blocked(),
            after,
            "{:?}",
            app.opencode_reasons()
        );
    }

    /// Poll until the background `OpenCode` probe reports.
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    fn wait_for_opencode_check(app: &mut App) {
        use super::OpenCodeBlocked;
        for _ in 0..600 {
            app.poll();
            if app.opencode_status().blocked() != Some(OpenCodeBlocked::Checking) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the safety check did not report in time");
    }

    // -- AI investigation (P7) -------------------------------------------

    use crate::agent::config::{AiSettings, SetupState};
    use crate::metadata::{MetadataPaths, State as FileState};

    /// Minimal discovery fake so AI tests can complete a scan instantly.
    #[derive(Debug)]
    struct FakeDiscovery {
        sender: Mutex<Option<Sender<crate::tui::discovery::DiscoveryOutcome>>>,
        requests: Mutex<usize>,
        progress: Arc<ScanProgress>,
    }

    impl FakeDiscovery {
        fn new() -> Self {
            Self {
                sender: Mutex::new(None),
                requests: Mutex::new(0),
                progress: Arc::new(ScanProgress::default()),
            }
        }

        fn complete(&self, report: crate::discovery::DiscoveryReport) {
            self.sender
                .lock()
                .expect("lock")
                .take()
                .expect("discovery should have started")
                .send(Ok(report))
                .expect("send outcome");
        }

        fn request_count(&self) -> usize {
            *self.requests.lock().expect("lock")
        }
    }

    impl crate::tui::discovery::DiscoveryService for FakeDiscovery {
        fn start(
            &self,
            _request: crate::discovery::DiscoveryRequest,
        ) -> Result<crate::tui::discovery::DiscoverySession, String> {
            *self.requests.lock().expect("lock") += 1;
            let (sender, receiver) = std::sync::mpsc::channel();
            *self.sender.lock().expect("lock") = Some(sender);
            Ok(crate::tui::discovery::DiscoverySession {
                progress: Arc::clone(&self.progress),
                cancellation: CancellationToken::new(),
                outcome: receiver,
                handle: None,
            })
        }
    }

    fn discovery_report() -> crate::discovery::DiscoveryReport {
        use crate::core::candidate::{
            Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
            CandidateSource, CleanupEligibility, Evidence, EvidenceKind,
        };
        let candidate = Candidate::build(CandidateDraft {
            path: PathBuf::from("/home/dev/.npm"),
            category: CandidateCategory::NpmCache,
            source: CandidateSource::UserCache,
            apparent_size: 300,
            allocated_size: Some(300),
            file_count: Some(1),
            directory_count: Some(0),
            description: "test cache".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, "name")],
            risk: CandidateRisk::Low,
            confidence: CandidateConfidence::High,
            eligibility: CleanupEligibility::PlanningEligible,
        })
        .expect("candidate");
        crate::discovery::DiscoveryReport {
            root: PathBuf::from("/home/dev"),
            candidates: vec![candidate],
            warnings: Vec::new(),
            summary: crate::discovery::DiscoverySummary::default(),
            stats: crate::discovery::DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    fn ai_test_app(
        agent: &Arc<crate::tui::agent::FakeAgentService>,
        ai: AiSettings,
        paths: &MetadataPaths,
    ) -> (App, Arc<FakeService>, Arc<FakeDiscovery>) {
        let fake = Arc::new(FakeService::new());
        let discovery = Arc::new(FakeDiscovery::new());
        let app = App::new(
            Box::new(Arc::clone(&fake)),
            vec![volume()],
            Ok(temp_request()),
        )
        .with_discovery(crate::tui::discovery::DiscoveryState::new(
            Box::new(Arc::clone(&discovery)),
            Ok(crate::discovery::DiscoveryRequest::default()),
        ))
        .with_ai(Box::new(agent.as_ref().clone()), paths.clone(), ai);
        (app, fake, discovery)
    }

    fn finished_agent_report(
        run: crate::agent::RunId,
        status: crate::agent::report::ResultStatus,
    ) -> crate::agent::report::AgentReport {
        crate::agent::report::AgentReport {
            run,
            task: "Investigate".to_owned(),
            model: crate::agent::config::MODEL_CHOICES[0].id.to_owned(),
            summary: "One cache is large.".to_owned(),
            findings: Vec::new(),
            status,
            next_action: "Review it.".to_owned(),
            stop: crate::agent::conditions::StopReason::Completed,
            steps: 1,
            usage: crate::agent::usage::RunUsage::default(),
            duration_ms: 5,
            started_unix_ms: 10,
            parse_ok: true,
            raw_final_text: String::new(),
            evidence: Vec::new(),
            final_diagnostics: crate::agent::report::FinalDiagnostics::default(),
        }
    }

    #[test]
    fn check_my_computer_scans_without_ai_then_prompts_to_connect() {
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(false, None));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let (mut app, _fake, discovery) = ai_test_app(&agent, ai, &paths);
        app.on_key(key(KeyCode::Char('i')));
        assert_eq!(
            discovery.request_count(),
            1,
            "the deterministic scan starts even with no AI"
        );
        assert!(agent.jobs.lock().expect("lock").is_empty());
        discovery.complete(discovery_report());
        app.poll();
        assert_eq!(app.view(), View::AiSettings);
        assert!(
            app.notice().expect("notice").contains("Connect the AI"),
            "{:?}",
            app.notice()
        );
        assert!(agent.jobs.lock().expect("lock").is_empty());
    }

    /// The OpenCode row advertises the dedicated maintenance flow via
    /// the `o` key; Enter on that row keeps the ordinary plan flow.
    #[cfg(all(test, target_os = "linux", feature = "sqlite"))]
    #[test]
    fn opencode_row_opens_maintenance_with_o_not_enter() {
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(false, None));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let (mut app, _fake, discovery) = ai_test_app(&agent, AiSettings::default(), &paths);
        app = app.with_opencode(crate::tui::opencode::OpenCodeState::unavailable());
        app.on_key(key(KeyCode::Char('s')));
        discovery.complete(discovery_report());
        app.poll();
        assert_eq!(app.view(), View::Summary);
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.view(), View::Review);
        assert_eq!(app.review_cursor(), 0, "OpenCode row leads the list");
        app.on_key(key(KeyCode::Char('o')));
        assert_eq!(
            app.view(),
            View::OpenCode,
            "o must open the session-maintenance flow"
        );
    }

    #[test]
    fn ai_findings_register_as_review_required_candidates_after_rust_validation() {
        use crate::agent::events::AgentEvent;
        use crate::agent::report::ResultStatus;
        // A real, measurable unknown directory under the temp root.
        let big_dir =
            std::env::temp_dir().join(format!("cleanforge-reg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&big_dir);
        std::fs::create_dir_all(&big_dir).expect("dirs");
        std::fs::write(big_dir.join("blob.bin"), vec![7u8; 11 * 1024 * 1024]).expect("write blob");
        let big_path = big_dir.display().to_string();
        let big_path_for_script = big_path.clone();

        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(
            true,
            Some("sk-or-v1-stored"),
        ));
        agent.push_script(Arc::new(move |run| {
            let mut report = finished_agent_report(run, ResultStatus::NeedsInvestigation);
            report.findings = vec![crate::agent::report::Finding {
                title: "Unknown heavy folder".to_owned(),
                status: crate::agent::report::FindingStatus::NeedsInvestigation,
                detail: "Large unexplained storage.".to_owned(),
                evidence: vec![format!("measured at {big_path_for_script}")],
                root_cause_confidence: crate::agent::report::Confidence::Medium,
                recommended_next_action: "Review it.".to_owned(),
                cleanup_blocked: false,
                cleanup_blocked_reason: None,
                status_corrected: false,
            }];
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: crate::agent::config::MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::RunCompleted {
                        run,
                        report: report.clone(),
                    },
                ],
                report,
            )
        }));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let (mut app, _fake, discovery) = ai_test_app(&agent, ai, &paths);
        app.on_key(key(KeyCode::Char('i')));
        discovery.complete(discovery_report());
        app.poll();
        for _ in 0..200 {
            app.poll();
            if app.agent_run().phase() == crate::tui::agent::AgentPhase::Finished {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            app.agent_run().phase(),
            crate::tui::agent::AgentPhase::Finished
        );
        let report = app.discovery().report().expect("discovery report");
        let registered = report
            .candidates
            .iter()
            .find(|candidate| candidate.path() == big_dir.as_path());
        let registered = registered.expect("AI finding registered after Rust validation");
        assert_eq!(
            registered.eligibility,
            crate::core::candidate::CleanupEligibility::ReviewRequired,
            "AI-suggested candidates are review-required only, never safe"
        );
        assert!(registered.apparent_size >= 11 * 1024 * 1024);
        assert!(
            !registered.informational,
            "registration promotes the candidate out of informational hints"
        );
        // It is immediately approvable through the Class B path.
        let summary_before = app.cleanup_summary().expect("summary");
        let rows = crate::tui::cleanup_summary::category_rows(&summary_before);
        let group = crate::tui::cleanup_summary::group_for(registered.category);
        let other_index = rows
            .iter()
            .position(|row| row.groups.contains(&group))
            .expect("registered candidate row");
        app.approve_review_row(other_index);
        assert!(!app.approved_review_ids().is_empty());
        assert!(app.selected_totals().0 >= 11 * 1024 * 1024);
        app.approve_review_row(other_index);
        assert!(
            app.approved_review_ids().is_empty(),
            "x toggles approval off"
        );
        // Planner safe totals are untouched by registration.
        let summary = app.cleanup_summary().expect("summary");
        assert!(summary.review_bytes >= 11 * 1024 * 1024);
        let _ = std::fs::remove_dir_all(&big_dir);
    }

    #[test]
    fn holding_open_resolves_safety_storage_location() {
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(false, None));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let (mut app, _fake, _discovery) = ai_test_app(&agent, AiSettings::default(), &paths);
        app.on_key(key(KeyCode::Char('r')));
        assert_eq!(app.view(), View::Holding);
        let (payload_root, _same_fs) = app
            .quarantine_location()
            .expect("location resolved on open");
        assert!(
            payload_root.ends_with("quarantine/payloads"),
            "{payload_root:?}"
        );
    }

    #[test]
    fn check_my_computer_runs_one_investigation_after_the_scan() {
        use crate::agent::events::AgentEvent;
        use crate::agent::report::ResultStatus;
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(
            true,
            Some("sk-or-v1-stored"),
        ));
        agent.push_script(Arc::new(|run| {
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: crate::agent::config::MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::RunCompleted {
                        run,
                        report: finished_agent_report(run, ResultStatus::CannotVerify),
                    },
                ],
                finished_agent_report(run, ResultStatus::CannotVerify),
            )
        }));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let (mut app, _fake, discovery) = ai_test_app(&agent, ai, &paths);
        app.on_key(key(KeyCode::Char('i')));
        discovery.complete(discovery_report());
        app.poll();
        assert_eq!(app.view(), View::Agent);
        assert_eq!(agent.jobs.lock().expect("lock").len(), 1, "exactly one run");
        {
            let jobs = agent.jobs.lock().expect("lock");
            assert_eq!(jobs[0].model, crate::agent::config::MODEL_CHOICES[0].id);
            assert_eq!(jobs[0].roots[0], PathBuf::from("/home/dev"));
            assert!(
                jobs[0].roots.len() >= 2,
                "temp root is in agent scope: {:?}",
                jobs[0].roots
            );
        }
        for _ in 0..200 {
            app.poll();
            if app.agent_run().phase() == crate::tui::agent::AgentPhase::Finished {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            app.agent_run().phase(),
            crate::tui::agent::AgentPhase::Finished
        );
        assert_eq!(
            app.agent_run().report().expect("report").status,
            ResultStatus::CannotVerify
        );
        // The summary persisted without any secret or transcript.
        let state_text = std::fs::read_to_string(paths.state()).expect("state.json");
        assert!(state_text.contains("last_agent_run"), "{state_text}");
        assert!(
            !state_text.contains("sk-or"),
            "no key in state: {state_text}"
        );
        let loaded = FileState::load(&paths.state())
            .expect("load")
            .expect("state present");
        assert_eq!(
            loaded.last_agent_run.expect("summary").status,
            "Cannot verify"
        );
    }

    #[test]
    fn wizard_saves_after_validation_and_never_auto_runs() {
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(false, None));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let (mut app, _fake, _discovery) = ai_test_app(&agent, AiSettings::default(), &paths);
        app.start_welcome();
        app.on_key(key(KeyCode::Enter));
        assert!(app.ai_setup().is_some(), "first run opens the wizard");
        app.on_key(key(KeyCode::Enter));
        for character in "sk-or-v1-wizardkey".chars() {
            app.on_key(key(KeyCode::Char(character)));
        }
        app.on_key(key(KeyCode::Enter));
        app.poll();
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.ai().setup, SetupState::Connected);
        assert_eq!(agent.stored_key().as_deref(), Some("sk-or-v1-wizardkey"));
        app.on_key(key(KeyCode::Enter));
        assert!(app.ai_setup().is_none());
        assert_eq!(app.view(), View::Overview);
        assert!(
            agent.jobs.lock().expect("lock").is_empty(),
            "connecting must not auto-run an investigation"
        );
        let config_text = std::fs::read_to_string(paths.config()).expect("config.toml");
        assert!(
            !config_text.contains("sk-or"),
            "the key must never be written to config: {config_text}"
        );
        assert!(config_text.contains("connected"), "{config_text}");
    }

    #[test]
    fn agent_screen_cancel_key_requests_cancellation() {
        use crate::agent::events::AgentEvent;
        use crate::agent::report::ResultStatus;
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(
            true,
            Some("sk-or-v1-stored"),
        ));
        agent.push_script(Arc::new(|run| {
            (
                vec![
                    AgentEvent::RunStarted {
                        run,
                        task: "Investigate".to_owned(),
                        model: crate::agent::config::MODEL_CHOICES[0].id.to_owned(),
                    },
                    AgentEvent::Progress {
                        run,
                        step: 1,
                        message: "Working".to_owned(),
                    },
                    AgentEvent::RunCancelled {
                        run,
                        step: 1,
                        completed_steps: 0,
                    },
                ],
                finished_agent_report(run, ResultStatus::Cancelled),
            )
        }));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        let (mut app, _fake, discovery) = ai_test_app(&agent, ai, &paths);
        app.on_key(key(KeyCode::Char('i')));
        discovery.complete(discovery_report());
        app.poll();
        assert!(app.agent_run().is_running());
        app.on_key(key(KeyCode::Char('c')));
        assert!(app.agent_run().is_cancelling());
        for _ in 0..200 {
            app.poll();
            if app.agent_run().phase() == crate::tui::agent::AgentPhase::Finished {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            app.agent_run().phase(),
            crate::tui::agent::AgentPhase::Finished
        );
    }

    #[test]
    fn ai_settings_disconnect_via_keys_keeps_the_model_preference() {
        let agent = Arc::new(crate::tui::agent::FakeAgentService::new(
            true,
            Some("sk-or-v1-stored"),
        ));
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = MetadataPaths::new(dir.path()).expect("paths");
        let mut ai = AiSettings {
            setup: SetupState::Connected,
            ..AiSettings::default()
        };
        ai.select_model(crate::agent::config::MODEL_CHOICES[1].id);
        let (mut app, _fake, _discovery) = ai_test_app(&agent, ai.clone(), &paths);
        app.on_key(key(KeyCode::Char('m')));
        assert_eq!(app.view(), View::AiSettings);
        app.on_key(key(KeyCode::Char('x')));
        assert!(app.ai_settings_screen().confirm_disconnect());
        app.on_key(key(KeyCode::Char('y')));
        assert!(!agent.has_stored());
        assert_eq!(app.ai().setup, SetupState::Skipped);
        assert_eq!(app.ai().selected_model, ai.selected_model);
        assert!(!app.ai_connected());
    }
}
