//! Dashboard state for candidate discovery.
//!
//! The state machine is independent of rendering and of the scanner: it talks to
//! a [`DiscoveryService`] so tests can drive start/progress/cancel/completion
//! without threads or a terminal. Discovery itself still runs through the shared
//! engine on a worker thread.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::app::controller::AppContext;
use crate::core::candidate::{Candidate, CandidateRisk, CategoryGroup};
use crate::core::scan::CancellationToken;
use crate::discovery::{DiscoveryEnvironment, DiscoveryReport, DiscoveryRequest};

use super::app::ScanStatus;
use super::progress::{ProgressTracker, ScanProgress};

/// Outcome sent from the discovery thread.
pub type DiscoveryOutcome = Result<DiscoveryReport, String>;

/// One running discovery, as seen by the dashboard.
#[derive(Debug)]
pub struct DiscoverySession {
    /// Live traversal counters.
    pub progress: Arc<ScanProgress>,
    /// Cancellation handle.
    pub cancellation: CancellationToken,
    /// Receives exactly one outcome.
    pub outcome: Receiver<DiscoveryOutcome>,
    /// Worker handle, joined when the run finishes.
    pub handle: Option<std::thread::JoinHandle<()>>,
}

/// Starts discovery runs. The dashboard depends on this boundary for tests.
pub trait DiscoveryService: Send + Sync {
    /// Start a run.
    ///
    /// # Errors
    ///
    /// Returns a message when discovery cannot be started.
    fn start(&self, request: DiscoveryRequest) -> Result<DiscoverySession, String>;
}

impl<T: DiscoveryService + ?Sized> DiscoveryService for Arc<T> {
    fn start(&self, request: DiscoveryRequest) -> Result<DiscoverySession, String> {
        (**self).start(request)
    }
}

/// Service that always fails, used until discovery is wired in tests.
#[derive(Debug, Default)]
pub struct UnavailableDiscovery;

impl DiscoveryService for UnavailableDiscovery {
    fn start(&self, _request: DiscoveryRequest) -> Result<DiscoverySession, String> {
        Err("candidate discovery is not available".to_owned())
    }
}

/// Real implementation: one background thread per run.
#[derive(Debug)]
pub struct ThreadedDiscoveryService {
    context: Arc<AppContext>,
    environment: Arc<DiscoveryEnvironment>,
}

impl ThreadedDiscoveryService {
    /// Wrap an application context and resolved environment.
    #[must_use]
    pub fn new(context: Arc<AppContext>, environment: Arc<DiscoveryEnvironment>) -> Self {
        Self {
            context,
            environment,
        }
    }
}

impl DiscoveryService for ThreadedDiscoveryService {
    fn start(&self, request: DiscoveryRequest) -> Result<DiscoverySession, String> {
        if let Err(error) = request.validate(&self.environment.home) {
            return Err(error.to_string());
        }

        let progress = Arc::new(ScanProgress::default());
        let cancellation = CancellationToken::new();
        let tracker = ProgressTracker::new(Arc::clone(&progress));
        let (sender, outcome) = mpsc::channel();

        let context = Arc::clone(&self.context);
        let environment = Arc::clone(&self.environment);
        let token = cancellation.clone();
        let spawned = std::thread::Builder::new()
            .name("cleanforge-discover".to_owned())
            .spawn(move || {
                let result = context
                    .discover(&environment, &request, &tracker, &token)
                    .map_err(|error| error.to_string());
                let _sent = sender.send(result);
            });

        match spawned {
            Ok(handle) => Ok(DiscoverySession {
                progress,
                cancellation,
                outcome,
                handle: Some(handle),
            }),
            Err(error) => Err(format!("cannot start discovery worker: {error}")),
        }
    }
}

/// How the candidate list is ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoverySort {
    /// Largest first.
    Size,
    /// Path ascending.
    Path,
}

impl DiscoverySort {
    /// Short label for the footer.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Path => "path",
        }
    }
}

/// Discovery state owned by the dashboard.
pub struct DiscoveryState {
    service: Box<dyn DiscoveryService>,
    request: Result<DiscoveryRequest, String>,
    status: ScanStatus,
    session: Option<DiscoverySession>,
    report: Option<DiscoveryReport>,
    progress: Arc<ScanProgress>,
    selected: usize,
    filter: Option<CategoryGroup>,
    sort: DiscoverySort,
    show_warnings: bool,
}

impl std::fmt::Debug for DiscoveryState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiscoveryState")
            .field("status", &self.status)
            .field("selected", &self.selected)
            .field("filter", &self.filter)
            .field("sort", &self.sort)
            .finish_non_exhaustive()
    }
}

impl DiscoveryState {
    /// Create an idle state.
    #[must_use]
    pub fn new(
        service: Box<dyn DiscoveryService>,
        request: Result<DiscoveryRequest, String>,
    ) -> Self {
        Self {
            service,
            request,
            status: ScanStatus::Idle,
            session: None,
            report: None,
            progress: Arc::new(ScanProgress::default()),
            selected: 0,
            filter: None,
            sort: DiscoverySort::Size,
            show_warnings: false,
        }
    }

    /// State with discovery unavailable.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(
            Box::new(UnavailableDiscovery),
            Err("candidate discovery is not available".to_owned()),
        )
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> &ScanStatus {
        &self.status
    }

    /// Completed report, when one exists.
    #[must_use]
    pub fn report(&self) -> Option<&DiscoveryReport> {
        self.report.as_ref()
    }

    /// Register additional validated candidates (e.g. Rust-verified AI
    /// findings) into the current report, keeping summary counts honest.
    pub fn register_candidates(&mut self, candidates: Vec<crate::core::candidate::Candidate>) {
        if candidates.is_empty() {
            return;
        }
        let added = u64::try_from(candidates.len()).unwrap_or(0);
        let Some(report) = self.report.as_mut() else {
            return;
        };
        report.summary.candidates = report.summary.candidates.saturating_add(added);
        report.summary.review_required = report.summary.review_required.saturating_add(added);
        report.candidates.extend(candidates);
        report
            .candidates
            .sort_by_key(|candidate| std::cmp::Reverse(candidate.primary_size()));
    }

    /// Live progress counters.
    #[must_use]
    pub fn progress(&self) -> &Arc<ScanProgress> {
        &self.progress
    }

    /// Selected index in the filtered list.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Active category filter.
    #[must_use]
    pub fn filter(&self) -> Option<CategoryGroup> {
        self.filter
    }

    /// Active sort order.
    #[must_use]
    pub fn sort(&self) -> DiscoverySort {
        self.sort
    }

    /// Start a run if none is active.
    pub fn start(&mut self) {
        if self.status.is_running() {
            return;
        }
        let request = match &self.request {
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
                self.report = None;
                self.selected = 0;
                self.status = ScanStatus::Running {
                    started: std::time::Instant::now(),
                };
                self.session = Some(session);
            }
            Err(message) => self.status = ScanStatus::Failed { message },
        }
    }

    /// Cancel the running discovery.
    pub fn cancel(&mut self) {
        let Some(session) = &self.session else {
            return;
        };
        if !self.status.is_running() {
            return;
        }
        session.cancellation.cancel();
        session.progress.mark_cancelled();
    }

    fn join_session(&mut self) {
        if let Some(session) = self.session.take()
            && let Some(handle) = session.handle
        {
            let _ = handle.join();
        }
    }

    /// Collect a finished run without blocking.
    pub fn poll(&mut self) {
        let received = self
            .session
            .as_ref()
            .map(|session| session.outcome.try_recv());

        match received {
            Some(Ok(Ok(report))) => {
                self.join_session();
                self.status = ScanStatus::Finished {
                    cancelled: report.cancelled,
                };
                self.report = Some(report);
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

    /// Candidates after the active filter and sort.
    #[must_use]
    pub fn visible(&self) -> Vec<&Candidate> {
        let Some(report) = &self.report else {
            return Vec::new();
        };

        let mut candidates: Vec<&Candidate> = report
            .candidates
            .iter()
            .filter(|candidate| match self.filter {
                Some(group) => group.includes(candidate.category),
                None => true,
            })
            .collect();

        match self.sort {
            DiscoverySort::Size => candidates.sort_by(|left, right| {
                right
                    .primary_size()
                    .cmp(&left.primary_size())
                    .then_with(|| left.path().cmp(right.path()))
            }),
            DiscoverySort::Path => {
                candidates.sort_by(|left, right| left.path().cmp(right.path()));
            }
        }

        candidates
    }

    /// Selected candidate in the filtered list.
    #[must_use]
    pub fn selected_candidate(&self) -> Option<&Candidate> {
        self.visible().get(self.selected).copied()
    }

    /// Move the selection.
    pub fn move_selection(&mut self, delta: i32) {
        let rows = self.visible().len();
        if rows == 0 {
            self.selected = 0;
            return;
        }
        let next = i64::try_from(self.selected).unwrap_or(0) + i64::from(delta);
        let last = i64::try_from(rows - 1).unwrap_or(0);
        self.selected = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }

    /// Cycle the category filter through every group and back to all.
    pub fn cycle_filter(&mut self) {
        self.filter = match self.filter {
            None => Some(CategoryGroup::Temp),
            Some(CategoryGroup::Temp) => Some(CategoryGroup::Cache),
            Some(CategoryGroup::Cache) => Some(CategoryGroup::Npm),
            Some(CategoryGroup::Npm) => Some(CategoryGroup::Pip),
            Some(CategoryGroup::Pip) => Some(CategoryGroup::Python),
            Some(CategoryGroup::Python) => Some(CategoryGroup::Node),
            Some(CategoryGroup::Node) => Some(CategoryGroup::OpenCode),
            Some(CategoryGroup::OpenCode) => Some(CategoryGroup::Claude),
            Some(CategoryGroup::Claude) => Some(CategoryGroup::Large),
            Some(CategoryGroup::Large) => None,
        };
        self.selected = 0;
    }

    /// Whether the details panel shows warnings instead of the selected
    /// candidate.
    #[must_use]
    pub fn warnings_visible(&self) -> bool {
        self.show_warnings
    }

    /// Toggle the warnings panel.
    pub fn toggle_warnings(&mut self) {
        self.show_warnings = !self.show_warnings;
    }

    /// Toggle between size and path ordering.
    pub fn toggle_sort(&mut self) {
        self.sort = match self.sort {
            DiscoverySort::Size => DiscoverySort::Path,
            DiscoverySort::Path => DiscoverySort::Size,
        };
        self.selected = 0;
    }

    /// Label for the active filter.
    #[must_use]
    pub fn filter_label(&self) -> &'static str {
        self.filter.map_or("all", CategoryGroup::as_str)
    }

    /// Root the run covers, for the header.
    #[must_use]
    pub fn scope_label(&self) -> String {
        match &self.request {
            Ok(request) => request.root.as_ref().map_or_else(
                || "home directory".to_owned(),
                |root| root.display().to_string(),
            ),
            Err(_) => "-".to_owned(),
        }
    }

    /// Counts by risk in the filtered list, for the summary line.
    #[must_use]
    pub fn risk_counts(&self) -> (usize, usize, usize) {
        let mut low = 0;
        let mut review = 0;
        let mut protected = 0;
        for candidate in self.visible() {
            match candidate.risk {
                CandidateRisk::Low => low += 1,
                CandidateRisk::Review => review += 1,
                CandidateRisk::Protected => protected += 1,
            }
        }
        (low, review, protected)
    }

    fn clamp_selection(&mut self) {
        let rows = self.visible().len();
        self.selected = self.selected.min(rows.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};

    use super::{DiscoveryService, DiscoverySession, DiscoverySort, DiscoveryState};
    use crate::core::candidate::{
        Candidate, CandidateCategory, CandidateConfidence, CandidateDraft, CandidateRisk,
        CandidateSource, CategoryGroup, CleanupEligibility, Evidence, EvidenceKind,
    };
    use crate::core::scan::CancellationToken;
    use crate::discovery::{DiscoveryReport, DiscoveryRequest, DiscoveryStats, DiscoverySummary};
    use crate::tui::progress::ScanProgress;

    #[derive(Debug)]
    struct FakeService {
        fail_with: Option<String>,
        requests: Mutex<Vec<DiscoveryRequest>>,
        sender: Mutex<Option<Sender<super::DiscoveryOutcome>>>,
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

        fn complete(&self, report: DiscoveryReport) {
            let sender = self
                .sender
                .lock()
                .expect("lock")
                .take()
                .expect("run should have started");
            sender.send(Ok(report)).expect("send");
        }

        fn fail_run(&self, message: &str) {
            let sender = self
                .sender
                .lock()
                .expect("lock")
                .take()
                .expect("run should have started");
            sender.send(Err(message.to_owned())).expect("send");
        }

        fn cancellation(&self) -> CancellationToken {
            self.token
                .lock()
                .expect("lock")
                .clone()
                .expect("run should have started")
        }

        fn request_count(&self) -> usize {
            self.requests.lock().expect("lock").len()
        }
    }

    impl DiscoveryService for FakeService {
        fn start(&self, request: DiscoveryRequest) -> Result<DiscoverySession, String> {
            if let Some(message) = &self.fail_with {
                return Err(message.clone());
            }
            self.requests.lock().expect("lock").push(request);

            let (sender, receiver) = std::sync::mpsc::channel();
            *self.sender.lock().expect("lock") = Some(sender);
            let cancellation = CancellationToken::new();
            *self.token.lock().expect("lock") = Some(cancellation.clone());

            Ok(DiscoverySession {
                progress: Arc::clone(&self.progress),
                cancellation,
                outcome: receiver,
                handle: None,
            })
        }
    }

    fn request() -> DiscoveryRequest {
        DiscoveryRequest::default()
    }

    fn candidate(
        path: &str,
        category: CandidateCategory,
        size: u64,
        risk: CandidateRisk,
    ) -> Candidate {
        Candidate::build(CandidateDraft {
            path: PathBuf::from(path),
            category,
            source: CandidateSource::UserCache,
            apparent_size: size,
            allocated_size: Some(size),
            file_count: Some(1),
            directory_count: Some(0),
            description: "test".to_owned(),
            evidence: vec![Evidence::new(EvidenceKind::Name, "name")],
            risk,
            confidence: CandidateConfidence::High,
            eligibility: if risk == CandidateRisk::Protected {
                CleanupEligibility::Protected
            } else {
                CleanupEligibility::ReviewRequired
            },
        })
        .expect("candidate")
    }

    fn report() -> DiscoveryReport {
        DiscoveryReport {
            root: PathBuf::from("/home/dev"),
            candidates: vec![
                candidate(
                    "/home/dev/.npm",
                    CandidateCategory::NpmCache,
                    300,
                    CandidateRisk::Low,
                ),
                candidate(
                    "/home/dev/proj/node_modules",
                    CandidateCategory::NodeModules,
                    400,
                    CandidateRisk::Review,
                ),
                candidate(
                    "/home/dev/.cache/pip",
                    CandidateCategory::PipCache,
                    100,
                    CandidateRisk::Low,
                ),
                candidate(
                    "/home/dev/proj/state.db",
                    CandidateCategory::LargeDirectory,
                    50,
                    CandidateRisk::Protected,
                ),
            ],
            warnings: Vec::new(),
            summary: DiscoverySummary {
                candidates: 4,
                ..DiscoverySummary::default()
            },
            stats: DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    fn state_with(fake: &Arc<FakeService>) -> DiscoveryState {
        DiscoveryState::new(Box::new(Arc::clone(fake)), Ok(request()))
    }

    #[test]
    fn starts_idle() {
        let fake = Arc::new(FakeService::new());
        let state = state_with(&fake);
        assert_eq!(state.status(), &crate::tui::app::ScanStatus::Idle);
        assert!(state.report().is_none());
        assert_eq!(state.selected(), 0);
        assert_eq!(state.filter_label(), "all");
    }

    #[test]
    fn start_moves_to_running() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        assert!(state.status().is_running());
        assert_eq!(fake.request_count(), 1);
    }

    #[test]
    fn starting_twice_is_ignored() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        state.start();
        assert_eq!(fake.request_count(), 1);
    }

    #[test]
    fn completion_stores_the_report() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();

        assert_eq!(state.status().label(), "complete");
        assert_eq!(state.visible().len(), 4);
        assert_eq!(
            state
                .selected_candidate()
                .map(|candidate| candidate.apparent_size),
            Some(400),
            "default order is largest first"
        );
    }

    #[test]
    fn cancellation_is_forwarded_and_reported() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        state.cancel();
        assert!(fake.cancellation().is_cancelled());

        let mut cancelled = report();
        cancelled.cancelled = true;
        fake.complete(cancelled);
        state.poll();
        assert_eq!(state.status().label(), "cancelled");
    }

    #[test]
    fn failure_is_reported() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.fail_run("engine error");
        state.poll();
        assert_eq!(state.status().label(), "failed");
    }

    #[test]
    fn a_service_that_cannot_start_is_reported() {
        let fake = Arc::new(FakeService::failing("nope"));
        let mut state = state_with(&fake);
        state.start();
        assert_eq!(state.status().label(), "failed");
    }

    #[test]
    fn filters_cycle_and_reset_the_selection() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();
        state.move_selection(2);

        state.cycle_filter();
        assert_eq!(state.filter(), Some(CategoryGroup::Temp));
        assert_eq!(state.selected(), 0);
        assert_eq!(
            state.visible().len(),
            0,
            "no temp candidates in the fixture"
        );

        for _ in 0..9 {
            state.cycle_filter();
        }
        assert_eq!(state.filter(), None, "filter cycles back to all");
        assert_eq!(state.visible().len(), 4);
    }

    #[test]
    fn filtering_by_group_limits_the_list() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();

        state.cycle_filter(); // temp
        state.cycle_filter(); // cache
        state.cycle_filter(); // npm
        assert_eq!(state.filter(), Some(CategoryGroup::Npm));
        assert_eq!(state.visible().len(), 1);
        assert_eq!(state.visible()[0].category, CandidateCategory::NpmCache);
    }

    #[test]
    fn sorting_by_path_is_available() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();

        assert_eq!(state.sort(), DiscoverySort::Size);
        state.toggle_sort();
        assert_eq!(state.sort(), DiscoverySort::Path);
        let paths: Vec<_> = state
            .visible()
            .iter()
            .map(|candidate| candidate.path().to_path_buf())
            .collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
    }

    #[test]
    fn navigation_stays_within_bounds() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();

        state.move_selection(-1);
        assert_eq!(state.selected(), 0);
        state.move_selection(99);
        assert_eq!(state.selected(), 3);
    }

    #[test]
    fn warnings_panel_toggles() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        assert!(!state.warnings_visible());
        state.toggle_warnings();
        assert!(state.warnings_visible());
        state.toggle_warnings();
        assert!(!state.warnings_visible());
    }

    #[test]
    fn risk_counts_follow_the_filter() {
        let fake = Arc::new(FakeService::new());
        let mut state = state_with(&fake);
        state.start();
        fake.complete(report());
        state.poll();

        assert_eq!(state.risk_counts(), (2, 1, 1));
    }

    #[test]
    fn missing_request_is_reported_instead_of_panicking() {
        let mut state = DiscoveryState::new(
            Box::new(Arc::new(FakeService::new())),
            Err("HOME is not set".to_owned()),
        );
        state.start();
        assert_eq!(state.status().label(), "failed");
    }

    #[test]
    fn progress_is_readable_while_running() {
        let fake = Arc::new(FakeService::new());
        let progress = Arc::clone(&fake.progress);
        let mut state = state_with(&fake);
        state.start();

        crate::core::scan::ProgressSink::on_event(
            &crate::tui::progress::ProgressTracker::new(progress),
            crate::core::scan::ScanEvent::FileProcessed {
                path: std::path::Path::new("/home/dev/f"),
                apparent_bytes: 5,
                allocated_bytes: Some(4),
            },
        );

        assert_eq!(state.progress().snapshot().files, 1);
    }
}
