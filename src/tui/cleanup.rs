//! Dashboard state for planning, execution and the quarantine manager.
//!
//! Presentation only: every mutation goes through [`CleanupService`], which is
//! backed by the same controller used by the CLI. State machines are testable
//! without a terminal or a worker thread.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::app::controller::AppContext;
use crate::core::scan::CancellationToken;
use crate::discovery::DiscoveryReport;
use crate::executor::ExecutionReport;
use crate::plan::PlanRecord;
use crate::quarantine::manifest::{OperationRecord, OperationState};
use crate::quarantine::{RecoveryReport, RestoreOutcome};

use super::app::ScanStatus;

/// Result of building a plan in the dashboard.
#[derive(Debug, Clone)]
pub struct PlanOutcome {
    /// The plan, when at least one candidate survived.
    pub plan: Option<PlanRecord>,
    /// Number of excluded candidates.
    pub excluded: usize,
    /// Number of unknown ids (always zero for an all-candidates plan).
    pub unknown: usize,
    /// Quarantine payload destination shown before approval.
    pub destination: String,
}

/// Whether permanent space has actually been freed.
///
/// The quarantine-only flow always produces [`FreedSpace::NotFreedYet`]. A
/// future purge milestone may produce [`FreedSpace::Measured`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreedSpace {
    /// Items moved to the holding area; no permanent deletion happened.
    NotFreedYet,
    /// A future permanent-removal path measured this many freed bytes.
    Measured(u64),
}

/// A finished cleanup with the measured free-space window around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Underlying executor report.
    pub report: ExecutionReport,
    /// Bytes available immediately before execution, when measurable.
    pub free_before: Option<u64>,
    /// Bytes available immediately after execution, when measurable.
    pub free_after: Option<u64>,
}

impl ExecutionOutcome {
    /// Measured free-space change in bytes.
    ///
    /// `None` means the platform did not provide both measurements. A negative
    /// value means free space decreased during the window; callers must not
    /// present it as recovered space.
    #[must_use]
    pub fn free_delta(&self) -> Option<i64> {
        let before = i64::try_from(self.free_before?).ok()?;
        let after = i64::try_from(self.free_after?).ok()?;
        Some(after - before)
    }

    /// Permanent freed space. Quarantine-only cleanup never frees space.
    #[must_use]
    pub fn freed_space(&self) -> FreedSpace {
        FreedSpace::NotFreedYet
    }
}

/// One running execution.
#[derive(Debug)]
pub struct CleanupSession {
    /// Receives exactly one outcome.
    pub outcome: Receiver<Result<ExecutionOutcome, String>>,
    /// Requests cancellation at the next safety boundary.
    pub cancellation: CancellationToken,
    /// Worker handle, joined when the run finishes.
    pub handle: Option<std::thread::JoinHandle<()>>,
}

#[derive(Debug)]
struct Background<T> {
    receiver: Receiver<T>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl<T> Background<T> {
    fn new(receiver: Receiver<T>, handle: std::thread::JoinHandle<()>) -> Self {
        Self {
            receiver,
            handle: Some(handle),
        }
    }

    fn try_recv(&self) -> Result<T, TryRecvError> {
        self.receiver.try_recv()
    }

    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Mutating cleanup operations the dashboard can request.
pub trait CleanupService: Send + Sync {
    /// Build and persist a plan from a discovery report.
    ///
    /// # Errors
    ///
    /// Returns a message when the plan cannot be built or stored.
    fn build(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
    ) -> Result<PlanOutcome, String>;

    /// Execute a persisted plan on a worker thread.
    ///
    /// # Errors
    ///
    /// Returns a message when execution cannot start.
    fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String>;

    /// List quarantine operations.
    ///
    /// # Errors
    ///
    /// Returns a message when the manifest cannot be read.
    fn list(&self) -> Result<Vec<OperationRecord>, String>;

    /// Restore one operation.
    ///
    /// # Errors
    ///
    /// Returns a message when restore fails.
    fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String>;

    /// Reconcile interrupted operations.
    ///
    /// # Errors
    ///
    /// Returns a message when recovery fails.
    fn recover(&self) -> Result<RecoveryReport, String>;
}

impl<T: CleanupService + ?Sized> CleanupService for Arc<T> {
    fn build(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
    ) -> Result<PlanOutcome, String> {
        (**self).build(discovery, selected)
    }
    fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
        (**self).execute(plan)
    }
    fn list(&self) -> Result<Vec<OperationRecord>, String> {
        (**self).list()
    }
    fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
        (**self).restore(operation_id)
    }
    fn recover(&self) -> Result<RecoveryReport, String> {
        (**self).recover()
    }
}

/// Cleanup unavailable (before wiring, or on unsupported platforms).
#[derive(Debug, Default)]
pub struct UnavailableCleanup;

impl CleanupService for UnavailableCleanup {
    fn build(
        &self,
        _discovery: &DiscoveryReport,
        _selected: Option<&[String]>,
    ) -> Result<PlanOutcome, String> {
        Err("cleanup is not available".to_owned())
    }
    fn execute(&self, _plan: &PlanRecord) -> Result<CleanupSession, String> {
        Err("cleanup is not available".to_owned())
    }
    fn list(&self) -> Result<Vec<OperationRecord>, String> {
        Err("cleanup is not available".to_owned())
    }
    fn restore(&self, _operation_id: &str) -> Result<RestoreOutcome, String> {
        Err("cleanup is not available".to_owned())
    }
    fn recover(&self) -> Result<RecoveryReport, String> {
        Err("cleanup is not available".to_owned())
    }
}

/// Real service backed by the application controller.
#[derive(Debug)]
pub struct ControllerCleanupService {
    context: Arc<AppContext>,
}

impl ControllerCleanupService {
    /// Wrap an application context.
    #[must_use]
    pub fn new(context: Arc<AppContext>) -> Self {
        Self { context }
    }
}

impl CleanupService for ControllerCleanupService {
    fn build(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
    ) -> Result<PlanOutcome, String> {
        let now_ms = crate::time::now_unix_millis();
        let build = self
            .context
            .build_cleanup_plan(discovery, selected, now_ms)
            .map_err(|error| error.to_string())?;

        // Persistence is deferred until the user approves, so repeated
        // Enter -> decline cycles cannot exhaust the bounded plan store.
        Ok(PlanOutcome {
            plan: build.plan,
            excluded: build.excluded.len(),
            unknown: build.unknown.len(),
            destination: self
                .context
                .quarantine_layout()
                .payload_root
                .display()
                .to_string(),
        })
    }

    fn execute(&self, plan: &PlanRecord) -> Result<CleanupSession, String> {
        let now_ms = crate::time::now_unix_millis();
        self.context
            .persist_plan(plan, now_ms)
            .map_err(|error| error.to_string())?;
        let plan = plan.clone();
        let context = Arc::clone(&self.context);
        let (sender, outcome) = mpsc::channel();
        let cancellation = CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        let handle = std::thread::Builder::new()
            .name("cleanforge-execute".to_owned())
            .spawn(move || {
                let root = plan.root_path();
                let free_before = crate::platform::current().available_bytes(&root);
                let result = context
                    .execute_cleanup_plan(&plan, &crate::core::scan::NoopSink, &worker_cancellation)
                    .map(|report| ExecutionOutcome {
                        report,
                        free_before,
                        free_after: crate::platform::current().available_bytes(&root),
                    })
                    .map_err(|error| error.to_string());
                let _sent = sender.send(result);
            })
            .map_err(|error| format!("cannot start execution worker: {error}"))?;
        Ok(CleanupSession {
            outcome,
            cancellation,
            handle: Some(handle),
        })
    }

    fn list(&self) -> Result<Vec<OperationRecord>, String> {
        self.context
            .quarantine_list()
            .map(|manifest| manifest.operations)
            .map_err(|error| error.to_string())
    }

    fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
        self.context
            .restore_operation(operation_id)
            .map_err(|error| error.to_string())
    }

    fn recover(&self) -> Result<RecoveryReport, String> {
        self.context
            .recover_quarantine()
            .map_err(|error| error.to_string())
    }
}

/// Plan review and execution state.
pub struct PlanState {
    service: Arc<dyn CleanupService>,
    build_session: Option<Background<Result<PlanOutcome, String>>>,
    plan: Option<PlanRecord>,
    excluded: usize,
    destination: String,
    status: ScanStatus,
    confirming: bool,
    session: Option<CleanupSession>,
    outcome: Option<ExecutionOutcome>,
    error: Option<String>,
    selected: usize,
}

impl std::fmt::Debug for PlanState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PlanState")
            .field("status", &self.status)
            .field("confirming", &self.confirming)
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl PlanState {
    /// Create an idle plan state.
    #[must_use]
    pub fn new(service: Arc<dyn CleanupService>) -> Self {
        Self {
            service,
            build_session: None,
            plan: None,
            excluded: 0,
            destination: String::new(),
            status: ScanStatus::Idle,
            confirming: false,
            session: None,
            outcome: None,
            error: None,
            selected: 0,
        }
    }

    /// State with cleanup unavailable.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(Arc::new(UnavailableCleanup))
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> &ScanStatus {
        &self.status
    }

    /// The plan, when built.
    #[must_use]
    pub fn plan(&self) -> Option<&PlanRecord> {
        self.plan.as_ref()
    }

    /// Execution report, when one exists.
    #[must_use]
    pub fn report(&self) -> Option<&ExecutionReport> {
        self.outcome.as_ref().map(|outcome| &outcome.report)
    }

    /// Execution report plus the measured free-space window.
    #[must_use]
    pub fn outcome(&self) -> Option<&ExecutionOutcome> {
        self.outcome.as_ref()
    }

    /// Excluded candidate count from the last build.
    #[must_use]
    pub fn excluded(&self) -> usize {
        self.excluded
    }

    /// Last error.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Quarantine destination shown before approval.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Whether the confirmation prompt is showing.
    #[must_use]
    pub fn is_confirming(&self) -> bool {
        self.confirming
    }

    /// Selected index.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Clear review/result state before a new scan or cleanup.
    pub fn reset(&mut self) {
        self.build_session = None;
        self.plan = None;
        self.outcome = None;
        self.excluded = 0;
        self.status = ScanStatus::Idle;
        self.confirming = false;
        self.session = None;
        self.destination.clear();
        self.error = None;
        self.selected = 0;
    }

    /// Build (and persist) a plan on a worker thread.
    pub fn build(&mut self, discovery: &DiscoveryReport, selected: Option<&[String]>) {
        self.plan = None;
        self.outcome = None;
        self.selected = 0;
        self.confirming = false;
        self.build_session = None;

        let service = Arc::clone(&self.service);
        let discovery = discovery.clone();
        let selected = selected.map(<[String]>::to_vec);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-plan".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.build(&discovery, selected.as_deref()));
            }) {
            Ok(handle) => {
                self.build_session = Some(Background::new(receiver, handle));
                self.error = None;
                self.status = ScanStatus::Running {
                    started: std::time::Instant::now(),
                };
            }
            Err(error) => {
                self.error = Some(format!("cannot start planning worker: {error}"));
                self.status = ScanStatus::Failed {
                    message: "plan could not start".to_owned(),
                };
            }
        }
    }

    fn apply_build(&mut self, result: Result<PlanOutcome, String>) {
        match result {
            Ok(outcome) => {
                self.excluded = outcome.excluded;
                self.destination = outcome.destination;
                self.plan = outcome.plan;
                self.error = None;
                self.status = if self.plan.is_some() {
                    ScanStatus::Finished { cancelled: false }
                } else {
                    ScanStatus::Idle
                };
            }
            Err(message) => {
                self.error = Some(message);
                self.status = ScanStatus::Failed {
                    message: "plan could not be built".to_owned(),
                };
            }
        }
    }

    /// Build a plan synchronously in tests without waiting on a timer.
    #[cfg(test)]
    pub fn build_and_wait(&mut self, discovery: &DiscoveryReport, selected: Option<&[String]>) {
        self.build(discovery, selected);
        if let Some(mut session) = self.build_session.take() {
            let result = session
                .receiver
                .recv()
                .unwrap_or_else(|_| Err("planning worker stopped unexpectedly".to_owned()));
            session.join();
            self.apply_build(result);
        }
    }

    /// Whether a payload-moving execution is running.
    #[must_use]
    pub fn is_executing(&self) -> bool {
        self.session.is_some()
    }

    /// Ask for execution approval.
    pub fn request_execution(&mut self) {
        if self.plan.is_some() && !self.status.is_running() {
            self.confirming = true;
        }
    }

    /// Approve and start execution.
    pub fn approve(&mut self) {
        if !self.confirming {
            return;
        }
        self.confirming = false;
        let Some(plan) = &self.plan else {
            return;
        };
        match self.service.execute(plan) {
            Ok(session) => {
                self.session = Some(session);
                self.status = ScanStatus::Running {
                    started: std::time::Instant::now(),
                };
                self.outcome = None;
            }
            Err(message) => {
                self.error = Some(message);
                self.status = ScanStatus::Failed {
                    message: "execution could not start".to_owned(),
                };
            }
        }
    }

    /// Decline execution or request cancellation of a running execution.
    pub fn cancel(&mut self) {
        if self.confirming {
            self.confirming = false;
            return;
        }
        if let Some(session) = &self.session {
            session.cancellation.cancel();
            self.error =
                Some("cancellation requested; finishing the current safety boundary".to_owned());
        }
    }

    /// Decline execution.
    pub fn decline(&mut self) {
        self.confirming = false;
    }

    /// Collect finished planning or execution work.
    pub fn poll(&mut self) {
        if self.build_session.is_some() {
            let received = self.build_session.as_ref().map(Background::try_recv);
            match received {
                Some(Ok(result)) => {
                    self.finish_build();
                    self.apply_build(result);
                    return;
                }
                Some(Err(TryRecvError::Empty)) | None => return,
                Some(Err(TryRecvError::Disconnected)) => {
                    self.finish_build();
                    self.error = Some("planning worker stopped unexpectedly".to_owned());
                    self.status = ScanStatus::Failed {
                        message: "plan could not be built".to_owned(),
                    };
                    return;
                }
            }
        }

        let received = self
            .session
            .as_ref()
            .map(|session| session.outcome.try_recv());
        match received {
            Some(Ok(Ok(outcome))) => {
                self.finish_execution();
                self.status = ScanStatus::Finished { cancelled: false };
                self.outcome = Some(outcome);
            }
            Some(Ok(Err(message))) => {
                self.finish_execution();
                self.error = Some(message);
                self.status = ScanStatus::Failed {
                    message: "execution failed".to_owned(),
                };
            }
            Some(Err(TryRecvError::Disconnected)) => self.finish_execution(),
            Some(Err(TryRecvError::Empty)) | None => {}
        }
    }

    fn finish_build(&mut self) {
        if let Some(mut session) = self.build_session.take() {
            session.join();
        }
    }

    fn finish_execution(&mut self) {
        if let Some(session) = self.session.take()
            && let Some(handle) = session.handle
        {
            let _ = handle.join();
        }
    }

    /// Move the selection.
    pub fn move_selection(&mut self, delta: i32) {
        let rows = self.plan.as_ref().map_or(0, |plan| plan.candidates.len());
        if rows == 0 {
            self.selected = 0;
            return;
        }
        let next = i64::try_from(self.selected).unwrap_or(0) + i64::from(delta);
        let last = i64::try_from(rows - 1).unwrap_or(0);
        self.selected = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }
}

/// Quarantine manager state.
pub struct QuarantineState {
    service: Arc<dyn CleanupService>,
    operations: Vec<OperationRecord>,
    selected: usize,
    detail: bool,
    confirming_restore: bool,
    error: Option<String>,
    last_restore: Option<RestoreOutcome>,
    recovery: Option<RecoveryReport>,
    recover_session: Option<Background<Result<RecoveryReport, String>>>,
    restore_session: Option<Background<Result<RestoreOutcome, String>>>,
}

impl std::fmt::Debug for QuarantineState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QuarantineState")
            .field("operations", &self.operations.len())
            .field("selected", &self.selected)
            .field("confirming_restore", &self.confirming_restore)
            .finish_non_exhaustive()
    }
}

impl QuarantineState {
    /// Create an empty manager.
    #[must_use]
    pub fn new(service: Arc<dyn CleanupService>) -> Self {
        Self {
            service,
            operations: Vec::new(),
            selected: 0,
            detail: false,
            confirming_restore: false,
            error: None,
            last_restore: None,
            recovery: None,
            recover_session: None,
            restore_session: None,
        }
    }

    /// Manager with cleanup unavailable.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(Arc::new(UnavailableCleanup))
    }

    /// Operations.
    #[must_use]
    pub fn operations(&self) -> &[OperationRecord] {
        &self.operations
    }

    /// Selected index.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Selected operation.
    #[must_use]
    pub fn selected_operation(&self) -> Option<&OperationRecord> {
        self.operations.get(self.selected)
    }

    /// Whether the details panel is open.
    #[must_use]
    pub fn details_visible(&self) -> bool {
        self.detail
    }

    /// Whether a restore confirmation is pending.
    #[must_use]
    pub fn is_confirming_restore(&self) -> bool {
        self.confirming_restore
    }

    /// Last error.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Last restore outcome.
    #[must_use]
    pub fn last_restore(&self) -> Option<&RestoreOutcome> {
        self.last_restore.as_ref()
    }

    /// Last recovery report.
    #[must_use]
    pub fn recovery(&self) -> Option<&RecoveryReport> {
        self.recovery.as_ref()
    }

    /// Reload operations from the manifest.
    pub fn refresh(&mut self) {
        match self.service.list() {
            Ok(operations) => {
                self.operations = operations;
                self.error = None;
                self.selected = self.selected.min(self.operations.len().saturating_sub(1));
            }
            Err(message) => self.error = Some(message),
        }
    }

    /// Move the selection.
    pub fn move_selection(&mut self, delta: i32) {
        if self.operations.is_empty() {
            self.selected = 0;
            return;
        }
        let next = i64::try_from(self.selected).unwrap_or(0) + i64::from(delta);
        let last = i64::try_from(self.operations.len() - 1).unwrap_or(0);
        self.selected = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }

    /// Toggle the details panel.
    pub fn toggle_details(&mut self) {
        self.detail = !self.detail;
    }

    /// Ask for restore approval.
    pub fn request_restore(&mut self) {
        let restorable = self
            .selected_operation()
            .is_some_and(|operation| operation.state == OperationState::Quarantined);
        if restorable {
            self.confirming_restore = true;
        }
    }

    /// Decline a restore.
    pub fn decline_restore(&mut self) {
        self.confirming_restore = false;
    }

    /// Approve and start a restore on a worker thread.
    pub fn approve_restore(&mut self) {
        if !self.confirming_restore || self.restore_session.is_some() {
            return;
        }
        self.confirming_restore = false;
        let Some(operation) = self.selected_operation().cloned() else {
            return;
        };
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-restore".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.restore(&operation.operation_id));
            }) {
            Ok(handle) => {
                self.restore_session = Some(Background::new(receiver, handle));
                self.error = None;
            }
            Err(error) => {
                self.error = Some(format!("cannot start restore worker: {error}"));
            }
        }
    }

    /// Whether a background restore is running.
    #[must_use]
    pub fn is_restoring(&self) -> bool {
        self.restore_session.is_some()
    }

    /// Whether a background recovery pass is running.
    #[must_use]
    pub fn is_recovering(&self) -> bool {
        self.recover_session.is_some()
    }

    /// Run recovery on a worker thread and refresh afterwards.
    pub fn recover(&mut self) {
        if self.recover_session.is_some() {
            return;
        }
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-recover".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.recover());
            }) {
            Ok(handle) => {
                self.recover_session = Some(Background::new(receiver, handle));
                self.error = None;
            }
            Err(error) => {
                self.error = Some(format!("cannot start recovery worker: {error}"));
            }
        }
    }

    /// Collect a finished restore or recovery pass without blocking.
    pub fn poll(&mut self) {
        if self.restore_session.is_some() {
            let received = self.restore_session.as_ref().map(Background::try_recv);
            match received {
                Some(Ok(Ok(outcome))) => {
                    self.finish_restore();
                    self.last_restore = Some(outcome);
                    self.error = None;
                    self.refresh();
                    return;
                }
                Some(Ok(Err(message))) => {
                    self.finish_restore();
                    self.error = Some(message);
                    return;
                }
                Some(Err(TryRecvError::Empty)) | None => return,
                Some(Err(TryRecvError::Disconnected)) => {
                    self.finish_restore();
                    self.error = Some("restore worker stopped unexpectedly".to_owned());
                    return;
                }
            }
        }
        if self.recover_session.is_none() {
            return;
        }
        let received = self.recover_session.as_ref().map(Background::try_recv);
        match received {
            Some(Ok(Ok(report))) => {
                self.finish_recover();
                self.recovery = Some(report);
                self.error = None;
                self.refresh();
            }
            Some(Ok(Err(message))) => {
                self.finish_recover();
                self.error = Some(message);
            }
            Some(Err(TryRecvError::Empty)) | None => {}
            Some(Err(TryRecvError::Disconnected)) => {
                self.finish_recover();
                self.error = Some("recovery worker stopped unexpectedly".to_owned());
            }
        }
    }

    fn finish_restore(&mut self) {
        if let Some(mut session) = self.restore_session.take() {
            session.join();
        }
    }

    fn finish_recover(&mut self) {
        if let Some(mut session) = self.recover_session.take() {
            session.join();
        }
    }

    /// Run restore synchronously in tests without waiting on a timer.
    #[cfg(test)]
    pub fn restore_and_wait(&mut self) {
        self.approve_restore();
        if let Some(mut session) = self.restore_session.take() {
            let received = session.receiver.recv();
            session.join();
            match received {
                Ok(Ok(outcome)) => {
                    self.last_restore = Some(outcome);
                    self.error = None;
                    self.refresh();
                }
                Ok(Err(message)) => self.error = Some(message),
                Err(_) => self.error = Some("restore worker stopped unexpectedly".to_owned()),
            }
        }
    }

    /// Run recovery synchronously in tests without waiting on a timer.
    #[cfg(test)]
    pub fn recover_and_wait(&mut self) {
        self.recover();
        if let Some(mut session) = self.recover_session.take() {
            let received = session.receiver.recv();
            session.join();
            match received {
                Ok(Ok(report)) => {
                    self.recovery = Some(report);
                    self.error = None;
                    self.refresh();
                }
                Ok(Err(message)) => self.error = Some(message),
                Err(_) => self.error = Some("recovery worker stopped unexpectedly".to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Sender;

    use super::{CleanupService, CleanupSession, PlanOutcome, PlanState, QuarantineState};
    use crate::core::scan::CancellationToken;
    use crate::discovery::{DiscoveryReport, DiscoveryStats, DiscoverySummary};
    use crate::executor::ExecutionReport;
    use crate::plan::{PlanCandidate, PlanRecord, SourceIdentity};
    use crate::quarantine::manifest::{OperationRecord, OperationState, SourceKind};
    use crate::quarantine::{RecoveryReport, RestoreOutcome};
    use std::path::PathBuf;

    #[derive(Debug, Default)]
    struct FakeCleanup {
        operations: Mutex<Vec<OperationRecord>>,
        sender: Mutex<Option<Sender<Result<super::ExecutionOutcome, String>>>>,
        restored: Mutex<Vec<String>>,
        recovered: Mutex<bool>,
    }

    impl CleanupService for FakeCleanup {
        fn build(
            &self,
            _discovery: &DiscoveryReport,
            _selected: Option<&[String]>,
        ) -> Result<PlanOutcome, String> {
            Ok(PlanOutcome {
                destination: "/data/quarantine/payloads".to_owned(),
                plan: Some(PlanRecord {
                    plan_id: "plan-1".to_owned(),
                    created_at_unix_ms: 1,
                    expires_at_unix_ms: u64::MAX,
                    root: "/home/dev".to_owned(),
                    candidates: vec![PlanCandidate {
                        candidate_id: "cf-1".to_owned(),
                        path: "/home/dev/.npm".to_owned(),
                        category: "npm_cache".to_owned(),
                        application: Some("npm".to_owned()),
                        apparent_size: 100,
                        allocated_size: Some(100),
                        shared_apparent_size: 0,
                        shared_allocated_size: Some(0),
                        identity: SourceIdentity {
                            device: 1,
                            inode: 2,
                            kind: SourceKind::Directory,
                            file_size: None,
                            modified_secs: 0,
                            modified_nanos: 0,
                        },
                        fingerprint: None,
                    }],
                    estimated_apparent_bytes: 100,
                    estimated_allocated_bytes: Some(100),
                    warnings: Vec::new(),
                    executed_at_unix_ms: None,
                }),
                excluded: 2,
                unknown: 0,
            })
        }

        fn execute(&self, _plan: &PlanRecord) -> Result<CleanupSession, String> {
            let (sender, outcome) = std::sync::mpsc::channel();
            *self.sender.lock().expect("lock") = Some(sender);
            Ok(CleanupSession {
                outcome,
                cancellation: CancellationToken::new(),
                handle: None,
            })
        }

        fn list(&self) -> Result<Vec<OperationRecord>, String> {
            Ok(self.operations.lock().expect("lock").clone())
        }

        fn restore(&self, operation_id: &str) -> Result<RestoreOutcome, String> {
            self.restored
                .lock()
                .expect("lock")
                .push(operation_id.to_owned());
            Ok(RestoreOutcome {
                operation_id: operation_id.to_owned(),
                restored_path: PathBuf::from("/home/dev/.npm"),
                apparent_bytes: Some(100),
                allocated_bytes: None,
            })
        }

        fn recover(&self) -> Result<RecoveryReport, String> {
            *self.recovered.lock().expect("lock") = true;
            Ok(RecoveryReport {
                changed: false,
                reconciled: Vec::new(),
                unresolved: Vec::new(),
                orphans: Vec::new(),
            })
        }
    }

    fn discovery() -> DiscoveryReport {
        DiscoveryReport {
            root: PathBuf::from("/home/dev"),
            candidates: Vec::new(),
            warnings: Vec::new(),
            summary: DiscoverySummary::default(),
            stats: DiscoveryStats::default(),
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
            cancelled: false,
        }
    }

    fn operation(state: OperationState) -> OperationRecord {
        OperationRecord {
            operation_id: "op-1".to_owned(),
            candidate_id: "cf-1".to_owned(),
            plan_id: None,
            plan_root: None,
            original_path: PathBuf::from("/home/dev/.npm"),
            payload_path: PathBuf::from("/data/quarantine/payloads/op-1/item"),
            device: 1,
            inode: 2,
            source_kind: SourceKind::Directory,
            expected_bytes: 100,
            actual_bytes: Some(100),
            actual_allocated_bytes: None,
            actual_files: Some(1),
            actual_directories: Some(1),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            state,
            message: None,
            recovery_from: None,
        }
    }

    #[test]
    fn plan_build_and_confirmation_flow() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        let mut state =
            PlanState::new(std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>);

        state.build_and_wait(&discovery(), None);
        assert!(state.plan().is_some());
        assert_eq!(state.excluded(), 2);
        assert!(!state.is_confirming());

        state.request_execution();
        assert!(state.is_confirming());

        state.approve();
        assert!(!state.is_confirming());
        assert!(state.status().is_running());
    }

    #[test]
    fn declining_execution_keeps_the_plan() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        let mut state =
            PlanState::new(std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>);
        state.build_and_wait(&discovery(), None);
        state.request_execution();
        state.decline();
        assert!(!state.is_confirming());
        assert!(state.plan().is_some());
        assert!(!state.status().is_running());
    }

    #[test]
    fn execution_completion_is_collected() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        let mut state =
            PlanState::new(std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>);
        state.build_and_wait(&discovery(), None);
        state.request_execution();
        state.approve();

        let report = ExecutionReport {
            plan_id: "plan-1".to_owned(),
            operations: Vec::new(),
            quarantined_apparent_bytes: 0,
            quarantined_allocated_bytes: Some(0),
            failed: 0,
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
        };
        fake.sender
            .lock()
            .expect("lock")
            .take()
            .expect("sender")
            .send(Ok(super::ExecutionOutcome {
                report,
                free_before: Some(1_000),
                free_after: Some(1_500),
            }))
            .expect("send");
        state.poll();
        assert_eq!(state.status().label(), "complete");
        assert!(state.report().is_some());
        assert_eq!(
            state.outcome().map(super::ExecutionOutcome::freed_space),
            Some(super::FreedSpace::NotFreedYet)
        );
    }

    #[test]
    fn restore_requires_confirmation_and_only_for_quarantined_items() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        fake.operations
            .lock()
            .expect("lock")
            .push(operation(OperationState::Restored));
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();

        state.request_restore();
        assert!(
            !state.is_confirming_restore(),
            "restored operations cannot be restored again"
        );

        fake.operations.lock().expect("lock")[0].state = OperationState::Quarantined;
        state.refresh();
        state.request_restore();
        assert!(state.is_confirming_restore());
        state.restore_and_wait();
        assert_eq!(fake.restored.lock().expect("lock").as_slice(), ["op-1"]);
    }

    #[test]
    fn recovery_runs_and_refreshes() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        fake.operations
            .lock()
            .expect("lock")
            .push(operation(OperationState::Prepared));
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        state.recover_and_wait();
        assert!(*fake.recovered.lock().expect("lock"));
        assert!(state.recovery().is_some());
    }

    #[test]
    fn unavailable_cleanup_reports_errors_instead_of_panicking() {
        let mut plan = PlanState::unavailable();
        plan.build_and_wait(&discovery(), None);
        assert!(plan.error().is_some());

        let mut quarantine = QuarantineState::unavailable();
        quarantine.refresh();
        assert!(quarantine.error().is_some());
    }

    #[test]
    fn selection_is_bounded() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        let mut state =
            PlanState::new(std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>);
        state.build_and_wait(&discovery(), None);
        state.move_selection(9);
        assert_eq!(state.selected(), 0);
        state.move_selection(-5);
        assert_eq!(state.selected(), 0);
    }
}
