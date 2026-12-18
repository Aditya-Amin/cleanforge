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
    /// Plain-language excluded-reason lines, e.g. "changed since the scan: 3 item(s)".
    pub excluded_summary: Vec<String>,
    /// One entry per excluded selected candidate (path, plain reason, scan bytes).
    pub excluded_items: Vec<(String, String, u64)>,
    /// Measured bytes of excluded candidates (discovery sizes).
    pub excluded_bytes: u64,
    /// Number of unknown ids (always zero for an all-candidates plan).
    pub unknown: usize,
    /// Quarantine payload destination shown before approval.
    pub destination: String,
}

/// Plain-language label for a planner exclusion reason id.
pub(crate) fn plain_exclusion_reason(reason: &str) -> &'static str {
    match reason {
        "changed_since_discovery" | "eligibility_audit_changed" => "changed since the scan",
        "different_filesystem" => "on another filesystem than the safety storage",
        "missing" => "no longer there",
        "protected_location" => "in a protected location",
        "unsafe_parent" => "inside an unsafe folder",
        "symlink" => "became a link",
        "overlap" => "overlaps another selected item",
        "incomplete_evidence" => "could not be fully checked",
        "invalid_path" => "invalid path",
        "not_planning_eligible" => "not eligible for cleanup",
        "informational" => "information only",
        "duplicate" => "duplicate",
        "too_many" => "over the plan limit",
        _ => "left alone for safety",
    }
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
        approved_review_ids: &[String],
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

    /// Permanently remove approved quarantined payloads.
    ///
    /// # Errors
    ///
    /// Returns a message when the manifest, payload identity or deletion is
    /// unsafe. The default implementation keeps test doubles read-only.
    fn purge(
        &self,
        _operation_ids: &[String],
        _approved: &[String],
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        Err("permanent removal is not available".to_owned())
    }

    /// Permanent removal through an immutable batch approval.
    ///
    /// # Errors
    ///
    /// Returns a message when the manifest, approval or deletion is unsafe.
    fn purge_approved(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        self.purge(&approval.operation_ids, &approval.operation_ids)
    }

    /// Acquire a durable reservation for the pending purge approval.
    ///
    /// # Errors
    ///
    /// Returns an error when reservation acquisition conflicts or fails.
    fn reserve_purge(
        &self,
        _approval: &crate::quarantine::PurgeApproval,
    ) -> Result<Option<crate::quarantine::Reservation>, String> {
        Ok(None)
    }

    /// Release a pending reservation owned by the current session.
    ///
    /// # Errors
    ///
    /// Returns an error when the reservation cannot be released safely.
    fn release_reservation(&self, _reservation_id: &str, _reason: &str) -> Result<(), String> {
        Ok(())
    }
}

impl<T: CleanupService + ?Sized> CleanupService for Arc<T> {
    fn build(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
        approved_review_ids: &[String],
    ) -> Result<PlanOutcome, String> {
        (**self).build(discovery, selected, approved_review_ids)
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
    fn purge(
        &self,
        operation_ids: &[String],
        approved: &[String],
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        (**self).purge(operation_ids, approved)
    }
    fn purge_approved(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        (**self).purge_approved(approval)
    }
    fn reserve_purge(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<Option<crate::quarantine::Reservation>, String> {
        (**self).reserve_purge(approval)
    }
    fn release_reservation(&self, reservation_id: &str, reason: &str) -> Result<(), String> {
        (**self).release_reservation(reservation_id, reason)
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
        _approved_review_ids: &[String],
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
        approved_review_ids: &[String],
    ) -> Result<PlanOutcome, String> {
        let now_ms = crate::time::now_unix_millis();
        let build = self
            .context
            .build_cleanup_plan_approved(discovery, selected, approved_review_ids, now_ms)
            .map_err(|error| error.to_string())?;

        // Summarise exclusions in plain language so the confirmation
        // screen can explain why the planned total is smaller than the
        // discovery estimate (the common case: items changed on disk
        // since the scan).
        let size_by_id: std::collections::HashMap<&str, u64> = discovery
            .candidates
            .iter()
            .map(|candidate| (candidate.id.as_str(), candidate.primary_size()))
            .collect();
        let mut excluded_bytes = 0_u64;
        let mut by_reason: std::collections::BTreeMap<&'static str, usize> =
            std::collections::BTreeMap::new();
        for excluded in &build.excluded {
            excluded_bytes = excluded_bytes.saturating_add(
                size_by_id
                    .get(excluded.candidate_id.as_str())
                    .copied()
                    .unwrap_or(0),
            );
            *by_reason.entry(excluded.reason.as_str()).or_default() += 1;
        }
        let excluded_items: Vec<(String, String, u64)> = build
            .excluded
            .iter()
            .map(|excluded| {
                (
                    excluded.path.display().to_string(),
                    plain_exclusion_reason(excluded.reason.as_str()).to_owned(),
                    size_by_id
                        .get(excluded.candidate_id.as_str())
                        .copied()
                        .unwrap_or(0),
                )
            })
            .collect();
        let excluded_summary: Vec<String> = by_reason
            .into_iter()
            .map(|(reason, count)| format!("{}: {} item(s)", plain_exclusion_reason(reason), count))
            .collect();

        // Persistence is deferred until the user approves, so repeated
        // Enter -> decline cycles cannot exhaust the bounded plan store.
        Ok(PlanOutcome {
            plan: build.plan,
            excluded: build.excluded.len(),
            excluded_summary,
            excluded_items,
            excluded_bytes,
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

    fn purge(
        &self,
        operation_ids: &[String],
        approved: &[String],
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        self.context
            .purge_quarantine(operation_ids, approved)
            .map_err(|error| error.to_string())
    }

    fn purge_approved(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<crate::quarantine::PurgeOutcome, String> {
        self.context
            .purge_quarantine_approved(approval)
            .map_err(|error| error.to_string())
    }

    fn reserve_purge(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<Option<crate::quarantine::Reservation>, String> {
        self.context
            .reserve_purge_approval(approval)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    fn release_reservation(&self, reservation_id: &str, reason: &str) -> Result<(), String> {
        self.context
            .release_quarantine_reservation(reservation_id, reason)
            .map(|_| ())
            .map_err(|error| error.to_string())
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
    excluded_summary: Vec<String>,
    excluded_items: Vec<(String, String, u64)>,
    excluded_bytes: u64,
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
            excluded_summary: Vec::new(),
            excluded_items: Vec::new(),
            excluded_bytes: 0,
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

    /// Plain-language exclusion reasons from the last build.
    #[must_use]
    pub fn excluded_summary(&self) -> &[String] {
        &self.excluded_summary
    }

    /// Discovery-measured bytes of excluded candidates.
    #[must_use]
    pub fn excluded_bytes(&self) -> u64 {
        self.excluded_bytes
    }

    /// Per-candidate exclusions from the last build.
    #[must_use]
    pub fn excluded_items(&self) -> &[(String, String, u64)] {
        &self.excluded_items
    }

    /// Last error.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Planning notes for the current plan (e.g. re-measured sizes).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        self.plan
            .as_ref()
            .map_or(&[], |plan| plan.warnings.as_slice())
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
        self.excluded_summary.clear();
        self.excluded_items.clear();
        self.excluded_bytes = 0;
        self.status = ScanStatus::Idle;
        self.confirming = false;
        self.session = None;
        self.destination.clear();
        self.error = None;
        self.selected = 0;
    }

    /// Build (and persist) a plan on a worker thread.
    pub fn build(
        &mut self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
        approved_review_ids: &[String],
    ) {
        self.plan = None;
        self.outcome = None;
        self.selected = 0;
        self.confirming = false;
        self.build_session = None;

        let service = Arc::clone(&self.service);
        let discovery = discovery.clone();
        let selected = selected.map(<[String]>::to_vec);
        let approved_review_ids = approved_review_ids.to_vec();
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-plan".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.build(
                    &discovery,
                    selected.as_deref(),
                    &approved_review_ids,
                ));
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
                self.excluded_summary = outcome.excluded_summary;
                self.excluded_items = outcome.excluded_items;
                self.excluded_bytes = outcome.excluded_bytes;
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
        self.build(discovery, selected, &[]);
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

/// Which action produced the current error, so the UI can phrase it
/// correctly (a purge failure must never be shown as a restore failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionError {
    /// Restore failed.
    Restore,
    /// Permanent removal failed.
    Purge,
    /// Recovery pass failed.
    Recover,
}

/// Quarantine manager state.
pub struct QuarantineState {
    service: Arc<dyn CleanupService>,
    operations: Vec<OperationRecord>,
    selected: usize,
    detail: bool,
    confirming_restore: bool,
    pending_restore_id: Option<String>,
    confirming_purge: bool,
    selected_ids: std::collections::BTreeSet<String>,
    /// Exact snapshot of the ids shown when permanent removal was
    /// requested. Approval sends this snapshot, never a later selection.
    pending_purge_ids: std::collections::BTreeSet<String>,
    pending_purge_approval: Option<crate::quarantine::PurgeApproval>,
    pending_reservation: Option<crate::quarantine::Reservation>,
    purge_session: Option<Background<Result<crate::quarantine::PurgeOutcome, String>>>,
    last_purge: Option<crate::quarantine::PurgeOutcome>,
    error: Option<String>,
    error_context: Option<ActionError>,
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
            pending_restore_id: None,
            confirming_purge: false,
            selected_ids: std::collections::BTreeSet::new(),
            pending_purge_ids: std::collections::BTreeSet::new(),
            pending_purge_approval: None,
            pending_reservation: None,
            purge_session: None,
            last_purge: None,
            error: None,
            error_context: None,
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

    /// Quarantined operations in display order (the Holding Area list).
    ///
    /// The cursor, toggle, restore and purge all operate on this list, so
    /// a closed/failed manifest record can never sit between the user's
    /// highlight and the item they act on.
    #[must_use]
    pub fn held_operations(&self) -> Vec<&OperationRecord> {
        self.operations
            .iter()
            .filter(|operation| operation.state == OperationState::Quarantined)
            .collect()
    }

    /// Selected (highlighted) held operation.
    #[must_use]
    pub fn selected_operation(&self) -> Option<&OperationRecord> {
        self.held_operations().get(self.selected).copied()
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

    /// Which action produced the last error.
    #[must_use]
    pub fn error_context(&self) -> Option<ActionError> {
        self.error_context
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
    ///
    /// The highlight follows the same operation across refreshes (so a
    /// removed/restored item never silently moves the cursor onto a
    /// different one); approvals for items that are no longer held are
    /// dropped.
    pub fn refresh(&mut self) {
        match self.service.list() {
            Ok(operations) => {
                let previous_id = self
                    .held_operations()
                    .get(self.selected)
                    .map(|operation| operation.operation_id.clone());
                self.operations = operations;
                self.error = None;
                self.error_context = None;
                self.selected_ids.retain(|id| {
                    self.operations.iter().any(|operation| {
                        &operation.operation_id == id
                            && operation.state == OperationState::Quarantined
                    })
                });
                let held = self.held_operations();
                let rows = held.len();
                self.selected = previous_id
                    .and_then(|id| held.iter().position(|op| op.operation_id == id))
                    .unwrap_or_else(|| self.selected.min(rows.saturating_sub(1)));
                if rows == 0 {
                    self.selected = 0;
                }
            }
            Err(message) => self.error = Some(message),
        }
    }

    /// Move the highlight within the held (quarantined) list.
    pub fn move_selection(&mut self, delta: i32) {
        if self.confirming_purge || self.confirming_restore {
            return;
        }
        let rows = self.held_operations().len();
        if rows == 0 {
            self.selected = 0;
            return;
        }
        let next = i64::try_from(self.selected).unwrap_or(0) + i64::from(delta);
        let last = i64::try_from(rows - 1).unwrap_or(0);
        self.selected = usize::try_from(next.clamp(0, last)).unwrap_or(0);
    }

    /// Toggle the details panel.
    pub fn toggle_details(&mut self) {
        self.detail = !self.detail;
    }

    /// Selected held-item ids for permanent removal.
    #[must_use]
    pub fn selected_ids(&self) -> &std::collections::BTreeSet<String> {
        &self.selected_ids
    }

    /// Whether a permanent-removal confirmation is showing.
    #[must_use]
    pub fn is_confirming_purge(&self) -> bool {
        self.confirming_purge
    }

    /// Exact operation ids captured for the pending permanent-removal
    /// confirmation.
    #[must_use]
    pub fn pending_purge_ids(&self) -> &std::collections::BTreeSet<String> {
        &self.pending_purge_ids
    }

    /// Immutable batch approval captured for the pending purge confirmation.
    #[must_use]
    pub fn pending_purge_approval(&self) -> Option<&crate::quarantine::PurgeApproval> {
        self.pending_purge_approval.as_ref()
    }

    /// Durable reservation acquired for the pending purge confirmation.
    #[must_use]
    pub fn pending_reservation(&self) -> Option<&crate::quarantine::Reservation> {
        self.pending_reservation.as_ref()
    }

    /// Whether a permanent removal is running.
    #[must_use]
    pub fn is_purging(&self) -> bool {
        self.purge_session.is_some()
    }

    /// Last completed permanent-removal result.
    #[must_use]
    pub fn last_purge(&self) -> Option<&crate::quarantine::PurgeOutcome> {
        self.last_purge.as_ref()
    }

    /// Toggle the highlighted quarantined item.
    pub fn toggle_selected(&mut self) {
        if self.confirming_purge || self.confirming_restore {
            return;
        }
        let Some(operation) = self.selected_operation() else {
            return;
        };
        if operation.state != OperationState::Quarantined {
            return;
        }
        let id = operation.operation_id.clone();
        if !self.selected_ids.remove(&id) {
            self.selected_ids.insert(id);
        }
    }

    /// Select every quarantined item.
    pub fn select_all(&mut self) {
        if self.confirming_purge || self.confirming_restore {
            return;
        }
        self.selected_ids = self
            .operations
            .iter()
            .filter(|operation| operation.state == OperationState::Quarantined)
            .map(|operation| operation.operation_id.clone())
            .collect();
    }

    /// Clear the selection.
    pub fn select_none(&mut self) {
        if self.confirming_purge || self.confirming_restore {
            return;
        }
        self.selected_ids.clear();
    }

    /// Select exactly these operations (still held items only).
    pub fn select_ids(&mut self, ids: &[String]) {
        if self.confirming_purge || self.confirming_restore {
            return;
        }
        self.selected_ids = self
            .operations
            .iter()
            .filter(|operation| {
                operation.state == OperationState::Quarantined
                    && ids.contains(&operation.operation_id)
            })
            .map(|operation| operation.operation_id.clone())
            .collect();
    }

    /// Ask for irreversible approval of the selected items.
    pub fn request_purge(&mut self) {
        if !self.selected_ids.is_empty()
            && !self.is_purging()
            && !self.confirming_purge
            && !self.is_confirming_restore()
        {
            let records: Vec<OperationRecord> = self
                .operations
                .iter()
                .filter(|operation| {
                    operation.state == OperationState::Quarantined
                        && self.selected_ids.contains(&operation.operation_id)
                })
                .cloned()
                .collect();
            match crate::quarantine::PurgeApproval::from_records(&records) {
                Ok(approval) => match self.service.reserve_purge(&approval) {
                    Ok(reservation) => {
                        self.pending_purge_ids = approval.operation_ids.iter().cloned().collect();
                        self.pending_purge_approval = Some(approval);
                        self.pending_reservation = reservation;
                        self.confirming_purge = true;
                        self.error = None;
                        self.error_context = None;
                    }
                    Err(error) => {
                        self.error = Some(error);
                        self.error_context = Some(ActionError::Purge);
                    }
                },
                Err(error) => {
                    self.error = Some(error.to_string());
                    self.error_context = Some(ActionError::Purge);
                }
            }
        }
    }

    fn release_pending_reservation(&mut self, reason: &str) {
        if let Some(reservation) = self.pending_reservation.take()
            && let Err(error) = self
                .service
                .release_reservation(&reservation.reservation_id, reason)
        {
            self.error = Some(error);
            self.error_context = Some(ActionError::Purge);
        }
    }

    /// Decline permanent removal.
    pub fn decline_purge(&mut self) {
        self.confirming_purge = false;
        self.pending_purge_ids.clear();
        self.pending_purge_approval = None;
        self.release_pending_reservation("owner cancelled pending approval");
    }

    /// Approve and permanently remove the selected payloads on a worker thread.
    pub fn approve_purge(&mut self) {
        if !self.confirming_purge || self.purge_session.is_some() {
            return;
        }
        self.confirming_purge = false;
        self.last_purge = None;
        let Some(approval) = self.pending_purge_approval.take() else {
            self.pending_purge_ids.clear();
            return;
        };
        if approval.verify_integrity().is_err() {
            self.release_pending_reservation("approval integrity check failed before execution");
            self.pending_purge_ids.clear();
            return;
        }
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-purge".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.purge_approved(&approval));
            }) {
            Ok(handle) => {
                self.purge_session = Some(Background::new(receiver, handle));
                self.error = None;
                self.error_context = None;
            }
            Err(error) => {
                self.release_pending_reservation("could not start purge worker thread");
                self.error = Some(format!("cannot start permanent removal: {error}"));
                self.error_context = Some(ActionError::Purge);
            }
        }
    }

    /// Ask for restore approval.
    pub fn request_restore(&mut self) {
        if self.confirming_purge || self.confirming_restore || self.is_restoring() {
            return;
        }
        let restorable = self
            .selected_operation()
            .filter(|operation| operation.state == OperationState::Quarantined)
            .map(|operation| operation.operation_id.clone());
        if let Some(id) = restorable {
            self.pending_restore_id = Some(id);
            self.confirming_restore = true;
        }
    }

    /// Exact operation id captured for the pending restore confirmation.
    #[must_use]
    pub fn pending_restore_id(&self) -> Option<&str> {
        self.pending_restore_id.as_deref()
    }

    /// Decline a restore.
    pub fn decline_restore(&mut self) {
        self.confirming_restore = false;
        self.pending_restore_id = None;
    }

    /// Approve and start a restore on a worker thread.
    pub fn approve_restore(&mut self) {
        if !self.confirming_restore || self.restore_session.is_some() {
            return;
        }
        self.confirming_restore = false;
        self.last_restore = None;
        let Some(operation_id) = self.pending_restore_id.take() else {
            return;
        };
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-restore".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.restore(&operation_id));
            }) {
            Ok(handle) => {
                self.restore_session = Some(Background::new(receiver, handle));
                self.error = None;
                self.error_context = None;
            }
            Err(error) => {
                self.error = Some(format!("cannot start restore worker: {error}"));
                self.error_context = Some(ActionError::Restore);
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
        if self.purge_session.is_some() {
            let received = self.purge_session.as_ref().map(Background::try_recv);
            match received {
                Some(Ok(Ok(outcome))) => {
                    self.finish_purge();
                    // Only successfully removed items leave the selection;
                    // refused items stay selected and visible for retry.
                    for id in &outcome.removed {
                        self.selected_ids.remove(id);
                    }
                    self.last_purge = Some(outcome);
                    self.error = None;
                    self.error_context = None;
                    self.refresh();
                    return;
                }
                Some(Ok(Err(message))) => {
                    self.finish_purge();
                    self.error = Some(message);
                    self.error_context = Some(ActionError::Purge);
                    return;
                }
                Some(Err(TryRecvError::Empty)) | None => return,
                Some(Err(TryRecvError::Disconnected)) => {
                    self.finish_purge();
                    self.error = Some("permanent removal stopped unexpectedly".to_owned());
                    self.error_context = Some(ActionError::Purge);
                    return;
                }
            }
        }
        if self.restore_session.is_some() {
            let received = self.restore_session.as_ref().map(Background::try_recv);
            match received {
                Some(Ok(Ok(outcome))) => {
                    self.finish_restore();
                    self.last_restore = Some(outcome);
                    self.error = None;
                    self.error_context = None;
                    self.refresh();
                    return;
                }
                Some(Ok(Err(message))) => {
                    self.finish_restore();
                    self.error = Some(message);
                    self.error_context = Some(ActionError::Restore);
                    return;
                }
                Some(Err(TryRecvError::Empty)) | None => return,
                Some(Err(TryRecvError::Disconnected)) => {
                    self.finish_restore();
                    self.error = Some("restore worker stopped unexpectedly".to_owned());
                    self.error_context = Some(ActionError::Restore);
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
                self.error_context = Some(ActionError::Recover);
            }
            Some(Err(TryRecvError::Empty)) | None => {}
            Some(Err(TryRecvError::Disconnected)) => {
                self.finish_recover();
                self.error = Some("recovery worker stopped unexpectedly".to_owned());
                self.error_context = Some(ActionError::Recover);
            }
        }
    }

    fn finish_purge(&mut self) {
        self.pending_purge_ids.clear();
        self.pending_purge_approval = None;
        self.pending_reservation = None;
        if let Some(mut session) = self.purge_session.take() {
            session.join();
        }
    }

    fn finish_restore(&mut self) {
        self.pending_restore_id = None;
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
    #[test]
    fn free_delta_reports_positive_zero_negative_and_unavailable() {
        use super::ExecutionOutcome;
        use crate::executor::ExecutionReport;

        let report = || ExecutionReport {
            plan_id: "p".to_owned(),
            operations: Vec::new(),
            quarantined_apparent_bytes: 0,
            quarantined_allocated_bytes: Some(0),
            failed: 0,
            started_unix_ms: 0,
            finished_unix_ms: 1,
            duration_ms: 1,
        };
        let outcome = |before, after| ExecutionOutcome {
            report: report(),
            free_before: before,
            free_after: after,
        };
        assert_eq!(outcome(Some(1_000), Some(1_500)).free_delta(), Some(500));
        assert_eq!(outcome(Some(1_000), Some(1_000)).free_delta(), Some(0));
        assert_eq!(outcome(Some(1_500), Some(1_000)).free_delta(), Some(-500));
        assert_eq!(outcome(None, Some(1_000)).free_delta(), None);
        assert_eq!(outcome(Some(1_000), None).free_delta(), None);
    }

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
        purge_calls: Mutex<Vec<(Vec<String>, Vec<String>)>>,
    }

    impl CleanupService for FakeCleanup {
        fn build(
            &self,
            _discovery: &DiscoveryReport,
            _selected: Option<&[String]>,
            _approved_review_ids: &[String],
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
                excluded_summary: vec!["changed since the scan: 2 item(s)".to_owned()],
                excluded_items: Vec::new(),
                excluded_bytes: 42,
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
                purged: Vec::new(),
            })
        }
        fn purge(
            &self,
            operation_ids: &[String],
            approved: &[String],
        ) -> Result<crate::quarantine::PurgeOutcome, String> {
            self.purge_calls
                .lock()
                .expect("lock")
                .push((operation_ids.to_vec(), approved.to_vec()));
            Ok(crate::quarantine::PurgeOutcome {
                removed: approved.to_vec(),
                removed_bytes: 0,
                free_before: Some(0),
                free_after: Some(0),
                failures: Vec::new(),
                reconciled: Vec::new(),
                active_writers: Vec::new(),
                writer_detection_incomplete: false,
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
            purge_started: false,
            mount_id: None,
            birth_time_secs: None,
            birth_time_nanos: None,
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
        assert_eq!(state.excluded_bytes(), 42);
        assert_eq!(
            state.excluded_summary(),
            ["changed since the scan: 2 item(s)"]
        );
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

    fn held(id: &str, bytes: u64, state: OperationState) -> OperationRecord {
        let mut record = operation(state);
        record.operation_id = id.to_owned();
        record.candidate_id = format!("cf-{id}");
        record.expected_bytes = bytes;
        record.actual_bytes = Some(bytes);
        record.original_path = PathBuf::from(format!("/home/dev/{id}"));
        record.payload_path = PathBuf::from(format!("/data/quarantine/payloads/{id}/item"));
        record
    }

    #[test]
    fn space_toggles_the_highlighted_held_item_despite_closed_manifest_records() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        {
            let mut ops = fake.operations.lock().expect("lock");
            ops.push(held("failed", 10, OperationState::Failed));
            ops.push(held("a", 100, OperationState::Quarantined));
            ops.push(held("prepared", 10, OperationState::Prepared));
            ops.push(held("b", 200, OperationState::Quarantined));
        }
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        assert_eq!(state.held_operations().len(), 2);
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("a"),
            "highlight is the first held item, not the failed record"
        );

        // Space selects the highlighted held item; pressed again deselects.
        state.toggle_selected();
        assert!(state.selected_ids().contains("a"));
        assert!(!state.selected_ids().contains("failed"));
        assert!(!state.selected_ids().contains("prepared"));
        state.toggle_selected();
        assert_eq!(state.selected_ids().len(), 0);

        // Navigation moves within the held list only and selects individually.
        state.move_selection(1);
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("b")
        );
        state.toggle_selected();
        assert!(state.selected_ids().contains("b"));
        assert!(!state.selected_ids().contains("a"));
        state.move_selection(5);
        assert_eq!(state.selected(), 1, "clamped to last held item");
        state.move_selection(-9);
        assert_eq!(state.selected(), 0, "clamped to first held item");

        state.select_all();
        assert_eq!(state.selected_ids().len(), 2);
        assert!(state.selected_ids().contains("a") && state.selected_ids().contains("b"));
        state.select_none();
        assert_eq!(state.selected_ids().len(), 0);
    }

    #[test]
    fn restore_targets_the_highlighted_held_item_only() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        {
            let mut ops = fake.operations.lock().expect("lock");
            ops.push(held("failed", 10, OperationState::Failed));
            ops.push(held("a", 100, OperationState::Quarantined));
            ops.push(held("b", 200, OperationState::Quarantined));
        }
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        state.move_selection(1);
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("b")
        );
        state.request_restore();
        assert!(state.is_confirming_restore());
        state.restore_and_wait();
        assert_eq!(fake.restored.lock().expect("lock").as_slice(), ["b"]);
    }

    #[test]
    fn refresh_keeps_the_same_highlighted_item_and_prunes_gone_approvals() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        {
            let mut ops = fake.operations.lock().expect("lock");
            ops.push(held("a", 100, OperationState::Quarantined));
            ops.push(held("b", 200, OperationState::Quarantined));
        }
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        state.move_selection(1); // highlight b
        state.select_all();
        // A new closed record appears before the held items.
        fake.operations
            .lock()
            .expect("lock")
            .insert(0, held("failed", 1, OperationState::Failed));
        state.refresh();
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("b"),
            "highlight follows the same operation across refresh"
        );
        // b is purged/removed: approval for it is dropped and the cursor
        // stays on a valid remaining held item.
        fake.operations
            .lock()
            .expect("lock")
            .retain(|operation| operation.operation_id != "b");
        state.refresh();
        assert!(!state.selected_ids().contains("b"));
        assert!(state.selected_ids().contains("a"));
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("a")
        );
    }

    #[test]
    fn empty_holding_list_ignores_selection_and_navigation() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        fake.operations
            .lock()
            .expect("lock")
            .push(held("failed", 1, OperationState::Failed));
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        assert_eq!(state.held_operations().len(), 0);
        state.move_selection(1);
        state.move_selection(-1);
        assert_eq!(state.selected(), 0);
        state.toggle_selected();
        assert_eq!(state.selected_ids().len(), 0);
        state.request_restore();
        assert!(!state.is_confirming_restore());
        state.request_purge();
        assert!(!state.is_confirming_purge());
    }

    #[test]
    fn purge_confirmation_snapshots_the_exact_selected_ids() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        {
            let mut ops = fake.operations.lock().expect("lock");
            ops.push(held("a", 100, OperationState::Quarantined));
            ops.push(held("b", 200, OperationState::Quarantined));
        }
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        state.toggle_selected();
        assert_eq!(state.selected_ids().len(), 1);
        state.request_purge();
        assert!(state.is_confirming_purge());
        let pending: Vec<String> = state.pending_purge_ids().iter().cloned().collect();
        assert_eq!(pending, vec!["a".to_owned()]);
        // Attempts to widen or change selection while confirming are ignored
        // and cannot change what Y approves.
        state.select_all();
        state.toggle_selected();
        state.select_ids(&["b".to_owned()]);
        state.select_none();
        assert_eq!(
            state
                .pending_purge_ids()
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            vec!["a".to_owned()]
        );
        assert_eq!(
            state.selected_ids().iter().cloned().collect::<Vec<_>>(),
            vec!["a".to_owned()]
        );
        state.approve_purge();
        for _ in 0..100 {
            state.poll();
            if !fake.purge_calls.lock().expect("lock").is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let calls = fake.purge_calls.lock().expect("lock").clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, vec!["a".to_owned()]);
        assert_eq!(calls[0].1, vec!["a".to_owned()]);
        assert!(state.pending_purge_ids().is_empty());

        // Declining clears the pending snapshot and re-enables selection.
        state.move_selection(1);
        state.request_purge();
        state.decline_purge();
        assert!(state.pending_purge_ids().is_empty());
        state.select_ids(&["b".to_owned()]);
        assert_eq!(
            state.selected_ids().iter().cloned().collect::<Vec<_>>(),
            vec!["b".to_owned()]
        );
    }

    #[test]
    fn restore_confirmation_snapshots_the_highlighted_item() {
        let fake = std::sync::Arc::new(FakeCleanup::default());
        {
            let mut ops = fake.operations.lock().expect("lock");
            ops.push(held("a", 100, OperationState::Quarantined));
            ops.push(held("b", 200, OperationState::Quarantined));
        }
        let mut state = QuarantineState::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn CleanupService>
        );
        state.refresh();
        state.request_restore();
        assert_eq!(state.pending_restore_id(), Some("a"));
        // Navigation and selection changes cannot retarget the pending Y.
        state.move_selection(1);
        state.toggle_selected();
        assert_eq!(
            state
                .selected_operation()
                .map(|op| op.operation_id.as_str()),
            Some("a")
        );
        state.approve_restore();
        for _ in 0..100 {
            if !state.is_restoring() {
                break;
            }
            state.poll();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(fake.restored.lock().expect("lock").as_slice(), ["a"]);
        assert!(state.pending_restore_id().is_none());
    }
}
