#![cfg(all(target_os = "linux", feature = "sqlite"))]

//! Guided `OpenCode` project/session cleanup state.
//!
//! The TUI only presents and selects; all validation, backup, deletion,
//! checkpoint, VACUUM and verification stay in the SQLite maintenance engine.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::app::controller::AppContext;
use crate::sqlite::{
    AccessReport, CleanupOutcome, CleanupRequest, ProcessInfo, ProjectAnalysis, ShutdownOutcome,
    SystemProbe, analyze_projects, check_opencode_cli_version, cleanup, shutdown_opencode,
};

/// Read-only/cleanup operations used by the guided `OpenCode` screen.
pub trait OpenCodeService: Send + Sync {
    /// Run a fresh read-only project analysis.
    ///
    /// # Errors
    ///
    /// Returns a message when the database cannot be analysed.
    fn analyze(&self) -> Result<ProjectAnalysis, String>;

    /// Run the existing approved SQLite cleanup.
    ///
    /// # Errors
    ///
    /// Returns a message when safety, backup or cleanup fails.
    fn cleanup(&self, request: CleanupRequest) -> Result<CleanupOutcome, String>;

    /// Ask eligible OpenCode processes holding `db_path` to shut down
    /// (`force=false`, graceful) or force-stop them (`force=true`).
    /// Each target is revalidated immediately before signalling.
    /// Default: unavailable (test doubles stay read-only).
    ///
    /// # Errors
    ///
    /// Returns a message when shutdown cannot be attempted at all.
    fn shutdown(
        &self,
        _db_path: &std::path::Path,
        _targets: &[ProcessInfo],
        _force: bool,
    ) -> Result<ShutdownOutcome, String> {
        Err("Closing OpenCode is not available in this build.".to_owned())
    }
}

impl<T: OpenCodeService + ?Sized> OpenCodeService for Arc<T> {
    fn analyze(&self) -> Result<ProjectAnalysis, String> {
        (**self).analyze()
    }
    fn cleanup(&self, request: CleanupRequest) -> Result<CleanupOutcome, String> {
        (**self).cleanup(request)
    }
    fn shutdown(
        &self,
        db_path: &std::path::Path,
        targets: &[ProcessInfo],
        force: bool,
    ) -> Result<ShutdownOutcome, String> {
        (**self).shutdown(db_path, targets, force)
    }
}

/// Unavailable service for builds without SQLite maintenance.
#[derive(Debug, Default)]
pub struct UnavailableOpenCode;

impl OpenCodeService for UnavailableOpenCode {
    fn analyze(&self) -> Result<ProjectAnalysis, String> {
        Err("This feature is not included in this version.".to_owned())
    }
    fn cleanup(&self, _request: CleanupRequest) -> Result<CleanupOutcome, String> {
        Err("This feature is not included in this version.".to_owned())
    }
}

/// Real service.
#[derive(Debug)]
pub struct ControllerOpenCodeService {
    context: Arc<AppContext>,
}

impl ControllerOpenCodeService {
    /// Wrap an application context.
    #[must_use]
    pub fn new(context: Arc<AppContext>) -> Self {
        Self { context }
    }
}

impl OpenCodeService for ControllerOpenCodeService {
    fn analyze(&self) -> Result<ProjectAnalysis, String> {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            let database = crate::tui::sqlite::SqliteState::resolve_database(&self.context)
                .ok_or_else(|| "The OpenCode database was not found.".to_owned())?;
            check_opencode_cli_version()?;
            analyze_projects(&database, &SystemProbe).map_err(|error| error.to_string())
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            Err("This feature is not included in this version.".to_owned())
        }
    }

    fn shutdown(
        &self,
        db_path: &std::path::Path,
        targets: &[ProcessInfo],
        force: bool,
    ) -> Result<ShutdownOutcome, String> {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            let timeout = if force {
                std::time::Duration::from_secs(5)
            } else {
                std::time::Duration::from_secs(10)
            };
            Ok(shutdown_opencode(db_path, targets, force, timeout))
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            let _ = (db_path, targets, force);
            Err("Closing OpenCode is not available in this build.".to_owned())
        }
    }

    fn cleanup(&self, request: CleanupRequest) -> Result<CleanupOutcome, String> {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            cleanup(&SystemProbe, self.context.paths(), &request).map_err(|error| error.to_string())
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            let _ = request;
            Err("This feature is not included in this version.".to_owned())
        }
    }
}

/// Visible phase.
#[derive(Debug, Clone)]
pub enum Phase {
    /// A check/analysis is running.
    Checking,
    /// Access is unsafe; a fresh check is required.
    Blocked(AccessReport),
    /// Project list.
    Projects,
    /// Sessions of one project.
    Sessions(usize),
    /// Review selected conversations.
    Review,
    /// Cleanup is running.
    Cleaning,
    /// Result.
    Result(Box<CleanupOutcome>),
    /// Error with a plain message.
    Error(String),
}

#[derive(Debug)]
struct Worker<T> {
    receiver: Receiver<T>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl<T> Worker<T> {
    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Guided `OpenCode` state.
pub struct OpenCodeState {
    service: Arc<dyn OpenCodeService>,
    phase: Phase,
    analysis: Option<ProjectAnalysis>,
    selected: BTreeSet<String>,
    project_cursor: usize,
    session_cursor: usize,
    vacuum: bool,
    analysis_worker: Option<Worker<Result<ProjectAnalysis, String>>>,
    cleanup_worker: Option<Worker<Result<CleanupOutcome, String>>>,
    shutdown_worker: Option<Worker<Result<ShutdownOutcome, String>>>,
    /// Pending shutdown confirmation: `Some(force)` when shown.
    shutdown_confirm: Option<bool>,
    /// Eligible targets snapshot taken when confirmation was requested.
    shutdown_targets: Vec<ProcessInfo>,
    /// Last shutdown result message, shown until the next action.
    shutdown_message: Option<String>,
    /// One-line notice (e.g. after a successful close).
    notice: Option<String>,
    /// Same-drive backup warning, computed once when Review opens.
    backup_warning: Option<String>,
    backup_dir: std::path::PathBuf,
    database: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for OpenCodeState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenCodeState")
            .field("phase", &self.phase)
            .field("selected", &self.selected.len())
            .finish_non_exhaustive()
    }
}

impl OpenCodeState {
    /// Create the guided state.
    #[must_use]
    pub fn new(service: Arc<dyn OpenCodeService>, backup_dir: std::path::PathBuf) -> Self {
        Self {
            service,
            phase: Phase::Checking,
            analysis: None,
            selected: BTreeSet::new(),
            project_cursor: 0,
            session_cursor: 0,
            vacuum: false,
            analysis_worker: None,
            cleanup_worker: None,
            shutdown_worker: None,
            shutdown_confirm: None,
            shutdown_targets: Vec::new(),
            shutdown_message: None,
            notice: None,
            backup_warning: None,
            backup_dir,
            database: None,
        }
    }

    /// Unavailable state.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(
            Arc::new(UnavailableOpenCode),
            std::path::PathBuf::from("unused"),
        )
    }

    /// Current phase.
    #[must_use]
    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    /// Analysis, once successful.
    #[must_use]
    pub fn analysis(&self) -> Option<&ProjectAnalysis> {
        self.analysis.as_ref()
    }

    /// Selected session ids.
    #[must_use]
    pub fn selected(&self) -> &BTreeSet<String> {
        &self.selected
    }

    /// Selected potential bytes.
    #[must_use]
    pub fn selected_bytes(&self) -> u64 {
        self.analysis.as_ref().map_or(0, |analysis| {
            analysis
                .projects
                .iter()
                .flat_map(|project| project.sessions.iter())
                .filter(|session| self.selected.contains(&session.id))
                .map(|session| session.potential_bytes)
                .sum()
        })
    }

    /// Project cursor.
    #[must_use]
    pub fn project_cursor(&self) -> usize {
        self.project_cursor
    }

    /// Session cursor.
    #[must_use]
    pub fn session_cursor(&self) -> usize {
        self.session_cursor
    }

    /// Whether optimisation (VACUUM) is enabled.
    #[must_use]
    pub fn vacuum(&self) -> bool {
        self.vacuum
    }

    /// Whether a worker is running.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.analysis_worker.is_some()
            || self.cleanup_worker.is_some()
            || self.shutdown_worker.is_some()
    }

    /// Eligible shutdown targets from the current Blocked report:
    /// OpenCode processes verifiably holding the database open.
    #[must_use]
    pub fn shutdown_targets(&self) -> Vec<ProcessInfo> {
        match &self.phase {
            Phase::Blocked(access) => access
                .processes
                .iter()
                .filter(|process| process.eligible_for_shutdown())
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Pending shutdown confirmation (`Some(true)` = force stop).
    #[must_use]
    pub fn shutdown_confirm(&self) -> Option<bool> {
        self.shutdown_confirm
    }

    /// Last shutdown result message.
    #[must_use]
    pub fn shutdown_message(&self) -> Option<&str> {
        self.shutdown_message.as_deref()
    }

    /// Whether a shutdown worker is currently running.
    #[must_use]
    pub fn shutdown_running(&self) -> bool {
        self.shutdown_worker.is_some()
    }

    /// One-line notice.
    #[must_use]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Ask to close OpenCode (`force=false`) or force-stop it
    /// (`force=true`). Only arms the confirmation; nothing is
    /// signalled until `confirm_shutdown`.
    pub fn request_shutdown(&mut self, force: bool) {
        if !matches!(self.phase, Phase::Blocked(_)) || self.is_busy() {
            return;
        }
        let targets = self.shutdown_targets();
        if targets.is_empty() {
            self.notice =
                Some("No OpenCode process holding the database could be verified.".to_owned());
            return;
        }
        self.shutdown_targets = targets;
        self.shutdown_confirm = Some(force);
        self.notice = None;
    }

    /// Cancel a pending shutdown confirmation.
    pub fn cancel_shutdown(&mut self) {
        self.shutdown_confirm = None;
    }

    /// Confirm and start the shutdown worker.
    pub fn confirm_shutdown(&mut self) {
        let Some(force) = self.shutdown_confirm.take() else {
            return;
        };
        if self.shutdown_worker.is_some() {
            return;
        }
        let Some(database) = self.database.clone().or_else(|| {
            self.analysis
                .as_ref()
                .map(|analysis| std::path::PathBuf::from(&analysis.database_path))
        }) else {
            self.notice = Some("The OpenCode database was not found.".to_owned());
            return;
        };
        let targets = std::mem::take(&mut self.shutdown_targets);
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-opencode-shutdown".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.shutdown(&database, &targets, force));
            }) {
            Ok(handle) => {
                self.shutdown_worker = Some(Worker {
                    receiver,
                    handle: Some(handle),
                });
            }
            Err(error) => {
                self.notice = Some(format!("Close could not start: {error}"));
            }
        }
    }

    /// Start a fresh check; never reuses the previous access report.
    pub fn start_check(&mut self) {
        if self.is_busy() {
            return;
        }
        self.phase = Phase::Checking;
        self.analysis = None;
        self.shutdown_confirm = None;
        self.selected.clear();
        self.project_cursor = 0;
        self.session_cursor = 0;
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-opencode-check".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.analyze());
            }) {
            Ok(handle) => {
                self.analysis_worker = Some(Worker {
                    receiver,
                    handle: Some(handle),
                });
            }
            Err(error) => self.phase = Phase::Error(format!("Check could not start: {error}")),
        }
    }

    /// Collect finished work.
    pub fn poll(&mut self) {
        if let Some(worker) = &self.analysis_worker {
            match worker.receiver.try_recv() {
                Ok(Ok(analysis)) => {
                    self.finish_analysis();
                    if analysis.access.safe_for_mutation() {
                        self.phase = Phase::Projects;
                    } else {
                        self.phase = Phase::Blocked(analysis.access.clone());
                    }
                    self.database = Some(std::path::PathBuf::from(&analysis.database_path));
                    self.analysis = Some(analysis);
                }
                Ok(Err(message)) => {
                    self.finish_analysis();
                    self.phase = Phase::Error(message);
                }
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    self.finish_analysis();
                    self.phase = Phase::Error("Check stopped unexpectedly.".to_owned());
                }
            }
        }
        if let Some(worker) = &self.shutdown_worker {
            match worker.receiver.try_recv() {
                Ok(Ok(outcome)) => {
                    self.finish_shutdown();
                    if outcome.stopped {
                        self.notice = Some(
                            "OpenCode has closed. Database is ready for safety checks.".to_owned(),
                        );
                        self.shutdown_message = None;
                    } else {
                        self.notice = None;
                        self.shutdown_message = Some(outcome.message);
                    }
                    // Always re-probe from scratch after any attempt.
                    self.start_check();
                }
                Ok(Err(message)) => {
                    self.finish_shutdown();
                    self.shutdown_message = Some(message);
                    self.start_check();
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.finish_shutdown();
                    self.shutdown_message = Some("Close OpenCode stopped unexpectedly.".to_owned());
                    self.start_check();
                }
            }
        }
        if let Some(worker) = &self.cleanup_worker {
            match worker.receiver.try_recv() {
                Ok(Ok(outcome)) => {
                    self.finish_cleanup();
                    self.selected.clear();
                    self.phase = Phase::Result(Box::new(outcome));
                }
                Ok(Err(message)) => {
                    self.finish_cleanup();
                    self.phase = Phase::Error(message);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.finish_cleanup();
                    self.phase = Phase::Error("Cleanup stopped unexpectedly.".to_owned());
                }
            }
        }
    }

    fn finish_analysis(&mut self) {
        if let Some(mut worker) = self.analysis_worker.take() {
            worker.join();
        }
    }

    fn finish_shutdown(&mut self) {
        if let Some(mut worker) = self.shutdown_worker.take() {
            worker.join();
        }
    }

    fn finish_cleanup(&mut self) {
        if let Some(mut worker) = self.cleanup_worker.take() {
            worker.join();
        }
    }

    /// Project list movement.
    pub fn move_project(&mut self, delta: i32) {
        let rows = self
            .analysis
            .as_ref()
            .map_or(0, |analysis| analysis.projects.len());
        if rows == 0 {
            self.project_cursor = 0;
            return;
        }
        let next = i64::try_from(self.project_cursor).unwrap_or(0) + i64::from(delta);
        self.project_cursor =
            usize::try_from(next.clamp(0, i64::try_from(rows - 1).unwrap_or(0))).unwrap_or(0);
    }

    /// Session list movement.
    pub fn move_session(&mut self, delta: i32) {
        let rows = self.current_sessions().len();
        if rows == 0 {
            self.session_cursor = 0;
            return;
        }
        let next = i64::try_from(self.session_cursor).unwrap_or(0) + i64::from(delta);
        self.session_cursor =
            usize::try_from(next.clamp(0, i64::try_from(rows - 1).unwrap_or(0))).unwrap_or(0);
    }

    fn current_sessions(&self) -> &[crate::sqlite::SessionInfo] {
        if let Phase::Sessions(index) = self.phase {
            self.analysis
                .as_ref()
                .and_then(|analysis| analysis.projects.get(index))
                .map_or(&[], |project| project.sessions.as_slice())
        } else {
            &[]
        }
    }

    /// Open the highlighted project.
    pub fn open_project(&mut self) {
        if let Some(project) = self
            .analysis
            .as_ref()
            .and_then(|analysis| analysis.projects.get(self.project_cursor))
        {
            let index = self.project_cursor;
            self.phase = Phase::Sessions(index);
            self.session_cursor = project
                .sessions
                .iter()
                .position(|s| s.eligible)
                .unwrap_or(0);
        }
    }

    /// Back from sessions to projects, or from projects to the caller.
    pub fn back(&mut self) -> bool {
        match self.phase {
            Phase::Sessions(_) | Phase::Review => {
                self.phase = Phase::Projects;
                true
            }
            _ => false,
        }
    }

    /// Every session removed together with `id` (itself + descendants).
    /// Native OpenCode deletes the whole family, so approval must too.
    #[must_use]
    pub fn family_ids(&self, id: &str) -> Vec<String> {
        let Some(analysis) = &self.analysis else {
            return vec![id.to_owned()];
        };
        for project in &analysis.projects {
            if let Some(session) = project.sessions.iter().find(|session| session.id == id) {
                let mut family = session.child_ids.clone();
                family.push(id.to_owned());
                return family;
            }
        }
        vec![id.to_owned()]
    }

    /// Child conversations included in the current selection.
    #[must_use]
    pub fn selected_child_count(&self) -> usize {
        let Some(analysis) = &self.analysis else {
            return 0;
        };
        analysis
            .projects
            .iter()
            .flat_map(|project| project.sessions.iter())
            .filter(|session| {
                !session.child_ids.is_empty()
                    && self.selected.contains(&session.id)
                    && session
                        .child_ids
                        .iter()
                        .all(|child| self.selected.contains(child))
            })
            .count()
    }

    /// Bytes attributable to child conversations inside the selection.
    #[must_use]
    pub fn selected_child_bytes(&self) -> u64 {
        let Some(analysis) = &self.analysis else {
            return 0;
        };
        analysis
            .projects
            .iter()
            .flat_map(|project| project.sessions.iter())
            .filter(|session| {
                self.selected.contains(&session.id)
                    && analysis.projects.iter().any(|project| {
                        project.sessions.iter().any(|parent| {
                            parent.child_ids.iter().any(|child| child == &session.id)
                                && self.selected.contains(&parent.id)
                        })
                    })
            })
            .fold(0_u64, |total, session| {
                total.saturating_add(session.potential_bytes)
            })
    }

    /// Add the descendants of every selected session (approval closure).
    fn include_families(&mut self) {
        let selected: Vec<String> = self.selected.iter().cloned().collect();
        for id in selected {
            for child in self.family_ids(&id) {
                self.selected.insert(child);
            }
        }
    }

    /// Toggle the highlighted project's eligible conversations.
    pub fn toggle_project(&mut self) {
        let Some(project) = self
            .analysis
            .as_ref()
            .and_then(|analysis| analysis.projects.get(self.project_cursor))
            .cloned()
        else {
            return;
        };
        let eligible: Vec<String> = project
            .sessions
            .iter()
            .filter(|session| session.eligible)
            .map(|session| session.id.clone())
            .collect();
        if eligible.is_empty() {
            return;
        }
        let families: Vec<Vec<String>> = eligible.iter().map(|id| self.family_ids(id)).collect();
        let all = families
            .iter()
            .all(|family| family.iter().all(|id| self.selected.contains(id)));
        for family in families {
            for id in family {
                if all {
                    self.selected.remove(&id);
                } else {
                    self.selected.insert(id);
                }
            }
        }
    }

    /// Toggle one session.
    pub fn toggle_session(&mut self) {
        let Some(session) = self.current_sessions().get(self.session_cursor) else {
            return;
        };
        if !session.eligible {
            return;
        }
        let id = session.id.clone();
        let family = self.family_ids(&id);
        if self.selected.contains(&id) {
            for member in family {
                self.selected.remove(&member);
            }
        } else {
            for member in family {
                self.selected.insert(member);
            }
        }
    }

    /// Select every eligible session.
    pub fn select_all(&mut self) {
        if let Some(analysis) = &self.analysis {
            self.selected = analysis
                .projects
                .iter()
                .flat_map(|project| project.sessions.iter())
                .filter(|session| session.eligible)
                .map(|session| session.id.clone())
                .collect();
            // Select-all must include every child of the selected
            // families, exactly as the approval will remove them.
            self.include_families();
        }
    }

    /// Select none.
    pub fn select_none(&mut self) {
        self.selected.clear();
    }

    /// Request review.
    pub fn review(&mut self) -> bool {
        // Close the approved set over child sessions: OpenCode deletes a
        // whole family, and the engine refuses a partial family anyway.
        self.include_families();
        if self.selected.is_empty() && !self.vacuum {
            return false;
        }
        self.backup_warning = self.analysis.as_ref().and_then(|analysis| {
            crate::sqlite::same_disk_warning(
                std::path::Path::new(&analysis.database_path),
                &self.backup_dir,
            )
        });
        self.phase = Phase::Review;
        true
    }

    /// Same-drive backup warning shown on Review, when applicable.
    #[must_use]
    pub fn backup_warning(&self) -> Option<&str> {
        self.backup_warning.as_deref()
    }

    /// Toggle optional database optimisation.
    pub fn toggle_vacuum(&mut self) {
        self.vacuum = !self.vacuum;
    }

    /// Approve and start cleanup.
    pub fn approve(&mut self) {
        if !matches!(self.phase, Phase::Review) || self.cleanup_worker.is_some() {
            return;
        }
        let mut ids: Vec<String> = self.selected.iter().cloned().collect();
        ids.sort();
        let approved = ids.clone();
        let Some(database) = self.database.clone() else {
            self.phase = Phase::Error("The OpenCode database was not found.".to_owned());
            return;
        };
        let request = CleanupRequest {
            database_path: database,
            session_ids: ids,
            approved_sessions: approved,
            backup_dir: self.backup_dir.clone(),
            vacuum: self.vacuum,
        };
        let service = Arc::clone(&self.service);
        let (sender, receiver) = mpsc::channel();
        match std::thread::Builder::new()
            .name("cleanforge-opencode-cleanup".to_owned())
            .spawn(move || {
                let _sent = sender.send(service.cleanup(request));
            }) {
            Ok(handle) => {
                self.cleanup_worker = Some(Worker {
                    receiver,
                    handle: Some(handle),
                });
                self.phase = Phase::Cleaning;
            }
            Err(error) => self.phase = Phase::Error(format!("Cleanup could not start: {error}")),
        }
    }

    /// Provide the resolved database path before approval.
    pub fn set_database(&mut self, path: std::path::PathBuf) {
        self.database = Some(path);
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenCodeService, OpenCodeState, Phase};
    use crate::sqlite::{
        AccessReport, BackupInfo, CleanupOutcome, CleanupRequest, ProjectAnalysis, ProjectInfo,
        SessionInfo,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    struct Fake {
        blocked: AtomicBool,
        requests: Mutex<Vec<CleanupRequest>>,
        holds: AtomicBool,
        shutdown_stopped: AtomicBool,
        shutdown_calls: Mutex<Vec<bool>>,
    }

    impl Fake {
        fn new(blocked: bool) -> Self {
            Self {
                blocked: AtomicBool::new(blocked),
                requests: Mutex::new(Vec::new()),
                holds: AtomicBool::new(true),
                shutdown_stopped: AtomicBool::new(true),
                shutdown_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl OpenCodeService for Fake {
        fn shutdown(
            &self,
            _db_path: &std::path::Path,
            targets: &[crate::sqlite::ProcessInfo],
            force: bool,
        ) -> Result<crate::sqlite::ShutdownOutcome, String> {
            self.shutdown_calls.lock().expect("lock").push(force);
            let stopped = self.shutdown_stopped.load(Ordering::SeqCst);
            if stopped {
                self.blocked.store(false, Ordering::SeqCst);
            }
            Ok(crate::sqlite::ShutdownOutcome {
                stopped,
                message: if stopped {
                    "OpenCode has closed. Database handle released.".to_owned()
                } else {
                    "OpenCode is still running after the graceful close request.".to_owned()
                },
                remaining: if stopped {
                    Vec::new()
                } else {
                    targets.to_vec()
                },
            })
        }

        fn analyze(&self) -> Result<ProjectAnalysis, String> {
            Ok(ProjectAnalysis {
                database_path: "/tmp/opencode.db".to_owned(),
                wal_bytes: 0,
                shm_bytes: 0,
                freelist_bytes: 0,
                sessions_total: 2,
                access: AccessReport {
                    active: self.blocked.load(Ordering::SeqCst),
                    opencode_running: self.blocked.load(Ordering::SeqCst),
                    processes: if self.blocked.load(Ordering::SeqCst) {
                        vec![crate::sqlite::ProcessInfo {
                            pid: 4242,
                            name: "opencode".to_owned(),
                            start_time: 99,
                            exe: Some("/usr/bin/opencode".to_owned()),
                            holds_database: self.holds.load(Ordering::SeqCst),
                            is_opencode: self.holds.load(Ordering::SeqCst),
                        }]
                    } else {
                        Vec::new()
                    },
                    ..AccessReport::default()
                },
                database_bytes: 1_000,
                sessions: 2,
                projects: vec![ProjectInfo {
                    id: "p1".to_owned(),
                    name: "CleanForge".to_owned(),
                    eligible_sessions: 2,
                    potential_bytes: 100,
                    sessions: vec![
                        SessionInfo {
                            id: "s1".to_owned(),
                            title: "First".to_owned(),
                            last_activity_unix_ms: 1,
                            potential_bytes: 100,
                            eligible: true,
                            reason: None,
                            child_ids: vec!["s3".to_owned()],
                        },
                        SessionInfo {
                            id: "s2".to_owned(),
                            title: "Second".to_owned(),
                            last_activity_unix_ms: 1,
                            potential_bytes: 50,
                            eligible: false,
                            reason: Some("referenced".to_owned()),
                            child_ids: Vec::new(),
                        },
                        SessionInfo {
                            id: "s3".to_owned(),
                            title: "Child".to_owned(),
                            last_activity_unix_ms: 1,
                            potential_bytes: 40,
                            eligible: true,
                            reason: None,
                            child_ids: Vec::new(),
                        },
                    ],
                }],
            })
        }

        fn cleanup(&self, request: CleanupRequest) -> Result<CleanupOutcome, String> {
            self.requests.lock().expect("lock").push(request);
            Ok(CleanupOutcome {
                operation_id: "op".to_owned(),
                completed: true,
                phase: crate::sqlite::OperationPhase::Completed,
                backup: BackupInfo {
                    path: "/tmp/backup".to_owned(),
                    bytes: 1,
                    created_at_unix_ms: 1,
                    integrity_ok: true,
                    schema_supported: true,
                    foreign_key_violations: 0,
                },
                deleted_rows: vec![("session_v2".to_owned(), 1)],
                estimated_payload_bytes: 100,
                database_bytes_before: 1_000,
                database_bytes_after: 900,
                wal_bytes_before: 0,
                wal_bytes_after: 0,
                shm_bytes_after: 0,
                free_bytes_before: 1_000,
                free_bytes_after: 1_100,
                free_space_delta_bytes: 100,
                database_reduction_bytes: 100,
                checkpoint_busy: 0,
                checkpointed_frames: 0,
                integrity_after: "ok".to_owned(),
                foreign_key_violations_after: 0,
                vacuumed: false,
                note: String::new(),
            })
        }
    }

    fn wait(state: &mut OpenCodeState) {
        for _ in 0..200 {
            state.poll();
            if !state.is_busy() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("worker did not finish");
    }

    #[test]
    fn blocked_state_rechecks_fresh_and_then_lists_projects() {
        let fake = Arc::new(Fake::new(true));
        let mut state = OpenCodeState::new(
            Arc::clone(&fake) as Arc<dyn OpenCodeService>,
            std::path::PathBuf::from("/tmp/b"),
        );
        state.start_check();
        wait(&mut state);
        assert!(matches!(state.phase(), Phase::Blocked(_)));
        fake.blocked.store(false, Ordering::SeqCst);
        state.start_check();
        wait(&mut state);
        assert!(matches!(state.phase(), Phase::Projects));
    }

    fn blocked_state(fake: &Arc<Fake>) -> OpenCodeState {
        let mut state = OpenCodeState::new(
            Arc::clone(fake) as Arc<dyn OpenCodeService>,
            std::path::PathBuf::from("/tmp/b"),
        );
        state.start_check();
        wait(&mut state);
        assert!(matches!(state.phase(), Phase::Blocked(_)));
        state
    }

    #[test]
    fn graceful_close_requires_confirmation_then_rechecks() {
        let fake = Arc::new(Fake::new(true));
        let mut state = blocked_state(&fake);
        assert_eq!(state.shutdown_targets().len(), 1);
        state.request_shutdown(false);
        assert_eq!(state.shutdown_confirm(), Some(false));
        assert!(
            fake.shutdown_calls.lock().expect("lock").is_empty(),
            "nothing signalled before confirmation"
        );
        state.confirm_shutdown();
        wait(&mut state);
        assert_eq!(
            *fake.shutdown_calls.lock().expect("lock"),
            vec![false],
            "graceful only"
        );
        assert!(matches!(state.phase(), Phase::Projects));
        assert!(
            state
                .notice()
                .is_some_and(|notice| notice.contains("has closed"))
        );
    }

    #[test]
    fn graceful_timeout_stays_blocked_and_never_auto_forces() {
        let fake = Arc::new(Fake::new(true));
        fake.shutdown_stopped.store(false, Ordering::SeqCst);
        let mut state = blocked_state(&fake);
        state.request_shutdown(false);
        state.confirm_shutdown();
        wait(&mut state);
        assert!(matches!(state.phase(), Phase::Blocked(_)));
        assert!(
            state
                .shutdown_message()
                .is_some_and(|message| message.contains("still running"))
        );
        assert_eq!(
            *fake.shutdown_calls.lock().expect("lock"),
            vec![false],
            "force stop is never automatic after a graceful timeout"
        );
    }

    #[test]
    fn force_stop_is_a_separate_explicit_confirmation() {
        let fake = Arc::new(Fake::new(true));
        let mut state = blocked_state(&fake);
        state.request_shutdown(true);
        assert_eq!(state.shutdown_confirm(), Some(true));
        assert!(fake.shutdown_calls.lock().expect("lock").is_empty());
        state.cancel_shutdown();
        assert_eq!(state.shutdown_confirm(), None);
        state.request_shutdown(true);
        state.confirm_shutdown();
        wait(&mut state);
        assert_eq!(*fake.shutdown_calls.lock().expect("lock"), vec![true]);
        assert!(matches!(state.phase(), Phase::Projects));
    }

    #[test]
    fn shutdown_request_without_verified_holder_does_not_arm() {
        let fake = Arc::new(Fake::new(true));
        fake.holds.store(false, Ordering::SeqCst);
        let mut state = blocked_state(&fake);
        assert_eq!(state.shutdown_targets(), Vec::new());
        state.request_shutdown(false);
        assert_eq!(state.shutdown_confirm(), None);
        assert!(
            state
                .notice()
                .is_some_and(|notice| notice.contains("No OpenCode process"))
        );
    }

    #[test]
    fn selection_excludes_ineligible_and_approval_is_exact() {
        let fake = Arc::new(Fake::new(false));
        let mut state = OpenCodeState::new(
            Arc::clone(&fake) as Arc<dyn OpenCodeService>,
            std::path::PathBuf::from("/tmp/b"),
        );
        state.start_check();
        wait(&mut state);
        state.toggle_project();
        // P15/B6: approving a parent approves its whole family.
        assert_eq!(state.selected().len(), 2);
        assert!(state.selected().contains("s1"));
        assert!(state.selected().contains("s3"), "child rides with parent");
        assert!(!state.selected().contains("s2"));
        assert_eq!(state.selected_child_count(), 1);
        assert_eq!(state.selected_child_bytes(), 40);
        state.select_none();
        state.select_all();
        assert_eq!(state.selected().len(), 2);
        assert!(state.selected().contains("s1"));
        assert!(state.selected().contains("s3"));
        assert!(!state.selected().contains("s2"));
        assert!(state.review());
        state.approve();
        wait(&mut state);
        assert!(matches!(state.phase(), Phase::Result(_)));
        let requests = fake.requests.lock().expect("lock");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].session_ids,
            vec!["s1".to_owned(), "s3".to_owned()]
        );
        assert_eq!(requests[0].approved_sessions, requests[0].session_ids);
    }

    #[test]
    fn review_closes_the_approved_set_over_children() {
        let fake = Arc::new(Fake::new(false));
        let mut state = OpenCodeState::new(
            Arc::clone(&fake) as Arc<dyn OpenCodeService>,
            std::path::PathBuf::from("/tmp/b"),
        );
        state.start_check();
        wait(&mut state);
        // Select only the parent (bypassing the toggle helper) — review
        // must still include the child so the engine never sees a
        // partial family.
        state.selected.insert("s1".to_owned());
        assert!(state.review());
        assert!(state.selected().contains("s3"));
        state.approve();
        wait(&mut state);
        let requests = fake.requests.lock().expect("lock");
        assert_eq!(
            requests[0].session_ids,
            vec!["s1".to_owned(), "s3".to_owned()]
        );
    }
}
