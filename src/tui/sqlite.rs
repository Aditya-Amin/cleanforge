//! Read-only SQLite maintenance view state.
//!
//! The dashboard never performs SQLite mutations. It shows the verified
//! read-only inspection and the recorded operation/recovery status so the user
//! can decide whether to run `cleanforge sqlite cleanup` from the CLI.

use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", feature = "sqlite"))]
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::app::controller::AppContext;
use crate::metadata::MetadataPaths;

/// Result delivered by the worker thread.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[derive(Debug)]
struct Snapshot {
    report: Vec<String>,
    status: Vec<String>,
    error: Option<String>,
}

/// Dashboard state for the SQLite view.
#[derive(Debug)]
pub struct SqliteState {
    database: Option<PathBuf>,
    paths: Option<MetadataPaths>,
    report: Vec<String>,
    status: Vec<String>,
    error: Option<String>,
    running: bool,
    scroll: usize,
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    receiver: Option<Receiver<Snapshot>>,
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SqliteState {
    /// An unavailable-but-renderable placeholder.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            database: None,
            paths: None,
            report: Vec::new(),
            status: Vec::new(),
            error: Some("SQLite inspection has not run yet".to_owned()),
            running: false,
            scroll: 0,
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            receiver: None,
            #[cfg(all(target_os = "linux", feature = "sqlite"))]
            handle: None,
        }
    }

    /// Create the view state for one resolved database.
    #[must_use]
    pub fn new(database: Option<PathBuf>, paths: MetadataPaths) -> Self {
        let mut state = Self::empty();
        state.database = database;
        state.paths = Some(paths);
        state
    }

    /// Resolve the `OpenCode` database path for the dashboard.
    #[must_use]
    pub fn resolve_database(context: &AppContext) -> Option<PathBuf> {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            context
                .discovery_environment()
                .ok()
                .and_then(|environment| environment.opencode_data)
                .map(|data| crate::sqlite::database_path(&data.path))
        }
        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            let _ = context;
            None
        }
    }

    /// Database path, when resolved.
    #[must_use]
    pub fn database(&self) -> Option<&Path> {
        self.database.as_deref()
    }

    /// Whether this build includes SQLite maintenance.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        cfg!(all(target_os = "linux", feature = "sqlite"))
    }

    /// Whether a background inspection is running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Rendered inspection lines.
    #[must_use]
    pub fn report(&self) -> &[String] {
        &self.report
    }

    /// Rendered operation/recovery status lines.
    #[must_use]
    pub fn status(&self) -> &[String] {
        &self.status
    }

    /// Last error, when inspection could not run.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Current scroll offset.
    #[must_use]
    pub fn scroll(&self) -> usize {
        self.scroll
    }

    /// Move the scroll offset.
    pub fn move_selection(&mut self, delta: i32) {
        let max = self.report.len().saturating_sub(1);
        let next = i64::try_from(self.scroll).unwrap_or(0) + i64::from(delta);
        self.scroll = usize::try_from(next.clamp(0, i64::try_from(max).unwrap_or(0))).unwrap_or(0);
    }

    /// Start a background read-only inspection.
    pub fn refresh(&mut self) {
        if self.running {
            return;
        }

        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            let Some(database) = self.database.clone() else {
                self.error = Some("the OpenCode database was not found".to_owned());
                return;
            };
            let Some(paths) = self.paths.clone() else {
                self.error = Some("SQLite metadata paths are unavailable".to_owned());
                return;
            };
            let (sender, receiver) = mpsc::channel();
            match std::thread::Builder::new()
                .name("cleanforge-sqlite".to_owned())
                .spawn(move || {
                    let snapshot = inspect_snapshot(&database, &paths);
                    let _ = sender.send(snapshot);
                }) {
                Ok(handle) => {
                    self.receiver = Some(receiver);
                    self.handle = Some(handle);
                    self.running = true;
                    self.error = None;
                }
                Err(error) => {
                    self.error = Some(format!("cannot start SQLite inspection: {error}"));
                    self.running = false;
                }
            }
        }

        #[cfg(not(all(target_os = "linux", feature = "sqlite")))]
        {
            self.error = Some(
                "SQLite maintenance is not available in this build; rebuild with the `sqlite` feature on Linux"
                    .to_owned(),
            );
        }
    }

    /// Collect a finished inspection without blocking.
    pub fn poll(&mut self) {
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        {
            let Some(receiver) = &self.receiver else {
                return;
            };
            let snapshot_result = receiver.try_recv();
            match snapshot_result {
                Ok(snapshot) => {
                    self.join_worker();
                    self.report = snapshot.report;
                    self.status = snapshot.status;
                    self.error = snapshot.error;
                    self.running = false;
                    self.scroll = 0;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.join_worker();
                    self.error = Some("SQLite inspection stopped unexpectedly".to_owned());
                    self.running = false;
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    fn join_worker(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.receiver = None;
    }
}

#[cfg(all(target_os = "linux", feature = "sqlite"))]
fn inspect_snapshot(database: &Path, paths: &MetadataPaths) -> Snapshot {
    use crate::sqlite::{SystemProbe, inspect, status};

    let status_lines = match status(paths) {
        Ok(statuses) => crate::report::format_status(&statuses)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        Err(error) => vec![format!("cannot read SQLite operation metadata: {error}")],
    };

    match inspect(database, &SystemProbe) {
        Ok(inspection) => Snapshot {
            report: crate::report::format_inspection(&inspection)
                .lines()
                .map(str::to_owned)
                .collect(),
            status: status_lines,
            error: None,
        },
        Err(error) => Snapshot {
            report: Vec::new(),
            status: status_lines,
            error: Some(error.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::SqliteState;
    use crate::metadata::MetadataPaths;

    #[test]
    fn scrolling_is_clamped() {
        let temp = tempfile::tempdir().expect("temp dir");
        let _paths = MetadataPaths::new(temp.path()).expect("paths");
        let mut state = SqliteState::empty();
        state.report = (0..3).map(|index| index.to_string()).collect();
        state.move_selection(-5);
        assert_eq!(state.scroll(), 0);
        state.move_selection(100);
        assert_eq!(state.scroll(), 2);
    }

    #[test]
    fn missing_database_is_reported_not_panicked() {
        let temp = tempfile::tempdir().expect("temp dir");
        let _paths = MetadataPaths::new(temp.path()).expect("paths");
        let mut state = SqliteState::empty();
        state.refresh();
        state.poll();
        assert!(state.error().is_some());
    }
}
