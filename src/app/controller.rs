//! Startup sequence and command implementations.
//!
//! The controller is the only place that knows the order in which the layers
//! come together: platform → metadata paths → configuration → command. CLI
//! rendering lives in `cli::output`; the controller returns typed reports.

use serde::Serialize;

use crate::core::scan::{
    CancellationToken, MAX_SCAN_DEPTH, NoopSink, ProgressSink, ScanEvent, ScanRequest, ScanSummary,
};
use crate::discovery::{self, DiscoveryEnvironment, DiscoveryReport, DiscoveryRequest};
use crate::error::{CleanforgeError, Result};
use crate::executor::{self, ExecutionReport};
use crate::metadata::{
    Config, ConfigError, ConfigSource, History, HistoryEntry, LogLevel, MetadataPaths, State,
};
use crate::plan::{self, PlanBuild, PlanRecord, PlanStore, next_plan_id};
use crate::platform::{self, Platform, PlatformKind, VolumeInfo};
use crate::quarantine::manifest::{Manifest, OperationRecord, OperationState};
use crate::quarantine::{
    MeasuredPayload, QuarantineLayout, QuarantineLock, RecoveryReport, RestoreOutcome,
};
use crate::report::{ScanReport, format_bytes};
use crate::scanner;
use crate::{VERSION, time};

/// Parsed startup state shared by every command.
#[derive(Debug)]
pub struct AppContext {
    platform: Box<dyn Platform>,
    paths: MetadataPaths,
    config: Config,
    config_source: ConfigSource,
    config_error: Option<String>,
}

/// Result of preparing a command without executing it.
#[derive(Debug)]
pub struct Bootstrap {
    /// Ready-to-use application context.
    pub context: AppContext,
    /// Effective log level for the tracing subscriber.
    pub log_level: LogLevel,
    /// Configuration failure that forced a fallback to built-in defaults.
    pub config_error: Option<ConfigError>,
}

impl AppContext {
    /// Resolve platform, metadata paths and configuration.
    ///
    /// A missing configuration file is normal. A present but invalid file is
    /// reported through [`Bootstrap::config_error`] and the built-in defaults
    /// are used; startup itself still succeeds so `doctor` can explain the
    /// problem. Nothing is destructive in this milestone, so running on
    /// defaults cannot cause unsafe behaviour.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the platform cannot resolve the data
    /// directory, or when that directory fails path validation.
    pub fn bootstrap(verbose: u8) -> Result<Bootstrap> {
        let platform = platform::current();
        let data_root = platform.data_root().map_err(CleanforgeError::Platform)?;
        let paths = MetadataPaths::new(&data_root)?;

        let (config, config_source, config_error) = match Config::load(&paths.config()) {
            Ok((config, source)) => (config, source, None),
            Err(error) => (Config::default(), ConfigSource::Defaults, Some(error)),
        };

        let log_level = match verbose {
            0 => config.logging.level,
            1 => LogLevel::Debug,
            _ => LogLevel::Trace,
        };

        let config_error_message = config_error.as_ref().map(ToString::to_string);

        Ok(Bootstrap {
            context: Self {
                platform,
                paths,
                config,
                config_source,
                config_error: config_error_message,
            },
            log_level,
            config_error,
        })
    }

    /// Platform description.
    #[must_use]
    pub fn platform_kind(&self) -> PlatformKind {
        self.platform.kind()
    }

    /// Effective configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Metadata layout in use.
    #[must_use]
    pub fn paths(&self) -> &MetadataPaths {
        &self.paths
    }

    /// Run the `doctor` command and record the run.
    ///
    /// Diagnostics never return `Err`: unresolvable checks are reported inside
    /// the report so a partially broken installation can still be inspected.
    pub fn doctor(&mut self) -> DoctorReport {
        let mut checks = Vec::new();

        let directory_exists = self.paths.root().exists();
        let layout = self.paths.ensure_layout();
        match &layout {
            Ok(()) => checks.push(Check::ok(
                "data directory",
                "present and created if missing",
            )),
            Err(error) => checks.push(Check::fail("data directory", error.to_string())),
        }

        let writable = if layout.is_ok() {
            let result = self.paths.check_writable();
            match &result {
                Ok(()) => checks.push(Check::ok(
                    "data directory writable",
                    "write probe succeeded",
                )),
                Err(error) => {
                    checks.push(Check::fail("data directory writable", error.to_string()));
                }
            }
            Some(result.is_ok())
        } else {
            None
        };

        self.check_configuration(&mut checks);
        self.record_run(&mut checks);
        self.check_history(&mut checks);
        self.check_quarantine(&mut checks);

        let metadata_usage = self.paths.usage();
        let metadata = match &metadata_usage {
            Ok(usage) => {
                if usage.over_budget {
                    checks.push(Check::fail(
                        "metadata budget",
                        format!(
                            "{} used of {} allowed",
                            format_bytes(usage.total_bytes),
                            format_bytes(usage.total_cap)
                        ),
                    ));
                } else {
                    checks.push(Check::ok(
                        "metadata budget",
                        format!(
                            "{} used of {} allowed",
                            format_bytes(usage.total_bytes),
                            format_bytes(usage.total_cap)
                        ),
                    ));
                }
                MetadataInfo::from_usage(usage)
            }
            Err(error) => {
                checks.push(Check::fail("metadata budget", error.to_string()));
                MetadataInfo::unavailable()
            }
        };

        let ok = checks.iter().all(|check| check.status != CheckStatus::Fail);

        DoctorReport {
            version: VERSION.to_owned(),
            build_profile: if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
            .to_owned(),
            platform: PlatformInfo {
                kind: self.platform.kind().as_str().to_owned(),
                os: self.platform.os_name().to_owned(),
                arch: self.platform.arch().to_owned(),
            },
            data_directory: DirectoryInfo {
                path: self.paths.root().display().to_string(),
                existed: directory_exists,
                writable,
            },
            configuration: ConfigurationInfo {
                path: self.paths.config().display().to_string(),
                source: match &self.config_source {
                    ConfigSource::Defaults => "defaults".to_owned(),
                    ConfigSource::File { .. } => "file".to_owned(),
                },
                schema_version: self.config.schema_version,
                max_depth: self.config.scan.max_depth,
                concurrency: self.config.scan.concurrency,
                top_n: self.config.scan.top_n,
                log_level: self.config.logging.level.as_str().to_owned(),
                error: self.config_error.clone(),
            },
            metadata,
            checks,
            ok,
        }
    }

    fn check_configuration(&self, checks: &mut Vec<Check>) {
        match &self.config_error {
            Some(error) => checks.push(Check::fail(
                "configuration",
                format!("{error}; built-in defaults are in effect"),
            )),
            None => checks.push(Check::ok(
                "configuration",
                match &self.config_source {
                    ConfigSource::Defaults => "built-in defaults; no file present".to_owned(),
                    ConfigSource::File { path } => {
                        format!("{} accepted", path.display())
                    }
                },
            )),
        }
    }

    /// Report one diagnostic check for the state file.
    fn record_run(&self, checks: &mut Vec<Check>) {
        match self.persist_run("doctor") {
            Ok(()) => checks.push(Check::ok("state file", "read and updated")),
            Err(error) => checks.push(Check::fail(
                "state file",
                format!("{error}; refusing to overwrite it"),
            )),
        }
    }

    /// Resolve CLI scan options against the platform and configuration.
    ///
    /// A relative `--path` is resolved against the current directory *without*
    /// canonicalization, so a symlinked final component stays visible to
    /// validation instead of being silently followed.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the home directory cannot be resolved
    /// or the working directory is unavailable.
    pub fn resolve_scan_request(
        &self,
        path: Option<&std::path::Path>,
        max_depth: Option<u32>,
        top: Option<usize>,
    ) -> Result<ScanRequest> {
        let root = match path {
            Some(path) if path.is_absolute() => path.to_path_buf(),
            Some(path) => {
                let current = std::env::current_dir().map_err(|source| CleanforgeError::Io {
                    path: std::path::PathBuf::from("."),
                    source,
                })?;
                current.join(path)
            }
            None => self
                .platform
                .home_dir()
                .map_err(CleanforgeError::Platform)?,
        };

        Ok(ScanRequest {
            root,
            max_depth: max_depth.unwrap_or(self.config.scan.max_depth),
            top_n: top.unwrap_or(self.config.scan.top_n),
            concurrency: self.config.scan.concurrency,
            same_filesystem: true,
        })
    }

    /// Run one read-only scan and collect volume information.
    ///
    /// Volume enumeration failure is not fatal: the scan result is still
    /// useful, so the volume list is empty and a warning is logged.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the request is invalid or the traversal
    /// cannot start.
    pub fn scan(
        &self,
        request: &ScanRequest,
        sink: &dyn ProgressSink,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport> {
        let volumes: Vec<VolumeInfo> = match self.platform.volumes() {
            Ok(volumes) => volumes,
            Err(error) => {
                tracing::warn!(%error, "cannot enumerate volumes");
                Vec::new()
            }
        };

        // Volumes are discovered by the platform layer, not by traversal, so
        // they are announced before the scanner emits its own start event.
        announce_volumes(&volumes, sink);

        let summary: ScanSummary =
            scanner::scan(self.platform.as_ref(), request, sink, cancellation)?;

        if let Err(error) = self.persist_run("scan") {
            tracing::warn!(%error, "cannot record the scan run");
        }

        Ok(ScanReport { summary, volumes })
    }

    /// Quarantine layout for this installation.
    #[must_use]
    pub fn quarantine_layout(&self) -> QuarantineLayout {
        QuarantineLayout::from_paths(&self.paths)
    }

    /// Build a plan from a discovery report.
    ///
    /// The plan is not persisted; call [`AppContext::persist_plan`] after the
    /// user has been shown the result.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the plan store cannot be read or the
    /// discovery root is not usable.
    pub fn build_cleanup_plan(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
        now_ms: u64,
    ) -> Result<PlanBuild> {
        let store = PlanStore::load(&self.paths.plans())?;
        let plan_id = next_plan_id(&store, now_ms);
        let build = plan::build_plan(
            &discovery.root,
            self.paths.root(),
            self.platform.as_ref(),
            &NoopSink,
            &discovery.candidates,
            selected,
            now_ms,
            plan_id,
        )?;
        Ok(build)
    }

    /// Persist a plan so `execute <plan_id>` can find it later.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the plan store is corrupt or out of
    /// capacity.
    pub fn persist_plan(&self, plan: &PlanRecord, now_ms: u64) -> Result<()> {
        let _lock = self.metadata_lock()?;
        let mut store = PlanStore::load(&self.paths.plans())?;
        store.insert(plan.clone())?;
        store.save(&self.paths.plans(), Some(&plan.plan_id), now_ms)?;
        Ok(())
    }

    /// Load a persisted plan.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the plan does not exist or the store is
    /// corrupt.
    pub fn load_plan(&self, plan_id: &str) -> Result<PlanRecord> {
        let store = PlanStore::load(&self.paths.plans())?;
        store.find(plan_id).cloned().ok_or_else(|| {
            CleanforgeError::Plan(crate::plan::PlanError::NotFound(plan_id.to_owned()))
        })
    }

    fn mark_plan_executed(&self, plan_id: &str, now_ms: u64) -> Result<()> {
        let _lock = self.metadata_lock()?;
        let mut store = PlanStore::load(&self.paths.plans())?;
        if let Some(plan) = store.find_mut(plan_id) {
            plan.executed_at_unix_ms = Some(now_ms);
        }
        store.save(&self.paths.plans(), Some(plan_id), now_ms)?;
        Ok(())
    }

    /// Execute a persisted plan under the quarantine lock.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the plan cannot be executed at all.
    /// Per-candidate failures are in the returned report.
    pub fn execute_cleanup_plan(
        &self,
        plan: &PlanRecord,
        sink: &dyn ProgressSink,
        cancellation: &CancellationToken,
    ) -> Result<ExecutionReport> {
        let layout = self.quarantine_layout();
        let _lock = QuarantineLock::acquire(&layout)?;
        let now_ms = time::now_unix_millis();

        // Reload under the lock. A stale in-memory plan must not bypass the
        // single-use/expiry checks, and any change after approval invalidates
        // that approval.
        let store = PlanStore::load(&self.paths.plans())?;
        let current = store.find(&plan.plan_id).cloned().ok_or_else(|| {
            crate::error::CleanforgeError::Plan(crate::plan::PlanError::NotFound(
                plan.plan_id.clone(),
            ))
        })?;
        if current.is_executed() {
            return Err(crate::error::CleanforgeError::Execution(
                crate::executor::ExecutionError::PlanExecuted(current.plan_id.clone()),
            ));
        }
        if current.is_expired(now_ms) {
            return Err(crate::error::CleanforgeError::Execution(
                crate::executor::ExecutionError::PlanExpired(current.plan_id.clone()),
            ));
        }
        if &current != plan {
            return Err(crate::error::CleanforgeError::Execution(
                crate::executor::ExecutionError::Aborted(
                    "plan changed after approval; rebuild and review it".to_owned(),
                ),
            ));
        }

        let existing = crate::quarantine::manager::load_manifest(&layout)?;
        if existing
            .operations
            .iter()
            .any(|operation| operation.plan_id.as_deref() == Some(current.plan_id.as_str()))
        {
            return Err(crate::error::CleanforgeError::Execution(
                crate::executor::ExecutionError::PlanExecuted(current.plan_id.clone()),
            ));
        }

        let report = executor::execute_plan(
            self.platform.as_ref(),
            &self.paths,
            &current,
            now_ms,
            sink,
            cancellation,
        )?;

        if let Err(error) = self.mark_plan_executed(&plan.plan_id, now_ms) {
            tracing::warn!(%error, "plan executed but could not be marked as executed");
        }
        if let Err(error) = self.persist_run("execute") {
            tracing::warn!(%error, "cannot record the execution run");
        }
        Ok(report)
    }

    /// List quarantine operations.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the manifest is corrupt.
    pub fn quarantine_list(&self) -> Result<Manifest> {
        Ok(Manifest::load(&self.quarantine_layout())?)
    }

    /// Inspect one operation.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] for unknown ids or a corrupt manifest.
    pub fn quarantine_inspect(&self, operation_id: &str) -> Result<OperationRecord> {
        let manifest = Manifest::load(&self.quarantine_layout())?;
        manifest.find(operation_id).cloned().ok_or_else(|| {
            CleanforgeError::Quarantine(crate::quarantine::QuarantineError::NotFound(
                operation_id.to_owned(),
            ))
        })
    }

    /// Restore a quarantined payload under the quarantine lock.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] for unknown ids, conflicts or I/O failures.
    pub fn restore_operation(&self, operation_id: &str) -> Result<RestoreOutcome> {
        let layout = self.quarantine_layout();
        let _lock = QuarantineLock::acquire(&layout)?;
        let now_ms = time::now_unix_millis();
        let outcome = crate::quarantine::restore(&layout, operation_id, now_ms)?;

        let _metadata = match crate::metadata::storage::MetadataLock::acquire(self.paths.root()) {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, "cannot lock metadata; restore history not appended");
                return Ok(outcome);
            }
        };
        let mut history = match History::load(&self.paths.history()) {
            Ok(history) => history,
            Err(error) => {
                // Preserve the corrupt document as evidence instead of
                // overwriting it with a new history file.
                tracing::warn!(
                    %error,
                    "cleanup history is corrupt; leaving it untouched after restore"
                );
                return Ok(outcome);
            }
        };
        history.push(HistoryEntry {
            id: operation_id.to_owned(),
            at_unix_ms: now_ms,
            source: "restore".to_owned(),
            items: 1,
            bytes_deleted: 0,
            bytes_quarantined: 0,
            bytes_quarantined_allocated: None,
            bytes_recovered: 0,
            failures: 0,
            restores: 1,
        });
        if let Err(error) = history.save(&self.paths.history()) {
            tracing::warn!(%error, "cannot append restore history");
        }
        if let Err(error) = self.persist_run("restore") {
            tracing::warn!(%error, "cannot record the restore run");
        }

        Ok(outcome)
    }

    /// Reconcile interrupted quarantine operations under the quarantine lock.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the manifest is corrupt or cannot be
    /// written.
    pub fn recover_quarantine(&self) -> Result<RecoveryReport> {
        let layout = self.quarantine_layout();
        let _lock = QuarantineLock::acquire(&layout)?;
        let now_ms = time::now_unix_millis();
        let platform = self.platform.as_ref();

        let measure = |path: &std::path::Path| -> Option<MeasuredPayload> {
            let request = ScanRequest {
                root: path.to_path_buf(),
                max_depth: MAX_SCAN_DEPTH,
                top_n: 1,
                concurrency: 2,
                same_filesystem: true,
            };
            scanner::scan(platform, &request, &NoopSink, &CancellationToken::new())
                .ok()
                .map(|summary| MeasuredPayload {
                    apparent_bytes: summary.apparent_bytes,
                    allocated_bytes: summary.allocated_bytes,
                    files: summary.files,
                    directories: summary.directories.saturating_sub(1),
                })
        };

        let report = crate::quarantine::recover(&layout, now_ms, &measure)?;
        if let Err(error) = self.persist_run("recover") {
            tracing::warn!(%error, "cannot record the recovery run");
        }
        Ok(report)
    }

    /// Load cleanup history.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the history file is invalid.
    pub fn cleanup_history(&self) -> Result<History> {
        Ok(History::load(&self.paths.history())?)
    }

    /// Resolve the locations discovery adapters may inspect.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the home directory or cache locations
    /// cannot be resolved.
    pub fn discovery_environment(&self) -> Result<DiscoveryEnvironment> {
        DiscoveryEnvironment::from_platform(self.platform.as_ref())
            .map_err(CleanforgeError::Platform)
    }

    /// Run one read-only discovery pass and record the run.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the discovery root is unusable.
    pub fn discover(
        &self,
        environment: &DiscoveryEnvironment,
        request: &DiscoveryRequest,
        sink: &dyn ProgressSink,
        cancellation: &CancellationToken,
    ) -> Result<DiscoveryReport> {
        let report = discovery::discover(
            self.platform.as_ref(),
            environment,
            request,
            sink,
            cancellation,
        )?;

        if let Err(error) = self.persist_run("discover") {
            tracing::warn!(%error, "cannot record the discovery run");
        }

        Ok(report)
    }

    /// Volumes visible to this host, or an empty list on failure.
    #[must_use]
    pub fn volumes(&self) -> Vec<VolumeInfo> {
        self.platform.volumes().unwrap_or_default()
    }

    /// Resolved home directory, used as the default scan scope.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the platform cannot resolve it.
    pub fn home_dir(&self) -> Result<std::path::PathBuf> {
        self.platform.home_dir().map_err(CleanforgeError::Platform)
    }

    /// Record a completed command in `state.json`.
    ///
    /// Scan results are never stored: state holds only the bounded last-run
    /// record defined in the foundation milestone.
    fn metadata_lock(&self) -> Result<crate::metadata::storage::MetadataLock> {
        crate::metadata::storage::MetadataLock::acquire(self.paths.root()).map_err(|source| {
            crate::error::CleanforgeError::Io {
                path: self.paths.root().to_path_buf(),
                source,
            }
        })
    }

    fn persist_run(
        &self,
        command: &str,
    ) -> std::result::Result<(), crate::metadata::MetadataError> {
        let _lock = crate::metadata::storage::MetadataLock::acquire(self.paths.root()).map_err(
            |source| crate::metadata::MetadataError::Io {
                path: self.paths.root().to_path_buf(),
                source,
            },
        )?;
        let now = time::now_unix_millis();
        let path = self.paths.state();

        let mut state = match State::load(&path)? {
            Some(state) => state,
            None => State::new(now),
        };

        state.record_run(command, VERSION, now);
        state.save(&path)
    }

    fn check_quarantine(&self, checks: &mut Vec<Check>) {
        match Manifest::load(&self.quarantine_layout()) {
            Ok(manifest) => {
                let with_payload = manifest
                    .operations
                    .iter()
                    .filter(|operation| operation.state == OperationState::Quarantined)
                    .count();
                let needs_recovery = manifest
                    .operations
                    .iter()
                    .filter(|operation| {
                        matches!(
                            operation.state,
                            OperationState::Prepared | OperationState::RecoveryRequired
                        )
                    })
                    .count();

                checks.push(Check::ok(
                    "quarantine manifest",
                    format!(
                        "{} operation(s), {with_payload} with payloads",
                        manifest.operations.len()
                    ),
                ));
                if needs_recovery == 0 {
                    checks.push(Check::ok(
                        "quarantine recovery",
                        "no interrupted operations",
                    ));
                } else {
                    checks.push(Check::fail(
                        "quarantine recovery",
                        format!("{needs_recovery} operation(s) need `cleanforge recover`"),
                    ));
                }
            }
            Err(error) => checks.push(Check::fail("quarantine manifest", error.to_string())),
        }

        match PlanStore::load(&self.paths.plans()) {
            Ok(store) => checks.push(Check::ok(
                "cleanup plans",
                format!("{} stored plan(s)", store.plans.len()),
            )),
            Err(error) => checks.push(Check::fail("cleanup plans", error.to_string())),
        }
    }

    fn check_history(&self, checks: &mut Vec<Check>) {
        match History::load(&self.paths.history()) {
            Ok(history) => checks.push(Check::ok(
                "cleanup history",
                format!("{} entries", history.len()),
            )),
            Err(error) => checks.push(Check::fail("cleanup history", error.to_string())),
        }
    }
}

/// One diagnostic result.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// Short machine-stable check name.
    pub name: String,
    /// Outcome category.
    pub status: CheckStatus,
    /// Human-readable explanation.
    pub detail: String,
}

impl Check {
    fn ok(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status: CheckStatus::Ok,
            detail: detail.into(),
        }
    }

    fn fail(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status: CheckStatus::Fail,
            detail: detail.into(),
        }
    }
}

/// Diagnostic outcome category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Check passed.
    Ok,
    /// Check failed and needs user attention.
    Fail,
}

/// Host description.
#[derive(Debug, Clone, Serialize)]
pub struct PlatformInfo {
    /// `linux` or `windows`.
    pub kind: String,
    /// Build target OS.
    pub os: String,
    /// Build target architecture.
    pub arch: String,
}

/// Metadata root description.
#[derive(Debug, Clone, Serialize)]
pub struct DirectoryInfo {
    /// Absolute metadata root.
    pub path: String,
    /// Whether the directory existed before this run.
    pub existed: bool,
    /// Result of the write probe, when it was attempted.
    pub writable: Option<bool>,
}

/// Effective configuration description.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigurationInfo {
    /// Configuration file path.
    pub path: String,
    /// `file` or `defaults`.
    pub source: String,
    /// Schema version in effect.
    pub schema_version: u32,
    /// Effective `scan.max_depth`.
    pub max_depth: u32,
    /// Effective `scan.concurrency`.
    pub concurrency: usize,
    /// Effective `scan.top_n`.
    pub top_n: usize,
    /// Effective log level.
    pub log_level: String,
    /// Parse or validation error, when the file was rejected.
    pub error: Option<String>,
}

/// Metadata footprint.
#[derive(Debug, Clone, Serialize)]
pub struct MetadataInfo {
    /// Sum of existing budgeted files.
    pub total_bytes: u64,
    /// Total allowed size.
    pub total_cap: u64,
    /// Whether the total exceeds the budget.
    pub over_budget: bool,
    /// Per-file sizes.
    pub files: Vec<MetadataFileInfo>,
    /// Present when usage could not be measured.
    pub error: Option<String>,
}

impl MetadataInfo {
    fn from_usage(usage: &crate::metadata::MetadataUsage) -> Self {
        Self {
            total_bytes: usage.total_bytes,
            total_cap: usage.total_cap,
            over_budget: usage.over_budget,
            files: usage
                .files
                .iter()
                .map(|file| MetadataFileInfo {
                    name: file.file.relative_path().to_owned(),
                    path: file.path.display().to_string(),
                    bytes: file.bytes,
                    cap: file.cap(),
                })
                .collect(),
            error: None,
        }
    }

    fn unavailable() -> Self {
        Self {
            total_bytes: 0,
            total_cap: crate::metadata::METADATA_TOTAL_MAX,
            over_budget: false,
            files: Vec::new(),
            error: Some("metadata usage could not be measured".to_owned()),
        }
    }
}

/// One budgeted metadata file.
#[derive(Debug, Clone, Serialize)]
pub struct MetadataFileInfo {
    /// Relative path inside the metadata root.
    pub name: String,
    /// Absolute path.
    pub path: String,
    /// Size in bytes, `None` when absent.
    pub bytes: Option<u64>,
    /// Budget cap.
    pub cap: u64,
}

/// Output of `cleanforge doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// CleanForge version that produced it.
    pub version: String,
    /// `debug` or `release`.
    pub build_profile: String,
    /// Host description.
    pub platform: PlatformInfo,
    /// Metadata root.
    pub data_directory: DirectoryInfo,
    /// Effective configuration.
    pub configuration: ConfigurationInfo,
    /// Metadata footprint.
    pub metadata: MetadataInfo,
    /// Individual checks.
    pub checks: Vec<Check>,
    /// Whether every check passed.
    pub ok: bool,
}

impl DoctorReport {
    /// Whether the report contains a failure.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.ok
    }
}

/// Announce discovered volumes to a progress sink.
///
/// Kept separate from [`AppContext::scan`] so the event contract can be tested
/// without bootstrapping a real installation.
fn announce_volumes(volumes: &[VolumeInfo], sink: &dyn ProgressSink) {
    for volume in volumes {
        sink.on_event(ScanEvent::VolumeDiscovered {
            root: &volume.root,
            total_bytes: volume.total_bytes,
            available_bytes: volume.available_bytes,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::announce_volumes;
    use crate::core::scan::{ProgressSink, ScanEvent};
    use crate::platform::VolumeInfo;

    #[derive(Debug, Default)]
    struct RecordingSink {
        volumes: std::sync::Mutex<Vec<(PathBuf, u64, u64)>>,
    }

    impl ProgressSink for RecordingSink {
        fn on_event(&self, event: ScanEvent<'_>) {
            if let ScanEvent::VolumeDiscovered {
                root,
                total_bytes,
                available_bytes,
            } = event
            {
                self.volumes.lock().expect("lock").push((
                    root.to_path_buf(),
                    total_bytes,
                    available_bytes,
                ));
            }
        }
    }

    fn volume(root: &str, total: u64, available: u64) -> VolumeInfo {
        VolumeInfo {
            root: PathBuf::from(root),
            name: None,
            fs_type: None,
            total_bytes: total,
            free_bytes: available,
            available_bytes: available,
            used_bytes: total - available,
            read_only: false,
            removable: None,
        }
    }

    #[test]
    fn announces_every_discovered_volume() {
        let sink = RecordingSink::default();
        announce_volumes(
            &[volume("/", 100, 40), volume("/mnt/data", 200, 100)],
            &sink,
        );

        let recorded = sink.volumes.lock().expect("lock").clone();
        assert_eq!(
            recorded,
            vec![
                (PathBuf::from("/"), 100, 40),
                (PathBuf::from("/mnt/data"), 200, 100)
            ]
        );
    }

    #[test]
    fn announcing_no_volumes_emits_nothing() {
        let sink = RecordingSink::default();
        announce_volumes(&[], &sink);
        assert_eq!(sink.volumes.lock().expect("lock").len(), 0);
    }
}
