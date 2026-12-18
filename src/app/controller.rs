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
        self.build_cleanup_plan_approved(discovery, selected, &[], now_ms)
    }

    /// Build a plan allowing explicitly user-approved review-required
    /// candidates (Class B) alongside planning-eligible ones.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the plan store cannot be read or the
    /// discovery root is not usable.
    pub fn build_cleanup_plan_approved(
        &self,
        discovery: &DiscoveryReport,
        selected: Option<&[String]>,
        approved_review_ids: &[String],
        now_ms: u64,
    ) -> Result<PlanBuild> {
        let store = PlanStore::load(&self.paths.plans())?;
        let plan_id = next_plan_id(&store, now_ms);
        let build = plan::build_plan_approved(
            &discovery.root,
            self.paths.root(),
            self.platform.as_ref(),
            &NoopSink,
            &discovery.candidates,
            selected,
            approved_review_ids,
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

    /// Permanently remove approved quarantined payloads.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest, payload identity, approval or
    /// filesystem operation is unsafe. Metadata is reconciled only after each
    /// payload is gone.
    pub fn purge_quarantine(
        &self,
        operation_ids: &[String],
        approved: &[String],
    ) -> Result<crate::quarantine::PurgeOutcome> {
        let layout = self.quarantine_layout();
        let _lock = QuarantineLock::acquire(&layout)?;
        let outcome = crate::quarantine::purge(&layout, operation_ids, approved)?;
        self.record_purge_history(&outcome, None);
        Ok(outcome)
    }

    /// Acquire a durable reservation for an approved purge batch.
    ///
    /// # Errors
    ///
    /// Returns an error for empty/stale approval, overlapping reservations or
    /// corrupt/unwritable reservation ledger.
    pub fn reserve_purge_approval(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<crate::quarantine::Reservation> {
        let layout = self.quarantine_layout();
        let reservation_approval = crate::quarantine::ReservationApproval::from_purge(approval);
        Ok(crate::quarantine::reserve_operations(
            &layout,
            &reservation_approval,
            time::now_unix_millis(),
        )?)
    }

    /// Explicitly release a pending reservation owned by this session.
    ///
    /// # Errors
    ///
    /// Returns an error when not owned, not pending, missing or ledger fails.
    pub fn release_quarantine_reservation(
        &self,
        reservation_id: &str,
        reason: &str,
    ) -> Result<crate::quarantine::Reservation> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::release_reservation(
            &layout,
            reservation_id,
            reason,
            time::now_unix_millis(),
        )?)
    }

    /// Read-only reservation list.
    ///
    /// # Errors
    ///
    /// Returns an error when the ledger is corrupt/unreadable.
    pub fn quarantine_reservations(&self) -> Result<Vec<crate::quarantine::Reservation>> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::list_reservations(&layout)?)
    }

    /// Read-only reservation ledger diagnostics and decoded reservations.
    ///
    /// # Errors
    ///
    /// Returns an error when the ledger or archive is malformed, insecure or
    /// unreadable; never falls back to an empty ledger for mutation.
    pub fn quarantine_reservation_report(
        &self,
    ) -> Result<crate::quarantine::ReservationLedgerReport> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::inspect_reservation_ledger(&layout)?)
    }

    /// Read-only metadata ownership/permission diagnostic.
    ///
    /// # Errors
    ///
    /// This diagnostic itself does not fail on permission problems; it reports
    /// them in the returned report without modifying state.
    pub fn quarantine_permission_report(
        &self,
    ) -> Result<crate::quarantine::MetadataPermissionReport> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::inspect_metadata_permissions(&layout))
    }

    /// Read-only preview of explicit terminal reservation compaction.
    ///
    /// # Errors
    ///
    /// Returns an error when ledger/archive state cannot be trusted.
    pub fn preview_quarantine_reservation_compaction(
        &self,
    ) -> Result<crate::quarantine::ReservationCompactionPlan> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::preview_reservation_compaction(&layout)?)
    }

    /// Explicitly compact terminal reservations after preview authorization.
    ///
    /// # Errors
    ///
    /// Returns an error for stale authorization, no eligible terminal entries,
    /// archive capacity limits, lock contention or corrupt/insecure metadata.
    pub fn compact_quarantine_reservations(
        &self,
        approved_fingerprint: &str,
        reason: &str,
    ) -> Result<crate::quarantine::ReservationCompactionOutcome> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::apply_reservation_compaction(
            &layout,
            approved_fingerprint,
            reason,
            time::now_unix_millis(),
        )?)
    }

    /// Inspect one reservation by ID.
    ///
    /// # Errors
    ///
    /// Returns not-found for a missing reservation, or a ledger error.
    pub fn quarantine_reservation(
        &self,
        reservation_id: &str,
    ) -> Result<crate::quarantine::Reservation> {
        let layout = self.quarantine_layout();
        let reservations = crate::quarantine::list_reservations(&layout)?;
        reservations
            .into_iter()
            .find(|reservation| reservation.reservation_id == reservation_id)
            .ok_or_else(|| {
                crate::quarantine::QuarantineError::NotFound(reservation_id.to_owned()).into()
            })
    }

    /// Explicitly mark an inspected reservation as requiring recovery review.
    ///
    /// # Errors
    ///
    /// Returns an error for snapshot/state mismatch or ledger/lock failure.
    pub fn request_quarantine_reservation_recovery(
        &self,
        reservation_id: &str,
        expected_fingerprint: &str,
        reason: &str,
    ) -> Result<crate::quarantine::Reservation> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::request_reservation_recovery(
            &layout,
            reservation_id,
            expected_fingerprint,
            reason,
            time::now_unix_millis(),
        )?)
    }

    /// Explicitly resolve a recovery-required reservation after review.
    ///
    /// # Errors
    ///
    /// Returns an error for snapshot/state mismatch or ledger/lock failure.
    pub fn resolve_quarantine_reservation_recovery(
        &self,
        reservation_id: &str,
        expected_fingerprint: &str,
        reason: &str,
    ) -> Result<crate::quarantine::Reservation> {
        let layout = self.quarantine_layout();
        Ok(crate::quarantine::resolve_reservation_recovery(
            &layout,
            reservation_id,
            expected_fingerprint,
            reason,
            time::now_unix_millis(),
        )?)
    }

    /// Permanently remove exactly the operations in an immutable batch
    /// approval. Approval is revalidated against the manifest under the
    /// mutation lock before any deletion.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] for stale/mismatched approval, lock
    /// contention, manifest errors or I/O failures.
    pub fn purge_quarantine_approved(
        &self,
        approval: &crate::quarantine::PurgeApproval,
    ) -> Result<crate::quarantine::PurgeOutcome> {
        let layout = self.quarantine_layout();
        let started = time::now_unix_millis();
        let _lock = QuarantineLock::acquire(&layout)?;
        let before = crate::quarantine::load_manifest(&layout)?;
        let outcome = match crate::quarantine::purge_approved(&layout, approval) {
            Ok(outcome) => outcome,
            Err(error) => {
                let after =
                    crate::quarantine::load_manifest(&layout).unwrap_or_else(|_| before.clone());
                self.record_batch_audit(
                    approval,
                    None,
                    &before,
                    &after,
                    &error.to_string(),
                    started,
                );
                return Err(error.into());
            }
        };
        let after = crate::quarantine::load_manifest(&layout).unwrap_or_else(|_| before.clone());
        self.record_purge_history(&outcome, Some((approval, &before, &after)));
        Ok(outcome)
    }

    /// Append the purge event to bounded history. Failure to append never
    /// un-purges anything; a corrupt history file is preserved untouched.
    fn record_purge_history(
        &self,
        outcome: &crate::quarantine::PurgeOutcome,
        context: Option<(
            &crate::quarantine::PurgeApproval,
            &crate::quarantine::Manifest,
            &crate::quarantine::Manifest,
        )>,
    ) {
        let now_ms = time::now_unix_millis();
        let _metadata = match crate::metadata::storage::MetadataLock::acquire(self.paths.root()) {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, "cannot lock metadata; purge history not appended");
                return;
            }
        };
        if let Some((approval, before, after)) = context {
            self.append_batch_audit(approval, Some(outcome), before, after, None, now_ms);
        }
        let mut history = match History::load(&self.paths.history()) {
            Ok(history) => history,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "cleanup history is corrupt; leaving it untouched after purge"
                );
                return;
            }
        };
        history.push(HistoryEntry {
            id: outcome.removed.first().cloned().unwrap_or_default(),
            at_unix_ms: now_ms,
            source: "purge".to_owned(),
            items: u32::try_from(outcome.removed.len()).unwrap_or(u32::MAX),
            bytes_deleted: outcome.total_deleted_bytes(),
            bytes_quarantined: 0,
            bytes_quarantined_allocated: None,
            // Only a positive measured free-space gain counts as recovered.
            bytes_recovered: outcome
                .free_delta()
                .filter(|delta| *delta > 0)
                .map_or(0, |delta| u64::try_from(delta).unwrap_or(0)),
            failures: u32::try_from(outcome.failures.len()).unwrap_or(u32::MAX),
            restores: 0,
        });
        if let Err(error) = history.save(&self.paths.history()) {
            tracing::warn!(%error, "cannot append purge history");
        }
    }

    fn record_batch_audit(
        &self,
        approval: &crate::quarantine::PurgeApproval,
        outcome: Option<&crate::quarantine::PurgeOutcome>,
        before: &crate::quarantine::Manifest,
        after: &crate::quarantine::Manifest,
        error: &str,
        started: u64,
    ) {
        let _metadata = match crate::metadata::storage::MetadataLock::acquire(self.paths.root()) {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, "cannot lock metadata; batch audit not appended");
                return;
            }
        };
        self.append_batch_audit(
            approval,
            outcome,
            before,
            after,
            Some(error.to_owned()),
            started,
        );
    }

    #[allow(clippy::too_many_lines)]
    fn append_batch_audit(
        &self,
        approval: &crate::quarantine::PurgeApproval,
        outcome: Option<&crate::quarantine::PurgeOutcome>,
        before: &crate::quarantine::Manifest,
        after: &crate::quarantine::Manifest,
        error: Option<String>,
        started: u64,
    ) {
        let now = time::now_unix_millis();
        let snapshot = |record: Option<&crate::quarantine::OperationRecord>| {
            record.map(|record| crate::metadata::batch_audit::AuditState {
                operation_id: record.operation_id.clone(),
                state: Some(record.state.as_str().to_owned()),
                snapshot_fingerprint: Some(
                    crate::quarantine::snapshot_operation(record).fingerprint(),
                ),
            })
        };
        let before_states: Vec<_> = approval
            .operation_ids
            .iter()
            .filter_map(|id| snapshot(before.find(id)))
            .collect();
        let after_states: Vec<_> = approval
            .operation_ids
            .iter()
            .filter_map(|id| snapshot(after.find(id)))
            .collect();
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        let mut deletions = Vec::new();
        let mut failure_recovery = Vec::new();
        if let Some(outcome) = outcome {
            accepted.clone_from(&outcome.removed);
            for failure in &outcome.failures {
                rejected.push(crate::metadata::batch_audit::AuditRejected {
                    operation_id: failure.operation_id.clone(),
                    reason: failure.reason.clone(),
                });
                deletions.push(crate::metadata::batch_audit::AuditDeletion {
                    operation_id: failure.operation_id.clone(),
                    outcome: if failure.partial { "partial" } else { "failed" }.to_owned(),
                    apparent_deleted_bytes: failure.deleted_bytes,
                    allocated_deleted_bytes: None,
                    reason: Some(failure.reason.clone()),
                });
                if failure.partial || failure.payload_remains {
                    failure_recovery.push(format!(
                        "{}: partial={} payload_remains={} remaining={:?}",
                        failure.operation_id,
                        failure.partial,
                        failure.payload_remains,
                        failure.remaining_bytes
                    ));
                }
            }
            for id in &outcome.removed {
                let apparent = outcome
                    .reconciled
                    .iter()
                    .find(|entry| &entry.operation_id == id)
                    .map_or_else(
                        || {
                            before
                                .find(id)
                                .map_or(0, |r| r.actual_bytes.unwrap_or(r.expected_bytes))
                        },
                        |entry| entry.measured_bytes,
                    );
                let allocated = before.find(id).and_then(|r| r.actual_allocated_bytes);
                deletions.push(crate::metadata::batch_audit::AuditDeletion {
                    operation_id: id.clone(),
                    outcome: "removed".to_owned(),
                    apparent_deleted_bytes: apparent,
                    allocated_deleted_bytes: allocated,
                    reason: None,
                });
            }
        }
        let status = match outcome {
            None => "aborted/failed".to_owned(),
            Some(outcome)
                if outcome.failures.is_empty()
                    && outcome.removed.len() == approval.operation_ids.len() =>
            {
                "completed".to_owned()
            }
            Some(outcome) if outcome.removed.is_empty() => "failed".to_owned(),
            Some(_) => "partial".to_owned(),
        };
        if let Some(error) = error {
            failure_recovery.push(error);
        }
        let entry = crate::metadata::batch_audit::BatchAuditEntry {
            batch_id: format!("batch-{started}-{}", std::process::id()),
            session_id: format!("session-{}-{started}", std::process::id()),
            process_id: std::process::id(),
            approval_fingerprint: Some(approval.approval_fingerprint.clone()),
            requested_operation_ids: approval.operation_ids.clone(),
            approved_operation_ids: approval.operation_ids.clone(),
            accepted_operation_ids: accepted,
            rejected,
            before: before_states,
            after: after_states,
            deletions,
            failure_recovery,
            status,
            started_at_unix_ms: started,
            finished_at_unix_ms: now,
        };
        let path = self.paths.root().join("batch-audit.jsonl");
        if let Err(error) = crate::metadata::batch_audit::append(&path, &entry) {
            tracing::warn!(%error, "cannot append batch audit");
        }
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

    /// Inspect interrupted quarantine operations read-only under the
    /// quarantine lock. This never changes the manifest or filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the manifest is corrupt.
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

    /// Apply one explicitly approved snapshot-bound recovery reconciliation.
    ///
    /// # Errors
    ///
    /// Returns [`CleanforgeError`] when the manifest is corrupt or cannot be
    /// written, approval does not match the current snapshot, or evidence
    /// cannot support the action.
    pub fn reconcile_recovery_operation(
        &self,
        operation_id: &str,
        approved_snapshot: &str,
    ) -> Result<RecoveryReport> {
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
        let report = crate::quarantine::reconcile_recovery(
            &layout,
            operation_id,
            approved_snapshot,
            now_ms,
            &measure,
        )?;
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
                        format!(
                            "{needs_recovery} operation(s) need `cleanforge recover` inspection and explicit approval"
                        ),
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
