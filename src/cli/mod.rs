//! CLI entry point and command dispatch.

pub mod commands;
pub mod output;

use std::io::{self, BufRead, ErrorKind, IsTerminal, Write};
use std::process::ExitCode;

use crate::PRODUCT_NAME;
use crate::app::controller::AppContext;
use crate::app::{self};
use crate::core::candidate::CategorySelection;
use crate::core::scan::{CancellationToken, NoopSink};
use crate::discovery::DiscoveryRequest;
use crate::quarantine::QuarantineError;

use self::commands::{Cli, Command};

/// Exit code for invalid arguments or an unusable scan request.
const EXIT_USAGE: u8 = 2;
/// Exit code for a user who declined a confirmation prompt.
const EXIT_CANCELLED: u8 = 3;

/// How many candidates the text report lists before truncating.
const DISCOVERY_TEXT_LIMIT: usize = 20;

/// Run one invocation and map it to an exit code.
///
/// Exit codes: `0` success, `1` runtime failure, `2` usage error.
pub fn run(cli: &Cli) -> ExitCode {
    let json = cli.json;
    let verbose = cli.verbose;
    let command = &cli.command;

    let Some(command) = command else {
        // `--json` promises a machine-readable document; text cannot honour
        // that, so refuse instead of emitting a shape automation cannot parse.
        if json {
            return finish_with(
                output::write_stderr(&format!(
                    "{PRODUCT_NAME}: --json requires a command; try `cleanforge scan --json`\n"
                )),
                ExitCode::from(EXIT_USAGE),
            );
        }
        if crate::tui::is_available() {
            return run_dashboard(verbose, cli.advanced);
        }
        return finish(output::write_stdout(&output::no_command_text()));
    };

    let bootstrap = match AppContext::bootstrap(verbose) {
        Ok(bootstrap) => bootstrap,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };

    app::init_logging(bootstrap.log_level);
    if let Some(error) = &bootstrap.config_error {
        tracing::warn!(
            %error,
            "configuration rejected; built-in defaults are in effect"
        );
    }

    let mut context = bootstrap.context;
    match command {
        Command::Doctor => {
            let report = context.doctor();
            let success = if report.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            finish_with(output::emit_doctor(&report, json), success)
        }
        Command::Scan(args) => run_scan(&mut context, args, json),
        Command::Discover(args) => run_discover(&mut context, args, json),
        Command::Plan(args) => run_plan(&mut context, args, json),
        Command::Execute(args) => run_execute(&mut context, args, json),
        Command::Restore(args) => run_restore(&mut context, args, json),
        Command::Quarantine(args) => run_quarantine(&mut context, args, json),
        Command::Recover(args) => run_recover(&mut context, args, json),
        Command::History => run_history(&mut context, json),
        Command::Sqlite(args) => run_sqlite(&mut context, args, json),
    }
}

fn run_discover(context: &mut AppContext, args: &commands::DiscoverArgs, json: bool) -> ExitCode {
    let request = match discovery_request(
        context,
        args.path.as_deref(),
        &args.category,
        args.max_depth,
        args.top,
        args.min_size.as_deref(),
    ) {
        Ok(request) => request,
        Err(message) => {
            let _ignored = output::emit_usage_error(&message, json);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let environment = match context.discovery_environment() {
        Ok(environment) => environment,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };

    if let Err(error) = request.validate(&environment.home) {
        let _ignored = output::emit_error(&error.into(), json);
        return ExitCode::from(EXIT_USAGE);
    }

    let report =
        match context.discover(&environment, &request, &NoopSink, &CancellationToken::new()) {
            Ok(report) => report,
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                return ExitCode::FAILURE;
            }
        };

    finish_with(
        output::emit_discovery(&report, json, DISCOVERY_TEXT_LIMIT),
        ExitCode::SUCCESS,
    )
}

fn run_plan(context: &mut AppContext, args: &commands::PlanArgs, json: bool) -> ExitCode {
    let request = match discovery_request(
        context,
        args.path.as_deref(),
        &args.category,
        args.max_depth,
        args.top,
        args.min_size.as_deref(),
    ) {
        Ok(request) => request,
        Err(message) => {
            let _ignored = output::emit_usage_error(&message, json);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let environment = match context.discovery_environment() {
        Ok(environment) => environment,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = request.validate(&environment.home) {
        let _ignored = output::emit_error(&error.into(), json);
        return ExitCode::from(EXIT_USAGE);
    }

    let discovery =
        match context.discover(&environment, &request, &NoopSink, &CancellationToken::new()) {
            Ok(report) => report,
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                return ExitCode::FAILURE;
            }
        };

    let selected = if args.candidate.is_empty() {
        None
    } else {
        Some(args.candidate.as_slice())
    };
    let now_ms = crate::time::now_unix_millis();
    let build = match context.build_cleanup_plan(&discovery, selected, now_ms) {
        Ok(build) => build,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };

    if !build.unknown.is_empty() {
        let message = format!("unknown candidate ids: {}", build.unknown.join(", "));
        let _ignored = output::emit_usage_error(&message, json);
        return ExitCode::from(EXIT_USAGE);
    }

    let mut persisted = false;
    if let Some(plan) = &build.plan {
        match context.persist_plan(plan, now_ms) {
            Ok(()) => persisted = true,
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                return ExitCode::FAILURE;
            }
        }
    }

    let exit = if build.plan.is_none() && selected.is_some() {
        ExitCode::from(EXIT_USAGE)
    } else {
        ExitCode::SUCCESS
    };
    finish_with(
        output::emit_plan(
            &build,
            json,
            persisted,
            &context.quarantine_layout().payload_root,
        ),
        exit,
    )
}

fn run_execute(context: &mut AppContext, args: &commands::ExecuteArgs, json: bool) -> ExitCode {
    let plan = match context.load_plan(&args.plan_id) {
        Ok(plan) => plan,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let now_ms = crate::time::now_unix_millis();
    if plan.is_executed() {
        let _ignored = output::emit_usage_error(
            &format!(
                "plan `{}` was already executed; build a new plan",
                plan.plan_id
            ),
            json,
        );
        return ExitCode::from(EXIT_USAGE);
    }
    if plan.is_expired(now_ms) {
        let _ignored = output::emit_usage_error(
            &format!("plan `{}` has expired; build a new plan", plan.plan_id),
            json,
        );
        return ExitCode::from(EXIT_USAGE);
    }

    if !args.yes {
        let prompt = format!(
            "Quarantine {} candidate(s), {} {} ({} apparent secondary), into {}?",
            plan.candidates.len(),
            crate::report::format_bytes(crate::core::scan::primary_bytes(
                plan.estimated_apparent_bytes,
                plan.estimated_allocated_bytes,
            )),
            crate::core::scan::size_basis(plan.estimated_allocated_bytes),
            crate::report::format_bytes(plan.estimated_apparent_bytes),
            context.quarantine_layout().payload_root.display()
        );
        match confirm(&prompt) {
            Confirmation::Approved => {}
            Confirmation::Declined => {
                let _ignored = output::write_stderr("cancelled\n");
                return ExitCode::from(EXIT_CANCELLED);
            }
            Confirmation::Unavailable => {
                let _ignored = output::emit_usage_error(
                    "explicit approval is required; run interactively or pass --yes",
                    json,
                );
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }

    let report = match context.execute_cleanup_plan(&plan, &NoopSink, &CancellationToken::new()) {
        Ok(report) => report,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };

    let exit = if report.is_complete_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    finish_with(output::emit_execution(&report, json), exit)
}

fn run_restore(context: &mut AppContext, args: &commands::RestoreArgs, json: bool) -> ExitCode {
    match context.restore_operation(&args.operation_id) {
        Ok(outcome) => finish_with(output::emit_restore(&outcome, json), ExitCode::SUCCESS),
        Err(error) => {
            let exit = if matches!(
                &error,
                crate::error::CleanforgeError::Quarantine(QuarantineError::NotFound(_))
            ) {
                ExitCode::from(EXIT_USAGE)
            } else {
                ExitCode::FAILURE
            };
            let _ignored = output::emit_error(&error, json);
            exit
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_quarantine(
    context: &mut AppContext,
    args: &commands::QuarantineArgs,
    json: bool,
) -> ExitCode {
    match &args.command {
        commands::QuarantineCommand::List => match context.quarantine_list() {
            Ok(manifest) => finish_with(
                output::emit_quarantine_list(&manifest, json),
                ExitCode::SUCCESS,
            ),
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                ExitCode::FAILURE
            }
        },
        commands::QuarantineCommand::Audit => {
            let report = crate::quarantine::audit_payloads(&context.quarantine_layout());
            finish_with(output::emit_payload_audit(&report, json), ExitCode::SUCCESS)
        }
        commands::QuarantineCommand::Inspect { operation_id } => {
            match context.quarantine_inspect(operation_id) {
                Ok(operation) => finish_with(
                    output::emit_quarantine_operation(&operation, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let exit = if matches!(
                        &error,
                        crate::error::CleanforgeError::Quarantine(QuarantineError::NotFound(_))
                    ) {
                        ExitCode::from(EXIT_USAGE)
                    } else {
                        ExitCode::FAILURE
                    };
                    let _ignored = output::emit_error(&error, json);
                    exit
                }
            }
        }
        commands::QuarantineCommand::Reservations => {
            match context.quarantine_reservation_report() {
                Ok(report) => finish_with(
                    output::emit_reservation_report(&report, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::QuarantineCommand::Reservation { reservation_id } => {
            match context.quarantine_reservation(reservation_id) {
                Ok(reservation) => finish_with(
                    output::emit_reservation(&reservation, "quarantine reservation", json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let exit = if matches!(
                        &error,
                        crate::error::CleanforgeError::Quarantine(QuarantineError::NotFound(_))
                    ) {
                        ExitCode::from(EXIT_USAGE)
                    } else {
                        ExitCode::FAILURE
                    };
                    let _ignored = output::emit_error(&error, json);
                    exit
                }
            }
        }
        commands::QuarantineCommand::ReleaseReservation {
            reservation_id,
            reason,
        } => match context.release_quarantine_reservation(reservation_id, reason) {
            Ok(reservation) => finish_with(
                output::emit_reservation(&reservation, "quarantine release-reservation", json),
                ExitCode::SUCCESS,
            ),
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                ExitCode::FAILURE
            }
        },
        commands::QuarantineCommand::RequestReservationRecovery {
            reservation_id,
            snapshot,
            reason,
        } => {
            match context.request_quarantine_reservation_recovery(reservation_id, snapshot, reason)
            {
                Ok(reservation) => finish_with(
                    output::emit_reservation(
                        &reservation,
                        "quarantine request-reservation-recovery",
                        json,
                    ),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::QuarantineCommand::ResolveReservationRecovery {
            reservation_id,
            snapshot,
            reason,
        } => {
            match context.resolve_quarantine_reservation_recovery(reservation_id, snapshot, reason)
            {
                Ok(reservation) => finish_with(
                    output::emit_reservation(
                        &reservation,
                        "quarantine resolve-reservation-recovery",
                        json,
                    ),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::QuarantineCommand::Permissions => match context.quarantine_permission_report() {
            Ok(report) => finish_with(
                output::emit_permission_report(&report, json),
                ExitCode::SUCCESS,
            ),
            Err(error) => {
                let _ignored = output::emit_error(&error, json);
                ExitCode::FAILURE
            }
        },
        commands::QuarantineCommand::ReservationRetention => {
            match context.preview_quarantine_reservation_compaction() {
                Ok(plan) => finish_with(
                    output::emit_reservation_compaction_plan(&plan, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::QuarantineCommand::CompactReservations { approve, reason } => {
            match context.compact_quarantine_reservations(approve, reason) {
                Ok(outcome) => finish_with(
                    output::emit_reservation_compaction_outcome(&outcome, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn run_recover(context: &mut AppContext, args: &commands::RecoverArgs, json: bool) -> ExitCode {
    let result = match (&args.approve, &args.snapshot) {
        (Some(operation_id), Some(snapshot)) => {
            context.reconcile_recovery_operation(operation_id, snapshot)
        }
        _ => context.recover_quarantine(),
    };
    match result {
        Ok(report) => {
            let exit = if report.unresolved.is_empty() && report.orphans.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
            finish_with(output::emit_recovery(&report, json), exit)
        }
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            ExitCode::FAILURE
        }
    }
}

fn run_history(context: &mut AppContext, json: bool) -> ExitCode {
    match context.cleanup_history() {
        Ok(history) => finish_with(output::emit_history(&history, json), ExitCode::SUCCESS),
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            ExitCode::FAILURE
        }
    }
}

/// Execute a SQLite maintenance command when the feature is available.
#[cfg(all(target_os = "linux", feature = "sqlite"))]
#[allow(clippy::too_many_lines)] // explicit ordered CLI branches
fn run_sqlite(context: &mut AppContext, args: &commands::SqliteArgs, json: bool) -> ExitCode {
    use crate::sqlite::{self, SystemProbe};

    match &args.command {
        commands::SqliteCommand::Inspect(inspect_args) => {
            let database = match sqlite_database(context, inspect_args.db.as_deref()) {
                Ok(database) => database,
                Err(message) => {
                    let _ignored = output::emit_usage_error(&message, json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            match sqlite::inspect(&database, &SystemProbe) {
                Ok(inspection) => finish_with(
                    output::emit_sqlite_inspection(&inspection, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let error: crate::error::CleanforgeError = error.into();
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::SqliteCommand::Cleanup(cleanup_args) => {
            let database = match sqlite_database(context, cleanup_args.db.as_deref()) {
                Ok(database) => database,
                Err(message) => {
                    let _ignored = output::emit_usage_error(&message, json);
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let plan = match sqlite::plan_cleanup(&database, &cleanup_args.session, &SystemProbe) {
                Ok(plan) => plan,
                Err(error) => {
                    let error: crate::error::CleanforgeError = error.into();
                    let _ignored = output::emit_error(&error, json);
                    return ExitCode::FAILURE;
                }
            };

            let approved: Vec<String> = cleanup_args
                .confirm_sessions
                .as_deref()
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mut approved_sorted = approved.clone();
            approved_sorted.sort();
            approved_sorted.dedup();

            if approved_sorted != plan.sessions {
                if !json {
                    let _ignored = output::emit_sqlite_plan(&plan, false);
                }
                let expected = plan.sessions.join(",");
                let message = format!(
                    "SQLite cleanup requires exact scope approval; pass --confirm-sessions {expected}"
                );
                let _ignored = output::emit_usage_error(&message, json);
                return ExitCode::from(EXIT_USAGE);
            }
            if !plan.blocked_reasons.is_empty() {
                let error: crate::error::CleanforgeError =
                    sqlite::SqliteError::Rejected(plan.blocked_reasons.join("; ")).into();
                let _ignored = output::emit_error(&error, json);
                return ExitCode::FAILURE;
            }
            if !plan.access.safe_for_mutation() {
                let reason = if plan.access.reasons.is_empty() {
                    "database access could not be verified as inactive".to_owned()
                } else {
                    plan.access.reasons.join("; ")
                };
                let error: crate::error::CleanforgeError =
                    sqlite::SqliteError::InUse(reason).into();
                let _ignored = output::emit_error(&error, json);
                return ExitCode::FAILURE;
            }

            let request = sqlite::CleanupRequest {
                database_path: database,
                session_ids: cleanup_args.session.clone(),
                approved_sessions: approved,
                backup_dir: cleanup_args.backup_dir.clone(),
                vacuum: cleanup_args.vacuum,
            };
            match sqlite::cleanup(&SystemProbe, context.paths(), &request) {
                Ok(outcome) => finish_with(
                    output::emit_sqlite_outcome(&outcome, json),
                    ExitCode::SUCCESS,
                ),
                Err(error) => {
                    let error: crate::error::CleanforgeError = error.into();
                    let _ignored = output::emit_error(&error, json);
                    ExitCode::FAILURE
                }
            }
        }
        commands::SqliteCommand::Status => match sqlite::status(context.paths()) {
            Ok(statuses) => finish_with(
                output::emit_sqlite_status(&statuses, json, "sqlite status"),
                ExitCode::SUCCESS,
            ),
            Err(error) => {
                let error: crate::error::CleanforgeError = error.into();
                let _ignored = output::emit_error(&error, json);
                ExitCode::FAILURE
            }
        },
        commands::SqliteCommand::Recover => match sqlite::status(context.paths()) {
            Ok(statuses) => {
                let unresolved = statuses.iter().any(|status| {
                    matches!(
                        status.recovery,
                        sqlite::RecoveryState::ManualRecoveryRequired
                    )
                });
                let exit = if unresolved {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                };
                finish_with(
                    output::emit_sqlite_status(&statuses, json, "sqlite recover"),
                    exit,
                )
            }
            Err(error) => {
                let error: crate::error::CleanforgeError = error.into();
                let _ignored = output::emit_error(&error, json);
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(all(target_os = "linux", feature = "sqlite"))]
fn sqlite_database(
    context: &AppContext,
    explicit: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let environment = context
        .discovery_environment()
        .map_err(|error| format!("cannot resolve the OpenCode data directory: {error}"))?;
    let data = environment
        .opencode_data
        .ok_or_else(|| "the OpenCode data directory was not found".to_owned())?;
    Ok(crate::sqlite::database_path(&data.path))
}

/// Explain that this build has no SQLite maintenance support.
#[cfg(not(all(target_os = "linux", feature = "sqlite")))]
fn run_sqlite(_context: &mut AppContext, _args: &commands::SqliteArgs, json: bool) -> ExitCode {
    let _ignored = output::emit_usage_error(
        "SQLite maintenance is not available in this build; rebuild with the `sqlite` feature on Linux",
        json,
    );
    ExitCode::from(EXIT_USAGE)
}

/// Build a discovery request from shared CLI options.
fn discovery_request(
    context: &AppContext,
    path: Option<&std::path::Path>,
    categories: &[String],
    max_depth: Option<u32>,
    top: Option<usize>,
    min_size: Option<&str>,
) -> Result<DiscoveryRequest, String> {
    let category_names: Vec<&str> = categories.iter().map(String::as_str).collect();
    let categories = CategorySelection::from_names(&category_names)?;

    let min_size = match min_size {
        Some(value) => commands::parse_size(value)?,
        None => 0,
    };

    let root = resolve_optional_root(path)
        .map_err(|error| format!("cannot resolve the discovery path: {error}"))?;

    let config = context.config();
    Ok(DiscoveryRequest {
        root,
        categories,
        max_depth: max_depth.unwrap_or(config.discovery.max_depth),
        top_n: top.unwrap_or(config.discovery.top_n),
        min_size,
        concurrency: config.scan.concurrency,
    })
}

/// Result of an interactive confirmation.
enum Confirmation {
    Approved,
    Declined,
    Unavailable,
}

/// Ask for explicit approval. Only the exact word `yes` approves.
fn confirm(prompt: &str) -> Confirmation {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Confirmation::Unavailable;
    }

    let mut stderr = io::stderr();
    let _ = write!(stderr, "{prompt}\nType `yes` to continue: ");
    let _ = stderr.flush();

    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) => Confirmation::Declined,
        Ok(_) if line.trim().eq_ignore_ascii_case("yes") => Confirmation::Approved,
        Ok(_) => Confirmation::Declined,
        Err(_) => Confirmation::Unavailable,
    }
}

fn resolve_optional_root(
    path: Option<&std::path::Path>,
) -> std::io::Result<Option<std::path::PathBuf>> {
    match path {
        Some(path) if path.is_absolute() => Ok(Some(path.to_path_buf())),
        Some(path) => Ok(Some(std::env::current_dir()?.join(path))),
        None => Ok(None),
    }
}

/// Launch the interactive dashboard.
fn run_dashboard(verbose: u8, advanced: bool) -> ExitCode {
    let bootstrap = match AppContext::bootstrap(verbose) {
        Ok(bootstrap) => bootstrap,
        Err(error) => {
            let _ignored = output::emit_error(&error, false);
            return ExitCode::FAILURE;
        }
    };

    app::init_logging(bootstrap.log_level);
    if let Some(error) = &bootstrap.config_error {
        tracing::warn!(
            %error,
            "configuration rejected; built-in defaults are in effect"
        );
    }

    crate::banner::show_if_interactive();
    let context = std::sync::Arc::new(bootstrap.context);
    let outcome = if advanced {
        crate::tui::run_advanced(context)
    } else {
        crate::tui::run(context)
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ignored =
                output::write_stderr(&format!("{PRODUCT_NAME}: dashboard error: {error}\n"));
            ExitCode::FAILURE
        }
    }
}

fn run_scan(context: &mut AppContext, args: &commands::ScanArgs, json: bool) -> ExitCode {
    let request = match context.resolve_scan_request(args.path.as_deref(), args.max_depth, args.top)
    {
        Ok(request) => request,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // Invalid arguments are a usage error, not a runtime failure. Validating
    // here keeps the exit-code contract stable even though the scanner
    // revalidates immediately before traversal.
    if let Err(error) = request.validate() {
        let _ignored = output::emit_error(&error.into(), json);
        return ExitCode::from(EXIT_USAGE);
    }

    // A CLI scan runs to completion: there is no terminal to accept a cancel
    // key, and no signal handler is installed in this milestone.
    let report = match context.scan(&request, &NoopSink, &CancellationToken::new()) {
        Ok(report) => report,
        Err(error) => {
            let _ignored = output::emit_error(&error, json);
            return ExitCode::FAILURE;
        }
    };

    let top_limit = request.top_n;
    finish_with(
        output::emit_scan(&report, json, top_limit),
        ExitCode::SUCCESS,
    )
}

/// Map an output result to an exit code, tolerating a closed pipe.
fn finish_with(result: io::Result<()>, success: ExitCode) -> ExitCode {
    match result {
        Ok(()) => success,
        // `cleanforge scan | head` closes stdout early; that is not a failure
        // of the scan itself.
        Err(error) if error.kind() == ErrorKind::BrokenPipe => success,
        Err(error) => {
            let _ignored =
                output::write_stderr(&format!("{PRODUCT_NAME}: cannot write output: {error}\n"));
            ExitCode::FAILURE
        }
    }
}

fn finish(result: io::Result<()>) -> ExitCode {
    finish_with(result, ExitCode::SUCCESS)
}
