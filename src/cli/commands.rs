//! Command-line surface.
//!
//! Only commands that are actually implemented are exposed. Planning and
//! cleanup commands appear when their milestone lands; exposing stubs would
//! imply safety guarantees this build does not provide.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Top-level CLI definition.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "cleanforge",
    version,
    about = "Quarantine-first storage recovery for developer workstations",
    long_about = "CleanForge inspects caches, builds a reviewable plan, and moves approved \n\
targets into quarantine. Ordinary cleanup never permanently deletes data: a \n\
quarantined payload stays on disk until you restore it or remove it yourself.",
    after_help = "With no command, the guided cleanup flow opens. Use --advanced for the five-screen technical dashboard.\n\
\n\
Typical workflow:\n\
  cleanforge scan                 read-only size scan\n\
  cleanforge discover             read-only candidate discovery\n\
  cleanforge plan                 build a reviewable plan\n\
  cleanforge quarantine list      inspect quarantine state\n\
  cleanforge execute <PLAN_ID>    quarantine an approved plan\n\
  cleanforge restore <OP_ID>      move a payload back\n\
  cleanforge recover              inspect interrupted work (read-only)\n\n\
Quarantine is not deletion. Quarantined bytes still occupy disk and remain \n\
restorable; CleanForge never claims them as recovered space.",
    disable_help_subcommand = true,
    arg_required_else_help = false
)]
pub struct Cli {
    /// Emit a stable, schema-versioned JSON document instead of text.
    #[arg(long, global = true)]
    pub json: bool,

    /// Compatibility flag for the five-screen dashboard (the default).
    #[arg(long, global = true)]
    pub advanced: bool,

    /// Increase log verbosity on stderr (repeatable).
    #[arg(short = 'v', long = "verbose", global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Command to run. No command opens the dashboard on a terminal.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Implemented commands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Diagnose the installation, configuration and metadata state.
    Doctor,
    /// Read-only scan of directory sizes. Never modifies the filesystem.
    Scan(ScanArgs),
    /// Read-only discovery of cleanup candidates. Never modifies the filesystem.
    Discover(DiscoverArgs),
    /// Build a reviewable cleanup plan from discovery candidates. Nothing moves.
    Plan(PlanArgs),
    /// Quarantine an approved plan. Never permanently deletes; restore is possible.
    Execute(ExecuteArgs),
    /// Restore a quarantined payload to its original path. Never overwrites.
    Restore(RestoreArgs),
    /// List and inspect quarantined operations and their state.
    Quarantine(QuarantineArgs),
    /// Inspect interrupted operations read-only; explicit approval requires a snapshot.
    Recover(RecoverArgs),
    /// Show cleanup history.
    History,
    /// Inspect or maintain the verified `OpenCode` SQLite database.
    Sqlite(SqliteArgs),
}

/// Options for explicit snapshot-bound recovery reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RecoverArgs {
    /// Operation id to reconcile after explicit approval.
    #[arg(long, value_name = "OPERATION_ID", requires = "snapshot")]
    pub approve: Option<String>,
    /// Exact snapshot fingerprint printed by `cleanforge recover`.
    #[arg(long, value_name = "FINGERPRINT", requires = "approve")]
    pub snapshot: Option<String>,
}

/// SQLite maintenance subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct SqliteArgs {
    /// SQLite operation.
    #[command(subcommand)]
    pub command: SqliteCommand,
}

/// SQLite operation.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SqliteCommand {
    /// Inspect the `OpenCode` database read-only.
    Inspect(SqliteInspectArgs),
    /// Clean approved `OpenCode` sessions after a verified backup.
    Cleanup(SqliteCleanupArgs),
    /// Show recorded SQLite operation and recovery status.
    Status,
    /// Report recovery state for recorded SQLite operations (read-only).
    Recover,
}

/// Options for `sqlite inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct SqliteInspectArgs {
    /// Database path. Defaults to the resolved `OpenCode` database.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
}

/// Options for `sqlite cleanup`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct SqliteCleanupArgs {
    /// Database path. Defaults to the resolved `OpenCode` database.
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Session id to delete (repeatable). Exact approval is required.
    #[arg(long = "session", value_name = "ID", action = clap::ArgAction::Append, required = true)]
    pub session: Vec<String>,
    /// Backup directory outside the database directory.
    #[arg(long, value_name = "PATH", required = true)]
    pub backup_dir: PathBuf,
    /// Run VACUUM after a successful checkpoint and verification.
    #[arg(long)]
    pub vacuum: bool,
    /// Exact comma-separated session ids approving the scope.
    #[arg(long, value_name = "IDS")]
    pub confirm_sessions: Option<String>,
}

/// Options for `scan`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ScanArgs {
    /// Directory to scan. Defaults to the user's home directory.
    ///
    /// A relative path is resolved against the current directory. The path must
    /// name a directory, not a symlink.
    #[arg(long, value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Maximum directory depth to descend (0 scans only the root's entries).
    /// Values outside 0..=64 are rejected by request validation.
    #[arg(long, value_name = "N")]
    pub max_depth: Option<u32>,

    /// How many largest directories to rank.
    /// Values outside 1..=1000 are rejected by request validation.
    #[arg(long, value_name = "N")]
    pub top: Option<usize>,
}

/// Options for `discover`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct DiscoverArgs {
    /// Directory to inspect. Defaults to the user's home directory.
    ///
    /// When set, workstation-wide caches and temporary directories outside this
    /// path are not inspected.
    #[arg(long, value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Category group to include (repeatable): temp, cache, npm, pip, python,
    /// node, opencode, claude, large. Defaults to all groups.
    #[arg(long, value_name = "CATEGORY", action = clap::ArgAction::Append)]
    pub category: Vec<String>,

    /// Maximum directory depth to descend (0 scans only the root's entries).
    #[arg(long, value_name = "N")]
    pub max_depth: Option<u32>,

    /// How many large directories to rank.
    #[arg(long, value_name = "N")]
    pub top: Option<usize>,

    /// Minimum size for an informational large-directory candidate, for
    /// example `100MB` or `1GiB`.
    #[arg(long, value_name = "SIZE")]
    pub min_size: Option<String>,
}

/// Options for `plan`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct PlanArgs {
    /// Candidate id to include (repeatable). Defaults to every
    /// planning-eligible candidate.
    #[arg(long, value_name = "ID", action = clap::ArgAction::Append)]
    pub candidate: Vec<String>,

    /// Directory to inspect. Defaults to the user's home directory.
    #[arg(long, value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Category group to include (repeatable): temp, cache, npm, pip, python,
    /// node, opencode, claude, large.
    #[arg(long, value_name = "CATEGORY", action = clap::ArgAction::Append)]
    pub category: Vec<String>,

    /// Maximum directory depth to descend.
    #[arg(long, value_name = "N")]
    pub max_depth: Option<u32>,

    /// How many large directories to rank.
    #[arg(long, value_name = "N")]
    pub top: Option<usize>,

    /// Minimum size for an informational large-directory candidate.
    #[arg(long, value_name = "SIZE")]
    pub min_size: Option<String>,
}

/// Options for `execute`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct ExecuteArgs {
    /// Plan id from `cleanforge plan`.
    pub plan_id: String,

    /// Approve execution without an interactive prompt.
    ///
    /// This never bypasses eligibility, identity revalidation or filesystem
    /// checks; it only replaces the prompt.
    #[arg(long)]
    pub yes: bool,
}

/// Options for `restore`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct RestoreArgs {
    /// Operation id from `cleanforge quarantine list`.
    pub operation_id: String,
}

/// `quarantine` subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined operations.
    List,
    /// Inspect one operation.
    Inspect {
        /// Operation id.
        operation_id: String,
    },
    /// Read-only audit of payload directories against the manifest.
    Audit,
    /// List durable operation reservations (read-only).
    Reservations,
    /// Inspect one durable operation reservation (read-only).
    Reservation {
        /// Reservation id.
        reservation_id: String,
    },
    /// Explicitly release a pending reservation owned by this session.
    ReleaseReservation {
        /// Reservation id.
        reservation_id: String,
        /// Explicit release reason for audit history.
        #[arg(long, default_value = "owner cancelled pending approval")]
        reason: String,
    },
    /// Explicitly mark an inspected reservation for recovery review.
    RequestReservationRecovery {
        /// Reservation id.
        reservation_id: String,
        /// Exact reservation snapshot fingerprint.
        #[arg(long, value_name = "FINGERPRINT")]
        snapshot: String,
        /// Explicit reason for recovery review.
        #[arg(long)]
        reason: String,
    },
    /// Explicitly resolve a recovery-required reservation after review.
    ResolveReservationRecovery {
        /// Reservation id.
        reservation_id: String,
        /// Exact reservation snapshot fingerprint.
        #[arg(long, value_name = "FINGERPRINT")]
        snapshot: String,
        /// Explicit recovery resolution reason.
        #[arg(long)]
        reason: String,
    },
    /// Read-only reservation retention compaction preview.
    ReservationRetention,
    /// Read-only metadata ownership and permission diagnostic.
    Permissions,
    /// Explicitly archive terminal reservations after preview approval.
    CompactReservations {
        /// Exact authorization fingerprint from the read-only retention preview.
        #[arg(long, value_name = "FINGERPRINT")]
        approve: String,
        /// Explicit operator reason recorded in archive and audit evidence.
        #[arg(long)]
        reason: String,
    },
}

/// Options for `quarantine`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct QuarantineArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: QuarantineCommand,
}

impl Command {
    /// Stable label used in state records and JSON output.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Doctor => "doctor",
            Self::Scan(_) => "scan",
            Self::Discover(_) => "discover",
            Self::Plan(_) => "plan",
            Self::Execute(_) => "execute",
            Self::Restore(_) => "restore",
            Self::Quarantine(_) => "quarantine",
            Self::Recover(_) => "recover",
            Self::History => "history",
            Self::Sqlite(_) => "sqlite",
        }
    }
}

/// Parse a human-readable size into bytes.
///
/// Accepts a plain byte count, or an integer followed by `B`, `KB`, `MB`, `GB`
/// (decimal) or `KiB`, `MiB`, `GiB` (binary). Fractions are rejected rather than
/// rounded silently.
///
/// # Errors
///
/// Returns a message when the value is empty, malformed or overflows.
pub fn parse_size(value: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("size must not be empty".to_owned());
    }

    let lower = trimmed.to_ascii_lowercase();
    let (number, multiplier) = if let Some(rest) = lower.strip_suffix("gib") {
        (rest, 1024_u64.pow(3))
    } else if let Some(rest) = lower.strip_suffix("mib") {
        (rest, 1024_u64.pow(2))
    } else if let Some(rest) = lower.strip_suffix("kib") {
        (rest, 1024_u64)
    } else if let Some(rest) = lower.strip_suffix("gb") {
        (rest, 1_000_000_000)
    } else if let Some(rest) = lower.strip_suffix("mb") {
        (rest, 1_000_000)
    } else if let Some(rest) = lower.strip_suffix("kb") {
        (rest, 1_000)
    } else if let Some(rest) = lower.strip_suffix('b') {
        (rest, 1)
    } else {
        (lower.as_str(), 1)
    };

    let number: u64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid size `{value}`; use bytes, KB, MB, GB, KiB, MiB or GiB"))?;

    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size `{value}` is too large"))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, Command};

    #[test]
    fn parses_doctor() {
        let cli = Cli::try_parse_from(["cleanforge", "doctor"]).expect("should parse");
        assert_eq!(cli.command, Some(Command::Doctor));
        assert!(!cli.json);
        assert_eq!(cli.verbose, 0);
    }

    #[test]
    fn parses_global_json_flag_last() {
        let cli = Cli::try_parse_from(["cleanforge", "doctor", "--json"]).expect("should parse");
        assert!(cli.json);
        assert_eq!(cli.command, Some(Command::Doctor));
    }

    #[test]
    fn parses_without_command() {
        let cli = Cli::try_parse_from(["cleanforge"]).expect("should parse");
        assert_eq!(cli.command, None);
    }

    #[test]
    fn parses_scan_with_defaults() {
        let cli = Cli::try_parse_from(["cleanforge", "scan"]).expect("should parse");
        match cli.command {
            Some(Command::Scan(args)) => {
                assert!(args.path.is_none());
                assert!(args.max_depth.is_none());
                assert!(args.top.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_scan_options() {
        let cli = Cli::try_parse_from([
            "cleanforge",
            "scan",
            "--path",
            "/var/cache",
            "--max-depth",
            "3",
            "--top",
            "50",
            "--json",
        ])
        .expect("should parse");

        assert!(cli.json);
        match cli.command {
            Some(Command::Scan(args)) => {
                assert_eq!(
                    args.path.as_deref(),
                    Some(std::path::Path::new("/var/cache"))
                );
                assert_eq!(args.max_depth, Some(3));
                assert_eq!(args.top, Some(50));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_arguments() {
        assert!(Cli::try_parse_from(["cleanforge", "scan", "--delete"]).is_err());
    }

    #[test]
    fn rejects_unimplemented_commands() {
        let error =
            Cli::try_parse_from(["cleanforge", "clean"]).expect_err("clean is not available");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn verbose_is_repeatable() {
        let cli = Cli::try_parse_from(["cleanforge", "-vv", "doctor"]).expect("should parse");
        assert_eq!(cli.verbose, 2);
    }

    #[test]
    fn command_labels_are_stable() {
        assert_eq!(Command::Doctor.label(), "doctor");
        assert_eq!(
            Command::Scan(super::ScanArgs {
                path: None,
                max_depth: None,
                top: None
            })
            .label(),
            "scan"
        );
        assert_eq!(
            Command::Discover(super::DiscoverArgs {
                path: None,
                category: Vec::new(),
                max_depth: None,
                top: None,
                min_size: None
            })
            .label(),
            "discover"
        );
    }

    #[test]
    fn parses_discover_with_defaults() {
        let cli = Cli::try_parse_from(["cleanforge", "discover"]).expect("should parse");
        match cli.command {
            Some(Command::Discover(args)) => {
                assert!(args.path.is_none());
                assert_eq!(args.category.len(), 0);
                assert!(args.max_depth.is_none());
                assert!(args.top.is_none());
                assert!(args.min_size.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_repeated_discover_categories() {
        let cli = Cli::try_parse_from([
            "cleanforge",
            "discover",
            "--category",
            "npm",
            "--category",
            "python",
            "--min-size",
            "100MB",
            "--json",
        ])
        .expect("should parse");

        assert!(cli.json);
        match cli.command {
            Some(Command::Discover(args)) => {
                assert_eq!(args.category, vec!["npm".to_owned(), "python".to_owned()]);
                assert_eq!(args.min_size.as_deref(), Some("100MB"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn size_parsing_accepts_units() {
        assert_eq!(super::parse_size("0").expect("size"), 0);
        assert_eq!(super::parse_size("512").expect("size"), 512);
        assert_eq!(super::parse_size("512b").expect("size"), 512);
        assert_eq!(super::parse_size("1kb").expect("size"), 1_000);
        assert_eq!(super::parse_size("2MB").expect("size"), 2_000_000);
        assert_eq!(
            super::parse_size("3GiB").expect("size"),
            3 * 1024 * 1024 * 1024
        );
        assert_eq!(super::parse_size("1KIB").expect("size"), 1024);
    }

    #[test]
    fn parses_plan_arguments() {
        let cli = Cli::try_parse_from([
            "cleanforge",
            "plan",
            "--candidate",
            "cf-1",
            "--candidate",
            "cf-2",
            "--path",
            "/home/dev",
        ])
        .expect("should parse");
        match cli.command {
            Some(Command::Plan(args)) => {
                assert_eq!(args.candidate, vec!["cf-1".to_owned(), "cf-2".to_owned()]);
                assert_eq!(
                    args.path.as_deref(),
                    Some(std::path::Path::new("/home/dev"))
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_execute_and_restore() {
        let cli = Cli::try_parse_from(["cleanforge", "execute", "plan-1", "--yes"])
            .expect("should parse");
        match cli.command {
            Some(Command::Execute(args)) => {
                assert_eq!(args.plan_id, "plan-1");
                assert!(args.yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cleanforge", "restore", "op-1"]).expect("should parse");
        match cli.command {
            Some(Command::Restore(args)) => assert_eq!(args.operation_id, "op-1"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_quarantine_subcommands() {
        let cli = Cli::try_parse_from(["cleanforge", "quarantine", "list"]).expect("should parse");
        assert!(matches!(
            cli.command,
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::List
            }))
        ));

        let cli = Cli::try_parse_from(["cleanforge", "quarantine", "inspect", "op-1"])
            .expect("should parse");
        match cli.command {
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::Inspect { operation_id },
            })) => assert_eq!(operation_id, "op-1"),
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(matches!(
            Cli::try_parse_from(["cleanforge", "quarantine", "reservations"])
                .expect("parse")
                .command,
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::Reservations
            }))
        ));
        match Cli::try_parse_from(["cleanforge", "quarantine", "reservation", "res-1"])
            .expect("parse")
            .command
        {
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::Reservation { reservation_id },
            })) => assert_eq!(reservation_id, "res-1"),
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "cleanforge",
            "quarantine",
            "release-reservation",
            "res-1",
            "--reason",
            "owner cancelled",
        ])
        .expect("parse")
        .command
        {
            Some(Command::Quarantine(super::QuarantineArgs {
                command:
                    super::QuarantineCommand::ReleaseReservation {
                        reservation_id,
                        reason,
                    },
            })) => {
                assert_eq!(reservation_id, "res-1");
                assert_eq!(reason, "owner cancelled");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "cleanforge",
            "quarantine",
            "request-reservation-recovery",
            "res-1",
            "--snapshot",
            "fp",
            "--reason",
            "inspect crash",
        ])
        .expect("parse")
        .command
        {
            Some(Command::Quarantine(super::QuarantineArgs {
                command:
                    super::QuarantineCommand::RequestReservationRecovery {
                        reservation_id,
                        snapshot,
                        reason,
                    },
            })) => {
                assert_eq!(reservation_id, "res-1");
                assert_eq!(snapshot, "fp");
                assert_eq!(reason, "inspect crash");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "cleanforge",
            "quarantine",
            "resolve-reservation-recovery",
            "res-1",
            "--snapshot",
            "fp",
            "--reason",
            "reviewed",
        ])
        .expect("parse")
        .command
        {
            Some(Command::Quarantine(super::QuarantineArgs {
                command:
                    super::QuarantineCommand::ResolveReservationRecovery {
                        reservation_id,
                        snapshot,
                        reason,
                    },
            })) => {
                assert_eq!(reservation_id, "res-1");
                assert_eq!(snapshot, "fp");
                assert_eq!(reason, "reviewed");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["cleanforge", "quarantine", "reservation-retention"])
                .expect("parse")
                .command,
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::ReservationRetention
            }))
        ));
        assert!(matches!(
            Cli::try_parse_from(["cleanforge", "quarantine", "permissions"])
                .expect("parse")
                .command,
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::Permissions
            }))
        ));
        match Cli::try_parse_from([
            "cleanforge",
            "quarantine",
            "compact-reservations",
            "--approve",
            "fingerprint",
            "--reason",
            "operator archived terminal evidence",
        ])
        .expect("parse")
        .command
        {
            Some(Command::Quarantine(super::QuarantineArgs {
                command: super::QuarantineCommand::CompactReservations { approve, reason },
            })) => {
                assert_eq!(approve, "fingerprint");
                assert_eq!(reason, "operator archived terminal evidence");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_recover_and_history() {
        assert!(matches!(
            Cli::try_parse_from(["cleanforge", "recover"])
                .expect("parse")
                .command,
            Some(Command::Recover(super::RecoverArgs {
                approve: None,
                snapshot: None
            }))
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "cleanforge",
                "recover",
                "--approve",
                "op-1",
                "--snapshot",
                "abc"
            ])
            .expect("parse")
            .command,
            Some(Command::Recover(super::RecoverArgs {
                approve: Some(_),
                snapshot: Some(_)
            }))
        ));
        assert!(matches!(
            Cli::try_parse_from(["cleanforge", "history"])
                .expect("parse")
                .command,
            Some(Command::History)
        ));
    }

    #[test]
    fn plan_labels_are_stable() {
        assert_eq!(
            Command::Recover(super::RecoverArgs::default()).label(),
            "recover"
        );
        assert_eq!(Command::History.label(), "history");
    }

    #[test]
    fn size_parsing_rejects_bad_values() {
        assert!(super::parse_size("").is_err());
        assert!(super::parse_size("abc").is_err());
        assert!(super::parse_size("1.5GB").is_err());
        assert!(super::parse_size("999999999999999999999GB").is_err());
    }
}
