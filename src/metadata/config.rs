//! User configuration (`config.toml`).
//!
//! The file is optional: a missing file yields built-in defaults. A present
//! but invalid file is always an explicit error, never silently ignored.
//! Unknown keys are rejected so a typo cannot quietly disable a safety-relevant
//! setting.
//!
//! The foundation milestone exposes only settings that the next milestone
//! consumes. Fields are added deliberately, not speculatively.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::MetadataError;
use super::limits::CONFIG_MAX;
use super::storage;

/// Schema version written by this build.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Smallest accepted `scan.max_depth`.
pub const MIN_SCAN_DEPTH: u32 = 1;
/// Largest accepted `scan.max_depth`.
pub const MAX_SCAN_DEPTH: u32 = 64;
/// Smallest accepted `scan.concurrency`.
pub const MIN_SCAN_CONCURRENCY: usize = 1;
/// Largest accepted `scan.concurrency`, so a desktop cannot be saturated.
pub const MAX_SCAN_CONCURRENCY: usize = 16;
/// Smallest accepted `scan.top_n`.
pub const MIN_SCAN_TOP: usize = 1;
/// Largest accepted `scan.top_n`.
pub const MAX_SCAN_TOP: usize = crate::core::scan::MAX_TOP_DIRECTORIES;
/// Largest accepted `discovery.max_depth`.
pub const MAX_DISCOVERY_DEPTH: u32 = crate::discovery::MAX_DISCOVERY_DEPTH;
/// Smallest accepted `discovery.top_n`.
pub const MIN_DISCOVERY_TOP: usize = 1;
/// Largest accepted `discovery.top_n`.
pub const MAX_DISCOVERY_TOP: usize = crate::core::scan::MAX_TOP_DIRECTORIES;

/// Where the effective configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// No configuration file exists; built-in defaults are in effect.
    Defaults,
    /// The configuration file was read and accepted.
    File {
        /// Location of the accepted file.
        path: PathBuf,
    },
}

/// Failures loading or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists but could not be read within its budget.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Configuration file path.
        path: PathBuf,
        /// Underlying metadata error.
        #[source]
        source: MetadataError,
    },

    /// The file is not valid TOML or does not match the schema.
    #[error("{path} is not a valid CleanForge configuration: {source}")]
    Parse {
        /// Configuration file path.
        path: PathBuf,
        /// TOML parser error.
        #[source]
        source: toml::de::Error,
    },

    /// The file is not valid UTF-8.
    #[error("{path} is not valid UTF-8")]
    NotUtf8 {
        /// Configuration file path.
        path: PathBuf,
    },

    /// The document could not be serialized.
    #[error("cannot serialize configuration: {0}")]
    Serialize(#[source] toml::ser::Error),

    /// The document declares a schema this build does not understand.
    #[error("unsupported config schema_version {found}; this build supports {supported}")]
    Schema {
        /// Version found in the file.
        found: u32,
        /// Version this build supports.
        supported: u32,
    },

    /// `scan.max_depth` is outside the accepted range.
    #[error("scan.max_depth must be between {MIN_SCAN_DEPTH} and {MAX_SCAN_DEPTH}, got {0}")]
    MaxDepth(u32),

    /// `scan.concurrency` is outside the accepted range.
    #[error(
        "scan.concurrency must be between {MIN_SCAN_CONCURRENCY} and {MAX_SCAN_CONCURRENCY}, got {0}"
    )]
    Concurrency(usize),

    /// `scan.top_n` is outside the accepted range.
    #[error("scan.top_n must be between {MIN_SCAN_TOP} and {MAX_SCAN_TOP}, got {0}")]
    TopN(usize),

    /// `discovery.max_depth` is outside the accepted range.
    #[error("discovery.max_depth must be between 0 and {MAX_DISCOVERY_DEPTH}, got {0}")]
    DiscoveryDepth(u32),

    /// `discovery.top_n` is outside the accepted range.
    #[error("discovery.top_n must be between {MIN_DISCOVERY_TOP} and {MAX_DISCOVERY_TOP}, got {0}")]
    DiscoveryTopN(usize),

    /// The file could not be written.
    #[error("cannot write {path}: {source}")]
    Write {
        /// Configuration file path.
        path: PathBuf,
        /// Underlying metadata error.
        #[source]
        source: MetadataError,
    },
}

/// Root configuration document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Scanner settings used from the scanner milestone onwards.
    pub scan: ScanConfig,
    /// Candidate discovery settings.
    pub discovery: DiscoveryConfig,
    /// Logging settings.
    pub logging: LoggingConfig,
    /// AI investigation preferences (no secrets: the key is never here).
    pub ai: crate::agent::config::AiSettings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            scan: ScanConfig::default(),
            discovery: DiscoveryConfig::default(),
            logging: LoggingConfig::default(),
            ai: crate::agent::config::AiSettings::default(),
        }
    }
}

/// Scanner settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Maximum directory depth to traverse.
    pub max_depth: u32,
    /// Maximum number of concurrent traversal workers.
    pub concurrency: usize,
    /// How many largest directories a scan keeps.
    pub top_n: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_depth: 6,
            concurrency: default_concurrency(),
            top_n: 20,
        }
    }
}

/// Default worker count: a quarter of available CPUs, clamped to 1..=4.
fn default_concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .div_ceil(4)
        .clamp(1, 4)
}

/// Candidate discovery settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryConfig {
    /// Maximum depth of the discovery walk.
    pub max_depth: u32,
    /// How many large directories to rank.
    pub top_n: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            max_depth: crate::discovery::DEFAULT_DISCOVERY_DEPTH,
            top_n: crate::discovery::DEFAULT_TOP_DIRECTORIES,
        }
    }
}

/// Logging settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Minimum severity written to stderr.
    pub level: LogLevel,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

/// Log severity, ordered from least to most verbose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Normal operational messages.
    #[default]
    Info,
    /// Verbose diagnostics.
    Debug,
    /// Everything, including traversal detail.
    Trace,
}

impl LogLevel {
    /// Convert to the matching `tracing` level.
    #[must_use]
    pub fn as_tracing(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }

    /// Stable lowercase identifier used in text and JSON output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl Config {
    /// Check semantic constraints after deserialization.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the schema version is unsupported or a
    /// numeric field is outside its accepted range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::Schema {
                found: self.schema_version,
                supported: CONFIG_SCHEMA_VERSION,
            });
        }
        if !(MIN_SCAN_DEPTH..=MAX_SCAN_DEPTH).contains(&self.scan.max_depth) {
            return Err(ConfigError::MaxDepth(self.scan.max_depth));
        }
        if !(MIN_SCAN_CONCURRENCY..=MAX_SCAN_CONCURRENCY).contains(&self.scan.concurrency) {
            return Err(ConfigError::Concurrency(self.scan.concurrency));
        }
        if !(MIN_SCAN_TOP..=MAX_SCAN_TOP).contains(&self.scan.top_n) {
            return Err(ConfigError::TopN(self.scan.top_n));
        }
        if self.discovery.max_depth > MAX_DISCOVERY_DEPTH {
            return Err(ConfigError::DiscoveryDepth(self.discovery.max_depth));
        }
        if !(MIN_DISCOVERY_TOP..=MAX_DISCOVERY_TOP).contains(&self.discovery.top_n) {
            return Err(ConfigError::DiscoveryTopN(self.discovery.top_n));
        }
        Ok(())
    }

    /// Load a configuration file, falling back to defaults when absent.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the file exceeds its budget, cannot be
    /// read, is not valid TOML, contains unknown keys, or fails validation.
    pub fn load(path: &Path) -> Result<(Self, ConfigSource), ConfigError> {
        let Some(bytes) =
            storage::read_bounded(path, CONFIG_MAX, "config.toml").map_err(|source| {
                ConfigError::Read {
                    path: path.to_path_buf(),
                    source,
                }
            })?
        else {
            return Ok((Self::default(), ConfigSource::Defaults));
        };

        let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::NotUtf8 {
            path: path.to_path_buf(),
        })?;

        let config: Self = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;

        Ok((
            config,
            ConfigSource::File {
                path: path.to_path_buf(),
            },
        ))
    }

    /// Serialize the configuration as TOML.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Serialize`] if serialization fails, which would
    /// indicate a programming error in the schema.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string(self).map_err(ConfigError::Serialize)
    }

    /// Write the configuration atomically within its budget.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Serialize`] or [`ConfigError::Write`].
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let text = self.to_toml()?;
        storage::write_atomic(path, text.as_bytes(), CONFIG_MAX, "config.toml").map_err(|source| {
            ConfigError::Write {
                path: path.to_path_buf(),
                source,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Config, ConfigError, ConfigSource, LogLevel, MAX_SCAN_DEPTH, MIN_SCAN_CONCURRENCY,
    };
    use std::path::Path;

    #[test]
    fn defaults_validate_and_round_trip() {
        let config = Config::default();
        config.validate().expect("defaults must validate");

        let text = config.to_toml().expect("defaults must serialize");
        let reparsed: Config = toml::from_str(&text).expect("serialized defaults must parse");
        assert_eq!(reparsed, config);
    }

    #[test]
    fn defaults_are_within_budget() {
        let text = Config::default().to_toml().expect("serialize");
        assert!(
            text.len() < usize::try_from(super::CONFIG_MAX).expect("cap fits usize"),
            "default config should be far below its budget"
        );
    }

    #[test]
    fn partial_document_uses_defaults_for_missing_fields() {
        let config: Config = toml::from_str("[scan]\nmax_depth = 3\n").expect("parse");
        assert_eq!(config.schema_version, super::CONFIG_SCHEMA_VERSION);
        assert_eq!(config.scan.max_depth, 3);
        assert_eq!(
            config.scan.concurrency,
            super::ScanConfig::default().concurrency
        );
        assert_eq!(config.logging.level, LogLevel::Info);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let error = toml::from_str::<Config>("[scan]\nmax_dpeth = 3\n")
            .expect_err("unknown keys must fail");
        assert!(error.to_string().contains("max_dpeth"));
    }

    #[test]
    fn unknown_log_level_is_rejected() {
        let error = toml::from_str::<Config>("[logging]\nlevel = \"verbose\"\n")
            .expect_err("unknown level must fail");
        assert!(error.to_string().contains("verbose"));
    }

    #[test]
    fn unsupported_schema_is_rejected() {
        let config = Config {
            schema_version: 99,
            ..Config::default()
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Schema { found: 99, .. })
        ));
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        let too_deep = Config {
            scan: super::ScanConfig {
                max_depth: MAX_SCAN_DEPTH + 1,
                ..super::ScanConfig::default()
            },
            ..Config::default()
        };
        assert!(matches!(too_deep.validate(), Err(ConfigError::MaxDepth(_))));

        let too_parallel = Config {
            scan: super::ScanConfig {
                concurrency: MIN_SCAN_CONCURRENCY + 100,
                ..super::ScanConfig::default()
            },
            ..Config::default()
        };
        assert!(matches!(
            too_parallel.validate(),
            Err(ConfigError::Concurrency(_))
        ));
    }

    #[test]
    fn missing_file_yields_defaults() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");

        let (config, source) = Config::load(&path).expect("load");
        assert_eq!(config, Config::default());
        assert_eq!(source, ConfigSource::Defaults);
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        let config = Config {
            logging: super::LoggingConfig {
                level: LogLevel::Debug,
            },
            ..Config::default()
        };

        config.save(&path).expect("save");
        let (loaded, source) = Config::load(&path).expect("load");

        assert_eq!(loaded, config);
        assert_eq!(source, ConfigSource::File { path: path.clone() });
    }

    #[test]
    fn oversized_config_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, vec![b'#'; 17 * 1024]).expect("seed file");

        let error = Config::load(&path).expect_err("oversized config must fail");
        assert!(matches!(
            error,
            ConfigError::Read {
                source: super::MetadataError::BudgetExceeded { .. },
                ..
            }
        ));
    }

    #[test]
    fn invalid_toml_is_reported_as_parse_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "this is not toml = =").expect("seed");

        assert!(matches!(
            Config::load(Path::new(&path)),
            Err(ConfigError::Parse { .. })
        ));
    }
}
