//! Resolved locations discovery adapters operate on.
//!
//! Resolution is separated from adapters so tests can describe a synthetic
//! workstation without touching the real one, and so environment overrides are
//! handled in exactly one place.
//!
//! Only platform defaults and explicit environment overrides are used. Nothing
//! is executed: `npm_config_cache` and `PIP_CACHE_DIR` are read, never queried
//! from the tools themselves.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::platform::{Platform, PlatformError, PlatformKind};

/// Environment lookup used for overrides.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// Where a location came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOrigin {
    /// A documented platform default.
    PlatformDefault,
    /// An explicit environment override.
    Configuration,
}

impl PathOrigin {
    /// Stable identifier used in evidence.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformDefault => "platform_default",
            Self::Configuration => "configuration",
        }
    }
}

/// A path plus the reason it is considered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedPath {
    /// Absolute path.
    pub path: PathBuf,
    /// Why this path was chosen.
    pub origin: PathOrigin,
}

impl LocatedPath {
    /// A documented default.
    #[must_use]
    pub fn platform_default(path: PathBuf) -> Self {
        Self {
            path,
            origin: PathOrigin::PlatformDefault,
        }
    }

    /// An explicit override.
    #[must_use]
    pub fn configuration(path: PathBuf) -> Self {
        Self {
            path,
            origin: PathOrigin::Configuration,
        }
    }
}

/// Every location the fixed-location adapters may inspect.
#[derive(Debug, Clone)]
pub struct DiscoveryEnvironment {
    /// Host platform family, which selects the default layouts.
    pub kind: PlatformKind,
    /// User home directory.
    pub home: PathBuf,
    /// User cache root, when resolvable.
    pub cache_home: Option<PathBuf>,
    /// Existing temporary directories.
    pub temp_dirs: Vec<PathBuf>,
    /// npm cache, verified later by structure.
    pub npm_cache: Option<LocatedPath>,
    /// pip cache, verified later by structure.
    pub pip_cache: Option<LocatedPath>,
    /// Yarn caches, verified later by structure.
    pub yarn_caches: Vec<LocatedPath>,
    /// pnpm stores, verified later by structure.
    pub pnpm_stores: Vec<LocatedPath>,
    /// `OpenCode` XDG cache root, verified later by structure.
    pub opencode_cache: Option<LocatedPath>,
    /// `OpenCode` XDG data root (sessions, history, databases, auth).
    pub opencode_data: Option<LocatedPath>,
    /// `OpenCode` XDG state root (prompt history, locks, PTY state).
    pub opencode_state: Option<LocatedPath>,
    /// `OpenCode` XDG configuration root.
    pub opencode_config: Option<LocatedPath>,
    /// Claude Code home state/configuration root (`~/.claude`).
    pub claude_root: Option<LocatedPath>,
    /// Claude Code cache root (`~/.claude/cache`).
    pub claude_cache: Option<LocatedPath>,
    /// Claude Code installed-versions root on Linux (`~/.local/share/claude`).
    pub claude_versions: Option<LocatedPath>,
    /// Claude Code state root on Linux (`~/.local/state/claude`).
    pub claude_state: Option<LocatedPath>,
}

impl DiscoveryEnvironment {
    /// Resolve the environment from the platform and process environment.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the home directory cannot be resolved.
    pub fn from_platform(platform: &dyn Platform) -> Result<Self, PlatformError> {
        Self::from_platform_with(platform, &|key| std::env::var_os(key))
    }

    /// Resolve using a supplied environment lookup.
    ///
    /// # Errors
    ///
    /// Same as [`DiscoveryEnvironment::from_platform`].
    pub fn from_platform_with(
        platform: &dyn Platform,
        env: EnvLookup<'_>,
    ) -> Result<Self, PlatformError> {
        let kind = platform.kind();
        let home = platform.home_dir()?;
        let cache_home = platform.cache_dir().ok();
        let temp_dirs = platform.temp_directories().unwrap_or_default();

        let npm_cache = resolve_override(env, &["npm_config_cache", "NPM_CONFIG_CACHE"])
            .map(LocatedPath::configuration)
            .or_else(|| {
                default_npm_cache(kind, &home, cache_home.as_deref())
                    .map(LocatedPath::platform_default)
            });

        let pip_cache = resolve_override(env, &["PIP_CACHE_DIR"])
            .map(LocatedPath::configuration)
            .or_else(|| {
                default_pip_cache(kind, &home, cache_home.as_deref())
                    .map(LocatedPath::platform_default)
            });

        let yarn_caches = default_yarn_caches(kind, &home, cache_home.as_deref())
            .into_iter()
            .map(LocatedPath::platform_default)
            .collect();

        let pnpm_stores = default_pnpm_stores(kind, &home, cache_home.as_deref())
            .into_iter()
            .map(LocatedPath::platform_default)
            .collect();

        let opencode_cache = cache_home
            .as_ref()
            .map(|cache| LocatedPath::platform_default(cache.join("opencode")));
        let (opencode_data, opencode_state, opencode_config) =
            default_opencode_locations(kind, &home, env);
        let claude_root = LocatedPath::platform_default(home.join(".claude"));
        let claude_cache = LocatedPath::platform_default(home.join(".claude").join("cache"));
        let (claude_versions, claude_state) = default_claude_locations(kind, &home, env);

        Ok(Self {
            kind,
            home,
            cache_home,
            temp_dirs,
            npm_cache,
            pip_cache,
            yarn_caches,
            pnpm_stores,
            opencode_cache,
            opencode_data,
            opencode_state,
            opencode_config,
            claude_root: Some(claude_root),
            claude_cache: Some(claude_cache),
            claude_versions,
            claude_state,
        })
    }

    /// Build an environment directly, for tests and embedding.
    #[must_use]
    pub fn synthetic(kind: PlatformKind, home: PathBuf) -> Self {
        Self {
            kind,
            home,
            cache_home: None,
            temp_dirs: Vec::new(),
            npm_cache: None,
            pip_cache: None,
            yarn_caches: Vec::new(),
            pnpm_stores: Vec::new(),
            opencode_cache: None,
            opencode_data: None,
            opencode_state: None,
            opencode_config: None,
            claude_root: None,
            claude_cache: None,
            claude_versions: None,
            claude_state: None,
        }
    }

    /// Whether a path is inside the home directory.
    #[must_use]
    pub fn is_in_home(&self, path: &Path) -> bool {
        path.starts_with(&self.home)
    }
}

/// Read the first absolute path from the given environment keys.
///
/// Relative values are ignored with a warning: a relative cache path would be
/// interpreted against whatever working directory CleanForge happens to have.
fn resolve_override(env: EnvLookup<'_>, keys: &[&str]) -> Option<PathBuf> {
    for key in keys {
        let Some(value) = env(key).filter(|value| !value.is_empty()) else {
            continue;
        };
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return Some(path);
        }
        tracing::warn!(variable = key, "ignoring relative cache override");
    }
    None
}

fn default_npm_cache(
    kind: PlatformKind,
    home: &Path,
    cache_home: Option<&Path>,
) -> Option<PathBuf> {
    match kind {
        PlatformKind::Linux => Some(home.join(".npm")),
        PlatformKind::Windows => cache_home.map(|cache| cache.join("npm-cache")),
    }
}

fn default_pip_cache(
    kind: PlatformKind,
    _home: &Path,
    cache_home: Option<&Path>,
) -> Option<PathBuf> {
    match kind {
        PlatformKind::Linux => cache_home.map(|cache| cache.join("pip")),
        PlatformKind::Windows => cache_home.map(|cache| cache.join("pip").join("Cache")),
    }
}

fn default_yarn_caches(kind: PlatformKind, home: &Path, cache_home: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    match kind {
        PlatformKind::Linux => {
            if let Some(cache) = cache_home {
                paths.push(cache.join("yarn"));
            }
        }
        PlatformKind::Windows => {
            if let Some(cache) = cache_home {
                paths.push(cache.join("Yarn").join("Cache"));
            }
        }
    }
    // Yarn Berry keeps its global cache outside the platform cache root.
    paths.push(home.join(".yarn").join("berry").join("cache"));
    paths
}

fn default_claude_locations(
    kind: PlatformKind,
    home: &Path,
    env: EnvLookup<'_>,
) -> (Option<LocatedPath>, Option<LocatedPath>) {
    match kind {
        PlatformKind::Linux => {
            let (data, data_origin) = xdg_base(env, "XDG_DATA_HOME", home, &[".local", "share"]);
            let (state, state_origin) = xdg_base(env, "XDG_STATE_HOME", home, &[".local", "state"]);
            (
                Some(LocatedPath {
                    path: data.join("claude"),
                    origin: data_origin,
                }),
                Some(LocatedPath {
                    path: state.join("claude"),
                    origin: state_origin,
                }),
            )
        }
        // Claude Code XDG data/state paths on Windows are not verified.
        PlatformKind::Windows => (None, None),
    }
}

fn default_opencode_locations(
    kind: PlatformKind,
    home: &Path,
    env: EnvLookup<'_>,
) -> (
    Option<LocatedPath>,
    Option<LocatedPath>,
    Option<LocatedPath>,
) {
    match kind {
        PlatformKind::Linux => {
            let (data, data_origin) = xdg_base(env, "XDG_DATA_HOME", home, &[".local", "share"]);
            let (state, state_origin) = xdg_base(env, "XDG_STATE_HOME", home, &[".local", "state"]);
            let (config, config_origin) = xdg_base(env, "XDG_CONFIG_HOME", home, &[".config"]);
            (
                Some(LocatedPath {
                    path: data.join("opencode"),
                    origin: data_origin,
                }),
                Some(LocatedPath {
                    path: state.join("opencode"),
                    origin: state_origin,
                }),
                Some(LocatedPath {
                    path: config.join("opencode"),
                    origin: config_origin,
                }),
            )
        }
        // OpenCode application-data paths on Windows are not verified; only
        // the cache root resolved by `Platform::cache_dir` is used there.
        PlatformKind::Windows => (None, None, None),
    }
}

fn xdg_base(
    env: EnvLookup<'_>,
    key: &str,
    home: &Path,
    fallback: &[&str],
) -> (PathBuf, PathOrigin) {
    if let Some(value) = env(key).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return (path, PathOrigin::Configuration);
        }
        tracing::warn!(
            variable = key,
            "ignoring relative XDG directory; falling back to home"
        );
    }
    let mut path = home.to_path_buf();
    for part in fallback {
        path.push(part);
    }
    (path, PathOrigin::PlatformDefault)
}

fn default_pnpm_stores(kind: PlatformKind, home: &Path, cache_home: Option<&Path>) -> Vec<PathBuf> {
    match kind {
        PlatformKind::Linux => vec![home.join(".local").join("share").join("pnpm").join("store")],
        PlatformKind::Windows => cache_home
            .map(|cache| vec![cache.join("pnpm").join("store")])
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use super::{
        DiscoveryEnvironment, LocatedPath, PathOrigin, default_claude_locations, default_npm_cache,
        default_opencode_locations, default_pip_cache, default_pnpm_stores, default_yarn_caches,
        resolve_override,
    };
    use crate::platform::PlatformKind;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), OsString::from(value)))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn npm_defaults_are_platform_specific() {
        assert_eq!(
            default_npm_cache(
                PlatformKind::Linux,
                Path::new("/home/dev"),
                Some(Path::new("/c"))
            ),
            Some(PathBuf::from("/home/dev/.npm"))
        );
        // Windows path semantics only apply when the test runs on Windows.
        #[cfg(windows)]
        assert_eq!(
            default_npm_cache(
                PlatformKind::Windows,
                Path::new(r"C:\Users\dev"),
                Some(Path::new(r"C:\Users\dev\AppData\Local"))
            ),
            Some(PathBuf::from(r"C:\Users\dev\AppData\Local\npm-cache"))
        );
        assert_eq!(
            default_npm_cache(PlatformKind::Windows, Path::new(r"C:\Users\dev"), None),
            None
        );
    }

    #[test]
    fn pip_defaults_are_platform_specific() {
        assert_eq!(
            default_pip_cache(
                PlatformKind::Linux,
                Path::new("/home/dev"),
                Some(Path::new("/c"))
            ),
            Some(PathBuf::from("/c/pip"))
        );
        #[cfg(windows)]
        assert_eq!(
            default_pip_cache(
                PlatformKind::Windows,
                Path::new(r"C:\Users\dev"),
                Some(Path::new(r"C:\Users\dev\AppData\Local"))
            ),
            Some(PathBuf::from(r"C:\Users\dev\AppData\Local\pip\Cache"))
        );
    }

    #[test]
    fn yarn_and_pnpm_defaults_are_listed() {
        let yarn = default_yarn_caches(
            PlatformKind::Linux,
            Path::new("/home/dev"),
            Some(Path::new("/c")),
        );
        assert_eq!(yarn.len(), 2);
        assert!(yarn.contains(&PathBuf::from("/c/yarn")));
        assert!(yarn.contains(&PathBuf::from("/home/dev/.yarn/berry/cache")));

        let pnpm = default_pnpm_stores(
            PlatformKind::Linux,
            Path::new("/home/dev"),
            Some(Path::new("/c")),
        );
        assert_eq!(
            pnpm,
            vec![PathBuf::from("/home/dev/.local/share/pnpm/store")]
        );
    }

    #[test]
    fn opencode_linux_locations_follow_xdg() {
        let lookup = env(&[
            ("XDG_DATA_HOME", "/xdg/data"),
            ("XDG_STATE_HOME", "/xdg/state"),
            ("XDG_CONFIG_HOME", "/xdg/config"),
        ]);
        let (data, state, config) =
            default_opencode_locations(PlatformKind::Linux, Path::new("/home/dev"), &lookup);
        let data = data.expect("data");
        let state = state.expect("state");
        let config = config.expect("config");
        assert_eq!(data.path, PathBuf::from("/xdg/data/opencode"));
        assert_eq!(data.origin, PathOrigin::Configuration);
        assert_eq!(state.path, PathBuf::from("/xdg/state/opencode"));
        assert_eq!(state.origin, PathOrigin::Configuration);
        assert_eq!(config.path, PathBuf::from("/xdg/config/opencode"));
        assert_eq!(config.origin, PathOrigin::Configuration);
    }

    #[test]
    fn opencode_linux_locations_fall_back_to_home() {
        let lookup = env(&[]);
        let (data, state, config) =
            default_opencode_locations(PlatformKind::Linux, Path::new("/home/dev"), &lookup);
        assert_eq!(
            data.expect("data").path,
            PathBuf::from("/home/dev/.local/share/opencode")
        );
        assert_eq!(
            state.expect("state").path,
            PathBuf::from("/home/dev/.local/state/opencode")
        );
        assert_eq!(
            config.expect("config").path,
            PathBuf::from("/home/dev/.config/opencode")
        );
    }

    #[test]
    fn opencode_windows_application_roots_are_not_invented() {
        let lookup = env(&[]);
        let (data, state, config) =
            default_opencode_locations(PlatformKind::Windows, Path::new(r"C:\Users\dev"), &lookup);
        assert!(data.is_none());
        assert!(state.is_none());
        assert!(config.is_none());
    }

    #[test]
    fn claude_linux_locations_follow_xdg() {
        let lookup = env(&[
            ("XDG_DATA_HOME", "/xdg/data"),
            ("XDG_STATE_HOME", "/xdg/state"),
        ]);
        let (versions, state) =
            default_claude_locations(PlatformKind::Linux, Path::new("/home/dev"), &lookup);
        let versions = versions.expect("versions");
        let state = state.expect("state");
        assert_eq!(versions.path, PathBuf::from("/xdg/data/claude"));
        assert_eq!(versions.origin, PathOrigin::Configuration);
        assert_eq!(state.path, PathBuf::from("/xdg/state/claude"));
        assert_eq!(state.origin, PathOrigin::Configuration);
    }

    #[test]
    fn claude_linux_locations_fall_back_to_home() {
        let lookup = env(&[]);
        let (versions, state) =
            default_claude_locations(PlatformKind::Linux, Path::new("/home/dev"), &lookup);
        assert_eq!(
            versions.expect("versions").path,
            PathBuf::from("/home/dev/.local/share/claude")
        );
        assert_eq!(
            state.expect("state").path,
            PathBuf::from("/home/dev/.local/state/claude")
        );
    }

    #[test]
    fn claude_windows_xdg_roots_are_not_invented() {
        let lookup = env(&[]);
        let (versions, state) =
            default_claude_locations(PlatformKind::Windows, Path::new(r"C:\Users\dev"), &lookup);
        assert!(versions.is_none());
        assert!(state.is_none());
    }

    #[test]
    fn absolute_overrides_are_used() {
        let lookup = env(&[("npm_config_cache", "/opt/npm-cache")]);
        assert_eq!(
            resolve_override(&lookup, &["npm_config_cache", "NPM_CONFIG_CACHE"]),
            Some(PathBuf::from("/opt/npm-cache"))
        );
    }

    #[test]
    fn relative_overrides_are_ignored() {
        let lookup = env(&[("npm_config_cache", "relative/cache")]);
        assert_eq!(
            resolve_override(&lookup, &["npm_config_cache", "NPM_CONFIG_CACHE"]),
            None
        );
    }

    #[test]
    fn empty_overrides_are_ignored() {
        let lookup = env(&[("PIP_CACHE_DIR", "")]);
        assert_eq!(resolve_override(&lookup, &["PIP_CACHE_DIR"]), None);
    }

    #[test]
    fn located_paths_report_their_origin() {
        let path = LocatedPath::platform_default(PathBuf::from("/x"));
        assert_eq!(path.origin, PathOrigin::PlatformDefault);
        assert_eq!(path.origin.as_str(), "platform_default");
        let path = LocatedPath::configuration(PathBuf::from("/y"));
        assert_eq!(path.origin, PathOrigin::Configuration);
    }

    #[test]
    fn synthetic_environment_is_empty_but_usable() {
        let env = DiscoveryEnvironment::synthetic(PlatformKind::Linux, PathBuf::from("/home/dev"));
        assert!(env.cache_home.is_none());
        assert_eq!(env.temp_dirs.len(), 0);
        assert!(env.npm_cache.is_none());
        assert!(env.is_in_home(Path::new("/home/dev/project")));
        assert!(!env.is_in_home(Path::new("/tmp")));
    }
}
