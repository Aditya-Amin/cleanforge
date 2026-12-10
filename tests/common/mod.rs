//! Shared helpers for integration tests.
//!
//! Every test runs the real `cleanforge` binary against an isolated fake home
//! directory, so tests never read or write the developer's real metadata.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Isolated filesystem and environment for one test.
pub struct Sandbox {
    base: tempfile::TempDir,
}

impl Sandbox {
    /// Create an isolated sandbox.
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: tempfile::tempdir().expect("create sandbox"),
        }
    }

    /// Directory the sandbox owns.
    #[must_use]
    pub fn base(&self) -> &Path {
        self.base.path()
    }

    /// CleanForge metadata root the binary will resolve inside the sandbox.
    #[must_use]
    pub fn data_root(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        let root = self.base.path().join("data").join("cleanforge");
        #[cfg(target_os = "windows")]
        let root = self.base.path().join("localappdata").join("CleanForge");
        root
    }

    /// Absolute path of a metadata file inside the sandbox.
    #[must_use]
    pub fn metadata_file(&self, relative: &str) -> PathBuf {
        let mut path = self.data_root();
        for segment in relative.split('/') {
            path.push(segment);
        }
        path
    }

    /// Write a file inside the metadata root, creating parents.
    pub fn write_metadata(&self, relative: &str, contents: &str) {
        let path = self.metadata_file(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        std::fs::write(&path, contents).expect("write metadata file");
    }

    /// Read a file inside the metadata root as text.
    #[must_use]
    pub fn read_metadata(&self, relative: &str) -> Option<String> {
        std::fs::read_to_string(self.metadata_file(relative)).ok()
    }

    /// Prepare a command with an isolated environment and no inherited config.
    #[must_use]
    pub fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cleanforge"));
        command.current_dir(self.base.path());

        #[cfg(target_os = "linux")]
        {
            command.env("XDG_DATA_HOME", self.base.path().join("data"));
            command.env("HOME", self.base.path().join("home"));
            command.env_remove("XDG_CONFIG_HOME");
        }
        #[cfg(target_os = "windows")]
        {
            command.env("LOCALAPPDATA", self.base.path().join("localappdata"));
            // `home_dir()` reads USERPROFILE, so the default-scan test must not
            // fall through to the real user profile.
            command.env("USERPROFILE", self.base.path().join("home"));
            command.env_remove("HOMEDRIVE");
            command.env_remove("HOMEPATH");
        }

        command
    }

    /// Run the binary with `args`.
    #[must_use]
    pub fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run cleanforge")
    }

    /// Run the binary and parse its JSON stdout.
    pub fn run_json(&self, args: &[&str]) -> serde_json::Value {
        let output = self.run(args);
        let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
        serde_json::from_str(&stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is not JSON: {error}\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

/// Stdout of a process as text.
#[must_use]
pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Stderr of a process as text.
#[must_use]
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Recursively collect `(relative path, size)` for regular files under `root`.
#[must_use]
pub fn walk_files(root: &Path) -> Vec<(String, u64)> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(directory) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .expect("path under root")
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((relative, metadata.len()));
            }
        }
    }

    files.sort();
    files
}
