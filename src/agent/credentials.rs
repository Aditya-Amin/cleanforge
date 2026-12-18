//! Where the OpenRouter API key lives.
//!
//! The key is stored by the operating system's credential facility (macOS
//! Keychain, Windows Credential Manager, the Secret Service on Linux) and is
//! read only when a request is about to be built. It is never written to
//! `config.toml`, `state.json`, a trace, a log line, a tool result or the
//! screen.
//!
//! Tests never touch a real store: they use [`MemoryStore`].

/// Service name under which CleanForge registers the credential.
pub const SERVICE: &str = "cleanforge";

/// Account name of the OpenRouter key.
pub const ACCOUNT: &str = "openrouter";

/// A credential could not be read, written or removed.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// No key has been stored yet.
    #[error("no API key is stored yet")]
    Missing,

    /// The credential store itself is unavailable (locked, absent, or
    /// refused access).
    #[error("the credential store is unavailable: {0}")]
    Unavailable(String),

    /// A value was rejected by the store.
    #[error("the credential store rejected the value: {0}")]
    Rejected(String),
}

/// Storage for one secret.
pub trait CredentialStore: Send {
    /// Read the stored secret.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::Missing`] when nothing is stored and
    /// [`CredentialError::Unavailable`] when the store cannot be reached.
    fn read(&self) -> Result<String, CredentialError>;

    /// Store a secret, replacing any previous value.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::Unavailable`] or
    /// [`CredentialError::Rejected`] when the store refuses the write.
    fn write(&self, secret: &str) -> Result<(), CredentialError>;

    /// Remove the stored secret. Removing nothing is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::Unavailable`] when the store cannot be
    /// reached.
    fn delete(&self) -> Result<(), CredentialError>;

    /// Whether a secret is currently stored, without returning it.
    fn has_secret(&self) -> bool {
        self.read().is_ok()
    }
}

/// The operating system credential store.
pub struct KeyringStore {
    entry: keyring::Entry,
}

impl std::fmt::Debug for KeyringStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The entry itself is not printed: it names the secret's location.
        formatter
            .debug_struct("KeyringStore")
            .finish_non_exhaustive()
    }
}

impl KeyringStore {
    /// Open the CleanForge entry of the platform credential store.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::Unavailable`] when the store cannot be
    /// opened at all (for example when no desktop keyring is running).
    pub fn open() -> Result<Self, CredentialError> {
        if let Err(status) = keyring::Entry::store_status() {
            return Err(CredentialError::Unavailable(status.to_string()));
        }
        let entry = keyring::Entry::new(SERVICE, ACCOUNT)
            .map_err(|source| CredentialError::Unavailable(source.to_string()))?;
        Ok(Self { entry })
    }
}

impl CredentialStore for KeyringStore {
    fn read(&self) -> Result<String, CredentialError> {
        match self.entry.get_password() {
            Ok(secret) => Ok(secret),
            Err(keyring::Error::NoEntry) => Err(CredentialError::Missing),
            Err(source) => Err(CredentialError::Unavailable(source.to_string())),
        }
    }

    fn write(&self, secret: &str) -> Result<(), CredentialError> {
        self.entry
            .set_password(secret)
            .map_err(|source| CredentialError::Rejected(source.to_string()))
    }

    fn delete(&self) -> Result<(), CredentialError> {
        match self.entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(source) => Err(CredentialError::Unavailable(source.to_string())),
        }
    }
}

/// In-memory store used by tests and by the "no credential store" fallback.
#[derive(Default)]
pub struct MemoryStore {
    value: std::sync::Mutex<Option<String>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The value is never printed: a test failure must not be able to
        // spill the secret into a log or a CI report.
        let held = self.value.lock().is_ok_and(|guard| guard.is_some());
        formatter
            .debug_struct("MemoryStore")
            .field("holds_secret", &held)
            .finish()
    }
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MemoryStore {
    /// Take the lock, reporting a poisoned store as an unavailable one
    /// instead of panicking: a panic here would take the whole run down.
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<String>>, CredentialError> {
        self.value.lock().map_err(|_| {
            CredentialError::Unavailable("the in-memory credential store is poisoned".to_owned())
        })
    }
}

impl CredentialStore for MemoryStore {
    fn read(&self) -> Result<String, CredentialError> {
        self.lock()?.clone().ok_or(CredentialError::Missing)
    }

    fn write(&self, secret: &str) -> Result<(), CredentialError> {
        *self.lock()? = Some(secret.to_owned());
        Ok(())
    }

    fn delete(&self) -> Result<(), CredentialError> {
        *self.lock()? = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{CredentialError, CredentialStore, MemoryStore};

    #[test]
    fn an_empty_store_reports_missing_not_an_error_string() {
        let store = MemoryStore::new();
        assert!(matches!(store.read(), Err(CredentialError::Missing)));
        assert!(!store.has_secret());
    }

    #[test]
    fn write_read_delete_round_trip() {
        let store = MemoryStore::new();
        store.write("sk-or-v1-test").expect("write");
        assert_eq!(store.read().expect("read"), "sk-or-v1-test");
        assert!(store.has_secret());
        store.delete().expect("delete");
        assert!(matches!(store.read(), Err(CredentialError::Missing)));
        // Deleting again stays silent.
        store.delete().expect("delete");
    }

    #[test]
    fn a_secret_is_never_part_of_an_error_or_debug_output() {
        let store = MemoryStore::new();
        store.write("sk-or-v1-supersecretvalue").expect("write");
        assert_eq!(
            store.read().expect("read"),
            "sk-or-v1-supersecretvalue",
            "the store itself must round-trip the secret"
        );
        // Neither `Debug` nor an error message may ever carry it: both end up
        // in logs, traces and test failures.
        let debug = format!("{store:?}");
        assert!(!debug.contains("supersecretvalue"), "{debug}");
        assert!(debug.contains("holds_secret"), "{debug}");

        store.delete().expect("delete");
        let missing = store.read().expect_err("missing");
        assert!(!missing.to_string().contains("supersecretvalue"));
        assert!(!format!("{missing:?}").contains("supersecretvalue"));
    }
}
