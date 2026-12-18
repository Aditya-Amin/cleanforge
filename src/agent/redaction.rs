//! Secret removal from anything that reaches a human.
//!
//! Two sources are covered:
//!
//! * secrets CleanForge knows about — the OpenRouter key is registered with
//!   the redactor as soon as it is loaded, so it can never appear in an
//!   event, a detail view, a log line or a trace;
//! * secrets by shape — OpenRouter key material and `Bearer` tokens are
//!   masked even when nothing registered them, which matters when a tool
//!   reads a file that happens to contain a credential.
//!
//! Tool output is untrusted input: it may contain a prompt-injection attempt
//! *and* a real secret, so redaction runs on everything the model returns
//! before it is stored or shown.

/// Replacement written in place of a secret.
pub const REDACTED: &str = "[redacted]";

/// Minimum length of a registered secret worth masking literally.
const MIN_SECRET_LEN: usize = 8;

/// Removes secrets from text.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// Create a redactor with no registered secrets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a literal secret to mask wherever it appears.
    ///
    /// Empty and very short values are ignored: masking them would destroy
    /// unrelated text without protecting anything.
    pub fn register(&mut self, secret: &str) {
        let secret = secret.trim();
        if secret.len() < MIN_SECRET_LEN {
            return;
        }
        if !self.secrets.iter().any(|known| known == secret) {
            self.secrets.push(secret.to_owned());
            // Longest first so a containing secret is masked before a
            // substring of it.
            self.secrets
                .sort_by_key(|known| std::cmp::Reverse(known.len()));
        }
    }

    /// Whether no secret has been registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Number of registered secrets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    /// Return `text` with every known and every shaped secret masked.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        // OpenRouter key material: `sk-or-v1-…` (and any future `sk-or-…`).
        out = mask_after(&out, "sk-or-");
        // `Bearer <token>` and bare `Authorization:` values.
        out = mask_after(&out, "Bearer ");
        out = mask_after(&out, "Authorization:");
        out
    }
}

/// Mask every token that immediately follows `marker`.
fn mask_after(text: &str, marker: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(position) = rest.find(marker) {
        let head_end = position + marker.len();
        out.push_str(&rest[..head_end]);
        let tail = &rest[head_end..];
        // Skip optional separators (`: `, `=`) between marker and token.
        let trimmed = tail.trim_start_matches([':', '=', ' ']);
        let skipped = tail.len() - trimmed.len();
        let token_end = trimmed
            .find(|character: char| !is_token_character(character))
            .unwrap_or(trimmed.len());
        out.push_str(&tail[..skipped]);
        out.push_str(REDACTED);
        rest = &trimmed[token_end..];
    }
    out.push_str(rest);
    out
}

/// Whether a character can be part of a credential token.
const fn is_token_character(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '-' | '_' | '.' | '/' | '+' | '=' | '~' | '%' | ':'
        )
}

#[cfg(test)]
mod tests {
    use super::{REDACTED, Redactor};

    #[test]
    fn registered_secrets_are_masked_everywhere() {
        let mut redactor = Redactor::new();
        redactor.register("sk-or-v1-abcdef1234567890");
        let text = "key is sk-or-v1-abcdef1234567890 in this line";
        let redacted = redactor.redact(text);
        assert!(!redacted.contains("abcdef1234567890"));
        assert!(redacted.contains(REDACTED));
        assert_eq!(redactor.len(), 1);
    }

    #[test]
    fn openrouter_key_shape_is_masked_without_registration() {
        let redactor = Redactor::new();
        let redacted = redactor.redact("authorization: sk-or-v1-DEADBEEF0123456789");
        assert!(!redacted.contains("DEADBEEF0123456789"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn bearer_tokens_and_authorization_headers_are_masked() {
        let redactor = Redactor::new();
        let redacted = redactor.redact("Bearer abcdef123456 and Authorization: xyz9876543210");
        assert!(!redacted.contains("abcdef123456"));
        assert!(!redacted.contains("xyz9876543210"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn plain_text_passes_through_unchanged() {
        let mut redactor = Redactor::new();
        redactor.register("sk-or-v1-abcdef1234567890");
        let text = "Checked /home/user/.cache and found 12 MiB.";
        assert_eq!(redactor.redact(text), text);
    }

    #[test]
    fn short_values_are_never_registered() {
        let mut redactor = Redactor::new();
        redactor.register("");
        redactor.register("abc");
        assert!(redactor.is_empty());
        assert_eq!(redactor.redact("abc def"), "abc def");
    }

    #[test]
    fn duplicate_registration_is_ignored() {
        let mut redactor = Redactor::new();
        redactor.register("sk-or-v1-abcdef1234567890");
        redactor.register("sk-or-v1-abcdef1234567890");
        assert_eq!(redactor.len(), 1);
    }

    #[test]
    fn a_containing_secret_is_masked_before_its_substring() {
        let mut redactor = Redactor::new();
        redactor.register("sk-or-v1-abcdefgh");
        redactor.register("sk-or-v1-abcdef");
        let redacted = redactor.redact("use sk-or-v1-abcdefgh today");
        assert!(!redacted.contains("abcdefgh"));
        assert_eq!(redacted, format!("use {REDACTED} today"));
    }

    #[test]
    fn non_ascii_text_survives_redaction() {
        let redactor = Redactor::new();
        let text = "prüfung: Größe und Inhalt — ok";
        assert_eq!(redactor.redact(text), text);
    }
}
