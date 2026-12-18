//! Typed errors for the investigation agent.
//!
//! Provider failures are structured so the dashboard can distinguish "your key
//! is wrong" from "the network is down" from "OpenRouter is rate limiting us"
//! without ever printing a header, a key or a raw response body.

use std::time::Duration;

/// Failure returned by the OpenRouter provider layer.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ProviderError {
    /// The request never reached OpenRouter (DNS, TLS, socket, reset).
    #[error("network error while contacting OpenRouter: {0}")]
    Network(String),

    /// The request or its stream exceeded the configured timeout.
    #[error("the request to OpenRouter timed out after {0:?}")]
    Timeout(Duration),

    /// OpenRouter answered with a non-success status that is not one of the
    /// classified cases below.
    #[error("OpenRouter rejected the request ({status}): {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Human readable message from the response body.
        message: String,
        /// Machine readable error code from the response body.
        code: String,
        /// Typed error classification, when OpenRouter supplied one.
        error_type: Option<String>,
    },

    /// HTTP 401, or a key OpenRouter reports as invalid.
    #[error("the OpenRouter API key was rejected")]
    InvalidKey,

    /// HTTP 402 outside the in-flight budget case, or a zero-credit account
    /// for a model that is not free.
    #[error("the OpenRouter account has insufficient credits")]
    InsufficientCredits,

    /// The selected model is not offered by OpenRouter.
    #[error("the selected model is not available on OpenRouter")]
    ModelUnavailable,

    /// The stream stopped before `[DONE]` or before a finish reason.
    #[error("the model response stream ended unexpectedly: {0}")]
    Stream(String),

    /// The provider reported an error *inside* an otherwise successful
    /// stream. Content may already have been delivered, so this is never
    /// retried: the run surfaces it and stops.
    #[error("OpenRouter reported an error during the response ({code}): {message}")]
    MidStream {
        /// OpenRouter error code.
        code: String,
        /// Human readable message.
        message: String,
        /// Typed error classification, when supplied.
        error_type: Option<String>,
    },

    /// A frame did not decode, or the payload did not match the protocol.
    #[error("the model response did not match the expected protocol: {0}")]
    Protocol(String),

    /// The run was cancelled while a request was in flight.
    #[error("the request was cancelled")]
    Cancelled,

    /// Every permitted attempt failed. Never retried further: there is no
    /// unbounded retry path in this provider.
    #[error("the request failed after {attempts} attempts: {last}")]
    RetriesExhausted {
        /// Attempts actually made, including the first.
        attempts: u32,
        /// Message of the last failure.
        last: String,
    },
}

impl ProviderError {
    /// Whether the provider may retry this failure within the attempt budget.
    ///
    /// A 402 only reaches [`ProviderError::Api`] when OpenRouter reported the
    /// in-flight budget case (it carries `Retry-After`), which is retryable;
    /// every other 402 is classified as [`ProviderError::InsufficientCredits`].
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Network(_) | Self::Timeout(_) => true,
            Self::Api { status, .. } => matches!(status, 402 | 408 | 429 | 502 | 503),
            Self::Stream(_)
            | Self::MidStream { .. }
            | Self::InvalidKey
            | Self::InsufficientCredits
            | Self::ModelUnavailable
            | Self::Protocol(_)
            | Self::Cancelled
            | Self::RetriesExhausted { .. } => false,
        }
    }

    /// Build the classified error for a non-success HTTP status.
    ///
    /// `limit_source` is OpenRouter's `error.metadata.limit_source`; the value
    /// `openrouter_in_flight_budget` marks a retryable 402, and any other 402
    /// is an out-of-credit failure.
    #[must_use]
    pub fn from_status(
        status: u16,
        code: String,
        message: String,
        error_type: Option<String>,
        limit_source: Option<&str>,
    ) -> Self {
        let in_flight_budget = limit_source == Some("openrouter_in_flight_budget");
        match status {
            401 => Self::InvalidKey,
            402 if !in_flight_budget => Self::InsufficientCredits,
            404 if code.contains("model") || message.to_ascii_lowercase().contains("model") => {
                Self::ModelUnavailable
            }
            _ => Self::Api {
                status,
                message,
                code,
                error_type,
            },
        }
    }
}

/// A failure that ends a run.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// The provider layer failed.
    #[error("{0}")]
    Provider(#[from] ProviderError),

    /// The run could not start (no credential, no model, no tools).
    #[error("the investigation could not start: {0}")]
    Setup(String),

    /// The model's final message was not a readable result document.
    #[error("the model's final answer could not be read: {0}")]
    ResultParse(String),
}

/// Failure of a single tool invocation.
///
/// Tool errors are *evidence*, not fatal: they are returned to the model as a
/// tool result and counted by the stop conditions.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    /// The requested path is outside the allowed investigation scope.
    #[error("the path is outside the areas CleanForge is allowed to inspect")]
    PathNotAllowed,

    /// The file exceeds the read limit.
    #[error("the file is larger than the {limit}-byte read limit")]
    TooLarge {
        /// Configured byte limit.
        limit: u64,
    },

    /// The file is not text.
    #[error("the file is binary and cannot be read as text")]
    Binary,

    /// The tool does not exist on this platform or build.
    #[error("this check is not available in this version")]
    Unsupported,

    /// The invocation exceeded its wall-clock limit.
    #[error("the check timed out after {0:?}")]
    Timeout(Duration),

    /// The produced output exceeded the per-tool output cap.
    #[error("the output exceeded the {0}-byte limit")]
    OutputTooLarge(usize),

    /// The command is not on the diagnostic allowlist.
    #[error("that command is not on the diagnostic allowlist")]
    NotAllowlisted,

    /// The underlying operation failed.
    #[error("i/o error: {0}")]
    Io(String),

    /// The run was cancelled while the tool was running.
    #[error("the check was cancelled")]
    Cancelled,

    /// The arguments did not validate against the tool's schema.
    #[error("invalid arguments: {0}")]
    InvalidArguments(String),
}

impl ToolError {
    /// Whether the model may retry with different arguments.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Timeout(_) | Self::Io(_))
    }
}
