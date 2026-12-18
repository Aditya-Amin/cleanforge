//! The OpenRouter transport: requests, bounded retries, streaming, usage.
//!
//! Design constraints this module enforces:
//!
//! * **The key never leaves this layer.** It is read from the credential
//!   store by the caller, held only for the lifetime of a request, placed in
//!   exactly one header, and never written to a log, a trace, an event or an
//!   error message. [`Provider`]'s `Debug` output is redacted.
//! * **Retries are bounded.** Every attempt is counted, the delay grows
//!   exponentially with jitter, `Retry-After` is honoured when the server
//!   sends it, and the last failure is reported as
//!   [`ProviderError::RetriesExhausted`] rather than looping forever.
//! * **A stream that already produced content is never replayed.** Regenerating
//!   a half-delivered answer would silently duplicate work and cost, so
//!   retries only happen before the first frame arrives.
//! * **Nothing here decides anything.** Errors are classified data for the
//!   loop; the safety engine and the stop conditions stay authoritative.

use std::io::Read;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::agent::errors::ProviderError;
use crate::agent::protocol::{OPENROUTER_BASE, SseDecoder, StreamItem, WireMessage, WireTool};
use crate::agent::usage::ModelPricing;
use crate::core::scan::CancellationToken;

/// Endpoint returning key metadata (credits, limits, label).
pub const KEY_INFO_URL: &str = "https://openrouter.ai/api/v1/key";

/// Endpoint prefix for the exact-model lookup (`GET /model/{model_id}`).
///
/// The full catalog endpoint is deliberately not used for availability:
/// it is close to a megabyte today and growing, which already exceeds
/// bounded metadata reads and turns a parse failure into a false
/// "model unavailable". The exact lookup returns only the selected model.
pub const MODEL_URL_PREFIX: &str = "https://openrouter.ai/api/v1/model";

/// Largest response body read for an error or metadata request.
const MAX_METADATA_BODY: u64 = 512 * 1024;

/// Largest SSE frame accepted from the stream.
const MAX_FRAME_BYTES: usize = 256 * 1024;

/// How many decoded items may sit between the reader and the run.
const STREAM_CHANNEL_CAPACITY: usize = 64;

// ---------------------------------------------------------------------------
// Transport seam
// ---------------------------------------------------------------------------

/// One outbound HTTP request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: &'static str,
    /// Absolute URL.
    pub url: String,
    /// Request headers, in order.
    pub headers: Vec<(String, String)>,
    /// Request body, when present.
    pub body: Option<Vec<u8>>,
}

/// The body of an HTTP response.
pub enum ResponseBody {
    /// Fully buffered bytes (metadata requests and tests).
    Buffered(Vec<u8>),
    /// A live reader for a streaming response.
    Stream(Box<dyn Read>),
}

impl std::fmt::Debug for ResponseBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither variant is printed: a buffered error body may echo part of
        // the request, and a reader has nothing useful to show.
        match self {
            Self::Buffered(bytes) => formatter
                .debug_struct("Buffered")
                .field("bytes", &bytes.len())
                .finish(),
            Self::Stream(_) => formatter.write_str("Stream(..)"),
        }
    }
}

/// One inbound HTTP response.
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers, lower-cased names.
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: ResponseBody,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Headers are printed by name only: a value could be a credential the
        // server echoed back.
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field(
                "header_names",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .field("body", &self.body)
            .finish()
    }
}

impl HttpResponse {
    /// Value of a response header, case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == wanted)
            .map(|(_, value)| value.as_str())
    }

    /// Read the whole body as text, bounded by [`MAX_METADATA_BODY`].
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::Stream`] when the body cannot be read or
    /// exceeds the bound. Overflow is detected by reading one byte past
    /// the cap: silently truncating would turn a large-but-valid document
    /// into a misleading downstream parse failure.
    pub fn text(self) -> Result<String, ProviderError> {
        let mut bytes = Vec::new();
        match self.body {
            ResponseBody::Buffered(buffered) => bytes = buffered,
            ResponseBody::Stream(mut reader) => {
                (&mut reader)
                    .take(MAX_METADATA_BODY + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|source| ProviderError::Stream(source.to_string()))?;
            }
        }
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_METADATA_BODY {
            return Err(ProviderError::Stream(
                "the response was larger than this check reads".to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// The HTTP transport used by [`Provider`].
///
/// Implementations must be `Send + Sync`: the provider is shared with the
/// producer thread that owns a request.
pub trait Transport: Send + Sync {
    /// Perform one request.
    ///
    /// # Errors
    ///
    /// Returns a classified [`ProviderError`] when the request could not be
    /// performed at all. A non-success *status* is a response, not an error.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, ProviderError>;
}

// ---------------------------------------------------------------------------
// Production transport
// ---------------------------------------------------------------------------

/// Blocking transport built on `ureq`.
#[derive(Clone)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Build a transport with connect and stall watchdogs configured.
    #[must_use]
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            // `TlsProvider` defaults to Rustls in ureq 3, and selecting
            // Rustls without its feature makes ureq panic at connect time
            // ("uri scheme is https, provider is Rustls but feature is not
            // enabled"). This build enables only the `native-tls` feature,
            // so the provider must be selected explicitly and consistently:
            // NativeTls (OpenSSL on Linux, Schannel on Windows) with the
            // WebPki roots the `native-tls` feature bundles. Certificate
            // verification stays on.
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::WebPki)
                    .build(),
            )
            // Per-read watchdog: a socket that goes silent mid-stream ends
            // the attempt instead of hanging the run forever.
            .timeout_connect(Some(Duration::from_secs(30)))
            // Time to the first response byte.
            .timeout_recv_response(Some(Duration::from_secs(90)))
            // No total body budget: the run's own timeout owns that.
            .timeout_recv_body(None)
            .timeout_global(None)
            .timeout_per_call(None)
            // A 4xx/5xx is data for the classifier, not a transport failure.
            .http_status_as_error(false)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for UreqTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UreqTransport")
            .finish_non_exhaustive()
    }
}

impl Transport for UreqTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, ProviderError> {
        // The two builders have different type parameters, so each branch
        // attaches headers and (for POST) the body itself.
        let response = match request.method {
            "GET" => {
                let mut builder = self.agent.get(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                builder.call()
            }
            "POST" => {
                let mut builder = self.agent.post(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                match &request.body {
                    Some(body) => builder.send(body.as_slice()),
                    None => builder.send_empty(),
                }
            }
            other => {
                return Err(ProviderError::Protocol(format!(
                    "unsupported HTTP method {other}"
                )));
            }
        };
        let response = response.map_err(classify_transport_error)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let body = ResponseBody::Stream(Box::new(response.into_body().into_reader()));
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Map a transport-level `ureq` failure onto the typed error.
fn classify_transport_error(error: ureq::Error) -> ProviderError {
    match error {
        ureq::Error::Timeout(_) => ProviderError::Timeout(Duration::from_secs(0)),
        ureq::Error::HostNotFound => ProviderError::Network("host not found".to_owned()),
        ureq::Error::Io(source) => {
            let text = source.to_string();
            if text.contains("timed out") || text.contains("timeout") {
                ProviderError::Timeout(Duration::from_secs(0))
            } else {
                ProviderError::Network(text)
            }
        }
        other => ProviderError::Network(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Retry policy
// ---------------------------------------------------------------------------

/// Bounded exponential backoff with jitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts, including the first.
    pub max_attempts: u32,
    /// Delay before the second attempt.
    pub base_delay: Duration,
    /// Upper bound of a computed delay.
    pub max_delay: Duration,
    /// Upper bound of a server-supplied `Retry-After`.
    ///
    /// The hint is honoured (it is the server telling us when to come back)
    /// but never beyond this cap: a run has its own timeout and must not sit
    /// in a single sleep.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(400),
            max_delay: Duration::from_secs(8),
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl RetryPolicy {
    /// Delay before attempt `attempt` (1-based), honouring `retry_after`.
    ///
    /// A server-supplied `Retry-After` wins, capped at
    /// [`RetryPolicy::max_retry_after`]; otherwise exponential backoff with
    /// deterministic ±25% jitter applies, capped at [`RetryPolicy::max_delay`].
    /// The jitter spreads concurrent clients so a rate limit does not renew
    /// in lockstep.
    #[must_use]
    pub fn delay(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        if let Some(server) = retry_after {
            return server.min(self.max_retry_after);
        }
        let exponent = attempt.saturating_sub(1).min(16);
        let base = self
            .base_delay
            .saturating_mul(2u32.saturating_pow(exponent))
            .min(self.max_delay);
        let quarter = base / 4;
        let jittered = match attempt % 3 {
            0 => base.saturating_sub(quarter),
            1 => base,
            _ => base.saturating_add(quarter),
        };
        jittered.min(self.max_delay)
    }
}

// ---------------------------------------------------------------------------
// Requests and responses
// ---------------------------------------------------------------------------

/// Usage flag sent with every request so OpenRouter reports cost.
#[derive(Serialize)]
struct UsageFlag {
    include: bool,
}

/// Request body of one chat completion.
#[derive(Serialize)]
struct ChatBody<'a> {
    model: &'a str,
    messages: &'a [WireMessage],
    #[serde(skip_serializing_if = "is_empty_tools")]
    tools: &'a [WireTool],
    stream: bool,
    #[serde(rename = "parallel_tool_calls")]
    parallel_tool_calls: bool,
    usage: UsageFlag,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
}

/// `skip_serializing_if` predicate for a slice field.
fn is_empty_tools(tools: &&[WireTool]) -> bool {
    tools.is_empty()
}

/// One chat request in flight.
#[derive(Debug, Clone)]
pub struct ChatRequest {
    /// Model identifier.
    pub model: String,
    /// Conversation messages (system first).
    pub messages: Vec<WireMessage>,
    /// Tool definitions sent with **every** request.
    pub tools: Vec<WireTool>,
    /// Optional cap on generated tokens.
    pub max_tokens: Option<u32>,
}

/// Classification of a connection test, for the setup wizard.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum ConnectionOutcome {
    /// The key works and the selected model exists.
    Success {
        /// Key label reported by OpenRouter, when present.
        label: Option<String>,
        /// Credits used so far.
        used: f64,
        /// Credit limit, when the key has one.
        limit: Option<f64>,
        /// Whether the key is on the free tier.
        is_free_tier: bool,
    },
    /// The key was rejected.
    InvalidKey,
    /// The account cannot pay for the request.
    InsufficientCredits,
    /// The selected model is not offered.
    ModelUnavailable,
    /// Authentication worked, but model availability could not be verified
    /// (unexpected or unparseable lookup response). Distinct from
    /// `ModelUnavailable`: the model may well exist.
    ModelUnverified,
    /// OpenRouter could not be reached.
    Network,
    /// Anything else, with a safe human message.
    Failed(String),
}

impl ConnectionOutcome {
    /// Whether the test passed.
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success { .. })
    }
}

/// Availability of one model for the authenticated key, checked
/// independently of credential authentication and of every other model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ModelAvailability {
    /// The exact-model lookup succeeded for this id.
    Available,
    /// The exact-model lookup answered 404 for this id.
    Unavailable,
    /// The lookup could not be completed or understood (network failure,
    /// unexpected status, malformed body). Distinct from unavailable:
    /// the model may well exist.
    Unverified,
}

impl ModelAvailability {
    /// Short label for the settings screen.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Available => "Available",
            Self::Unavailable => "Unavailable",
            Self::Unverified => "Could not verify",
        }
    }
}

/// One model's probe result from a connection report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelProbe {
    /// Exact model identifier that was probed.
    pub id: String,
    /// Its availability for this key.
    pub state: ModelAvailability,
    /// Pricing reported by the lookup, when available.
    pub pricing: Option<ModelPricing>,
}

/// Full connection picture: credential authentication, reported
/// separately from per-model availability. One saved key authenticates
/// for every model; models are then probed independently.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConnectionReport {
    /// Authentication outcome for the key itself (`Success` = key works).
    pub auth: ConnectionOutcome,
    /// Per-model probes, in the order requested. Empty when authentication
    /// itself failed.
    pub models: Vec<ModelProbe>,
}

/// A provider bound to one key and one retry policy.
pub struct Provider {
    transport: Arc<dyn Transport>,
    base_url: String,
    key: String,
    retry: RetryPolicy,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is deliberately absent: no `Debug` path can reveal it.
        formatter
            .debug_struct("Provider")
            .field("base_url", &self.base_url)
            .field("retry", &self.retry)
            .field("key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl Provider {
    /// Bind a transport, a base URL and a key.
    #[must_use]
    pub fn new(transport: Arc<dyn Transport>, base_url: String, key: String) -> Self {
        Self {
            transport,
            base_url,
            key,
            retry: RetryPolicy::default(),
        }
    }

    /// A provider over OpenRouter's public API bound to `key`.
    #[must_use]
    pub fn openrouter(key: String) -> Self {
        Self::new(
            Arc::new(UreqTransport::new()),
            OPENROUTER_BASE.to_owned(),
            key,
        )
    }

    /// Replace the retry policy (tests use a tighter one).
    #[must_use]
    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// The key, for building the single header that carries it.
    fn authorization(&self) -> (String, String) {
        ("authorization".to_owned(), format!("Bearer {}", self.key))
    }

    // -- metadata ----------------------------------------------------------

    /// Read the key's metadata from `GET /api/v1/key`.
    ///
    /// # Errors
    ///
    /// Returns a classified [`ProviderError`] when the request fails or the
    /// response does not match the documented shape.
    pub fn key_info(&self) -> Result<KeyInfo, ProviderError> {
        let response = self.transport.send(HttpRequest {
            method: "GET",
            url: KEY_INFO_URL.to_owned(),
            headers: vec![
                self.authorization(),
                ("accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
        })?;
        if response.status == 401 || response.status == 403 {
            return Err(ProviderError::InvalidKey);
        }
        let status = response.status;
        if status != 200 {
            let text = response.text().unwrap_or_default();
            return Err(ProviderError::from_status(
                status,
                String::new(),
                first_line(&text),
                None,
                None,
            ));
        }
        let text = response.text()?;
        parse_key_info(&text)
    }

    /// Read per-token pricing for one model from the exact-model lookup.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::ModelUnavailable`] when OpenRouter answers
    /// 404 for the exact model id; a classified [`ProviderError`] for
    /// transport and protocol failures.
    pub fn model_pricing(&self, model_id: &str) -> Result<ModelPricing, ProviderError> {
        match self.check_model(model_id)? {
            ModelCheck::Available(Some(pricing)) => Ok(pricing),
            ModelCheck::Available(None) => Err(ProviderError::Protocol(
                "the model lookup did not report pricing".to_owned(),
            )),
            ModelCheck::Unavailable => Err(ProviderError::ModelUnavailable),
        }
    }

    /// Verify the exact model id via `GET /model/{model_id}`.
    ///
    /// Authentication is included (like the key lookup), so the answer
    /// reflects what this key can actually use. A 200 whose `data.id` is
    /// not exactly `model_id` is a protocol failure, never an availability
    /// verdict.
    fn check_model(&self, model_id: &str) -> Result<ModelCheck, ProviderError> {
        let response = self.transport.send(HttpRequest {
            method: "GET",
            url: model_lookup_url(model_id),
            headers: vec![
                self.authorization(),
                ("accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
        })?;
        if response.status == 404 {
            return Ok(ModelCheck::Unavailable);
        }
        if response.status != 200 {
            let status = response.status;
            let text = response.text().unwrap_or_default();
            return Err(ProviderError::from_status(
                status,
                String::new(),
                first_line(&text),
                None,
                None,
            ));
        }
        let text = response.text()?;
        parse_model_lookup(&text, model_id)
    }

    /// Authenticate the bound key (including the credit-limit check).
    ///
    /// # Errors
    ///
    /// Returns the classified [`ProviderError`] for a rejected key,
    /// insufficient credits, network failure, or protocol mismatch.
    pub fn authenticate(&self) -> Result<KeyInfo, ProviderError> {
        let info = self.key_info()?;
        if info.limit.is_some_and(|limit| info.used >= limit) {
            return Err(ProviderError::InsufficientCredits);
        }
        Ok(info)
    }

    /// Availability of one exact model id for the bound key.
    ///
    /// Authentication and other models do not affect the answer.
    #[must_use]
    pub fn model_availability(&self, model_id: &str) -> ModelAvailability {
        match self.check_model(model_id) {
            Ok(ModelCheck::Available(_pricing)) => ModelAvailability::Available,
            Ok(ModelCheck::Unavailable) => ModelAvailability::Unavailable,
            Err(_) => ModelAvailability::Unverified,
        }
    }

    /// Probe authentication and each model independently.
    ///
    /// One saved key authenticates once; every requested model is then
    /// checked on its own via the exact-model lookup, so one unavailable
    /// model never invalidates the key or the other model's result.
    #[must_use]
    pub fn connection_report(&self, model_ids: &[&str]) -> ConnectionReport {
        let auth = match self.authenticate() {
            Ok(info) => ConnectionOutcome::Success {
                label: info.label,
                used: info.used,
                limit: info.limit,
                is_free_tier: info.is_free_tier,
            },
            Err(ProviderError::InvalidKey) => ConnectionOutcome::InvalidKey,
            Err(ProviderError::InsufficientCredits) => ConnectionOutcome::InsufficientCredits,
            Err(ProviderError::Network(_) | ProviderError::Timeout(_)) => {
                ConnectionOutcome::Network
            }
            Err(other) => ConnectionOutcome::Failed(first_line(&other.to_string())),
        };
        if !auth.is_success() {
            return ConnectionReport {
                auth,
                models: Vec::new(),
            };
        }
        let models = model_ids
            .iter()
            .map(|model_id| {
                let (state, pricing) = match self.check_model(model_id) {
                    Ok(ModelCheck::Available(pricing)) => (ModelAvailability::Available, pricing),
                    Ok(ModelCheck::Unavailable) => (ModelAvailability::Unavailable, None),
                    Err(_) => (ModelAvailability::Unverified, None),
                };
                ModelProbe {
                    id: (*model_id).to_owned(),
                    state,
                    pricing,
                }
            })
            .collect();
        ConnectionReport { auth, models }
    }

    /// Run the full connection test used by the setup wizard.
    ///
    /// Two questions are answered in order: does the key work, and does the
    /// selected model exist. Neither answer ever includes the key itself.
    /// Kept as the single-model convenience over [`Provider::connection_report`].
    #[must_use]
    pub fn test_connection(&self, model_id: &str) -> ConnectionOutcome {
        match self.authenticate() {
            Ok(info) => match self.model_availability(model_id) {
                ModelAvailability::Available => ConnectionOutcome::Success {
                    label: info.label,
                    used: info.used,
                    limit: info.limit,
                    is_free_tier: info.is_free_tier,
                },
                ModelAvailability::Unavailable => ConnectionOutcome::ModelUnavailable,
                ModelAvailability::Unverified => ConnectionOutcome::ModelUnverified,
            },
            Err(ProviderError::InvalidKey) => ConnectionOutcome::InvalidKey,
            Err(ProviderError::InsufficientCredits) => ConnectionOutcome::InsufficientCredits,
            Err(ProviderError::Network(_) | ProviderError::Timeout(_)) => {
                ConnectionOutcome::Network
            }
            Err(other) => ConnectionOutcome::Failed(first_line(&other.to_string())),
        }
    }

    // -- chat --------------------------------------------------------------

    /// Start a streamed chat request.
    ///
    /// The request, the bounded retry loop and the stream reader all run on a
    /// dedicated thread so that cancelling the run never has to wait for a
    /// socket read to return. The returned session shares the cancellation
    /// token with that thread.
    #[must_use]
    pub fn stream_chat(&self, request: ChatRequest) -> StreamSession {
        self.stream_chat_with_cancellation(request, CancellationToken::new())
    }

    /// Start a streamed chat request sharing the caller's cancellation token,
    /// so cancelling a run stops the producer thread (and therefore the
    /// request) rather than merely abandoning its output.
    #[must_use]
    pub fn stream_chat_with_cancellation(
        &self,
        request: ChatRequest,
        cancellation: CancellationToken,
    ) -> StreamSession {
        let (sender, receiver) = mpsc::sync_channel(STREAM_CHANNEL_CAPACITY);
        let transport = Arc::clone(&self.transport);
        let key = self.key.clone();
        let base_url = self.base_url.clone();
        let retry = self.retry.clone();
        let producer_token = cancellation.clone();
        let _ = std::thread::Builder::new()
            .name("cleanforge-provider".to_owned())
            .spawn(move || {
                produce(
                    transport.as_ref(),
                    &base_url,
                    &key,
                    &retry,
                    &request,
                    &producer_token,
                    &sender,
                );
            });
        StreamSession {
            receiver,
            cancellation,
            started: Instant::now(),
        }
    }
}

/// Metadata returned by `GET /api/v1/key`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeyInfo {
    /// Label OpenRouter shows for the key.
    pub label: Option<String>,
    /// Credits consumed so far.
    pub used: f64,
    /// Credit limit, when the key has one.
    pub limit: Option<f64>,
    /// Whether the key is a free-tier key.
    pub is_free_tier: bool,
}

/// Parse the documented `{"data": {...}}` key payload.
fn parse_key_info(text: &str) -> Result<KeyInfo, ProviderError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|source| ProviderError::Protocol(format!("key info: {source}")))?;
    let data = value
        .get("data")
        .ok_or_else(|| ProviderError::Protocol("key info: no data".to_owned()))?;
    Ok(KeyInfo {
        label: data
            .get("label")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        used: data.get("usage").and_then(as_number).unwrap_or(0.0),
        limit: data.get("limit").and_then(as_number),
        is_free_tier: data
            .get("is_free_tier")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

/// Outcome of the exact-model lookup.
#[derive(Debug, Clone, PartialEq)]
enum ModelCheck {
    /// The exact model exists; pricing rides along when reported.
    Available(Option<ModelPricing>),
    /// OpenRouter answered 404 for this exact id.
    Unavailable,
}

/// URL of the exact-model lookup for `model_id` (`:` encoded, `/` kept,
/// since OpenRouter's route is `/model/{author}/{slug}:{variant}`).
fn model_lookup_url(model_id: &str) -> String {
    let mut encoded = String::with_capacity(model_id.len());
    for byte in model_id.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' => {
                encoded.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let _ignored = write!(encoded, "%{byte:02X}");
            }
        }
    }
    format!("{MODEL_URL_PREFIX}/{encoded}")
}

/// Parse `{"data":{"id":…,"pricing":{"prompt":…,"completion":…}}}`.
///
/// # Errors
///
/// Returns [`ProviderError::Protocol`] when the body is not the documented
/// shape or echoes a different model id than the one asked for.
fn parse_model_lookup(text: &str, model_id: &str) -> Result<ModelCheck, ProviderError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|source| ProviderError::Protocol(format!("model lookup: {source}")))?;
    let data = value
        .get("data")
        .ok_or_else(|| ProviderError::Protocol("model lookup: no data".to_owned()))?;
    let returned = data.get("id").and_then(serde_json::Value::as_str);
    if returned != Some(model_id) {
        return Err(ProviderError::Protocol(
            "model lookup returned a different model".to_owned(),
        ));
    }
    let pricing = data.get("pricing").and_then(|pricing| {
        Some(ModelPricing {
            prompt_usd_per_token: pricing.get("prompt").and_then(as_number)?,
            completion_usd_per_token: pricing.get("completion").and_then(as_number)?,
        })
    });
    Ok(ModelCheck::Available(pricing))
}

/// Accept both JSON numbers and the numeric strings OpenRouter uses.
fn as_number(value: &serde_json::Value) -> Option<f64> {
    match value {
        serde_json::Value::Number(number) => number.as_f64(),
        serde_json::Value::String(text) => text.parse::<f64>().ok(),
        _ => None,
    }
}

/// First non-empty line of a message, bounded.
fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("unexpected response")
        .chars()
        .take(200)
        .collect()
}

// ---------------------------------------------------------------------------
// The producer thread
// ---------------------------------------------------------------------------

/// One event of a streaming session.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionEvent {
    /// A decoded protocol item.
    Item(StreamItem),
    /// A retry was performed before any content arrived.
    Retried {
        /// Attempt number that just failed (1-based).
        attempt: u32,
    },
}

/// A live streaming session.
pub struct StreamSession {
    receiver: mpsc::Receiver<Result<SessionEvent, ProviderError>>,
    cancellation: CancellationToken,
    started: Instant,
}

impl std::fmt::Debug for StreamSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamSession")
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

/// Result of polling a [`StreamSession`].
#[derive(Debug)]
pub enum StreamPoll {
    /// Something arrived.
    Item(Result<SessionEvent, ProviderError>),
    /// Nothing arrived within the wait; poll again.
    Idle,
    /// The session is over, successfully or not.
    Closed,
}

impl StreamSession {
    /// Wait up to `wait` for the next event.
    #[must_use]
    pub fn next(&self, wait: Duration) -> StreamPoll {
        match self.receiver.recv_timeout(wait) {
            Ok(event) => StreamPoll::Item(event),
            Err(mpsc::RecvTimeoutError::Timeout) => StreamPoll::Idle,
            Err(mpsc::RecvTimeoutError::Disconnected) => StreamPoll::Closed,
        }
    }

    /// Time since the session started.
    #[must_use]
    pub fn started(&self) -> Instant {
        self.started
    }

    /// Cancel the producer thread.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }
}

/// Perform attempts until one yields a stream, then forward its items.
fn produce(
    transport: &dyn Transport,
    base_url: &str,
    key: &str,
    retry: &RetryPolicy,
    request: &ChatRequest,
    cancellation: &CancellationToken,
    sender: &mpsc::SyncSender<Result<SessionEvent, ProviderError>>,
) {
    let mut attempt = 0u32;
    loop {
        attempt = attempt.saturating_add(1);
        if cancellation.is_cancelled() {
            let _ = sender.send(Err(ProviderError::Cancelled));
            return;
        }
        match attempt_once(transport, base_url, key, request) {
            Ok(reader) => {
                stream_items(reader, sender);
                return;
            }
            Err(failure) => {
                let retryable = failure.error.is_retryable();
                if !retryable {
                    let _ = sender.send(Err(failure.error));
                    return;
                }
                if attempt >= retry.max_attempts {
                    let _ = sender.send(Err(ProviderError::RetriesExhausted {
                        attempts: attempt,
                        last: failure.error.to_string(),
                    }));
                    return;
                }
                if sender.send(Ok(SessionEvent::Retried { attempt })).is_err() {
                    return; // the run went away
                }
                let delay = retry.delay(attempt, failure.retry_after);
                if !sleep_unless_cancelled(delay, cancellation) {
                    let _ = sender.send(Err(ProviderError::Cancelled));
                    return;
                }
            }
        }
    }
}

/// A failure together with the delay the server asked for.
struct Failure {
    error: ProviderError,
    retry_after: Option<Duration>,
}

/// Send one request and return the stream reader on success.
fn attempt_once(
    transport: &dyn Transport,
    base_url: &str,
    key: &str,
    request: &ChatRequest,
) -> Result<Box<dyn Read>, Failure> {
    let body = ChatBody {
        model: &request.model,
        messages: &request.messages,
        tools: &request.tools,
        stream: true,
        // Sequential execution: CleanForge runs one tool at a time so results
        // are ordered and the safety checks stay simple to reason about.
        parallel_tool_calls: false,
        usage: UsageFlag { include: true },
        max_tokens: request.max_tokens,
    };
    let encoded = serde_json::to_vec(&body).map_err(|source| Failure {
        error: ProviderError::Protocol(source.to_string()),
        retry_after: None,
    })?;

    let response = transport.send(HttpRequest {
        method: "POST",
        url: format!("{base_url}/chat/completions"),
        headers: vec![
            ("authorization".to_owned(), format!("Bearer {key}")),
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), "text/event-stream".to_owned()),
        ],
        body: Some(encoded),
    });

    let response = match response {
        Ok(response) => response,
        Err(error) => {
            return Err(Failure {
                retry_after: None,
                error,
            });
        }
    };

    let retry_after = parse_retry_after(response.header("retry-after"));
    if response.status == 200 {
        return Ok(match response.body {
            ResponseBody::Stream(reader) => reader,
            ResponseBody::Buffered(bytes) => Box::new(std::io::Cursor::new(bytes)),
        });
    }

    let status = response.status;
    let text = response.text().unwrap_or_default();
    let (code, message, error_type, limit_source) = parse_error_payload(&text);
    Err(Failure {
        error: ProviderError::from_status(
            status,
            code,
            message,
            error_type,
            limit_source.as_deref(),
        ),
        retry_after,
    })
}

/// Decode an SSE byte stream into items until it ends.
///
/// A frame that does not parse is skipped rather than fatal: one bad frame
/// must not throw away an otherwise healthy run, and the run is judged on
/// the finish reason and the report, not on a single frame. A provider error
/// *inside* the stream ends it immediately, and a stream that ends before
/// `[DONE]` is reported as an incomplete response.
fn stream_items(
    mut reader: Box<dyn Read>,
    sender: &mpsc::SyncSender<Result<SessionEvent, ProviderError>>,
) {
    let mut decoder = SseDecoder::new();
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if count > MAX_FRAME_BYTES {
                    let _ = sender.send(Err(ProviderError::Stream(
                        "an SSE frame exceeded the size limit".to_owned(),
                    )));
                    return;
                }
                for item in decoder.push(&buffer[..count]) {
                    if !forward(item, sender) {
                        return; // the run went away, or the stream is over
                    }
                }
                if decoder.is_done() {
                    break;
                }
            }
            Err(source) => {
                let _ = sender.send(Err(ProviderError::Stream(source.to_string())));
                return;
            }
        }
    }
    for item in decoder.finish() {
        if !forward(item, sender) {
            return;
        }
    }
    if !decoder.is_done() {
        let _ = sender.send(Err(ProviderError::Stream(
            "the response stream ended before it was complete".to_owned(),
        )));
    }
}

/// Forward one decoded item; `false` means the reader must stop.
fn forward(
    item: Result<StreamItem, ProviderError>,
    sender: &mpsc::SyncSender<Result<SessionEvent, ProviderError>>,
) -> bool {
    match item {
        Ok(StreamItem::Error(error)) => {
            // Terminal: content may already have been delivered, so the run
            // surfaces the typed error instead of replaying the request.
            let _ = sender.send(Err(ProviderError::MidStream {
                code: error.code,
                message: error.message,
                error_type: error.error_type,
            }));
            false
        }
        Ok(other) => sender.send(Ok(SessionEvent::Item(other))).is_ok(),
        // Not parseable: skip it and keep reading. The stream still has to
        // reach `[DONE]` with a finish reason or the run reports an
        // incomplete response instead.
        Err(ProviderError::Protocol(_)) => true,
        Err(other) => {
            let _ = sender.send(Err(other));
            false
        }
    }
}

/// Sleep in slices so cancellation is noticed quickly.
fn sleep_unless_cancelled(delay: Duration, cancellation: &CancellationToken) -> bool {
    let deadline = Instant::now() + delay;
    loop {
        if cancellation.is_cancelled() {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let remaining = deadline - now;
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

/// Parse `Retry-After` when it is expressed in seconds.
fn parse_retry_after(value: Option<&str>) -> Option<Duration> {
    let raw = value?.trim();
    let seconds = raw.parse::<u64>().ok()?;
    // A date form or an absurd value falls back to the computed backoff.
    if seconds > 3_600 {
        return None;
    }
    Some(Duration::from_secs(seconds))
}

/// Pull the OpenRouter error object out of a response body.
fn parse_error_payload(text: &str) -> (String, String, Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return (String::new(), first_line(text), None, None);
    };
    let error = value.get("error").unwrap_or(&value);
    let code = error
        .get("code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let message = error
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| first_line(text), str::to_owned);
    let metadata = error.get("metadata");
    let error_type = metadata
        .and_then(|metadata| metadata.get("error_type"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let limit_source = metadata
        .and_then(|metadata| metadata.get("limit_source"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    (code, message, error_type, limit_source)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{
        ConnectionOutcome, HttpRequest, HttpResponse, Provider, ResponseBody, RetryPolicy,
        Transport, UreqTransport, parse_error_payload, parse_key_info, parse_model_lookup,
        parse_retry_after,
    };
    use crate::agent::errors::ProviderError;
    use crate::agent::protocol::{StreamItem, WireMessage, WireTool};

    /// Scripted transport: each request pops the next response.
    #[derive(Clone, Default)]
    struct MockTransport {
        script: Arc<Mutex<VecDeque<Response>>>,
        sent: Arc<Mutex<Vec<HttpRequest>>>,
    }

    enum Response {
        Status {
            status: u16,
            headers: Vec<(String, String)>,
            body: String,
        },
        Stream(Vec<u8>),
        Fail(ProviderError),
    }

    impl MockTransport {
        fn with(responses: Vec<Response>) -> Self {
            Self {
                script: Arc::new(Mutex::new(responses.into_iter().collect())),
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Transport for MockTransport {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse, ProviderError> {
            self.sent.lock().expect("script lock").push(request);
            let next = self
                .script
                .lock()
                .expect("script lock")
                .pop_front()
                .expect("a scripted response");
            match next {
                Response::Status {
                    status,
                    headers,
                    body,
                } => Ok(HttpResponse {
                    status,
                    headers,
                    body: ResponseBody::Buffered(body.into_bytes()),
                }),
                Response::Stream(bytes) => Ok(HttpResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
                    body: ResponseBody::Stream(Box::new(Cursor::new(bytes))),
                }),
                Response::Fail(error) => Err(error),
            }
        }
    }

    fn sse(frames: &[&str]) -> Vec<u8> {
        let mut out = String::new();
        for frame in frames {
            out.push_str("data: ");
            out.push_str(frame);
            out.push_str("\n\n");
        }
        out.push_str("data: [DONE]\n\n");
        out.into_bytes()
    }

    fn provider(transport: MockTransport) -> (Provider, Arc<Mutex<Vec<HttpRequest>>>) {
        let sent = Arc::clone(&transport.sent);
        let provider = Provider::new(
            Arc::new(transport),
            "https://example.test/api/v1".to_owned(),
            "sk-or-v1-test".to_owned(),
        );
        (provider, sent)
    }

    fn request() -> super::ChatRequest {
        super::ChatRequest {
            model: "test/model".to_owned(),
            messages: vec![WireMessage::user("hello")],
            tools: Vec::<WireTool>::new(),
            max_tokens: None,
        }
    }

    fn collect(provider: &Provider) -> Result<Vec<StreamItem>, ProviderError> {
        let session = provider.stream_chat(request());
        let mut items = Vec::new();
        loop {
            match session.next(Duration::from_millis(50)) {
                super::StreamPoll::Item(Ok(event)) => {
                    if let super::SessionEvent::Item(item) = event {
                        items.push(item);
                    }
                }
                super::StreamPoll::Item(Err(error)) => return Err(error),
                super::StreamPoll::Idle => {}
                super::StreamPoll::Closed => return Ok(items),
            }
        }
    }

    fn sent_requests(sent: &Arc<Mutex<Vec<HttpRequest>>>) -> Vec<HttpRequest> {
        sent.lock().expect("sent lock").clone()
    }

    #[test]
    fn the_https_client_selects_the_enabled_tls_provider() {
        // Regression (P0): ureq 3 defaults TlsProvider to Rustls and panics
        // at connect time when that feature is off. This build enables only
        // `native-tls`, so the transport must select NativeTls explicitly.
        let transport = UreqTransport::new();
        let tls = transport.agent.config().tls_config();
        assert_eq!(tls.provider(), ureq::tls::TlsProvider::NativeTls);
        assert!(matches!(tls.root_certs(), ureq::tls::RootCerts::WebPki));
        assert!(!tls.disable_verification());
    }

    #[test]
    fn an_https_send_to_a_closed_local_port_errors_instead_of_panicking() {
        // The same regression through the real client: an https request must
        // return an ordinary typed error (here: connection refused on a
        // closed local port), never the "provider is Rustls but feature is
        // not enabled" panic.
        let transport = UreqTransport::new();
        let outcome = transport.send(HttpRequest {
            method: "GET",
            url: "https://127.0.0.1:1/".to_owned(),
            headers: vec![("authorization".to_owned(), "Bearer test".to_owned())],
            body: None,
        });
        let error = outcome.expect_err("a closed port must be an ordinary error");
        assert!(
            matches!(error, ProviderError::Network(_) | ProviderError::Timeout(_)),
            "unexpected error kind: {error:?}"
        );
        assert!(!error.to_string().contains("Bearer"));
    }

    #[test]
    fn a_successful_stream_yields_text_and_finish() {
        let transport = MockTransport::with(vec![Response::Stream(sse(&[
            r#"{"id":"g1","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"}}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
        ]))]);
        let (provider, sent_log) = provider(transport);
        let items = collect(&provider).expect("stream");
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Text(text) if text == "Hi"))
        );
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Finish(_)))
        );
        // The key went into exactly one header of exactly one request.
        let sent = sent_requests(&sent_log);
        assert_eq!(sent.len(), 1);
        let auth = sent[0]
            .headers
            .iter()
            .find(|(name, _)| name == "authorization")
            .map(|(_, value)| value.as_str())
            .expect("authorization header");
        assert_eq!(auth, "Bearer sk-or-v1-test");
        assert!(!format!("{provider:?}").contains("sk-or-v1-test"));
    }

    #[test]
    fn a_rate_limit_is_retried_boundedly_with_retry_after() {
        let transport = MockTransport::with(vec![
            Response::Status {
                status: 429,
                headers: vec![("retry-after".to_owned(), "0".to_owned())],
                body: r#"{"error":{"code":"429","message":"rate limited","metadata":{"error_type":"rate_limit"}}}"#.to_owned(),
            },
            Response::Status {
                status: 429,
                headers: vec![("retry-after".to_owned(), "0".to_owned())],
                body: r#"{"error":{"code":"429","message":"rate limited"}}"#.to_owned(),
            },
            Response::Status {
                status: 429,
                headers: vec![("retry-after".to_owned(), "0".to_owned())],
                body: r#"{"error":{"code":"429","message":"rate limited"}}"#.to_owned(),
            },
            Response::Status {
                status: 429,
                headers: vec![("retry-after".to_owned(), "0".to_owned())],
                body: r#"{"error":{"code":"429","message":"rate limited"}}"#.to_owned(),
            },
        ]);
        let (provider, sent_log) = provider(transport);
        let provider = provider.with_retry(RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            ..RetryPolicy::default()
        });
        let outcome = collect(&provider);
        let error = outcome.expect_err("the retries must run out");
        assert!(
            matches!(error, ProviderError::RetriesExhausted { attempts: 3, .. }),
            "unexpected: {error:?}"
        );
        assert_eq!(sent_requests(&sent_log).len(), 3, "exactly three attempts");
    }

    #[test]
    fn an_invalid_key_is_never_retried() {
        let transport = MockTransport::with(vec![Response::Status {
            status: 401,
            headers: vec![],
            body: r#"{"error":{"code":"401","message":"invalid key"}}"#.to_owned(),
        }]);
        let (provider, sent_log) = provider(transport);
        let error = collect(&provider).expect_err("must fail");
        assert!(matches!(error, ProviderError::InvalidKey));
        assert_eq!(sent_requests(&sent_log).len(), 1, "no retry for 401");
    }

    #[test]
    fn a_mid_stream_error_is_reported_and_not_replayed() {
        let transport = MockTransport::with(vec![Response::Stream(
            br#"data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}

data: {"error":{"code":"500","message":"upstream exploded","metadata":{"error_type":"provider_error"}}}

"#
            .to_vec(),
        )]);
        let (provider, sent_log) = provider(transport);
        let outcome = collect(&provider);
        assert!(outcome.is_err(), "a mid-stream error must surface");
        assert_eq!(
            sent_requests(&sent_log).len(),
            1,
            "content was already delivered, so no replay"
        );
    }

    #[test]
    fn malformed_frames_do_not_panic_the_stream() {
        let transport = MockTransport::with(vec![Response::Stream(
            b"data: {not json at all}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"
                .to_vec(),
        )]);
        let (provider, _sent_log) = provider(transport);
        let items = collect(&provider).expect("stream");
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Text(text) if text == "ok"))
        );
    }

    #[test]
    fn retry_after_in_seconds_is_honoured() {
        assert_eq!(parse_retry_after(Some("2")), Some(Duration::from_secs(2)));
        assert_eq!(parse_retry_after(Some(" 3 ")), Some(Duration::from_secs(3)));
        // HTTP-date form falls back to the computed backoff.
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            None
        );
        assert_eq!(parse_retry_after(Some("99999")), None);
        assert_eq!(parse_retry_after(None), None);
    }

    #[test]
    fn backoff_grows_and_stays_bounded() {
        let policy = RetryPolicy {
            max_attempts: 6,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(500),
            ..RetryPolicy::default()
        };
        let first = policy.delay(1, None);
        let second = policy.delay(2, None);
        assert!(second > first, "{first:?} then {second:?}");
        // Jitter never lifts a delay past the ceiling, whatever the attempt.
        for attempt in 1..=64 {
            let delay = policy.delay(attempt, None);
            assert!(
                delay <= policy.max_delay,
                "attempt {attempt} waited {delay:?}"
            );
        }
        // A short server hint is honoured exactly.
        assert_eq!(
            policy.delay(3, Some(Duration::from_secs(2))),
            Duration::from_secs(2)
        );
        // A server asking for an hour is capped, so one sleep can never
        // outlast the run's own timeout budget.
        assert_eq!(
            policy.delay(3, Some(Duration::from_secs(3_600))),
            policy.max_retry_after
        );
    }

    #[test]
    fn error_payloads_are_classified() {
        let (code, message, error_type, limit_source) = parse_error_payload(
            r#"{"error":{"code":"402","message":"Out of credits","metadata":{"error_type":"insufficient_credits","limit_source":"user"}}}"#,
        );
        assert_eq!(code, "402");
        assert_eq!(message, "Out of credits");
        assert_eq!(error_type.as_deref(), Some("insufficient_credits"));
        assert_eq!(limit_source.as_deref(), Some("user"));

        let (.., error_type, limit_source) = parse_error_payload(
            r#"{"error":{"code":"402","message":"busy","metadata":{"limit_source":"openrouter_in_flight_budget"}}}"#,
        );
        assert_eq!(error_type, None);
        assert_eq!(limit_source.as_deref(), Some("openrouter_in_flight_budget"));

        let (_, message, ..) = parse_error_payload("<html>bad gateway</html>");
        assert_eq!(message, "<html>bad gateway</html>");
    }

    #[test]
    fn key_info_and_pricing_parse_the_documented_shapes() {
        let info = parse_key_info(
            r#"{"data":{"label":"cleanforge","usage":1.25,"limit":5.0,"is_free_tier":false}}"#,
        )
        .expect("key info");
        assert_eq!(info.label.as_deref(), Some("cleanforge"));
        assert!((info.used - 1.25).abs() < f64::EPSILON);
        assert_eq!(info.limit, Some(5.0));
        assert!(!info.is_free_tier);

        let unlimited = parse_key_info(r#"{"data":{"usage":0.5,"limit":null}}"#).expect("key info");
        assert_eq!(unlimited.limit, None);

        // Exact-model lookup shape (what GET /model/{id} returns).
        let lookup = parse_model_lookup(
            r#"{"data":{"id":"meta/muse-ember-1.1:free","pricing":{"prompt":"0","completion":"0"}}}"#,
            "meta/muse-ember-1.1:free",
        )
        .expect("lookup");
        assert_eq!(
            lookup,
            super::ModelCheck::Available(Some(crate::agent::usage::ModelPricing {
                prompt_usd_per_token: 0.0,
                completion_usd_per_token: 0.0,
            }))
        );
        let paid = parse_model_lookup(
            r#"{"data":{"id":"c/d","pricing":{"prompt":"0.000001","completion":"0.000002"}}}"#,
            "c/d",
        )
        .expect("lookup");
        let super::ModelCheck::Available(Some(pricing)) = paid else {
            panic!("expected pricing, got {paid:?}");
        };
        assert!((pricing.prompt_usd_per_token - 1e-6).abs() < 1e-18);
        // A different id echoed back, or a catalog-shaped body, is a
        // protocol failure — never a silent "unavailable".
        assert!(
            parse_model_lookup(
                r#"{"data":{"id":"other/model","pricing":{"prompt":"0","completion":"0"}}}"#,
                "meta/muse-ember-1.1:free",
            )
            .is_err()
        );
        assert!(parse_model_lookup(r#"{"data":[]}"#, "missing").is_err());
        assert!(parse_model_lookup("{not json", "m").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one table covering every outcome
    fn connection_test_classifies_every_required_state() {
        let ok = MockTransport::with(vec![
            Response::Status {
                status: 200,
                headers: vec![],
                body: r#"{"data":{"label":"k","usage":0.0,"limit":null,"is_free_tier":true}}"#
                    .to_owned(),
            },
            Response::Status {
                status: 200,
                headers: vec![],
                body: r#"{"data":{"id":"meta/muse-ember-1.1:free","name":"Meta: Muse Ember 1.1 (free)","pricing":{"prompt":"0","completion":"0"}}}"#.to_owned(),
            },
        ]);
        let (ok_provider, ok_sent) = provider(ok);
        let outcome = ok_provider.test_connection("meta/muse-ember-1.1:free");
        assert!(outcome.is_success(), "{outcome:?}");
        // The exact-model endpoint is what was asked, with the :free suffix
        // preserved (percent-encoded) and the key authenticated.
        let sent = sent_requests(&ok_sent);
        assert_eq!(sent.len(), 2, "key lookup + exact model lookup");
        assert_eq!(
            sent[1].url,
            "https://openrouter.ai/api/v1/model/meta/muse-ember-1.1%3Afree"
        );
        assert!(
            sent[1]
                .headers
                .iter()
                .any(|(name, value)| name == "authorization" && value == "Bearer sk-or-v1-test")
        );

        let bad_key = MockTransport::with(vec![Response::Status {
            status: 401,
            headers: vec![],
            body: r#"{"error":{"code":"401","message":"invalid"}}"#.to_owned(),
        }]);
        assert_eq!(
            provider(bad_key).0.test_connection("m"),
            ConnectionOutcome::InvalidKey
        );

        let broke = MockTransport::with(vec![Response::Status {
            status: 200,
            headers: vec![],
            body: r#"{"data":{"usage":10.0,"limit":5.0}}"#.to_owned(),
        }]);
        assert_eq!(
            provider(broke).0.test_connection("m"),
            ConnectionOutcome::InsufficientCredits
        );

        // A 404 from the exact-model lookup is the one true "unavailable".
        let no_model = MockTransport::with(vec![
            Response::Status {
                status: 200,
                headers: vec![],
                body: r#"{"data":{"usage":0.0,"limit":null}}"#.to_owned(),
            },
            Response::Status {
                status: 404,
                headers: vec![],
                body: r#"{"error":{"message":"model not found"}}"#.to_owned(),
            },
        ]);
        assert_eq!(
            provider(no_model)
                .0
                .test_connection("meta/muse-ember-1.1:free"),
            ConnectionOutcome::ModelUnavailable
        );

        // Authenticated, but the lookup answers garbage or a different
        // model: availability could not be verified, which must never be
        // reported as "unavailable".
        for body in [
            r#"{"data":{"id":"other/model","pricing":{"prompt":"0","completion":"0"}}}"#,
            "{not json",
            r#"{"error":{"message":"upstream hiccup"}}"#,
        ] {
            let unverified = MockTransport::with(vec![
                Response::Status {
                    status: 200,
                    headers: vec![],
                    body: r#"{"data":{"usage":0.0,"limit":null}}"#.to_owned(),
                },
                Response::Status {
                    status: 200,
                    headers: vec![],
                    body: body.to_owned(),
                },
            ]);
            assert_eq!(
                provider(unverified)
                    .0
                    .test_connection("meta/muse-ember-1.1:free"),
                ConnectionOutcome::ModelUnverified,
                "body: {body}"
            );
        }

        // Network failure on the model lookup means availability could
        // not be verified (authentication already proved reachability);
        // it is distinct from both unavailable and a network-wide error.
        let model_offline = MockTransport::with(vec![
            Response::Status {
                status: 200,
                headers: vec![],
                body: r#"{"data":{"usage":0.0,"limit":null}}"#.to_owned(),
            },
            Response::Fail(ProviderError::Network("dns".to_owned())),
        ]);
        assert_eq!(
            provider(model_offline).0.test_connection("m"),
            ConnectionOutcome::ModelUnverified
        );

        let offline = MockTransport::with(vec![Response::Fail(ProviderError::Network(
            "dns".to_owned(),
        ))]);
        assert_eq!(
            provider(offline).0.test_connection("m"),
            ConnectionOutcome::Network
        );
    }

    #[test]
    fn a_request_carries_the_required_body_fields() {
        let transport = MockTransport::with(vec![Response::Stream(sse(&[]))]);
        let (provider, sent_log) = provider(transport);
        let _ = collect(&provider).expect("stream");
        let sent = sent_requests(&sent_log);
        let body = sent[0].body.as_ref().expect("body");
        let text = String::from_utf8_lossy(body);
        assert!(text.contains("\"stream\":true"), "{text}");
        assert!(text.contains("\"parallel_tool_calls\":false"), "{text}");
        assert!(text.contains("\"usage\":{\"include\":true}"), "{text}");
        assert!(text.contains("\"model\":\"test/model\""), "{text}");
        assert_eq!(sent[0].url, "https://example.test/api/v1/chat/completions");
    }

    #[test]
    fn an_oversized_metadata_body_is_an_error_not_a_silent_truncation() {
        // Regression: the ~939 KiB model catalog exceeded the metadata cap
        // and `.take(cap)` silently truncated it; the `> cap` check passed
        // at exactly `cap` bytes, the JSON parse failed downstream, and the
        // model was falsely reported unavailable.
        let big = vec![b'a'; 600 * 1024];
        let response = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: ResponseBody::Stream(Box::new(Cursor::new(big))),
        };
        let error = response.text().expect_err("overflow must error");
        assert!(matches!(error, ProviderError::Stream(_)), "{error:?}");
    }

    #[test]
    fn model_pricing_uses_the_exact_lookup_and_preserves_the_free_suffix() {
        let transport = MockTransport::with(vec![Response::Status {
            status: 200,
            headers: vec![],
            body: r#"{"data":{"id":"nvidia/nemotron-3.5-super-vl:free","pricing":{"prompt":"0","completion":"0"}}}"#.to_owned(),
        }]);
        let (provider, sent_log) = provider(transport);
        let pricing = provider
            .model_pricing("nvidia/nemotron-3.5-super-vl:free")
            .expect("pricing");
        assert!(pricing.is_free());
        let sent = sent_requests(&sent_log);
        assert_eq!(
            sent[0].url,
            "https://openrouter.ai/api/v1/model/nvidia/nemotron-3.5-super-vl%3Afree"
        );
    }

    #[test]
    fn connection_report_probes_each_model_independently_with_one_key() {
        use super::{ModelAvailability, ModelProbe};
        const MUSE: &str = "meta/muse-ember-1.1:free";
        const NEMOTRON: &str = "nvidia/nemotron-3.5-super-vl:free";
        fn key_ok() -> Response {
            Response::Status {
                status: 200,
                headers: vec![],
                body: r#"{"data":{"label":"k","usage":0.0,"limit":null,"is_free_tier":true}}"#
                    .to_owned(),
            }
        }
        fn model_ok(id: &str) -> Response {
            Response::Status {
                status: 200,
                headers: vec![],
                body: format!(
                    r#"{{"data":{{"id":"{id}","pricing":{{"prompt":"0","completion":"0"}}}}}}"#
                ),
            }
        }
        fn model_404() -> Response {
            Response::Status {
                status: 404,
                headers: vec![],
                body: r#"{"error":{"message":"model not found"}}"#.to_owned(),
            }
        }
        fn states(report: &super::ConnectionReport) -> Vec<(String, ModelAvailability)> {
            report
                .models
                .iter()
                .map(|probe: &ModelProbe| (probe.id.clone(), probe.state))
                .collect()
        }

        // Both available with the same key; exact :free ids preserved.
        let both = MockTransport::with(vec![key_ok(), model_ok(MUSE), model_ok(NEMOTRON)]);
        let report = provider(both).0.connection_report(&[MUSE, NEMOTRON]);
        assert!(report.auth.is_success(), "{report:?}");
        assert_eq!(
            states(&report),
            vec![
                (MUSE.to_owned(), ModelAvailability::Available),
                (NEMOTRON.to_owned(), ModelAvailability::Available),
            ]
        );

        // Muse available, Nemotron unavailable: the key stays valid.
        let muse_only = MockTransport::with(vec![key_ok(), model_ok(MUSE), model_404()]);
        let report = provider(muse_only).0.connection_report(&[MUSE, NEMOTRON]);
        assert!(report.auth.is_success());
        assert_eq!(report.models[0].state, ModelAvailability::Available);
        assert_eq!(report.models[1].state, ModelAvailability::Unavailable);

        // Nemotron available, Muse unavailable.
        let nemotron_only = MockTransport::with(vec![key_ok(), model_404(), model_ok(NEMOTRON)]);
        let report = provider(nemotron_only)
            .0
            .connection_report(&[MUSE, NEMOTRON]);
        assert!(report.auth.is_success());
        assert_eq!(report.models[0].state, ModelAvailability::Unavailable);
        assert_eq!(report.models[1].state, ModelAvailability::Available);

        // Both unavailable: authentication still succeeds on its own.
        let neither = MockTransport::with(vec![key_ok(), model_404(), model_404()]);
        let report = provider(neither).0.connection_report(&[MUSE, NEMOTRON]);
        assert!(
            report.auth.is_success(),
            "key must not be invalidated: {report:?}"
        );
        assert!(
            report
                .models
                .iter()
                .all(|probe| probe.state == ModelAvailability::Unavailable)
        );

        // Network failure on one lookup: that model is unverified, the
        // other probe and the authentication are unaffected.
        let flaky = MockTransport::with(vec![
            key_ok(),
            model_ok(MUSE),
            Response::Fail(ProviderError::Network("dns".to_owned())),
        ]);
        let report = provider(flaky).0.connection_report(&[MUSE, NEMOTRON]);
        assert!(report.auth.is_success());
        assert_eq!(report.models[0].state, ModelAvailability::Available);
        assert_eq!(report.models[1].state, ModelAvailability::Unverified);

        // Invalid key: authentication fails and no model is probed.
        let bad = MockTransport::with(vec![Response::Status {
            status: 401,
            headers: vec![],
            body: r#"{"error":{"code":"401","message":"invalid"}}"#.to_owned(),
        }]);
        let report = provider(bad).0.connection_report(&[MUSE, NEMOTRON]);
        assert_eq!(report.auth, ConnectionOutcome::InvalidKey);
        assert_eq!(report.models, Vec::new());
    }
}
