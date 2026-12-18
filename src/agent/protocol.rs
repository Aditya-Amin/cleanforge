//! The OpenRouter wire protocol: request bodies, response frames and the
//! SSE stream decoder.
//!
//! Everything here is typed and bounded. A malformed frame becomes a
//! [`ProviderError::Protocol`], never a panic, and no parser grows without a
//! cap. Nothing in this module knows about the API key: it only moves typed
//! values that the provider layer has already authenticated.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::errors::ProviderError;

/// Base URL of the OpenRouter API.
pub const OPENROUTER_BASE: &str = "https://openrouter.ai/api/v1";

/// Largest SSE accumulation buffer before the stream is refused.
///
/// OpenRouter frames are small (text deltas, tool-call fragments, usage). A
/// frame this large means either a broken peer or an attempt to exhaust the
/// process, so the stream ends with a protocol error instead.
pub const MAX_SSE_BUFFER: usize = 256 * 1024;

/// Why the model stopped generating.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FinishReason {
    /// The model asked to call one or more tools.
    ToolCalls,
    /// The model produced a final answer.
    Stop,
    /// The output hit the token limit.
    Length,
    /// The provider's safety filter stopped the response.
    ContentFilter,
    /// The provider reported an error frame.
    Error,
    /// A reason this build does not know about.
    Unknown(String),
}

impl FinishReason {
    /// Normalize an OpenRouter finish reason string.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw {
            "tool_calls" | "function_call" => Self::ToolCalls,
            "stop" => Self::Stop,
            "length" => Self::Length,
            "content_filter" | "content_filtered" => Self::ContentFilter,
            "error" => Self::Error,
            other => Self::Unknown(other.to_owned()),
        }
    }

    /// Stable identifier used in JSON documents and UI copy.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::ToolCalls => "tool_calls",
            Self::Stop => "stop",
            Self::Length => "length",
            Self::ContentFilter => "content_filter",
            Self::Error => "error",
            Self::Unknown(raw) => raw,
        }
    }

    /// Whether this reason ends the run without another model call.
    ///
    /// `tool_calls` does not: the tools still have to run.
    #[must_use]
    pub fn ends_run(&self) -> bool {
        matches!(
            self,
            Self::Stop | Self::Length | Self::ContentFilter | Self::Error
        )
    }
}

/// One completed tool call as the model asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider tool-call id; results are keyed to it.
    pub id: String,
    /// Registered tool name.
    pub name: String,
    /// Raw JSON arguments as sent by the model (untrusted).
    pub arguments: String,
}

impl ToolCall {
    /// Canonical identity of this call: name plus whitespace-normalised,
    /// key-sorted arguments.
    ///
    /// Two calls with the same identity are the *same* call repeated, which
    /// is what the repeated-call stop condition counts.
    #[must_use]
    pub fn identity_key(&self) -> String {
        let canonical = serde_json::from_str::<Value>(&self.arguments).map_or_else(
            |_| self.arguments.trim().to_owned(),
            |value| value.to_string(),
        );
        format!("{}:{canonical}", self.name)
    }
}

/// The nested `function` object of a tool definition on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFunctionSpec {
    /// Tool name.
    pub name: String,
    /// What the tool does, in one sentence.
    pub description: String,
    /// JSON Schema of the arguments object.
    pub parameters: Value,
}

/// A tool definition exactly as OpenRouter expects it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireTool {
    /// Always `"function"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Name, description and schema.
    pub function: WireFunctionSpec,
}

/// A tool definition before it is wrapped for the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireToolDefinition {
    /// Tool name.
    pub name: String,
    /// What the tool does, in one sentence.
    pub description: String,
    /// JSON Schema of the arguments object.
    pub parameters: Value,
}

impl WireToolDefinition {
    /// Wrap this definition in the `{"type":"function",...}` envelope.
    #[must_use]
    pub fn into_tool(self) -> WireTool {
        WireTool {
            kind: "function".to_owned(),
            function: WireFunctionSpec {
                name: self.name,
                description: self.description,
                parameters: self.parameters,
            },
        }
    }
}

/// The nested `function` object of a tool *call* on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFunction {
    /// Registered tool name.
    pub name: String,
    /// Raw JSON arguments (untrusted).
    pub arguments: String,
}

/// A tool call as it appears inside an assistant message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireToolCall {
    /// Always `"function"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Provider-generated tool-call id, echoed back verbatim.
    ///
    /// OpenRouter rejects a continuation request whose assistant
    /// `tool_calls[]` entries lack a non-empty `id` ("`tool_calls[0].id` must
    /// be a non-empty string"), so this field is load-bearing: it is the
    /// same id the matching `tool` result answers via `tool_call_id`.
    pub id: String,
    /// Name and arguments.
    pub function: WireFunction,
}

/// One chat message of the running conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireMessage {
    /// `system`, `user`, `assistant` or `tool`.
    pub role: String,
    /// Text content, when there is any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Tool calls issued by an assistant message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<WireToolCall>>,
    /// The tool-call id a `tool` message answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl WireMessage {
    /// A system message.
    #[must_use]
    pub fn system(text: &str) -> Self {
        Self {
            role: "system".to_owned(),
            content: Some(text.to_owned()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// A user message.
    #[must_use]
    pub fn user(text: &str) -> Self {
        Self {
            role: "user".to_owned(),
            content: Some(text.to_owned()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// An assistant message carrying text and/or tool calls.
    ///
    /// An empty call list serialises as no `tool_calls` field at all, which
    /// is what OpenRouter expects for a plain text turn.
    #[must_use]
    pub fn assistant(content: Option<String>, calls: Vec<ToolCall>) -> Self {
        let tool_calls = if calls.is_empty() {
            None
        } else {
            Some(
                calls
                    .into_iter()
                    .map(|call| WireToolCall {
                        kind: "function".to_owned(),
                        id: call.id,
                        function: WireFunction {
                            name: call.name,
                            arguments: call.arguments,
                        },
                    })
                    .collect(),
            )
        };
        Self {
            role: "assistant".to_owned(),
            content,
            tool_calls,
            tool_call_id: None,
        }
    }

    /// A tool result, keyed to the original tool-call id.
    #[must_use]
    pub fn tool_result(tool_call_id: &str, output: impl Into<String>) -> Self {
        Self {
            role: "tool".to_owned(),
            content: Some(output.into()),
            tool_calls: None,
            tool_call_id: Some(tool_call_id.to_owned()),
        }
    }
}

/// A usage block as it arrives in a stream frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StreamUsage {
    /// Prompt tokens of this request.
    pub prompt_tokens: u64,
    /// Completion tokens of this request.
    pub completion_tokens: u64,
    /// Total tokens of this request.
    pub total_tokens: u64,
    /// Provider-reported cost in USD, when OpenRouter supplied one.
    pub cost: Option<f64>,
}

/// An error frame delivered inside an otherwise successful stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamError {
    /// OpenRouter error code.
    pub code: String,
    /// Human readable message (already free of credentials by construction:
    /// OpenRouter never echoes the key).
    pub message: String,
    /// Typed error classification, when supplied.
    pub error_type: Option<String>,
    /// `error.metadata.limit_source`, when supplied.
    pub limit_source: Option<String>,
}

/// One meaningful thing decoded from the stream.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamItem {
    /// The generation id and model of this response.
    Generation {
        /// OpenRouter generation id (useful for support and traces).
        id: String,
        /// Model that produced the response, when the frame names it.
        model: Option<String>,
    },
    /// A text delta.
    Text(String),
    /// A fragment of a tool call, merged by the accumulator.
    ToolCallDelta {
        /// Tool-call index within this assistant message.
        index: u32,
        /// Tool-call id, when this fragment carries it.
        id: Option<String>,
        /// Tool name, when this fragment carries it.
        name: Option<String>,
        /// Argument fragment, when this fragment carries it.
        arguments: Option<String>,
    },
    /// The finish reason of the response.
    Finish(FinishReason),
    /// A usage block.
    Usage(StreamUsage),
    /// An error delivered inside the stream.
    Error(StreamError),
    /// The provider closed the stream with `[DONE]`.
    Done,
}

/// Read a string field of a frame.
fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Accept both JSON numbers and the numeric strings OpenRouter uses.
fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(raw) => raw.parse::<f64>().ok(),
        _ => None,
    }
}

/// Read an integer field that may arrive as a number or a numeric string.
fn as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

/// Decode one JSON frame into the typed items it carries.
///
/// An empty frame (no recognised fields) yields no items: OpenRouter sends
/// keep-alive frames and a trailing usage-only frame that are legitimately
/// empty of choices.
///
/// # Errors
///
/// Returns [`ProviderError::Protocol`] when the payload is not JSON.
pub fn decode_payload(payload: &str) -> Result<Vec<StreamItem>, ProviderError> {
    let value: Value = serde_json::from_str(payload)
        .map_err(|source| ProviderError::Protocol(format!("frame is not JSON: {source}")))?;

    let mut items = Vec::new();

    if let Some(error) = value.get("error") {
        items.push(StreamItem::Error(StreamError {
            code: text(error, "code").unwrap_or_else(|| "unknown".to_owned()),
            message: text(error, "message").unwrap_or_else(|| "unknown error".to_owned()),
            error_type: text(error, "error_type").or_else(|| {
                error
                    .get("metadata")
                    .and_then(|metadata| text(metadata, "error_type"))
            }),
            limit_source: error
                .get("metadata")
                .and_then(|metadata| text(metadata, "limit_source")),
        }));
    }

    if let Some(id) = text(&value, "id") {
        items.push(StreamItem::Generation {
            id,
            model: text(&value, "model"),
        });
    }

    if let Some(choice) = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
    {
        if let Some(delta) = choice.get("delta") {
            if let Some(content) = delta.get("content").and_then(Value::as_str)
                && !content.is_empty()
            {
                items.push(StreamItem::Text(content.to_owned()));
            }
            if let Some(fragments) = delta.get("tool_calls").and_then(Value::as_array) {
                for (position, fragment) in fragments.iter().enumerate() {
                    let index = fragment.get("index").and_then(Value::as_u64).map_or_else(
                        || u32::try_from(position).unwrap_or(u32::MAX),
                        |raw| u32::try_from(raw).unwrap_or(u32::MAX),
                    );
                    let function = fragment.get("function");
                    items.push(StreamItem::ToolCallDelta {
                        index,
                        id: text(fragment, "id"),
                        name: function.and_then(|function| text(function, "name")),
                        arguments: function.and_then(|function| text(function, "arguments")),
                    });
                }
            }
        }
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            items.push(StreamItem::Finish(FinishReason::parse(reason)));
        }
    }

    if let Some(usage) = value.get("usage") {
        let prompt = usage.get("prompt_tokens").and_then(as_u64).unwrap_or(0);
        let completion = usage.get("completion_tokens").and_then(as_u64).unwrap_or(0);
        let total = usage
            .get("total_tokens")
            .and_then(as_u64)
            .unwrap_or_else(|| prompt.saturating_add(completion));
        items.push(StreamItem::Usage(StreamUsage {
            prompt_tokens: prompt,
            completion_tokens: completion,
            total_tokens: total,
            cost: usage.get("cost").and_then(as_number),
        }));
    }

    Ok(items)
}

/// Incremental SSE decoder.
///
/// Handles the shapes OpenRouter actually sends: `: comment` keep-alives
/// (skipped before any JSON parse), `data:` payloads, blank-line dispatch,
/// CRLF or LF line endings, and `data: [DONE]`.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buffer: Vec<u8>,
    data_lines: Vec<String>,
    done: bool,
    overflowed: bool,
}

impl SseDecoder {
    /// Create an empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed bytes and take the items they complete.
    ///
    /// Bytes that do not yet form a line stay buffered, so a frame split
    /// across TCP reads decodes correctly.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Result<StreamItem, ProviderError>> {
        let mut items = Vec::new();
        if self.done || self.overflowed {
            return items;
        }
        if self.buffer.len().saturating_add(bytes.len()) > MAX_SSE_BUFFER {
            self.overflowed = true;
            self.buffer.clear();
            self.data_lines.clear();
            items.push(Err(ProviderError::Protocol(format!(
                "stream frame exceeded {MAX_SSE_BUFFER} bytes"
            ))));
            return items;
        }
        self.buffer.extend_from_slice(bytes);

        // Re-scan from the start each time: a line is only complete once a
        // newline has arrived, and lines are short.
        let mut consumed = 0usize;
        while let Some(relative) = self.buffer[consumed..]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            let end = consumed + relative;
            let mut line = &self.buffer[consumed..end];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            consumed = end + 1;

            if line.is_empty() {
                self.dispatch(&mut items);
                if self.done {
                    break;
                }
                continue;
            }
            if line[0] == b':' {
                // SSE comment / keep-alive: never JSON.
                continue;
            }
            if let Some(payload) = line.strip_prefix(b"data:") {
                let payload = payload.strip_prefix(b" ").unwrap_or(payload);
                if let Ok(text) = std::str::from_utf8(payload) {
                    self.data_lines.push(text.to_owned());
                } else {
                    self.overflowed = true;
                    items.push(Err(ProviderError::Protocol(
                        "stream frame was not UTF-8".to_owned(),
                    )));
                    break;
                }
            }
            // `event:` and `id:` fields are not used by OpenRouter and are
            // ignored deliberately rather than guessed at.
        }
        self.buffer.drain(..consumed);
        items
    }

    /// Whether `[DONE]` has been seen.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Flush the decoder when the transport ends.
    ///
    /// A server that closes without a final blank line still gets its last
    /// event decoded; anything already dispatched stays dispatched.
    pub fn finish(&mut self) -> Vec<Result<StreamItem, ProviderError>> {
        let mut items = Vec::new();
        if self.done || self.overflowed {
            return items;
        }
        if !self.buffer.is_empty() {
            let mut line: &[u8] = &self.buffer;
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            if line.first() != Some(&b':')
                && let Some(payload) = line.strip_prefix(b"data:")
            {
                let payload = payload.strip_prefix(b" ").unwrap_or(payload);
                if let Ok(text) = std::str::from_utf8(payload) {
                    self.data_lines.push(text.to_owned());
                } else {
                    self.buffer.clear();
                    items.push(Err(ProviderError::Protocol(
                        "stream frame was not UTF-8".to_owned(),
                    )));
                    return items;
                }
            }
            self.buffer.clear();
        }
        self.dispatch(&mut items);
        items
    }

    /// Dispatch one complete event built from the buffered data lines.
    fn dispatch(&mut self, items: &mut Vec<Result<StreamItem, ProviderError>>) {
        if self.data_lines.is_empty() {
            return;
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();
        if payload.trim() == "[DONE]" {
            self.done = true;
            items.push(Ok(StreamItem::Done));
            return;
        }
        match decode_payload(&payload) {
            Ok(decoded) => items.extend(decoded.into_iter().map(Ok)),
            Err(error) => items.push(Err(error)),
        }
    }
}

/// A tool call being assembled from stream fragments.
#[derive(Debug, Default)]
struct PartialCall {
    index: u32,
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

/// Merges tool-call fragments into complete, validated calls.
#[derive(Debug, Default)]
pub struct ToolCallAccumulator {
    calls: Vec<PartialCall>,
}

impl ToolCallAccumulator {
    /// Create an empty accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge one fragment into the call it belongs to.
    pub fn apply(&mut self, item: StreamItem) {
        let StreamItem::ToolCallDelta {
            index,
            id,
            name,
            arguments,
        } = item
        else {
            return;
        };
        let position = self
            .calls
            .iter()
            .position(|call| call.index == index)
            .unwrap_or_else(|| {
                self.calls.push(PartialCall {
                    index,
                    ..PartialCall::default()
                });
                self.calls.len() - 1
            });
        let call = &mut self.calls[position];
        if let Some(id) = id
            && call.id.is_none()
        {
            call.id = Some(id);
        }
        if let Some(name) = name
            && call.name.is_none()
        {
            call.name = Some(name);
        }
        if let Some(arguments) = arguments {
            call.arguments.push_str(&arguments);
        }
    }

    /// Number of calls seen so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    /// Whether no call has been seen.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// Finish the assistant message and validate every call.
    ///
    /// A call whose provider fragments carried no (or an empty) id finishes
    /// with an empty `id` placeholder: the runner owns run/step context and
    /// assigns a deterministic fallback id before the call is executed or
    /// serialized, so assistant and tool-result messages always share the
    /// final id. A missing name or non-JSON arguments are protocol errors.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::Protocol`] when a call is missing its name,
    /// when its arguments are not JSON, or when the message carried more
    /// calls than one step may issue.
    pub fn finish(self) -> Result<Vec<ToolCall>, ProviderError> {
        if self.calls.len() > MAX_TOOL_CALLS_PER_STEP {
            return Err(ProviderError::Protocol(format!(
                "assistant message issued {} tool calls; the limit is {MAX_TOOL_CALLS_PER_STEP}",
                self.calls.len()
            )));
        }
        let mut calls = Vec::with_capacity(self.calls.len());
        for call in self.calls {
            let id = call
                .id
                .filter(|id| !id.trim().is_empty())
                .unwrap_or_default();
            let Some(name) = call.name else {
                return Err(ProviderError::Protocol(format!(
                    "tool call {id} arrived without a name"
                )));
            };
            let arguments = if call.arguments.trim().is_empty() {
                "{}".to_owned()
            } else {
                call.arguments
            };
            if serde_json::from_str::<Value>(&arguments).is_err() {
                return Err(ProviderError::Protocol(format!(
                    "tool call {id} ({name}) carried arguments that are not JSON"
                )));
            }
            calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
        Ok(calls)
    }
}

/// Largest number of tool calls one assistant message may issue.
pub const MAX_TOOL_CALLS_PER_STEP: usize = 8;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        FinishReason, SseDecoder, StreamItem, ToolCall, ToolCallAccumulator, WireMessage,
        WireToolDefinition, decode_payload,
    };
    use crate::agent::errors::ProviderError;

    #[test]
    fn a_split_frame_decodes_across_pushes() {
        let mut decoder = SseDecoder::new();
        let first = decoder.push(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hel",
        );
        assert!(first.is_empty(), "an incomplete line stays buffered");
        let second = decoder.push(
            b"\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}]}\n\n",
        );
        let items: Vec<StreamItem> = second
            .into_iter()
            .map(|item| item.expect("frame"))
            .collect();
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Text(text) if text == "Hel"))
        );
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Text(text) if text == "lo"))
        );
        assert!(
            items
                .iter()
                .any(|item| matches!(item, StreamItem::Finish(FinishReason::Stop)))
        );
    }

    #[test]
    fn processing_comments_are_skipped_before_json() {
        let mut decoder = SseDecoder::new();
        let items = decoder.push(b": OPENROUTER PROCESSING\n\ndata: {\"choices\":[]}\n\n");
        assert!(items.iter().all(Result::is_ok), "{items:?}");
        assert!(items.is_empty(), "a keep-alive carries nothing");
    }

    #[test]
    fn malformed_json_is_a_protocol_error_not_a_panic() {
        let mut decoder = SseDecoder::new();
        let items = decoder.push(b"data: {not json}\n\n");
        assert!(matches!(
            items.first(),
            Some(Err(ProviderError::Protocol(_)))
        ));
    }

    #[test]
    fn done_terminates_the_stream_and_later_frames_are_ignored() {
        let mut decoder = SseDecoder::new();
        let items = decoder.push(b"data: [DONE]\n\ndata: {\"choices\":[]}\n\n");
        let items: Vec<StreamItem> = items.into_iter().map(|item| item.expect("frame")).collect();
        assert_eq!(items, vec![StreamItem::Done]);
        assert!(decoder.is_done());
        assert_eq!(decoder.push(b"data: {\"choices\":[]}\n\n"), Vec::new());
    }

    #[test]
    fn an_oversized_frame_is_refused_not_buffered() {
        let mut decoder = SseDecoder::new();
        let mut bytes = b"data: {\"x\":\"".to_vec();
        bytes.extend(std::iter::repeat_n(b'a', super::MAX_SSE_BUFFER + 16));
        bytes.extend_from_slice(b"\"}\n");
        let items = decoder.push(&bytes);
        assert!(matches!(
            items.first(),
            Some(Err(ProviderError::Protocol(_)))
        ));
        assert_eq!(decoder.push(b"data: {\"choices\":[]}\n\n"), Vec::new());
    }

    #[test]
    fn tool_call_fragments_are_merged_in_order() {
        let mut accumulator = ToolCallAccumulator::new();
        let fragment = |index: u32, id: Option<&str>, name: Option<&str>, args: Option<&str>| {
            StreamItem::ToolCallDelta {
                index,
                id: id.map(str::to_owned),
                name: name.map(str::to_owned),
                arguments: args.map(str::to_owned),
            }
        };
        accumulator.apply(fragment(0, Some("call-1"), Some("fs_stat"), None));
        accumulator.apply(fragment(0, None, None, Some("{\"pa")));
        accumulator.apply(fragment(0, None, None, Some("th\":\"/tmp\"}")));
        accumulator.apply(fragment(
            1,
            Some("call-2"),
            Some("list_directory"),
            Some("{}"),
        ));
        assert_eq!(accumulator.len(), 2);

        let calls = accumulator.finish().expect("complete calls");
        assert_eq!(calls[0].id, "call-1");
        assert_eq!(calls[0].name, "fs_stat");
        assert_eq!(calls[0].arguments, "{\"path\":\"/tmp\"}");
        assert_eq!(calls[1].name, "list_directory");
        assert_eq!(
            calls[0].identity_key(),
            ToolCall {
                id: "other".to_owned(),
                name: "fs_stat".to_owned(),
                arguments: "{\"path\": \"/tmp\"}".to_owned(),
            }
            .identity_key(),
            "argument whitespace must not change call identity"
        );
        assert_ne!(calls[0].identity_key(), calls[1].identity_key());
    }

    #[test]
    fn a_later_name_fragment_does_not_clobber_the_first() {
        let mut accumulator = ToolCallAccumulator::new();
        accumulator.apply(StreamItem::ToolCallDelta {
            index: 0,
            id: Some("call-1".to_owned()),
            name: Some("fs_stat".to_owned()),
            arguments: None,
        });
        accumulator.apply(StreamItem::ToolCallDelta {
            index: 0,
            id: None,
            name: Some("read_file".to_owned()),
            arguments: Some("{}".to_owned()),
        });
        let calls = accumulator.finish().expect("calls");
        assert_eq!(calls[0].name, "fs_stat");
    }

    #[test]
    fn incomplete_tool_calls_are_rejected() {
        // A missing name is still a protocol error.
        let mut accumulator = ToolCallAccumulator::new();
        accumulator.apply(StreamItem::ToolCallDelta {
            index: 0,
            id: Some("call-1".to_owned()),
            name: None,
            arguments: Some("{}".to_owned()),
        });
        assert!(matches!(
            accumulator.finish(),
            Err(ProviderError::Protocol(_))
        ));
    }

    #[test]
    fn a_missing_provider_id_finishes_as_a_deterministic_placeholder() {
        // The runner assigns the real fallback (run/step-scoped) before
        // execution; the accumulator's contract is only that the id is
        // empty here, never silently invented at parse time.
        for missing in [None, Some(String::new()), Some("  ".to_owned())] {
            let mut accumulator = ToolCallAccumulator::new();
            accumulator.apply(StreamItem::ToolCallDelta {
                index: 0,
                id: missing,
                name: Some("fs_stat".to_owned()),
                arguments: Some("{}".to_owned()),
            });
            let calls = accumulator.finish().expect("placeholder id");
            assert_eq!(calls[0].id, "");
        }
    }

    #[test]
    fn assistant_tool_calls_serialise_with_a_non_empty_id() {
        // Regression (live P0): the wire type dropped `id`, so the
        // follow-up request failed with
        // `tool_calls[0].id must be a non-empty string (got undefined)`.
        let assistant = WireMessage::assistant(
            None,
            vec![
                ToolCall {
                    id: "toolu_01ABC".to_owned(),
                    name: "fs_stat".to_owned(),
                    arguments: "{\"path\":\"/tmp/x\"}".to_owned(),
                },
                ToolCall {
                    id: "call_2_1".to_owned(),
                    name: "read_log".to_owned(),
                    arguments: "{}".to_owned(),
                },
            ],
        );
        let text = serde_json::to_string(&assistant).expect("serialise");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let calls = value["tool_calls"].as_array().expect("tool_calls");
        assert_eq!(calls[0]["id"], "toolu_01ABC");
        assert_eq!(calls[0]["type"], "function");
        assert_eq!(calls[0]["function"]["name"], "fs_stat");
        assert_eq!(calls[1]["id"], "call_2_1");
        // Round-trip: deserialising keeps the ids (no silent loss).
        let decoded: WireMessage = serde_json::from_str(&text).expect("deserialise");
        let decoded_calls = decoded.tool_calls.expect("calls");
        assert_eq!(decoded_calls[0].id, "toolu_01ABC");
        assert_eq!(decoded_calls[1].id, "call_2_1");
    }

    #[test]
    fn invalid_argument_json_is_rejected() {
        let mut accumulator = ToolCallAccumulator::new();
        accumulator.apply(StreamItem::ToolCallDelta {
            index: 0,
            id: Some("call-1".to_owned()),
            name: Some("fs_stat".to_owned()),
            arguments: Some("{not json".to_owned()),
        });
        assert!(matches!(
            accumulator.finish(),
            Err(ProviderError::Protocol(_))
        ));
    }

    #[test]
    fn too_many_tool_calls_in_one_message_are_rejected() {
        let mut accumulator = ToolCallAccumulator::new();
        for index in 0u32..=u32::try_from(super::MAX_TOOL_CALLS_PER_STEP).unwrap_or(u32::MAX) {
            accumulator.apply(StreamItem::ToolCallDelta {
                index,
                id: Some(format!("call-{index}")),
                name: Some("fs_stat".to_owned()),
                arguments: Some("{}".to_owned()),
            });
        }
        assert!(matches!(
            accumulator.finish(),
            Err(ProviderError::Protocol(_))
        ));
    }

    #[test]
    fn finish_reasons_normalize_and_mark_terminal_states() {
        assert_eq!(FinishReason::parse("tool_calls"), FinishReason::ToolCalls);
        assert_eq!(FinishReason::parse("stop"), FinishReason::Stop);
        assert_eq!(
            FinishReason::parse("content_filter"),
            FinishReason::ContentFilter
        );
        assert_eq!(
            FinishReason::parse("something_new"),
            FinishReason::Unknown("something_new".to_owned())
        );
        assert!(FinishReason::Error.ends_run());
        assert!(FinishReason::Length.ends_run());
        assert!(FinishReason::Stop.ends_run());
        assert!(!FinishReason::ToolCalls.ends_run());
        assert_eq!(FinishReason::Unknown("x".to_owned()).as_str(), "x");
    }

    #[test]
    fn wire_messages_carry_the_expected_roles() {
        let system = WireMessage::system("be brief");
        assert_eq!(system.role, "system");
        let tool = WireMessage::tool_result("call-1", "42 bytes");
        assert_eq!(tool.role, "tool");
        assert_eq!(tool.tool_call_id.as_deref(), Some("call-1"));

        let assistant = WireMessage::assistant(
            None,
            vec![ToolCall {
                id: "call-1".to_owned(),
                name: "fs_stat".to_owned(),
                arguments: "{}".to_owned(),
            }],
        );
        let calls = assistant.tool_calls.expect("tool calls");
        assert_eq!(calls[0].function.name, "fs_stat");
        assert_eq!(calls[0].kind, "function");
        assert_eq!(
            calls[0].id, "call-1",
            "the provider id must survive into the wire type"
        );

        let empty = WireMessage::assistant(Some("done".to_owned()), vec![]);
        assert!(empty.tool_calls.is_none());
    }

    #[test]
    fn tool_definitions_serialise_as_function_objects() {
        let tool = WireToolDefinition {
            name: "fs_stat".to_owned(),
            description: "Read file metadata".to_owned(),
            parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        }
        .into_tool();
        let encoded = serde_json::to_value(&tool).expect("encode");
        assert_eq!(encoded["type"], "function");
        assert_eq!(encoded["function"]["name"], "fs_stat");
    }

    #[test]
    fn usage_accepts_string_numbers() {
        let mut decoder = SseDecoder::new();
        let mut frame = br#"data: {"choices":[],"usage":{"prompt_tokens":"7","completion_tokens":"3","total_tokens":"10"}}"#.to_vec();
        frame.extend_from_slice(b"\n\n");
        let items = decoder.push(&frame);
        let usage = items
            .into_iter()
            .filter_map(Result::ok)
            .find_map(|item| match item {
                StreamItem::Usage(usage) => Some(usage),
                _ => None,
            })
            .expect("usage");
        assert_eq!(usage.prompt_tokens, 7);
        assert_eq!(usage.cost, None);
    }

    #[test]
    fn usage_carries_the_provider_cost_when_present() {
        let items = decode_payload(
            r#"{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.0042}}"#,
        )
        .expect("frame");
        let usage = items
            .into_iter()
            .find_map(|item| match item {
                StreamItem::Usage(usage) => Some(usage),
                _ => None,
            })
            .expect("usage");
        assert_eq!(usage.total_tokens, 15);
        assert!((usage.cost.expect("cost") - 0.0042).abs() < 1e-9);
    }

    #[test]
    fn a_mid_stream_error_becomes_a_typed_item() {
        let items = decode_payload(
            r#"{"error":{"code":"429","message":"rate limited","metadata":{"error_type":"rate_limit"}}}"#,
        )
        .expect("frame");
        assert!(matches!(
            items.as_slice(),
            [StreamItem::Error(error)]
                if error.code == "429"
                    && error.error_type.as_deref() == Some("rate_limit")
        ));
    }

    #[test]
    fn empty_frames_produce_no_items() {
        let items = decode_payload("{}").expect("frame");
        assert_eq!(items, Vec::new());
        let items = decode_payload(r#"{"choices":[]}"#).expect("frame");
        assert_eq!(items, Vec::new());
    }

    #[test]
    fn multiple_calls_keep_their_index_to_id_mapping() {
        // Fragments arrive out of order across indices; each finished
        // call keeps the id and name its index carried.
        let mut accumulator = ToolCallAccumulator::new();
        for fragment in [
            StreamItem::ToolCallDelta {
                index: 1,
                id: Some("call-B".to_owned()),
                name: Some("read_log".to_owned()),
                arguments: Some("{}".to_owned()),
            },
            StreamItem::ToolCallDelta {
                index: 0,
                id: Some("call-A".to_owned()),
                name: Some("fs_stat".to_owned()),
                arguments: Some("{\"pa".to_owned()),
            },
            StreamItem::ToolCallDelta {
                index: 0,
                id: None,
                name: None,
                arguments: Some("th\":\"/tmp\"}".to_owned()),
            },
        ] {
            accumulator.apply(fragment);
        }
        let calls = accumulator.finish().expect("calls");
        assert_eq!(calls.len(), 2);
        let by_name = |name: &str| {
            calls
                .iter()
                .find(|call| call.name == name)
                .unwrap_or_else(|| panic!("call {name}"))
        };
        assert_eq!(by_name("fs_stat").id, "call-A");
        assert_eq!(by_name("fs_stat").arguments, "{\"path\":\"/tmp\"}");
        assert_eq!(by_name("read_log").id, "call-B");
        assert_eq!(by_name("read_log").arguments, "{}");
    }
}
