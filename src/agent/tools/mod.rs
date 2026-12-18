//! Typed, read-only tool registry.
//!
//! Three properties are structural rather than conventional:
//!
//! * **Only read-only tools exist.** [`Tool::class`] is either
//!   [`PermissionClass::ReadOnly`] or [`PermissionClass::RequiresApproval`],
//!   and [`ToolRegistry::execute`] refuses a call whose class is not read-only
//!   unless the permission hook explicitly allowed it. The initial registry
//!   contains no tool that can delete, move, kill or mutate anything.
//! * **Arguments are validated before execution** against the tool's JSON
//!   Schema (object shape, required fields, declared types, enums).
//! * **Output is bounded and redacted.** Every result is truncated to the
//!   configured byte cap and passed through the [`Redactor`], so a credential
//!   inside a log or a config file can never reach the model, the event stream
//!   or the screen.
//!
//! Execution happens on a worker thread with a wall-clock timeout, so a tool
//! that stalls cannot hold the run open.

use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

use crate::agent::errors::ToolError;
use crate::agent::hooks::PermissionDecision;
use crate::agent::protocol::{ToolCall, WireTool, WireToolDefinition};
use crate::agent::redaction::Redactor;
use crate::core::scan::CancellationToken;
use crate::discovery::verify;

/// The boxed executor behind a [`Tool`].
pub type ToolExecutor =
    Arc<dyn Fn(&ToolInvocation, &ToolContext) -> Result<String, ToolError> + Send + Sync>;

pub mod command;
pub mod diagnostics;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub mod sqlite_probe;

/// Marker appended when output had to be cut.
const TRUNCATION_MARKER: &str = "\n… output truncated by CleanForge";

/// Permission class of a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionClass {
    /// Reads state and returns it. Never mutates anything.
    ReadOnly,
    /// Would change something; requires an approval the investigation cannot
    /// grant, so the loop denies it.
    RequiresApproval,
}

/// Size and time limits applied to every tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolLimits {
    /// Maximum bytes read from one file.
    pub max_read_bytes: u64,
    /// Maximum bytes of tool output handed to the model.
    pub max_output_bytes: usize,
    /// Maximum entries returned by a directory listing.
    pub max_list_entries: usize,
    /// Maximum lines returned by a log tail.
    pub max_log_lines: usize,
    /// Wall-clock limit for one tool invocation.
    pub timeout: Duration,
}

impl Default for ToolLimits {
    fn default() -> Self {
        Self {
            max_read_bytes: 16 * 1024,
            max_output_bytes: 8 * 1024,
            max_list_entries: 200,
            max_log_lines: 200,
            timeout: Duration::from_secs(10),
        }
    }
}

/// Everything a tool is allowed to touch.
#[derive(Debug, Clone)]
pub struct ToolContext {
    /// Absolute roots the investigation may look inside.
    roots: Vec<PathBuf>,
    /// Secret mask applied to every result.
    redactor: Redactor,
    /// Size and time limits.
    limits: ToolLimits,
    /// Cancellation flag shared with the dashboard.
    cancellation: CancellationToken,
    /// The OpenCode database, when one is known.
    opencode_database: Option<PathBuf>,
}

impl ToolContext {
    /// Build a context over `roots`.
    ///
    /// Roots are canonicalized so a symlinked home directory cannot make every
    /// comparison fail (and so the comparison itself cannot be satisfied by a
    /// link that points outside).
    #[must_use]
    pub fn new(
        roots: Vec<PathBuf>,
        redactor: Redactor,
        limits: ToolLimits,
        cancellation: CancellationToken,
        opencode_database: Option<PathBuf>,
    ) -> Self {
        let roots = roots
            .into_iter()
            .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()))
            .collect();
        Self {
            roots,
            redactor,
            limits,
            cancellation,
            opencode_database,
        }
    }

    /// Roots the investigation may look inside.
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Limits in force.
    #[must_use]
    pub fn limits(&self) -> &ToolLimits {
        &self.limits
    }

    /// Secret mask applied to results.
    #[must_use]
    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// Cancellation flag.
    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// The OpenCode database, when one is known.
    #[must_use]
    pub fn opencode_database(&self) -> Option<&PathBuf> {
        self.opencode_database.as_ref()
    }

    /// Resolve a model-supplied path to something safe to open.
    ///
    /// Rejects relative paths, `..` traversal, anything outside the roots and
    /// anything whose name or location is protected (credentials, keys,
    /// browser profiles, configuration).
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] when the path is relative, traverses, lies
    /// outside the roots, or names a protected location.
    pub fn resolve(&self, raw: &str) -> Result<PathBuf, ToolError> {
        let raw = raw.trim();
        if raw.is_empty() || raw.contains('\0') {
            return Err(ToolError::InvalidArguments("the path is empty".to_owned()));
        }
        let candidate = PathBuf::from(raw);
        if !candidate.is_absolute() {
            return Err(ToolError::PathNotAllowed);
        }
        if candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(ToolError::PathNotAllowed);
        }

        let resolved = canonicalize_best_effort(&candidate);
        if !self.roots.iter().any(|root| resolved.starts_with(root)) {
            return Err(ToolError::PathNotAllowed);
        }
        let requested_name = candidate
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if verify::is_protected_location(&resolved)
            || verify::is_protected_location(&candidate)
            || verify::is_protected_name(
                resolved
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default(),
            )
            || verify::is_protected_name(requested_name)
            || extra_protected_name(
                resolved
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default(),
            )
            || extra_protected_name(requested_name)
        {
            return Err(ToolError::PathNotAllowed);
        }
        // A path that does not exist canonicalises to its deepest existing
        // ancestor. Report what the caller actually asked about so a missing
        // file is reported as missing instead of as its parent folder; every
        // tool is read-only, so nothing can create the path on our behalf.
        if candidate.symlink_metadata().is_ok() {
            Ok(resolved)
        } else {
            Ok(candidate)
        }
    }
}

/// Names that are protected for the agent beyond the discovery lists:
/// package and tooling credentials that the scanner does not treat as
/// protected but that carry tokens.
const EXTRA_PROTECTED_NAMES: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".dockercfg",
    "auth.json",
    ".htpasswd",
];

fn extra_protected_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXTRA_PROTECTED_NAMES.contains(&lower.as_str())
}

/// Canonicalize the deepest existing ancestor and re-attach the rest, so a
/// path that does not exist yet can still be checked against the roots.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(parent) = existing.parent() {
        if let Ok(canonical) = parent.canonicalize() {
            let mut rebuilt = canonical;
            for part in tail.iter().rev() {
                rebuilt.push(part);
            }
            return rebuilt;
        }
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        }
        existing = parent.to_path_buf();
    }
    path.to_path_buf()
}

/// One validated invocation of a tool.
#[derive(Debug, Clone)]
pub struct ToolInvocation {
    /// Call identifier, echoed in events.
    pub id: String,
    /// Tool name.
    pub name: String,
    /// Parsed arguments.
    pub arguments: Value,
}

impl ToolInvocation {
    /// A path argument, when present.
    #[must_use]
    pub fn path_argument(&self) -> Option<&str> {
        self.arguments.get("path").and_then(Value::as_str)
    }
}

/// A registered tool.
#[derive(Clone)]
pub struct Tool {
    /// Unique tool name shown to the model.
    pub name: &'static str,
    /// Natural-language description shown to the model.
    pub description: &'static str,
    /// JSON Schema of the arguments.
    pub parameters: Value,
    /// Permission class.
    pub class: PermissionClass,
    /// Non-technical label for the progress display.
    pub label: &'static str,
    executor: ToolExecutor,
}

impl std::fmt::Debug for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tool")
            .field("name", &self.name)
            .field("class", &self.class)
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl Tool {
    /// Build a tool from its parts.
    #[must_use]
    pub fn new(
        name: &'static str,
        description: &'static str,
        parameters: Value,
        class: PermissionClass,
        label: &'static str,
        executor: impl Fn(&ToolInvocation, &ToolContext) -> Result<String, ToolError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            name,
            description,
            parameters,
            class,
            label,
            executor: Arc::new(executor),
        }
    }

    /// Non-technical description of what this call is doing, with a shortened
    /// target when the call names a path.
    #[must_use]
    pub fn action(&self, invocation: &ToolInvocation) -> String {
        match invocation.path_argument() {
            Some(path) => format!("{} ({})", self.label, short_path(path)),
            None => self.label.to_owned(),
        }
    }

    /// Wire definition sent with every model request.
    #[must_use]
    pub fn definition(&self) -> WireToolDefinition {
        WireToolDefinition {
            name: self.name.to_owned(),
            description: self.description.to_owned(),
            parameters: self.parameters.clone(),
        }
    }

    /// Execute on a worker thread, honouring the per-tool timeout.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] when cancelled, timed out, or the executor fails.
    pub fn execute(
        &self,
        invocation: &ToolInvocation,
        context: &ToolContext,
    ) -> Result<String, ToolError> {
        if context.cancellation().is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        let executor = Arc::clone(&self.executor);
        let timeout = context.limits().timeout;
        let invocation = invocation.clone();
        let context = context.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name(format!("cleanforge-tool-{}", self.name))
            .spawn(move || {
                let outcome = executor(&invocation, &context);
                let _sent = sender.send(outcome);
            })
            .map_err(|source| ToolError::Io(source.to_string()))?;

        match receiver.recv_timeout(timeout) {
            Ok(outcome) => {
                // Reap the worker: the result has already arrived, so this
                // only waits for it to finish sending.
                drop(worker.join());
                outcome
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // The worker is abandoned: every tool is bounded, so it ends
                // on its own, and the run must not wait for it.
                drop(worker);
                Err(ToolError::Timeout(timeout))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // A panicking worker disconnects the channel; detach rather
                // than join so the panic never reaches the run.
                drop(worker);
                Err(ToolError::Io("the check stopped unexpectedly".to_owned()))
            }
        }
    }
}

/// A collection of tools offered to the model.
#[derive(Debug, Default, Clone)]
pub struct ToolRegistry {
    tools: Vec<Tool>,
}

impl ToolRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The initial read-only diagnostic set: filesystem metadata, bounded
    /// reads, log tails, read-only SQLite inspection, process/lock inspection
    /// and allowlisted diagnostic commands.
    #[must_use]
    pub fn diagnostic() -> Self {
        let mut registry = Self::new();
        for tool in diagnostics::tools() {
            registry.tools.push(tool);
        }
        for tool in command::tools() {
            registry.tools.push(tool);
        }
        #[cfg(target_os = "linux")]
        for tool in process::tools() {
            registry.tools.push(tool);
        }
        #[cfg(all(target_os = "linux", feature = "sqlite"))]
        for tool in sqlite_probe::tools() {
            registry.tools.push(tool);
        }
        registry
    }

    /// Register a tool.
    ///
    /// Duplicate names are rejected so a later registration can never shadow
    /// an earlier one.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::InvalidArguments`] when the name is taken.
    pub fn register(&mut self, tool: Tool) -> Result<(), ToolError> {
        if self.tools.iter().any(|known| known.name == tool.name) {
            return Err(ToolError::InvalidArguments(format!(
                "a tool named `{}` is already registered",
                tool.name
            )));
        }
        self.tools.push(tool);
        Ok(())
    }

    /// Look a tool up by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|tool| tool.name == name)
    }

    /// Number of registered tools.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Whether no tool is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Names of every registered tool.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.tools.iter().map(|tool| tool.name).collect()
    }

    /// Whether every registered tool is read-only.
    #[must_use]
    pub fn is_fully_read_only(&self) -> bool {
        self.tools
            .iter()
            .all(|tool| tool.class == PermissionClass::ReadOnly)
    }

    /// Tool definitions for the request payload.
    #[must_use]
    pub fn definitions(&self) -> Vec<WireTool> {
        self.tools
            .iter()
            .map(|tool| tool.definition().into_tool())
            .collect()
    }

    /// Validate and execute one call.
    ///
    /// The result is already redacted and bounded when it is returned, so both
    /// the model and the UI only ever see the sanitized form.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] for cancelled runs, unknown tools, denied
    /// permissions, invalid arguments, timeouts and executor failures.
    pub fn execute(
        &self,
        call: &ToolCall,
        context: &ToolContext,
        decision: &PermissionDecision,
    ) -> Result<String, ToolError> {
        // Cancellation outranks everything: a cancelled run must not even
        // validate or dispatch a tool, whatever the model asked for.
        if context.cancellation().is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        let tool = self
            .get(&call.name)
            .ok_or_else(|| ToolError::InvalidArguments(format!("unknown tool `{}`", call.name)))?;

        if tool.class != PermissionClass::ReadOnly && decision != &PermissionDecision::Allow {
            return Err(ToolError::InvalidArguments(
                "this action needs approval the investigation cannot request".to_owned(),
            ));
        }

        let arguments: Value = if call.arguments.trim().is_empty() {
            Value::Object(serde_json::Map::new())
        } else {
            serde_json::from_str(&call.arguments)
                .map_err(|source| ToolError::InvalidArguments(source.to_string()))?
        };
        validate_arguments(&tool.parameters, &arguments)?;

        let invocation = ToolInvocation {
            id: call.id.clone(),
            name: call.name.clone(),
            arguments,
        };
        let output = tool.execute(&invocation, context)?;
        Ok(bound_output(
            &context.redactor().redact(&output),
            context.limits().max_output_bytes,
        ))
    }
}

/// Truncate to the byte cap, appending a marker when cut.
fn bound_output(output: &str, cap: usize) -> String {
    if output.len() <= cap {
        return output.to_owned();
    }
    let mut end = cap;
    while end > 0 && !output.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = String::with_capacity(cap + TRUNCATION_MARKER.len() + 24);
    out.push_str(&output[..end]);
    out.push_str(TRUNCATION_MARKER);
    let _ignored = write!(out, " ({cap} bytes)");
    out
}

/// Shorten a path to its last two components for the progress line.
fn short_path(path: &str) -> String {
    let components: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match components.len() {
        0 | 1 => path.to_owned(),
        2 => format!("/{}", components.join("/")),
        _ => format!(
            "…/{}/{}",
            components[components.len() - 2],
            components[components.len() - 1]
        ),
    }
}

/// Validate arguments against the subset of JSON Schema the tools use:
/// object shape, `required`, declared property types, `enum`, `items` type and
/// `additionalProperties: false`.
///
/// # Errors
///
/// Returns [`ToolError::InvalidArguments`] when validation fails.
pub fn validate_arguments(schema: &Value, arguments: &Value) -> Result<(), ToolError> {
    let Some(object) = schema.as_object() else {
        return Ok(());
    };
    if object.get("type").and_then(Value::as_str) == Some("object") {
        let Some(given) = arguments.as_object() else {
            return Err(ToolError::InvalidArguments(
                "the arguments must be an object".to_owned(),
            ));
        };
        if let Some(required) = object.get("required").and_then(Value::as_array) {
            for field in required {
                let Some(name) = field.as_str() else {
                    continue;
                };
                if !given.contains_key(name) {
                    return Err(ToolError::InvalidArguments(format!(
                        "the `{name}` argument is required"
                    )));
                }
            }
        }
        if object.get("additionalProperties") == Some(&Value::Bool(false))
            && let Some(properties) = object.get("properties").and_then(Value::as_object)
        {
            for key in given.keys() {
                if !properties.contains_key(key) {
                    return Err(ToolError::InvalidArguments(format!(
                        "`{key}` is not an argument of this check"
                    )));
                }
            }
        }
        if let Some(properties) = object.get("properties").and_then(Value::as_object) {
            for (key, value) in given {
                if let Some(expected) = properties.get(key) {
                    validate_value(expected, value, key)?;
                }
            }
        }
        return Ok(());
    }
    Ok(())
}

fn validate_value(schema: &Value, value: &Value, name: &str) -> Result<(), ToolError> {
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        let matches = match expected {
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            "null" => value.is_null(),
            _ => true,
        };
        if !matches {
            return Err(ToolError::InvalidArguments(format!(
                "`{name}` must be a {expected}"
            )));
        }
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array)
        && !options.contains(value)
    {
        return Err(ToolError::InvalidArguments(format!(
            "`{name}` must be one of the listed values"
        )));
    }
    if let Some(items) = schema.get("items")
        && let Some(list) = value.as_array()
    {
        for (index, item) in list.iter().enumerate() {
            validate_value(items, item, &format!("{name}[{index}]"))?;
        }
    }
    if let Some(limit) = schema.get("maxLength").and_then(Value::as_u64)
        && let Some(text) = value.as_str()
    {
        let length = u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
        if length > limit {
            return Err(ToolError::InvalidArguments(format!(
                "`{name}` is longer than {limit} characters"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::{PermissionClass, Tool, ToolContext, ToolLimits, ToolRegistry, validate_arguments};
    use crate::agent::errors::ToolError;
    use crate::agent::hooks::PermissionDecision;
    use crate::agent::protocol::ToolCall;
    use crate::agent::redaction::Redactor;
    use crate::core::scan::CancellationToken;

    fn context(roots: Vec<std::path::PathBuf>) -> ToolContext {
        ToolContext::new(
            roots,
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        )
    }

    fn call(name: &str, arguments: &str) -> ToolCall {
        ToolCall {
            id: "call-1".to_owned(),
            name: name.to_owned(),
            arguments: arguments.to_owned(),
        }
    }

    #[test]
    fn diagnostic_registry_is_fully_read_only() {
        let registry = ToolRegistry::diagnostic();
        assert!(!registry.is_empty());
        assert!(
            registry.is_fully_read_only(),
            "every diagnostic tool must be read-only"
        );
        for name in registry.names() {
            let tool = registry.get(name).expect("registered");
            assert_eq!(tool.class, PermissionClass::ReadOnly);
            assert_ne!(tool.description, "");
            assert_ne!(tool.label, "");
        }
    }

    #[test]
    fn definitions_carry_name_description_and_schema() {
        let registry = ToolRegistry::diagnostic();
        let definitions = registry.definitions();
        assert_eq!(definitions.len(), registry.len());
        for definition in definitions {
            assert_eq!(definition.kind, "function");
            assert_ne!(definition.function.name, "");
            assert_ne!(definition.function.description, "");
            assert!(definition.function.parameters.is_object());
        }
    }

    #[test]
    fn duplicate_registration_is_rejected() {
        let mut registry = ToolRegistry::new();
        let tool = |name: &'static str| {
            Tool::new(
                name,
                "d",
                json!({"type": "object"}),
                PermissionClass::ReadOnly,
                "Checking",
                |_, _| Ok(String::new()),
            )
        };
        registry.register(tool("a")).expect("first");
        assert!(matches!(
            registry.register(tool("a")),
            Err(ToolError::InvalidArguments(_))
        ));
    }

    #[test]
    fn unknown_tools_and_bad_json_are_tool_errors() {
        let registry = ToolRegistry::diagnostic();
        let context = context(vec![]);
        let outcome = registry.execute(
            &call("not_a_tool", "{}"),
            &context,
            &PermissionDecision::Allow,
        );
        assert!(matches!(outcome, Err(ToolError::InvalidArguments(_))));

        let name = registry.names()[0];
        let outcome = registry.execute(
            &call(name, "{not json"),
            &context,
            &PermissionDecision::Allow,
        );
        assert!(matches!(outcome, Err(ToolError::InvalidArguments(_))));
    }

    #[test]
    fn approval_class_is_refused_without_an_explicit_allow() {
        let mut registry = ToolRegistry::new();
        registry
            .register(Tool::new(
                "wipe",
                "d",
                json!({"type": "object"}),
                PermissionClass::RequiresApproval,
                "Wiping",
                |_, _| Ok("done".to_owned()),
            ))
            .expect("register");

        let context = context(vec![]);
        let refused = registry.execute(
            &call("wipe", "{}"),
            &context,
            &PermissionDecision::Deny {
                reason: "no".to_owned(),
            },
        );
        assert!(refused.is_err());

        // The production registry holds no such tool at all.
        assert!(ToolRegistry::diagnostic().is_fully_read_only());
    }

    #[test]
    fn schema_validation_rejects_missing_and_mistyped_arguments() {
        let schema = json!({
            "type": "object",
            "required": ["path"],
            "additionalProperties": false,
            "properties": {
                "path": {"type": "string"},
                "limit": {"type": "integer"},
                "mode": {"type": "string", "enum": ["short", "full"]}
            }
        });
        assert!(validate_arguments(&schema, &json!({"path": "/tmp"})).is_ok());
        assert!(validate_arguments(&schema, &json!({})).is_err());
        assert!(validate_arguments(&schema, &json!({"path": 3})).is_err());
        assert!(validate_arguments(&schema, &json!({"path": "/a", "nope": 1})).is_err());
        assert!(validate_arguments(&schema, &json!({"path": "/a", "mode": "other"})).is_err());
        assert!(validate_arguments(&schema, &json!("/tmp")).is_err());
        assert!(validate_arguments(&json!({}), &json!({"anything": true})).is_ok());
    }

    #[test]
    fn output_is_bounded_and_marked() {
        let limits = ToolLimits {
            max_output_bytes: 32,
            ..ToolLimits::default()
        };
        let context = ToolContext::new(
            vec![],
            Redactor::new(),
            limits,
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        registry
            .register(Tool::new(
                "long",
                "d",
                json!({"type": "object"}),
                PermissionClass::ReadOnly,
                "Checking",
                |_, _| Ok("x".repeat(500)),
            ))
            .expect("register");
        let output = registry
            .execute(&call("long", "{}"), &context, &PermissionDecision::Allow)
            .expect("output");
        assert!(output.len() < 200);
        assert!(output.contains("truncated"));
        assert!(output.starts_with("xxx"));
    }

    #[test]
    fn output_is_redacted_before_it_leaves_the_tool() {
        let mut redactor = Redactor::new();
        redactor.register("sk-or-v1-abcdef1234567890");
        let context = ToolContext::new(
            vec![],
            redactor,
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        registry
            .register(Tool::new(
                "leak",
                "d",
                json!({"type": "object"}),
                PermissionClass::ReadOnly,
                "Checking",
                |_, _| Ok("key=sk-or-v1-abcdef1234567890".to_owned()), // gitleaks:allow -- synthetic test fixture
            ))
            .expect("register");
        let output = registry
            .execute(&call("leak", "{}"), &context, &PermissionDecision::Allow)
            .expect("output");
        assert!(!output.contains("abcdef1234567890"));
        assert!(output.contains("[redacted]"));
    }

    #[test]
    fn a_stalled_tool_hits_the_timeout() {
        let limits = ToolLimits {
            timeout: Duration::from_millis(50),
            ..ToolLimits::default()
        };
        let context = ToolContext::new(
            vec![],
            Redactor::new(),
            limits,
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        registry
            .register(Tool::new(
                "stall",
                "d",
                json!({"type": "object"}),
                PermissionClass::ReadOnly,
                "Checking",
                |_, _| {
                    std::thread::sleep(Duration::from_secs(2));
                    Ok("late".to_owned())
                },
            ))
            .expect("register");
        let outcome = registry.execute(&call("stall", "{}"), &context, &PermissionDecision::Allow);
        assert!(matches!(outcome, Err(ToolError::Timeout(_))));
    }

    #[test]
    fn cancellation_is_observed_before_execution() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let context = ToolContext::new(
            vec![],
            Redactor::new(),
            ToolLimits::default(),
            cancellation,
            None,
        );
        let registry = ToolRegistry::diagnostic();
        let outcome = registry.execute(
            &call(registry.names()[0], "{}"),
            &context,
            &PermissionDecision::Allow,
        );
        assert!(matches!(outcome, Err(ToolError::Cancelled)));
    }
}
