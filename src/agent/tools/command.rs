//! Allowlisted diagnostic commands.
//!
//! There is no shell anywhere in the agent: a command is a fixed `argv` from
//! this allowlist, the model only chooses *which* allowlisted command to run
//! (and the choice is validated against the schema's `enum` before the
//! executor sees it). The child environment is cleared so no CleanForge or
//! user secret can be inherited by a child process.

use std::process::Command;

use serde_json::json;

use super::{PermissionClass, Tool, ToolContext, ToolError, ToolInvocation};

/// One allowlisted command.
#[derive(Debug, Clone)]
struct DiagnosticCommand {
    /// Identifier the model passes.
    id: &'static str,
    /// What the command answers, in plain language.
    purpose: &'static str,
    /// Fixed argument vector; the first element is the program.
    argv: &'static [&'static str],
}

/// Commands available on this platform.
fn allowlist() -> Vec<DiagnosticCommand> {
    #[allow(unused_mut)] // every push below is cfg-gated by platform
    let mut commands = Vec::new();
    #[cfg(unix)]
    {
        commands.push(DiagnosticCommand {
            id: "disk_space",
            purpose: "free and used space on every mounted filesystem",
            argv: &["df", "-P"],
        });
        commands.push(DiagnosticCommand {
            id: "kernel",
            purpose: "operating system and kernel version",
            argv: &["uname", "-sr"],
        });
    }
    #[cfg(target_os = "linux")]
    {
        commands.push(DiagnosticCommand {
            id: "memory",
            purpose: "total, free and available memory",
            argv: &["free", "-b"],
        });
        commands.push(DiagnosticCommand {
            id: "top_processes",
            purpose: "the processes using the most memory",
            argv: &["ps", "-eo", "pid,comm,rss", "--sort=-rss"],
        });
    }
    commands
}

/// Build the diagnostic command tool (empty on platforms with no allowlist).
#[must_use]
pub fn tools() -> Vec<Tool> {
    let commands = allowlist();
    if commands.is_empty() {
        return Vec::new();
    }
    let ids: Vec<&str> = commands.iter().map(|command| command.id).collect();
    vec![Tool::new(
        "run_diagnostic",
        "Run one read-only system check: disk space, kernel version, memory or the biggest processes. Nothing is changed.",
        json!({
            "type": "object",
            "required": ["command"],
            "additionalProperties": false,
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Which check to run",
                    "enum": ids
                }
            }
        }),
        PermissionClass::ReadOnly,
        "Running a system check",
        move |invocation: &ToolInvocation, _context: &ToolContext| {
            let chosen = invocation
                .arguments
                .get("command")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ToolError::InvalidArguments("the `command` argument is required".to_owned())
                })?;
            let command = commands
                .iter()
                .find(|command| command.id == chosen)
                .ok_or(ToolError::NotAllowlisted)?;
            execute(command)
        },
    )]
}

fn execute(command: &DiagnosticCommand) -> Result<String, ToolError> {
    let (program, arguments) = command
        .argv
        .split_first()
        .ok_or(ToolError::NotAllowlisted)?;
    let output = Command::new(program)
        .args(arguments)
        // No inherited environment: a child cannot leak a secret it never
        // received, and these checks need nothing but the executable path.
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .map_err(|source| ToolError::Io(format!("{program}: {source}")))?;
    if !output.status.success() {
        return Err(ToolError::Io(format!(
            "{program} exited with {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(format!(
        "{} ({}):\n{}",
        command.purpose,
        command.id,
        stdout.trim_end()
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::tools;
    use crate::agent::errors::ToolError;
    use crate::agent::hooks::PermissionDecision;
    use crate::agent::protocol::ToolCall;
    use crate::agent::redaction::Redactor;
    use crate::agent::tools::{ToolContext, ToolLimits, ToolRegistry};
    use crate::core::scan::CancellationToken;

    fn registry() -> (ToolContext, ToolRegistry) {
        let context = ToolContext::new(
            vec![],
            Redactor::new(),
            ToolLimits::default(),
            CancellationToken::new(),
            None,
        );
        let mut registry = ToolRegistry::new();
        for tool in tools() {
            registry.register(tool).expect("register");
        }
        (context, registry)
    }

    fn call(command: &str) -> ToolCall {
        ToolCall {
            id: "call-1".to_owned(),
            name: "run_diagnostic".to_owned(),
            arguments: json!({"command": command}).to_string(),
        }
    }

    #[test]
    #[cfg(unix)]
    fn allowlisted_commands_run_and_return_output() {
        let (context, registry) = registry();
        let out = registry
            .execute(&call("kernel"), &context, &PermissionDecision::Allow)
            .expect("kernel");
        assert!(out.contains("Linux"), "unexpected output: {out}");

        let out = registry
            .execute(&call("disk_space"), &context, &PermissionDecision::Allow)
            .expect("df");
        assert!(out.contains("filesystem") || out.contains('/'), "df: {out}");
    }

    #[test]
    fn unknown_commands_are_refused_by_the_schema() {
        let (context, registry) = registry();
        let outcome = registry.execute(&call("rm_rf"), &context, &PermissionDecision::Allow);
        assert!(outcome.is_err(), "an unlisted command must never run");

        let outcome = registry.execute(
            &ToolCall {
                id: "c".to_owned(),
                name: "run_diagnostic".to_owned(),
                arguments: json!({}).to_string(),
            },
            &context,
            &PermissionDecision::Allow,
        );
        assert!(matches!(outcome, Err(ToolError::InvalidArguments(_))));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_allowlist_has_no_shell_entry() {
        let ids: Vec<&str> = super::allowlist()
            .iter()
            .map(|command| command.argv[0])
            .collect();
        for program in ids {
            assert!(
                !matches!(
                    program,
                    "sh" | "bash" | "zsh" | "fish" | "cmd" | "powershell"
                ),
                "{program} must not be allowlisted"
            );
        }
    }
}
