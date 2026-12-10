//! Application orchestration.

pub mod controller;

use std::io::{self, IsTerminal, Write};

use crate::metadata::LogLevel;

struct SanitizedStderr;

struct SanitizedStderrWriter(io::Stderr);

impl Write for SanitizedStderrWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let filtered: Vec<u8> = buffer
            .iter()
            .copied()
            .filter(|byte| *byte >= 0x20 || matches!(byte, b'\n' | b'\t'))
            .filter(|byte| *byte != 0x7f)
            .collect();
        self.0.write_all(&filtered)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SanitizedStderr {
    type Writer = SanitizedStderrWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SanitizedStderrWriter(io::stderr())
    }
}

/// Install the global tracing subscriber.
///
/// Logs always go to stderr so `--json` output on stdout stays a single,
/// parseable document. ANSI colours are enabled only when stderr is a terminal.
pub fn init_logging(level: LogLevel) {
    let ansi = std::io::stderr().is_terminal();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level.as_tracing())
        .with_target(false)
        .without_time()
        .with_ansi(ansi)
        .with_writer(SanitizedStderr);

    if subscriber.try_init().is_err() {
        // A subscriber is already installed (tests, or an embedding caller).
        // Logging is diagnostic; it must never abort the command.
        tracing::debug!("logging subscriber was already initialised");
    }
}
