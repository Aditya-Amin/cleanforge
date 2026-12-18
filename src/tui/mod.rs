//! Ratatui dashboard.
//!
//! The dashboard is a presentation layer: it renders [`App`] state and forwards
//! keys. Scanning always runs through the shared controller and scanner, on a
//! worker thread, so the event loop never blocks.

pub mod agent;
pub mod agent_ui;
pub mod app;
pub mod bars;
pub mod cleanup;
pub mod cleanup_summary;
pub mod components;
pub mod discovery;
pub mod guided;
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub mod opencode;
pub mod progress;
pub mod sqlite;
pub mod ui;
pub mod welcome;

use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::app::controller::AppContext;
use crate::core::candidate::CategorySelection;
use crate::discovery::DiscoveryRequest;

pub use app::{App, ScanService, ScanSession, ScanStatus, ThreadedScanService, View};
pub use cleanup::{
    CleanupService, ControllerCleanupService, PlanState, QuarantineState, UnavailableCleanup,
};
pub use discovery::{
    DiscoveryService, DiscoverySession, DiscoverySort, DiscoveryState, ThreadedDiscoveryService,
    UnavailableDiscovery,
};
#[cfg(all(target_os = "linux", feature = "sqlite"))]
pub use opencode::{
    ControllerOpenCodeService, OpenCodeService, OpenCodeState, UnavailableOpenCode,
};
pub use progress::{ScanPhase, ScanProgress};
pub use sqlite::SqliteState;

/// How long the event loop waits for input before redrawing.
const TICK: Duration = Duration::from_millis(120);

/// Whether a dashboard can be shown on the current standard streams.
#[must_use]
pub fn is_available() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// Run the dashboard until the user quits.
///
/// # Errors
///
/// Returns an I/O error when the terminal cannot be switched to raw mode or
/// alternate screen. Terminal state is restored on the way out in every case.
pub fn run(context: Arc<AppContext>) -> io::Result<()> {
    run_mode(context, false)
}

/// Run the original five-screen technical dashboard.
///
/// # Errors
///
/// Returns an I/O error when the terminal cannot be prepared or restored.
pub fn run_advanced(context: Arc<AppContext>) -> io::Result<()> {
    run_mode(context, true)
}

fn run_mode(context: Arc<AppContext>, advanced: bool) -> io::Result<()> {
    let volumes = context.volumes();
    let default_request = context
        .resolve_scan_request(None, None, None)
        .map_err(|error| error.to_string());

    let discovery_request = {
        let config = context.config();
        Ok(DiscoveryRequest {
            root: None,
            categories: CategorySelection::all(),
            max_depth: config.discovery.max_depth,
            top_n: config.discovery.top_n,
            min_size: 0,
            concurrency: config.scan.concurrency,
        })
    };

    let discovery = match context.discovery_environment() {
        Ok(environment) => DiscoveryState::new(
            Box::new(ThreadedDiscoveryService::new(
                Arc::clone(&context),
                Arc::new(environment),
            )),
            discovery_request,
        ),
        Err(error) => DiscoveryState::new(Box::new(UnavailableDiscovery), Err(error.to_string())),
    };

    let cleanup_service: Arc<dyn CleanupService> =
        Arc::new(ControllerCleanupService::new(Arc::clone(&context)));
    let plan = PlanState::new(Arc::clone(&cleanup_service));
    let quarantine = QuarantineState::new(Arc::clone(&cleanup_service));

    let sqlite = SqliteState::new(
        SqliteState::resolve_database(&context),
        context.paths().clone(),
    );
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    let opencode = OpenCodeState::new(
        Arc::new(ControllerOpenCodeService::new(Arc::clone(&context))),
        context.paths().root().join("sqlite-backups"),
    );

    let ai_settings = context.config().ai.clone();
    let metadata_paths = context.paths().clone();
    let service = ThreadedScanService::new(context);
    let mut app = App::new(Box::new(service), volumes, default_request)
        .with_discovery(discovery)
        .with_cleanup(plan, quarantine)
        .with_sqlite(sqlite)
        .with_ai(
            Box::new(agent::ThreadedAgentService::new()),
            metadata_paths,
            ai_settings,
        );
    #[cfg(all(target_os = "linux", feature = "sqlite"))]
    {
        app = app.with_opencode(opencode);
    }
    if advanced {
        app.enter_advanced();
    } else {
        app.start_welcome();
    }
    app.quarantine_mut().refresh();

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    if let Err(error) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(error);
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            return Err(error);
        }
    };
    // A main-thread panic must restore the terminal before reporting, or
    // its dump lands inside the alternate screen and leaves raw mode on.
    // Worker-thread panics are contained (catch_unwind / channel
    // disconnects) and surfaced as typed errors, so the hook stays silent
    // for them instead of spraying stderr across the TUI.
    let original_hook = install_panic_hook();
    let outcome = event_loop(&mut terminal, &mut app);
    std::panic::set_hook(original_hook);

    // Restore the terminal even if the loop failed.
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    outcome
}

fn event_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
) -> io::Result<()>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    loop {
        app.poll();
        terminal
            .draw(|frame| ui::render(frame, app))
            .map_err(|error| io::Error::other(error.to_string()))?;

        // Idle screens block on input instead of redrawing on a timer. The
        // frame above is drawn after polling, so a completed background step
        // is visible before the loop waits for the next key press.
        let event_ready = if app.is_busy() {
            event::poll(TICK)?
        } else {
            true
        };
        if event_ready {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.on_key(key),
                _ => {}
            }
        }

        if app.should_quit() {
            return Ok(());
        }
    }
}

/// Whether a panic on a thread with this name should trigger terminal
/// restoration plus the default report.
///
/// Only the main thread owns the terminal lifecycle. Every worker the
/// dashboard spawns is either named `cleanforge-*` or unnamed, and each
/// such thread's failure surfaces through a channel disconnect or a
/// `catch_unwind` guard instead of a stderr dump.
fn should_restore_terminal(thread_name: Option<&str>) -> bool {
    thread_name == Some("main")
}

/// Leave raw mode and the alternate screen, best effort.
///
/// Called from the panic hook (where panicking again would be worse) and
/// safe to repeat.
fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen);
}

/// Install the dashboard panic hook, returning the previous hook so the
/// caller can reinstall it on exit.
fn install_panic_hook() -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync> {
    use std::sync::Arc;
    let original = Arc::new(std::panic::take_hook());
    let shared = Arc::clone(&original);
    std::panic::set_hook(Box::new(move |info| {
        if should_restore_terminal(std::thread::current().name()) {
            restore_terminal();
            shared(info);
        }
    }));
    Box::new(move |info| original(info))
}

#[cfg(test)]
mod tests {
    use super::should_restore_terminal;

    #[test]
    fn only_the_main_thread_restores_the_terminal() {
        assert!(should_restore_terminal(Some("main")));
        assert!(!should_restore_terminal(Some("cleanforge-ai-test")));
        assert!(!should_restore_terminal(Some("cleanforge-agent")));
        assert!(!should_restore_terminal(Some("cleanforge-provider")));
        assert!(!should_restore_terminal(Some("cleanforge-tool-fs_stat")));
        assert!(!should_restore_terminal(None));
    }
}
