//! Ratatui dashboard.
//!
//! The dashboard is a presentation layer: it renders [`App`] state and forwards
//! keys. Scanning always runs through the shared controller and scanner, on a
//! worker thread, so the event loop never blocks.

pub mod app;
pub mod bars;
pub mod cleanup;
pub mod cleanup_summary;
pub mod discovery;
pub mod guided;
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

    let service = ThreadedScanService::new(context);
    let mut app = App::new(Box::new(service), volumes, default_request)
        .with_discovery(discovery)
        .with_cleanup(plan, quarantine)
        .with_sqlite(sqlite);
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
    let outcome = event_loop(&mut terminal, &mut app);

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
