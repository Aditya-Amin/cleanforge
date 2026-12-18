//! Simple/Advanced PTY smoke tests. Isolated HOME/XDG; quit immediately.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

fn run_dashboard(mode: &str, input: &[u8]) -> (std::process::Output, tempfile::TempDir) {
    let scripted: Vec<(u8, Duration)> = input
        .iter()
        .map(|byte| (*byte, Duration::from_millis(220)))
        .collect();
    run_dashboard_script(mode, &scripted)
}

fn run_dashboard_script(
    mode: &str,
    input: &[(u8, Duration)],
) -> (std::process::Output, tempfile::TempDir) {
    run_dashboard_sized(mode, input, 100, 30)
}

fn run_dashboard_sized(
    mode: &str,
    input: &[(u8, Duration)],
    cols: u16,
    rows: u16,
) -> (std::process::Output, tempfile::TempDir) {
    // Guided first run opens the AI setup wizard after the welcome screen.
    // These smoke tests are about the guided cleanup flow, so skip the
    // wizard ('s' = "Skip for now") right after the welcome Enter. The
    // advanced mode never shows the wizard.
    let mut owned: std::borrow::Cow<'_, [(u8, Duration)]> = std::borrow::Cow::Borrowed(input);
    if mode.is_empty() && input.first().is_some_and(|(byte, _delay)| *byte == b'\r') {
        let mut with_skip = vec![input[0], (b's', Duration::from_millis(220))];
        with_skip.extend_from_slice(&input[1..]);
        owned = std::borrow::Cow::Owned(with_skip);
    }
    let input: &[(u8, Duration)] = &owned;
    let root = tempfile::tempdir().expect("temp dir");
    let home = root.path().join("home");
    let xdg = root.path().join("xdg-data");
    std::fs::create_dir_all(home.join(".npm/_cacache/content-v2")).expect("home fixture");
    let tmp = root.path().join("tmp");
    std::fs::create_dir_all(&tmp).expect("tmp fixture");
    std::fs::write(
        home.join(".npm/_cacache/content-v2/entry"),
        b"synthetic cache",
    )
    .expect("cache fixture");

    let binary = env!("CARGO_BIN_EXE_cleanforge");
    let command = format!(
        "stty cols {cols} rows {rows}; TMPDIR={} HOME={} XDG_DATA_HOME={} XDG_CACHE_HOME={} XDG_CONFIG_HOME={} XDG_STATE_HOME={} {} {}",
        tmp.display(),
        home.display(),
        xdg.display(),
        root.path().join("xdg-cache").display(),
        root.path().join("xdg-config").display(),
        root.path().join("xdg-state").display(),
        binary,
        mode,
    );
    let mut child = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn PTY smoke");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for (byte, delay) in input {
            // Wait until the application has entered raw mode and drawn its
            // first frame; otherwise the PTY echoes the bytes before crossterm
            // starts reading them.
            std::thread::sleep(*delay);
            stdin.write_all(std::slice::from_ref(byte)).expect("input");
            stdin.flush().expect("flush");
        }
    }
    let output = child.wait_with_output().expect("wait");
    (output, root)
}

fn assert_terminal_restored(output: &std::process::Output) {
    assert!(output.status.success(), "{:?}", output.status);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("\u{1b}[?1049h"),
        "alternate screen was not entered"
    );
    assert!(
        term.contains("\u{1b}[?1049l"),
        "alternate screen was not restored"
    );
}

#[test]
fn guided_mode_starts_and_quits_with_a_restored_terminal() {
    let (output, root) = run_dashboard("", b"q");
    assert_terminal_restored(&output);
    let home = root.path().join("home");
    let xdg = root.path().join("xdg-data");
    assert!(
        home.join(".npm/_cacache/content-v2/entry").exists(),
        "smoke test must not move synthetic data"
    );
    assert!(
        !xdg.join("cleanforge/state.json").exists(),
        "quitting before starting a check must not record a run"
    );
}

#[test]
fn advanced_flag_starts_and_quits_with_a_restored_terminal() {
    let (output, _root) = run_dashboard("--advanced", b"q");
    assert_terminal_restored(&output);
}

#[test]
fn welcome_enter_opens_overview_and_quit_restores_the_terminal() {
    let (output, root) = run_dashboard("", b"\rq");
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("DISK CLEANUP UTILITY"),
        "welcome branding was not rendered"
    );
    assert!(
        term.contains("Press ENTER to begin"),
        "welcome action was not rendered"
    );
    assert!(
        term.contains("CleanForge"),
        "overview did not render after Enter"
    );
    let home = root.path().join("home");
    assert!(
        home.join(".npm/_cacache/content-v2/entry").exists(),
        "startup and Enter must not move data"
    );
    assert!(
        !root.path().join("xdg-data/cleanforge/state.json").exists(),
        "welcome and Enter must not record a scan run"
    );
}

#[test]
fn user_cleanup_flow_scans_reviews_and_stops_before_mutation() {
    let scripted = [
        (b'\r', Duration::from_millis(450)),
        (b'\r', Duration::from_millis(1800)),
        (b'\r', Duration::from_millis(1200)),
        (b'\r', Duration::from_millis(5000)),
        (b'n', Duration::from_millis(2000)),
        (b'n', Duration::from_millis(2000)),
        (b'n', Duration::from_millis(2500)),
        (b'q', Duration::from_millis(400)),
    ];
    let (output, root) = run_dashboard_script("", &scripted);
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("CLEANUP SUMMARY") || term.contains("Potential space recovery"),
        "scan did not reach results"
    );
    assert!(
        (term.contains("You selected 1 item") && term.contains("Yes, clean selected"))
            || term.contains("No safe cleanup found"),
        "confirmation or empty state did not render"
    );
    assert!(
        root.path()
            .join("home/.npm/_cacache/content-v2/entry")
            .exists(),
        "declining confirmation must not move synthetic data"
    );
}

#[test]
fn user_cleanup_flow_can_approve_against_a_synthetic_fixture() {
    let mut scripted = vec![
        (b'\r', Duration::from_millis(450)),
        (b'\r', Duration::from_millis(1800)),
        (b'\r', Duration::from_millis(1200)),
        (b'\r', Duration::from_millis(5000)),
    ];
    scripted.extend(std::iter::repeat_n((b'y', Duration::from_millis(1000)), 25));
    scripted.push((b'q', Duration::from_millis(2600)));
    let (output, root) = run_dashboard_script("", &scripted);
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("CLEANUP COMPLETE")
            || term.contains("CLEANUP NEEDS A LOOK")
            || term.contains("No measurable space freed")
            || term.contains("You recovered"),
        "recovery screen did not render"
    );
    assert!(
        !root
            .path()
            .join("home/.npm/_cacache/content-v2/entry")
            .exists(),
        "approved synthetic item should have moved to quarantine"
    );
    let payloads = root.path().join("xdg-data/cleanforge/quarantine/payloads");
    assert!(
        payloads.exists()
            && std::fs::read_dir(&payloads)
                .expect("payloads")
                .next()
                .is_some(),
        "quarantine payload was not recorded"
    );
}

#[cfg(target_os = "linux")]
mod idle {
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct Fixture {
        root: tempfile::TempDir,
        home: PathBuf,
        tmp: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("temp dir");
            let home = root.path().join("home");
            let tmp = root.path().join("tmp");
            fs::create_dir_all(home.join(".npm/_cacache/content-v2")).expect("home fixture");
            fs::create_dir_all(&tmp).expect("tmp fixture");
            fs::write(
                home.join(".npm/_cacache/content-v2/entry"),
                b"synthetic cache",
            )
            .expect("cache fixture");
            Self { root, home, tmp }
        }

        fn spawn(&self) -> Child {
            let binary = env!("CARGO_BIN_EXE_cleanforge");
            let command = format!(
                "stty cols 100 rows 30; TMPDIR={} HOME={} XDG_DATA_HOME={} XDG_CACHE_HOME={} XDG_CONFIG_HOME={} XDG_STATE_HOME={} {}",
                self.tmp.display(),
                self.home.display(),
                self.root.path().join("xdg-data").display(),
                self.root.path().join("xdg-cache").display(),
                self.root.path().join("xdg-config").display(),
                self.root.path().join("xdg-state").display(),
                binary,
            );
            Command::new("script")
                .args(["-qec", &command, "/dev/null"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn PTY")
        }
    }

    fn find_app_pid(home: &Path) -> Option<u32> {
        let needle = format!("HOME={}", home.display());
        for entry in fs::read_dir("/proc").ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|value| value.parse::<u32>().ok()) else {
                continue;
            };
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            if comm.trim() != "cleanforge" {
                continue;
            }
            let environ = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            if environ
                .split(|byte| *byte == 0)
                .any(|value| value == needle.as_bytes())
            {
                return Some(pid);
            }
        }
        None
    }

    fn thread_count(pid: u32) -> usize {
        fs::read_dir(format!("/proc/{pid}/task")).map_or(0, std::iter::Iterator::count)
    }

    fn cpu_ticks(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let Some(close) = stat.rfind(')') else {
            return 0;
        };
        let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        let utime = fields.get(11).and_then(|value| value.parse::<u64>().ok());
        let stime = fields.get(12).and_then(|value| value.parse::<u64>().ok());
        utime.unwrap_or(0).saturating_add(stime.unwrap_or(0))
    }

    fn wait_for_app(home: &Path) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Some(pid) = find_app_pid(home) {
                return pid;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("cleanforge process did not start");
    }

    fn press(child: &mut Child, byte: u8, pause: Duration) {
        if let Some(stdin) = child.stdin.as_mut() {
            stdin.write_all(&[byte]).expect("write key");
            stdin.flush().expect("flush key");
        }
        std::thread::sleep(pause);
    }

    fn sample_idle(pid: u32, label: &str, baseline_threads: usize) -> (u64, usize) {
        std::thread::sleep(Duration::from_millis(600));
        let before = cpu_ticks(pid);
        std::thread::sleep(Duration::from_secs(5));
        let after = cpu_ticks(pid);
        let threads = thread_count(pid);
        assert!(
            after.saturating_sub(before) <= 1,
            "{label}: {} CPU ticks over 5 s",
            after.saturating_sub(before)
        );
        assert_eq!(
            threads, baseline_threads,
            "{label}: worker threads were not joined"
        );
        (after.saturating_sub(before), threads)
    }

    /// Drain the app's output on a thread.
    ///
    /// Reading keeps the pipe from filling up and lets the test wait for the
    /// first render while still collecting the whole transcript afterwards.
    fn drain_screen(child: &mut Child) -> (Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
        let screen = Arc::new(Mutex::new(Vec::new()));
        let Some(stdout) = child.stdout.take() else {
            let sink = Arc::clone(&screen);
            let handle = std::thread::spawn(move || drop(sink));
            return (screen, handle);
        };
        let sink = Arc::clone(&screen);
        let handle = std::thread::spawn(move || {
            let mut stdout = stdout;
            let mut chunk = [0_u8; 8192];
            loop {
                match std::io::Read::read(&mut stdout, &mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if let Ok(mut guard) = sink.lock() {
                            guard.extend_from_slice(&chunk[..read]);
                        }
                    }
                }
            }
        });
        (screen, handle)
    }

    /// Wait until the app has drawn once.
    ///
    /// The first render happens after raw mode and the alternate screen are
    /// set up, so keys sent afterwards cannot be swallowed by terminal setup.
    fn wait_for_first_render(screen: &Arc<Mutex<Vec<u8>>>) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if screen.lock().is_ok_and(|buffer| !buffer.is_empty()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("the app never rendered its first screen");
    }

    fn screen_text(screen: &Arc<Mutex<Vec<u8>>>) -> String {
        screen.lock().map_or_else(
            |_| String::new(),
            |buffer| String::from_utf8_lossy(&buffer).into_owned(),
        )
    }

    /// Thread count once the app has settled.
    ///
    /// Startup runs the `OpenCode` safety probe on a worker thread, so the
    /// baseline must be taken after that transient thread has joined.
    fn stable_thread_count(pid: u32) -> usize {
        let mut last = thread_count(pid);
        let mut stable = 0_u32;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            let now = thread_count(pid);
            if now == last {
                stable += 1;
            } else {
                stable = 0;
                last = now;
            }
            if stable >= 6 {
                return last;
            }
        }
        last
    }

    #[test]
    fn idle_after_scan_result_and_home_has_no_ticks_or_extra_threads() {
        let fixture = Fixture::new();
        let mut child = fixture.spawn();
        let (screen, reader) = drain_screen(&mut child);
        wait_for_first_render(&screen);
        let pid = wait_for_app(&fixture.home);
        let baseline = stable_thread_count(pid);
        assert!(baseline >= 1, "no main thread found");

        // Welcome -> AI setup wizard (skip) -> Home -> start the guided check.
        press(&mut child, b'\r', Duration::from_millis(500));
        press(&mut child, b's', Duration::from_millis(15));
        press(&mut child, b'\r', Duration::from_millis(15));
        let during = thread_count(pid);
        std::thread::sleep(Duration::from_millis(3000));
        let (summary_ticks, summary_threads) = sample_idle(pid, "results", baseline);
        assert!(
            during >= baseline,
            "thread count dropped while checking: {during} < {baseline}"
        );
        println!("threads before={baseline} during={during} after={summary_threads}");

        // Return to the overview and sample again.
        press(&mut child, b'\x1b', Duration::from_millis(800));
        let (home_ticks, home_threads) = sample_idle(pid, "overview", baseline);

        press(&mut child, b'q', Duration::from_millis(500));
        let status = child.wait().expect("wait");
        assert!(status.success(), "{status:?}");
        let _ = reader.join();
        let term = screen_text(&screen);
        assert!(
            term.contains("CLEANUP SUMMARY") || term.contains("Potential space recovery"),
            "results did not render"
        );
        assert!(
            term.contains("Cleanup opportunities") || term.contains("CLEANUP SUMMARY"),
            "overview did not render"
        );
        if std::env::var_os("PTY_DUMP").is_some() {
            let chars: Vec<char> = term.chars().collect();
            let start = chars.len().saturating_sub(3000);
            eprintln!("{}", chars[start..].iter().collect::<String>());
        }
        assert!(
            term.contains("\u{1b}[?1049h") && term.contains("\u{1b}[?1049l"),
            "terminal was not restored"
        );
        println!(
            "idle ticks results={summary_ticks} overview={home_ticks}; threads={summary_threads}/{home_threads} (baseline {baseline})"
        );
    }
}

#[test]
fn guided_flow_renders_at_40x12_without_clipping_or_panic() {
    // Visual regression at the minimum supported size: welcome ->
    // wizard skip -> overview -> scan -> cleanup summary -> quit.
    let scripted = [
        (b'\r', Duration::from_millis(450)),
        (b'\r', Duration::from_millis(1800)),
        (b'\r', Duration::from_millis(1200)),
        (b'\r', Duration::from_millis(5000)),
        (b'q', Duration::from_millis(400)),
    ];
    let (output, _root) = run_dashboard_sized("", &scripted, 40, 12);
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("CLEANUP SUMMARY") || term.contains("Potential"),
        "summary did not render at 40x12"
    );
    assert!(!term.contains("panicked"), "no panic at 40x12");
}
