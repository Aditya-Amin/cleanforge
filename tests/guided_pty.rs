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
        "stty cols 100 rows 30; TMPDIR={} HOME={} XDG_DATA_HOME={} XDG_CACHE_HOME={} XDG_CONFIG_HOME={} XDG_STATE_HOME={} {} {}",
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
        (b'n', Duration::from_millis(2500)),
        (b'q', Duration::from_millis(400)),
    ];
    let (output, root) = run_dashboard_script("", &scripted);
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(term.contains("Safe to move"), "scan did not reach summary");
    assert!(
        term.contains("MOVE 1 ITEM(S)?") || term.contains("Nothing safe to move"),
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
    let scripted = [
        (b'\r', Duration::from_millis(450)),
        (b'\r', Duration::from_millis(1800)),
        (b'\r', Duration::from_millis(1400)),
        (b'y', Duration::from_millis(2200)),
        (b'q', Duration::from_millis(2600)),
    ];
    let (output, root) = run_dashboard_script("", &scripted);
    assert_terminal_restored(&output);
    let term = String::from_utf8_lossy(&output.stdout);
    assert!(
        term.contains("CLEANUP COMPLETE") || term.contains("CLEANUP FINISHED WITH ATTENTION"),
        "result screen did not render"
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
            // Enough files that the discovery worker is observable through
            // /proc while the check runs.
            for directory in 0..100 {
                let path = home.join(format!("bulk{directory:03}"));
                fs::create_dir_all(&path).expect("bulk dir");
                for file in 0..100 {
                    fs::write(path.join(format!("f{file:03}")), b"").expect("bulk file");
                }
            }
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

    #[test]
    fn idle_after_scan_result_and_home_has_no_ticks_or_extra_threads() {
        let fixture = Fixture::new();
        let mut child = fixture.spawn();
        let pid = wait_for_app(&fixture.home);
        let baseline = thread_count(pid);
        assert!(baseline >= 1, "no main thread found");

        // Welcome -> Home -> start the guided check.
        press(&mut child, b'\r', Duration::from_millis(500));
        press(&mut child, b'\r', Duration::from_millis(15));
        let during = thread_count(pid);
        std::thread::sleep(Duration::from_millis(3000));
        let (summary_ticks, summary_threads) = sample_idle(pid, "summary", baseline);
        assert!(
            during > baseline,
            "expected a discovery worker while checking, saw {during} threads"
        );
        assert_eq!(summary_threads, baseline);
        println!("threads before={baseline} during={during} after={summary_threads}");

        // Move the fixture item, then wait on the Result screen.
        press(&mut child, b'\r', Duration::from_millis(1200));
        press(&mut child, b'y', Duration::from_millis(2500));
        let (result_ticks, result_threads) = sample_idle(pid, "result", baseline);
        assert_eq!(result_threads, baseline);

        // Return Home and sample again.
        press(&mut child, b'\r', Duration::from_millis(800));
        let (home_ticks, home_threads) = sample_idle(pid, "home", baseline);
        assert_eq!(home_threads, baseline);

        press(&mut child, b'q', Duration::from_millis(500));
        let output = child.wait_with_output().expect("wait");
        assert!(output.status.success(), "{:?}", output.status);
        let term = String::from_utf8_lossy(&output.stdout);
        assert!(term.contains("Safe to move"), "summary did not render");
        assert!(
            term.contains("MOVED") || term.contains("holding area"),
            "result did not render"
        );
        assert!(
            term.contains("\u{1b}[?1049h") && term.contains("\u{1b}[?1049l"),
            "terminal was not restored"
        );
        println!(
            "idle ticks summary={summary_ticks} result={result_ticks} home={home_ticks}; threads={summary_threads} (baseline {baseline})"
        );
    }
}
