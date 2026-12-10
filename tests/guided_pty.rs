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
    assert!(
        term.contains("CLEANUP SUMMARY"),
        "scan did not reach summary"
    );
    assert!(
        term.contains("CLEAN 1 ITEM(S)?") || term.contains("NOTHING SAFE TO CLEAN"),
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
