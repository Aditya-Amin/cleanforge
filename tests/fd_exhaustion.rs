//! Deterministic descriptor-exhaustion test for Linux quarantine purge.
//! Runs as its own integration-test process so lowering `RLIMIT_NOFILE`
//! cannot affect other tests.
#![cfg(target_os = "linux")]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::borrow_as_ptr
)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use cleanforge::quarantine::{
    MeasuredPayload, OperationRecord, OperationState, QuarantineLayout, SourceKind, load_manifest,
    mark_quarantined, purge, reserve,
};

#[test]
fn purge_fails_safely_when_file_descriptors_run_out() {
    let temp = tempfile::tempdir().expect("temp");
    let layout = QuarantineLayout::new(temp.path().join("data"));
    std::fs::create_dir_all(&layout.payload_root).expect("payload root");
    let source = temp.path().join("home/deep");
    let mut deep = source.clone();
    for _ in 0..90 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).expect("deep source");
    std::fs::write(deep.join("leaf"), b"leaf").expect("leaf");
    let sentinel = temp.path().join("home/sentinel");
    std::fs::write(&sentinel, b"keep").expect("sentinel");

    let metadata = std::fs::symlink_metadata(&source).expect("meta");
    let record = OperationRecord {
        operation_id: "op-deep".to_owned(),
        candidate_id: "cf-test".to_owned(),
        plan_id: Some("plan-test".to_owned()),
        plan_root: source.parent().map(|parent| parent.display().to_string()),
        original_path: source.clone(),
        payload_path: layout.payload_path("op-deep"),
        device: metadata.dev(),
        inode: metadata.ino(),
        source_kind: SourceKind::Directory,
        expected_bytes: 4,
        actual_bytes: None,
        actual_allocated_bytes: None,
        actual_files: None,
        actual_directories: None,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        state: OperationState::Prepared,
        message: None,
        recovery_from: None,
        purge_started: false,
        mount_id: None,
        birth_time_secs: None,
        birth_time_nanos: None,
    };
    reserve(&layout, vec![record]).expect("reserve");
    std::fs::create_dir_all(layout.operation_dir("op-deep")).expect("op dir");
    std::fs::rename(&source, layout.payload_path("op-deep")).expect("move into quarantine");
    mark_quarantined(
        &layout,
        "op-deep",
        Some(MeasuredPayload {
            apparent_bytes: 4,
            allocated_bytes: None,
            files: 1,
            directories: 90,
        }),
        2,
    )
    .expect("mark held");

    // SAFETY: getrlimit/setrlimit with a valid pointer; the soft limit is
    // restored before this test returns.
    let mut original = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, original.as_mut_ptr()) },
        0
    );
    // SAFETY: getrlimit succeeded.
    let original = unsafe { original.assume_init() };
    let lowered = libc::rlimit {
        rlim_cur: original.rlim_cur.min(64),
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);

    let outcome = purge(&layout, &["op-deep".to_owned()], &["op-deep".to_owned()])
        .expect("purge reports failure");

    // SAFETY: restore the original limits.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
        0
    );

    assert_eq!(outcome.removed.len(), 0);
    assert_eq!(outcome.failures.len(), 1);
    let failure = &outcome.failures[0];
    assert!(
        failure.reason.contains("Too many open files") || failure.partial,
        "{}",
        failure.reason
    );
    assert!(failure.payload_remains);
    assert!(layout.payload_path("op-deep").exists());
    let state = load_manifest(&layout)
        .expect("manifest")
        .find("op-deep")
        .expect("record")
        .state;
    assert!(state == OperationState::Quarantined || state == OperationState::RecoveryRequired);
    assert_eq!(
        std::fs::read(Path::new(&sentinel)).expect("sentinel"),
        b"keep"
    );
}
