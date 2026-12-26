use rogoremote_persistent_auth::process_lock::ProcessLock;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(
            format!(
                "rogoremote-sync-{}-{}",
                std::process::id(),
                stamp
            )
        );

        let mut builder = fs::DirBuilder::new();

        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }

        builder.create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn child_lock() {
    let path = match std::env::var_os(
        "ROGO_SYNC_TEST_PATH"
    ) {
        Some(v) => PathBuf::from(v),
        None => return,
    };

    let result = ProcessLock::acquire(
        &path,
        Duration::from_millis(300),
    );

    match std::env::var("ROGO_SYNC_TEST_MODE")
        .unwrap()
        .as_str()
    {
        "busy" => {
            assert!(matches!(
                result,
                Err(e) if e.kind()
                    == io::ErrorKind::TimedOut
            ));
        }
        "free" => assert!(result.is_ok()),
        _ => panic!("Invalid test mode"),
    }
}

#[test]
fn independent_process_contention() {
    let dir = TestDir::new();
    let path = dir.0.join("auth.lock");

    let guard = ProcessLock::acquire(
        &path,
        Duration::from_secs(2),
    ).unwrap();

    let exe = std::env::current_exe().unwrap();

    let run_child = |mode: &str| {
        Command::new(&exe)
            .args(["--exact", "child_lock"])
            .env("ROGO_SYNC_TEST_PATH", &path)
            .env("ROGO_SYNC_TEST_MODE", mode)
            .output()
            .unwrap()
            .status
            .success()
    };

    assert!(run_child("busy"));
    drop(guard);
    assert!(run_child("free"));
}

#[test]
fn lock_released_after_scope() {
    let dir = TestDir::new();
    let path = dir.0.join("auth.lock");

    {
        let _guard = ProcessLock::acquire(
            &path,
            Duration::from_secs(2),
        ).unwrap();
    }

    assert!(ProcessLock::acquire(
        &path,
        Duration::from_secs(2),
    ).is_ok());
}

#[test]
fn invalid_directory_rejected() {
    let dir = TestDir::new();

    let path = dir.0
        .join("missing")
        .join("auth.lock");

    assert!(ProcessLock::acquire(
        &path,
        Duration::from_millis(100),
    ).is_err());
}
