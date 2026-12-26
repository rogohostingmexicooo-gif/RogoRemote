use rogoremote_persistent_auth::{
    CredentialStore, PersistentAuth
};

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{
    Duration, Instant, SystemTime, UNIX_EPOCH
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(
            format!(
                "rogo-auth-test-{}-{}",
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

// Almacenamiento ficticio exclusivamente para pruebas.
// Nunca apunta a credenciales reales de RogoRemote.

struct TestStore(PathBuf);

impl CredentialStore for TestStore {
    fn load(&self) -> io::Result<Option<String>> {
        match fs::read_to_string(&self.0) {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind()
                == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn create(&self, password: &str) -> io::Result<()> {
        if self.load()?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Credential already exists",
            ));
        }

        thread::sleep(Duration::from_millis(60));

        fs::write(&self.0, password)
    }

    fn replace(&self, password: &str) -> io::Result<()> {
        thread::sleep(Duration::from_millis(60));

        fs::write(&self.0, password)
    }
}

fn auth(root: &Path) -> PersistentAuth<TestStore> {
    PersistentAuth::new(
        TestStore(root.join("synthetic.credential"))
    ).with_process_lock(
        root.join("auth.lock")
    )
}

fn wait_for(check: impl Fn() -> bool) {
    let start = Instant::now();

    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "Test synchronization timeout"
        );

        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn child_transaction() {
    let root = match std::env::var_os(
        "ROGO_AUTH_TEST_ROOT"
    ) {
        Some(v) => PathBuf::from(v),
        None => return,
    };

    let index = std::env::var(
        "ROGO_AUTH_TEST_INDEX"
    ).unwrap();

    let phase = std::env::var(
        "ROGO_AUTH_TEST_PHASE"
    ).unwrap();

    fs::write(
        root.join(format!("ready-{}-{}", phase, index)),
        b"ready"
    ).unwrap();

    wait_for(|| {
        root.join(format!("go-{}", phase)).is_file()
    });

    let authentication = auth(&root);

    let result = match phase.as_str() {
        "create" => authentication.get_or_create(),
        "rotate" => authentication.rotate_manually(),
        _ => panic!("Invalid test phase"),
    }.unwrap();

    assert!(result.len() == 10);

    fs::write(
        root.join(format!("result-{}-{}", phase, index)),
        result
    ).unwrap();
}

fn run_phase(root: &Path, phase: &str) -> Vec<String> {
    let exe = std::env::current_exe().unwrap();
    let count = 6;
    let mut children = Vec::new();

    for index in 0..count {
        let child = Command::new(&exe)
            .args(["--exact", "child_transaction"])
            .env("ROGO_AUTH_TEST_ROOT", root)
            .env("ROGO_AUTH_TEST_INDEX", index.to_string())
            .env("ROGO_AUTH_TEST_PHASE", phase)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        children.push(child);
    }

    wait_for(|| {
        (0..count).all(|index| {
            root.join(
                format!("ready-{}-{}", phase, index)
            ).is_file()
        })
    });

    fs::write(
        root.join(format!("go-{}", phase)),
        b"go"
    ).unwrap();

    for child in children {
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
    }

    (0..count)
        .map(|index| {
            fs::read_to_string(
                root.join(
                    format!("result-{}-{}", phase, index)
                )
            ).unwrap()
        })
        .collect()
}

#[test]
fn concurrent_creation_single_password() {
    let dir = TestDir::new();

    let values = run_phase(&dir.0, "create");

    assert!(values.len() == 6);

    assert!(
        values.iter().all(|v| v == &values[0])
    );

    let recovered = auth(&dir.0)
        .get_or_create()
        .unwrap();

    assert!(recovered == values[0]);
}

#[test]
fn concurrent_rotation_serialized() {
    let dir = TestDir::new();

    let initial = auth(&dir.0)
        .get_or_create()
        .unwrap();

    let values = run_phase(&dir.0, "rotate");

    assert!(
        values.iter().all(|v| v != &initial)
    );

    let unique: std::collections::HashSet<_> =
        values.iter().collect();

    assert!(unique.len() == 6);

    let current = auth(&dir.0)
        .get_or_create()
        .unwrap();

    assert!(
        values.iter().any(|v| v == &current)
    );
}
