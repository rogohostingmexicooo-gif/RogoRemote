#![cfg(windows)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::thread;

use rogoremote_persistent_auth::{
    CredentialStore,
    PersistentAuth,
};

use rogoremote_persistent_auth::generator::{
    generate_password,
};

use rogoremote_persistent_auth::windows::{
    DpapiStore,
};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(
            format!(
                "rogoremote-v1091q-{}-{}",
                std::process::id(),
                generate_password().unwrap()
            )
        );

        fs::create_dir(&path).unwrap();

        Self(path)
    }

    fn credential(&self) -> PathBuf {
        self.0.join("credential.bin")
    }

    fn auth(&self)
        -> PersistentAuth<DpapiStore>
    {
        PersistentAuth::new(
            DpapiStore::new(self.credential())
        )
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_create_and_recover() {
    let d = TestDirectory::new();

    let first = d.auth()
        .get_or_create().unwrap();

    for _ in 0..20 {
        assert!(
            d.auth().get_or_create().unwrap()
                == first
        );
    }

    let encrypted =
        fs::read(d.credential()).unwrap();

    assert!(
        !encrypted.windows(first.len())
            .any(|w| w == first.as_bytes())
    );
}

#[test]
fn native_manual_rotation() {
    let d = TestDirectory::new();

    let first = d.auth()
        .get_or_create().unwrap();

    let next = d.auth()
        .rotate_manually().unwrap();

    assert!(first != next);

    assert!(
        d.auth().get_or_create().unwrap()
            == next
    );
}

#[test]
fn native_reject_overwrite() {
    let d = TestDirectory::new();

    let first = d.auth()
        .get_or_create().unwrap();

    let other = generate_password().unwrap();

    let store =
        DpapiStore::new(d.credential());

    assert!(store.create(&other).is_err());

    assert!(
        d.auth().get_or_create().unwrap()
            == first
    );
}

#[test]
fn native_corruption_fails_closed() {
    let d = TestDirectory::new();

    let invalid = b"invalid ciphertext";

    fs::write(
        d.credential(),
        invalid,
    ).unwrap();

    assert!(
        d.auth().get_or_create().is_err()
    );

    assert!(
        d.auth().rotate_manually().is_err()
    );

    assert!(
        fs::read(d.credential()).unwrap()
            == invalid
    );
}

#[test]
fn native_missing_rotation_rejected() {
    let d = TestDirectory::new();

    assert!(
        d.auth().rotate_manually().is_err()
    );

    assert!(!d.credential().exists());
}

#[test]
fn native_concurrent_creation() {
    let d = TestDirectory::new();

    let mut workers = Vec::new();

    for _ in 0..16 {
        let path = d.credential();

        workers.push(thread::spawn(move || {
            PersistentAuth::new(
                DpapiStore::new(path)
            ).get_or_create().unwrap()
        }));
    }

    let passwords: Vec<String> = workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .collect();

    assert!(
        passwords.iter()
            .all(|p| p == &passwords[0])
    );
}

#[test]
fn child_read() {
    let Some(path) =
        std::env::var_os("ROGO_PILOT_PATH")
    else {
        return;
    };

    let expected =
        std::env::var("ROGO_PILOT_EXPECTED")
            .unwrap();

    let actual = PersistentAuth::new(
        DpapiStore::new(PathBuf::from(path))
    ).get_or_create().unwrap();

    assert!(
        actual == expected,
        "Cross-process credential mismatch"
    );
}

#[test]
fn native_cross_process() {
    let d = TestDirectory::new();

    let first = d.auth()
        .get_or_create().unwrap();

    let result = Command::new(
        std::env::current_exe().unwrap()
    )
    .arg("--exact")
    .arg("child_read")
    .env("ROGO_PILOT_PATH", d.credential())
    .env("ROGO_PILOT_EXPECTED", &first)
    .output()
    .unwrap();

    assert!(
        result.status.success(),
        "Child process validation failed"
    );
}
