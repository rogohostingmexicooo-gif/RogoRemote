#![cfg(windows)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use rogoremote_dpapi_pilot::{
    generate_password,
    regenerate_password,
    storage,
};

struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn directory() -> TestDirectory {
    let path = std::env::temp_dir().join(
        format!(
            "rogoremote-pilot-{}-{}",
            std::process::id(),
            generate_password().unwrap()
        )
    );

    fs::create_dir(&path).unwrap();

    TestDirectory(path)
}

#[test]
fn child_read() {
    let Some(path) =
        std::env::var_os("ROGO_PILOT_CHILD_PATH")
    else {
        return;
    };

    let password = storage::load(
        &PathBuf::from(path)
    ).unwrap();

    assert!(
        rogoremote_dpapi_pilot::valid_password(
            &password
        )
    );

    let expected = std::env::var(
        "ROGO_PILOT_EXPECTED"
    ).unwrap();

    assert!(
        password == expected,
        "Cross-process credential mismatch"
    );
}

#[test]
fn persistent_file_between_processes() {
    let d = directory();
    let path = d.0.join("credential.bin");

    let password = generate_password().unwrap();

    storage::save(&path, &password, false).unwrap();

    let encrypted = fs::read(&path).unwrap();

    assert!(
        !encrypted.windows(password.len())
            .any(|w| w == password.as_bytes())
    );

    let result = Command::new(
        std::env::current_exe().unwrap()
    )
    .arg("--exact")
    .arg("child_read")
    .env("ROGO_PILOT_CHILD_PATH", &path)
    .env("ROGO_PILOT_EXPECTED", &password)
    .output()
    .unwrap();

    assert!(result.status.success());

    assert!(
        storage::load(&path).unwrap() == password
    );
}

#[test]
fn manual_rotation_persists() {
    let d = directory();
    let path = d.0.join("credential.bin");

    let old = generate_password().unwrap();
    let new = regenerate_password(&old).unwrap();

    storage::save(&path, &old, false).unwrap();
    storage::save(&path, &new, true).unwrap();

    let loaded = storage::load(&path).unwrap();

    assert!(loaded == new);
    assert!(loaded != old);
}

#[test]
fn existing_credential_not_overwritten() {
    let d = directory();
    let path = d.0.join("credential.bin");

    let old = generate_password().unwrap();
    let new = regenerate_password(&old).unwrap();

    storage::save(&path, &old, false).unwrap();

    assert!(
        storage::save(&path, &new, false).is_err()
    );

    assert!(storage::load(&path).unwrap() == old);
}

#[test]
fn invalid_rotation_preserves_previous() {
    let d = directory();
    let path = d.0.join("credential.bin");

    let old = generate_password().unwrap();

    storage::save(&path, &old, false).unwrap();

    assert!(
        storage::save(&path, "", true).is_err()
    );

    assert!(storage::load(&path).unwrap() == old);
}

#[test]
fn corrupt_file_fails_closed() {
    let d = directory();
    let path = d.0.join("credential.bin");

    fs::write(&path, b"invalid ciphertext").unwrap();

    assert!(storage::load(&path).is_err());
}

#[test]
fn missing_file_returns_error() {
    let d = directory();

    assert!(
        storage::load(
            &d.0.join("missing.bin")
        ).is_err()
    );
}
