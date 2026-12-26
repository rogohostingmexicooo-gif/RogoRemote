#![cfg(target_os = "macos")]

use std::process::Command;

use security_framework::passwords::{
    delete_generic_password,
    get_generic_password,
    set_generic_password,
};

use rogoremote_persistent_auth::{
    CredentialStore,
    PersistentAuth,
};

use rogoremote_persistent_auth::generator::{
    generate_password,
};

use rogoremote_persistent_auth::macos::{
    KeychainStore,
};

const SERVICE: &str =
    "com.rogohosting.rogoremote.pilot.v1091p";

struct TestEntry {
    account: String,
}

impl TestEntry {
    fn new() -> Self {
        let account = format!(
            "pilot-{}-{}",
            std::process::id(),
            generate_password().unwrap()
        );

        let entry = Self { account };

        assert!(
            entry.store().load().unwrap().is_none()
        );

        entry
    }

    fn store(&self) -> KeychainStore {
        KeychainStore::new(
            SERVICE.to_owned(),
            self.account.clone(),
        )
    }

    fn auth(&self)
        -> PersistentAuth<KeychainStore>
    {
        PersistentAuth::new(self.store())
    }
}

impl Drop for TestEntry {
    fn drop(&mut self) {
        let _ = delete_generic_password(
            SERVICE,
            &self.account,
        );
    }
}

#[test]
fn native_create_and_recover() {
    let entry = TestEntry::new();

    let first = entry.auth()
        .get_or_create().unwrap();

    for _ in 0..10 {
        assert!(
            entry.auth().get_or_create().unwrap()
                == first
        );
    }
}

#[test]
fn native_manual_rotation() {
    let entry = TestEntry::new();

    let first = entry.auth()
        .get_or_create().unwrap();

    let next = entry.auth()
        .rotate_manually().unwrap();

    assert!(next != first);

    assert!(
        entry.auth().get_or_create().unwrap()
            == next
    );
}

#[test]
fn native_reject_overwrite() {
    let entry = TestEntry::new();

    let first = entry.auth()
        .get_or_create().unwrap();

    let other = generate_password().unwrap();

    assert!(
        entry.store().create(&other).is_err()
    );

    assert!(
        entry.auth().get_or_create().unwrap()
            == first
    );
}

#[test]
fn native_invalid_credential_fails_closed() {
    let entry = TestEntry::new();

    set_generic_password(
        SERVICE,
        &entry.account,
        b"invalid",
    ).unwrap();

    assert!(
        entry.auth().get_or_create().is_err()
    );

    assert!(
        entry.auth().rotate_manually().is_err()
    );

    let stored = get_generic_password(
        SERVICE,
        &entry.account,
    ).unwrap();

    assert!(stored == b"invalid");
}

#[test]
fn native_cleanup_verified() {
    let entry = TestEntry::new();

    entry.auth().get_or_create().unwrap();

    delete_generic_password(
        SERVICE,
        &entry.account,
    ).unwrap();

    assert!(
        entry.store().load().unwrap().is_none()
    );
}

#[test]
fn child_read() {
    let Ok(account) =
        std::env::var("ROGO_PILOT_ACCOUNT")
    else {
        return;
    };

    assert!(account.starts_with("pilot-"));

    let expected =
        std::env::var("ROGO_PILOT_EXPECTED")
            .unwrap();

    let store = KeychainStore::new(
        SERVICE.to_owned(),
        account,
    );

    let actual = store.load()
        .unwrap().unwrap();

    assert!(
        actual == expected,
        "Cross-process credential mismatch"
    );
}

#[test]
fn native_cross_process() {
    let entry = TestEntry::new();

    let first = entry.auth()
        .get_or_create().unwrap();

    let result = Command::new(
        std::env::current_exe().unwrap()
    )
    .arg("--exact")
    .arg("child_read")
    .env("ROGO_PILOT_ACCOUNT", &entry.account)
    .env("ROGO_PILOT_EXPECTED", &first)
    .output()
    .unwrap();

    assert!(
        result.status.success(),
        "Child process validation failed"
    );

    assert!(
        entry.auth().get_or_create().unwrap()
            == first
    );
}
