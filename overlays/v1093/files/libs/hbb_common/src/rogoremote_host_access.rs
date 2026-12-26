use rogoremote_persistent_auth::host_access::HostAccess;

use std::path::Path;
use std::sync::OnceLock;

#[cfg(target_os = "macos")]
type NativeStore =
    rogoremote_persistent_auth::macos::KeychainStore;

#[cfg(target_os = "windows")]
type NativeStore =
    rogoremote_persistent_auth::windows::DpapiStore;

type NativeHost = HostAccess<NativeStore>;

static HOST: OnceLock<Result<NativeHost, ()>> =
    OnceLock::new();

pub fn initialize(directory: &Path) -> bool {
    HOST.get_or_init(|| {
        #[cfg(target_os = "macos")]
        let store = NativeStore::new(
            "com.rogohosting.rogoremote.persistent-access.pilot-v1091"
                .to_owned(),
            "local-host-v1".to_owned(),
        );

        #[cfg(target_os = "windows")]
        let store = NativeStore::new(
            directory.join("credential.dpapi")
        );

        HostAccess::open(store, directory)
            .map_err(|_| ())
    }).is_ok()
}

pub fn selected() -> bool {
    HOST.get().is_some()
}

fn host() -> Option<&'static NativeHost> {
    HOST.get()?.as_ref().ok()
}

pub fn current() -> Option<String> {
    host()?.current()
}

pub fn verify(
    check: impl FnOnce(&str) -> bool,
) -> Option<String> {
    host()?.verify(check)
}

pub fn recent_password_is_current(value: &str) -> bool {
    host()
        .map(|h| h.recent_password_is_current(value))
        .unwrap_or(false)
}

pub fn rotate_manually() -> bool {
    host()
        .map(|h| h.rotate_manually().is_ok())
        .unwrap_or(false)
}


pub fn commit_verified_password(
    commit: impl FnOnce(&str) -> bool,
) -> bool {
    host()
        .map(|h| h.commit_verified_password(commit))
        .unwrap_or(false)
}
