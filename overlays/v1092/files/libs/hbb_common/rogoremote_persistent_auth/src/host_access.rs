use crate::{CredentialStore, PersistentAuth};
use crate::process_lock::ProcessLock;

use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILURES: u32 = 10;
const COOLDOWN: Duration = Duration::from_secs(60);

struct State {
    password: Option<String>,
    failures: u32,
    blocked_until: Option<Instant>,
}

pub struct HostAccess<S: CredentialStore> {
    auth: PersistentAuth<S>,
    state: Mutex<State>,
    _authority: ProcessLock,
}

impl<S: CredentialStore> HostAccess<S> {
    pub fn open(
        store: S,
        directory: &Path,
    ) -> io::Result<Self> {
        let authority = ProcessLock::acquire(
            &directory.join("host-authority.lock"),
            Duration::from_millis(500),
        )?;

        let auth = PersistentAuth::new(store)
            .with_process_lock(
                directory.join("credential.lock")
            );

        let password = auth.get_or_create()?;

        Ok(Self {
            auth,
            state: Mutex::new(State {
                password: Some(password),
                failures: 0,
                blocked_until: None,
            }),
            _authority: authority,
        })
    }

    pub fn current(&self) -> Option<String> {
        self.state.lock().ok()?.password.clone()
    }

    pub fn verify(
        &self,
        check: impl FnOnce(&str) -> bool,
    ) -> Option<String> {
        self.verify_at(Instant::now(), check)
    }

    fn verify_at(
        &self,
        now: Instant,
        check: impl FnOnce(&str) -> bool,
    ) -> Option<String> {
        let mut state = self.state.lock().ok()?;

        if let Some(end) = state.blocked_until {
            if now < end {
                return None;
            }

            state.blocked_until = None;
            state.failures = 0;
        }

        let matched = {
            let password = state.password.as_deref()?;

            if password.is_empty() {
                return None;
            }

            check(password)
        };

        if matched {
            state.failures = 0;
            return state.password.clone();
        }

        state.failures = state.failures.saturating_add(1);

        if state.failures >= MAX_FAILURES {
            state.blocked_until = Some(now + COOLDOWN);
        }

        None
    }

    pub fn recent_password_is_current(
        &self,
        previous: &str,
    ) -> bool {
        if previous.is_empty() {
            return false;
        }

        match self.state.lock() {
            Ok(state) => {
                state.password.as_deref() == Some(previous)
            }
            Err(_) => false,
        }
    }

    pub fn commit_verified_password(
        &self,
        commit: impl FnOnce(&str) -> bool,
    ) -> bool {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => return false,
        };

        match state.password.as_deref() {
            Some(password) if !password.is_empty() => {
                commit(password)
            }
            _ => false,
        }
    }

    pub fn rotate_manually(&self) -> io::Result<String> {
        let mut state = self.state.lock().map_err(|_| {
            io::Error::new(
                io::ErrorKind::Other,
                "Authentication state unavailable",
            )
        })?;

        if state.password.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Credential unavailable",
            ));
        }

        match self.auth.rotate_manually() {
            Ok(password) => {
                state.password = Some(password.clone());
                state.failures = 0;
                state.blocked_until = None;
                Ok(password)
            }

            Err(e) => {
                // A failed write may have an ambiguous
                // outcome. Never accept a stale credential.
                state.password = None;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[derive(Clone, Default)]
    struct Store {
        value: Arc<Mutex<Option<String>>>,
        fail: Arc<AtomicBool>,
    }

    impl CredentialStore for Store {
        fn load(&self) -> io::Result<Option<String>> {
            Ok(self.value.lock().unwrap().clone())
        }

        fn create(&self, password: &str) -> io::Result<()> {
            let mut value = self.value.lock().unwrap();

            if value.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }

            *value = Some(password.to_owned());
            Ok(())
        }

        fn replace(&self, password: &str) -> io::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }

            *self.value.lock().unwrap() =
                Some(password.to_owned());

            Ok(())
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let suffix = crate::generator::generate_password()
                .unwrap();

            let path = std::env::temp_dir().join(
                format!(
                    "rogo-host-test-{}-{}",
                    std::process::id(),
                    suffix,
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
    fn host_password_survives_connections() {
        let dir = TestDir::new();

        let host = HostAccess::open(
            Store::default(),
            &dir.0,
        ).unwrap();

        let original = host.current().unwrap();

        for _ in 0..20 {
            assert!(
                host.verify(|p| p == original).is_some()
            );
        }

        assert!(host.current().unwrap() == original);
    }

    #[test]
    fn host_failure_cooldown_without_rotation() {
        let dir = TestDir::new();

        let host = HostAccess::open(
            Store::default(),
            &dir.0,
        ).unwrap();

        let original = host.current().unwrap();

        let now = Instant::now();

        for _ in 0..10 {
            assert!(
                host.verify_at(now, |_| false).is_none()
            );
        }

        assert!(
            host.verify_at(
                now + Duration::from_secs(59),
                |_| true,
            ).is_none()
        );

        assert!(
            host.verify_at(
                now + Duration::from_secs(60),
                |p| p == original,
            ).is_some()
        );

        assert!(host.current().unwrap() == original);
    }

    #[test]
    fn host_manual_rotation_revokes_previous() {
        let dir = TestDir::new();

        let host = HostAccess::open(
            Store::default(),
            &dir.0,
        ).unwrap();

        let old = host.current().unwrap();
        let new = host.rotate_manually().unwrap();

        assert!(old != new);

        assert!(
            !host.recent_password_is_current(&old)
        );

        assert!(
            host.recent_password_is_current(&new)
        );

        assert!(
            host.verify(|p| p == old).is_none()
        );

        assert!(
            host.verify(|p| p == new).is_some()
        );
    }

    #[test]
    fn host_single_authority() {
        let dir = TestDir::new();
        let store = Store::default();

        let first = HostAccess::open(
            store.clone(),
            &dir.0,
        ).unwrap();

        let password = first.current().unwrap();

        assert!(
            HostAccess::open(
                store.clone(),
                &dir.0,
            ).is_err()
        );

        drop(first);

        let second = HostAccess::open(
            store,
            &dir.0,
        ).unwrap();

        assert!(second.current().unwrap() == password);
    }

    #[test]
    fn host_inflight_old_password_rejected() {
        let dir = TestDir::new();

        let host = HostAccess::open(
            Store::default(),
            &dir.0,
        ).unwrap();

        let previous = host.current().unwrap();

        assert!(
            host.verify(|p| p == previous).is_some()
        );

        let current = host.rotate_manually().unwrap();

        assert!(
            !host.commit_verified_password(
                |p| p == previous
            )
        );

        assert!(
            host.commit_verified_password(
                |p| p == current
            )
        );
    }

    #[test]
    fn host_storage_error_fails_closed() {
        let dir = TestDir::new();
        let store = Store::default();

        let host = HostAccess::open(
            store.clone(),
            &dir.0,
        ).unwrap();

        store.fail.store(true, Ordering::SeqCst);

        assert!(host.rotate_manually().is_err());
        assert!(host.current().is_none());
        assert!(host.verify(|_| true).is_none());
    }
}
