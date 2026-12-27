pub mod generator;

use std::io;
use std::sync::Mutex;

use generator::{
    generate_password,
    regenerate_password,
    valid_password,
};

pub trait CredentialStore: Send {
    fn load(&self) -> io::Result<Option<String>>;

    fn create(&self, password: &str)
        -> io::Result<()>;

    fn replace(&self, password: &str)
        -> io::Result<()>;
}

pub struct PersistentAuth<S: CredentialStore> {
    store: Mutex<S>,
    process_lock: Option<std::path::PathBuf>,
}

fn storage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Other,
        "Credential operation failed",
    )
}

fn validate(password: String)
    -> io::Result<String>
{
    if !valid_password(&password) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid stored credential",
        ));
    }

    Ok(password)
}

impl<S: CredentialStore> PersistentAuth<S> {
    pub fn new(store: S) -> Self {
        Self {
            store: Mutex::new(store),
            process_lock: None,
        }
    }

    pub fn get_or_create(&self)
        -> io::Result<String>
    {
        let _process_guard = match &self.process_lock {
            Some(path) => Some(process_lock::ProcessLock::acquire(
                path,
                std::time::Duration::from_secs(5),
            )?),
            None => None,
        };

        let store = self.store.lock()
            .map_err(|_| storage_error())?;

        match store.load()? {
            Some(password) => validate(password),

            None => {
                let password = generate_password()
                    .map_err(|_| storage_error())?;

                match store.create(&password) {
                    Ok(()) => {}

                    Err(e) if e.kind()
                        == io::ErrorKind::AlreadyExists =>
                    {
                        return validate(
                            store.load()?
                                .ok_or_else(storage_error)?
                        );
                    }

                    Err(e) => return Err(e),
                }

                let saved = validate(
                    store.load()?
                        .ok_or_else(storage_error)?
                )?;

                if saved != password {
                    return Err(storage_error());
                }

                Ok(saved)
            }
        }
    }

    pub fn rotate_manually(&self)
        -> io::Result<String>
    {
        let _process_guard = match &self.process_lock {
            Some(path) => Some(process_lock::ProcessLock::acquire(
                path,
                std::time::Duration::from_secs(5),
            )?),
            None => None,
        };

        let store = self.store.lock()
            .map_err(|_| storage_error())?;

        let previous = validate(
            store.load()?
                .ok_or_else(storage_error)?
        )?;

        let next = regenerate_password(&previous)
            .map_err(|_| storage_error())?;

        store.replace(&next)?;

        let saved = validate(
            store.load()?
                .ok_or_else(storage_error)?
        )?;

        if saved != next || saved == previous {
            return Err(storage_error());
        }

        Ok(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;
    use std::thread;

    #[derive(Default)]
    struct State {
        password: Option<String>,
        read_failure: bool,
        write_failure: bool,
        writes: usize,
    }

    #[derive(Clone, Default)]
    struct TestStore {
        state: Arc<Mutex<State>>,
    }

    impl CredentialStore for TestStore {
        fn load(&self)
            -> io::Result<Option<String>>
        {
            let s = self.state.lock().unwrap();

            if s.read_failure {
                return Err(storage_error());
            }

            Ok(s.password.clone())
        }

        fn create(&self, password: &str)
            -> io::Result<()>
        {
            let mut s = self.state.lock().unwrap();

            if s.write_failure {
                return Err(storage_error());
            }

            if s.password.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Credential already exists",
                ));
            }

            s.password = Some(password.to_owned());
            s.writes += 1;

            Ok(())
        }

        fn replace(&self, password: &str)
            -> io::Result<()>
        {
            let mut s = self.state.lock().unwrap();

            if s.write_failure {
                return Err(storage_error());
            }

            if s.password.is_none() {
                return Err(storage_error());
            }

            s.password = Some(password.to_owned());
            s.writes += 1;

            Ok(())
        }
    }

    #[test]
    fn create_only_once() {
        let store = TestStore::default();
        let auth = PersistentAuth::new(store.clone());

        let first = auth.get_or_create().unwrap();

        for _ in 0..1000 {
            assert!(
                auth.get_or_create().unwrap() == first
            );
        }

        assert_eq!(
            store.state.lock().unwrap().writes,
            1
        );
    }

    #[test]
    fn recover_after_new_instance() {
        let store = TestStore::default();

        let first = {
            let auth =
                PersistentAuth::new(store.clone());

            auth.get_or_create().unwrap()
        };

        let auth = PersistentAuth::new(store);

        assert!(
            auth.get_or_create().unwrap() == first
        );
    }

    #[test]
    fn rotate_only_manually() {
        let store = TestStore::default();
        let auth = PersistentAuth::new(store.clone());

        let first = auth.get_or_create().unwrap();
        let next = auth.rotate_manually().unwrap();

        assert!(first != next);

        for _ in 0..1000 {
            assert!(
                auth.get_or_create().unwrap() == next
            );
        }

        assert_eq!(
            store.state.lock().unwrap().writes,
            2
        );
    }

    #[test]
    fn read_error_does_not_regenerate() {
        let store = TestStore::default();
        let auth = PersistentAuth::new(store.clone());

        let first = auth.get_or_create().unwrap();

        store.state.lock().unwrap()
            .read_failure = true;

        assert!(auth.get_or_create().is_err());

        let state = store.state.lock().unwrap();

        assert_eq!(state.writes, 1);

        assert!(
            state.password.as_deref()
                == Some(first.as_str())
        );
    }

    #[test]
    fn failed_rotation_preserves_password() {
        let store = TestStore::default();
        let auth = PersistentAuth::new(store.clone());

        let first = auth.get_or_create().unwrap();

        store.state.lock().unwrap()
            .write_failure = true;

        assert!(auth.rotate_manually().is_err());

        assert!(
            auth.get_or_create().unwrap() == first
        );

        assert_eq!(
            store.state.lock().unwrap().writes,
            1
        );
    }

    #[test]
    fn invalid_stored_password_fails_closed() {
        let store = TestStore::default();

        store.state.lock().unwrap().password =
            Some("invalid".to_owned());

        let auth = PersistentAuth::new(store.clone());

        assert!(auth.get_or_create().is_err());
        assert!(auth.rotate_manually().is_err());

        assert_eq!(
            store.state.lock().unwrap().writes,
            0
        );
    }

    #[test]
    fn concurrent_initialization() {
        let store = TestStore::default();

        let auth = Arc::new(
            PersistentAuth::new(store.clone())
        );

        let mut workers = Vec::new();

        for _ in 0..32 {
            let auth = Arc::clone(&auth);

            workers.push(thread::spawn(move || {
                auth.get_or_create().unwrap()
            }));
        }

        let passwords: Vec<String> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();

        assert!(
            passwords.iter()
                .all(|p| p == &passwords[0])
        );

        assert_eq!(
            store.state.lock().unwrap().writes,
            1
        );
    }

    #[test]
    fn concurrent_manual_rotation() {
        let store = TestStore::default();

        let auth = Arc::new(
            PersistentAuth::new(store.clone())
        );

        auth.get_or_create().unwrap();

        let mut workers = Vec::new();

        for _ in 0..16 {
            let auth = Arc::clone(&auth);

            workers.push(thread::spawn(move || {
                auth.rotate_manually().unwrap();
            }));
        }

        for worker in workers {
            worker.join().unwrap();
        }

        assert!(
            valid_password(
                &auth.get_or_create().unwrap()
            )
        );

        assert_eq!(
            store.state.lock().unwrap().writes,
            17
        );
    }
}

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(windows)]
pub mod dpapi;

#[cfg(windows)]
pub mod storage;

#[cfg(windows)]
pub mod windows;

pub mod process_lock;

impl<S: CredentialStore> PersistentAuth<S> {
    pub fn with_process_lock(
        mut self,
        path: std::path::PathBuf,
    ) -> Self {
        self.process_lock = Some(path);
        self
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub mod host_access;

#[cfg(windows)]
pub mod windows_profile;

#[cfg(windows)]
pub mod windows_activation;
