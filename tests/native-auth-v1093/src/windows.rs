use std::io;
use std::path::PathBuf;

use crate::CredentialStore;
use crate::storage;

pub struct DpapiStore {
    path: PathBuf,
}

impl DpapiStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl CredentialStore for DpapiStore {
    fn load(&self)
        -> io::Result<Option<String>>
    {
        match storage::load(&self.path) {
            Ok(password) => Ok(Some(password)),

            Err(e) if e.kind()
                == io::ErrorKind::NotFound =>
            {
                Ok(None)
            }

            Err(e) => Err(e),
        }
    }

    fn create(&self, password: &str)
        -> io::Result<()>
    {
        storage::save(
            &self.path,
            password,
            false,
        )
    }

    fn replace(&self, password: &str)
        -> io::Result<()>
    {
        storage::load(&self.path)?;

        storage::save(
            &self.path,
            password,
            true,
        )
    }
}
