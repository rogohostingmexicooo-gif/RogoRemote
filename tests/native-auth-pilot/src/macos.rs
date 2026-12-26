use std::io;

use security_framework::passwords::{
    get_generic_password,
    set_generic_password,
};

use crate::CredentialStore;
use crate::generator::valid_password;

const ITEM_NOT_FOUND: i32 = -25300;

pub struct KeychainStore {
    service: String,
    account: String,
}

impl KeychainStore {
    pub fn new(
        service: String,
        account: String,
    ) -> Self {
        Self {
            service,
            account,
        }
    }
}

fn keychain_error(code: i32) -> io::Error {
    io::Error::new(
        io::ErrorKind::Other,
        format!("Keychain status: {}", code),
    )
}

fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid credential",
    )
}

impl CredentialStore for KeychainStore {
    fn load(&self)
        -> io::Result<Option<String>>
    {
        match get_generic_password(
            &self.service,
            &self.account,
        ) {
            Ok(bytes) => {
                let password =
                    String::from_utf8(bytes)
                        .map_err(|_| invalid_data())?;

                if !valid_password(&password) {
                    return Err(invalid_data());
                }

                Ok(Some(password))
            }

            Err(e) if e.code() == ITEM_NOT_FOUND => {
                Ok(None)
            }

            Err(e) => Err(keychain_error(e.code())),
        }
    }

    fn create(&self, password: &str)
        -> io::Result<()>
    {
        if !valid_password(password) {
            return Err(invalid_data());
        }

        if self.load()?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Credential already exists",
            ));
        }

        set_generic_password(
            &self.service,
            &self.account,
            password.as_bytes(),
        )
        .map_err(|e| keychain_error(e.code()))
    }

    fn replace(&self, password: &str)
        -> io::Result<()>
    {
        if !valid_password(password) {
            return Err(invalid_data());
        }

        if self.load()?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Credential not found",
            ));
        }

        set_generic_password(
            &self.service,
            &self.account,
            password.as_bytes(),
        )
        .map_err(|e| keychain_error(e.code()))
    }
}
