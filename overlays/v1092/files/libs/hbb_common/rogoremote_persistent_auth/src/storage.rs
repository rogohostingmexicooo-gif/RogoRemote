use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::os::windows::ffi::OsStrExt;

use winapi::um::winbase::MoveFileExW;
use winapi::um::winbase::{
    MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH,
};

use crate::dpapi::{protect, unprotect};
use crate::generator::{generate_password, valid_password};

const MAX_BLOB: u64 = 65536;

fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid credential data",
    )
}

pub fn load(path: &Path) -> io::Result<String> {
    let file = fs::File::open(path)?;

    let mut encrypted = Vec::new();

    file.take(MAX_BLOB + 1)
        .read_to_end(&mut encrypted)?;

    if encrypted.is_empty()
        || encrypted.len() as u64 > MAX_BLOB
    {
        return Err(invalid_data());
    }

    let decrypted = unprotect(&encrypted)?;

    let password = String::from_utf8(decrypted)
        .map_err(|_| invalid_data())?;

    if !valid_password(&password) {
        return Err(invalid_data());
    }

    Ok(password)
}

pub fn save(
    path: &Path,
    password: &str,
    replace: bool,
) -> io::Result<()> {
    if !valid_password(password) {
        return Err(invalid_data());
    }

    let encrypted = protect(password.as_bytes())?;

    if encrypted.len() as u64 > MAX_BLOB {
        return Err(invalid_data());
    }

    let verified = unprotect(&encrypted)?;

    if verified != password.as_bytes() {
        return Err(invalid_data());
    }

    let parent = path.parent()
        .ok_or_else(invalid_data)?;

    let suffix = generate_password()
        .map_err(|_| invalid_data())?;

    let temporary = parent.join(
        format!(".rogoremote-{}.tmp", suffix)
    );

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;

    let written = (|| -> io::Result<()> {
        file.write_all(&encrypted)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    let result = written.and_then(|_| {
        let restored = load(&temporary)?;

        if restored != password {
            return Err(invalid_data());
        }

        let from: Vec<u16> = temporary.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();

        let to: Vec<u16> = path.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();

        let mut flags = MOVEFILE_WRITE_THROUGH;

        if replace {
            flags |= MOVEFILE_REPLACE_EXISTING;
        }

        let moved = unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                flags,
            )
        };

        if moved == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    });

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }

    result
}
