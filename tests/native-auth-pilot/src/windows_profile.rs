use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::null_mut;

use winapi::um::handleapi::CloseHandle;
use winapi::um::processthreadsapi::{
    GetCurrentProcess,
    OpenProcessToken,
};
use winapi::um::userenv::GetUserProfileDirectoryW;
use winapi::um::winnt::{HANDLE, TOKEN_QUERY};

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn current_profile() -> io::Result<PathBuf> {
    let mut raw = null_mut();

    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut raw,
        )
    };

    if opened == 0 {
        return Err(io::Error::last_os_error());
    }

    let token = Token(raw);
    let mut size = 0u32;

    unsafe {
        GetUserProfileDirectoryW(
            token.0,
            null_mut(),
            &mut size,
        );
    }

    if size == 0 || size > 32768 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows profile unavailable",
        ));
    }

    let mut buffer = vec![0u16; size as usize];

    let result = unsafe {
        GetUserProfileDirectoryW(
            token.0,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };

    if result == 0 {
        return Err(io::Error::last_os_error());
    }

    let end = buffer.iter()
        .position(|&c| c == 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid profile path",
            )
        })?;

    let profile = PathBuf::from(
        OsString::from_wide(&buffer[..end])
    );

    if !profile.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Profile path is not absolute",
        ));
    }

    Ok(profile)
}

pub fn access_directory() -> io::Result<PathBuf> {
    Ok(
        current_profile()?
            .join("AppData")
            .join("Local")
            .join("RogoRemote-AccessPilot-v1091")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_profile_is_absolute() {
        assert!(current_profile().unwrap().is_absolute());
    }

    #[test]
    fn access_directory_is_profile_scoped() {
        let profile = current_profile().unwrap();
        let directory = access_directory().unwrap();

        assert!(directory.starts_with(profile));

        assert_eq!(
            directory.file_name().unwrap(),
            "RogoRemote-AccessPilot-v1091"
        );
    }
}
