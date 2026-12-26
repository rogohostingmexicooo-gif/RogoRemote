use std::io;
use std::ptr::null_mut;
use std::slice;

use winapi::um::dpapi::{
    CryptProtectData,
    CryptUnprotectData,
    CRYPTPROTECT_UI_FORBIDDEN,
};

use winapi::um::wincrypt::DATA_BLOB;

use winapi::um::winbase::LocalFree;

struct ProtectedBlob(DATA_BLOB);

impl Drop for ProtectedBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            unsafe {
                for i in 0..self.0.cbData as usize {
                    std::ptr::write_volatile(
                        self.0.pbData.add(i),
                        0,
                    );
                }

                LocalFree(self.0.pbData as _);
            }
        }
    }
}

fn transform(
    input: &[u8],
    encrypt: bool,
) -> io::Result<Vec<u8>> {
    if input.is_empty() || input.len() > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid input length",
        ));
    }

    let mut source = DATA_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };

    let mut output = ProtectedBlob(DATA_BLOB {
        cbData: 0,
        pbData: null_mut(),
    });

    let result = unsafe {
        if encrypt {
            CryptProtectData(
                &mut source,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        } else {
            CryptUnprotectData(
                &mut source,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
    };

    if result == 0 {
        return Err(io::Error::last_os_error());
    }

    if output.0.pbData.is_null()
        || output.0.cbData == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Empty DPAPI result",
        ));
    }

    let bytes = unsafe {
        slice::from_raw_parts(
            output.0.pbData,
            output.0.cbData as usize,
        )
    };

    Ok(bytes.to_vec())
}

pub fn protect(input: &[u8]) -> io::Result<Vec<u8>> {
    transform(input, true)
}

pub fn unprotect(input: &[u8]) -> io::Result<Vec<u8>> {
    transform(input, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{
        generate_password,
        regenerate_password,
        valid_password,
    };

    #[test]
    fn encrypted_roundtrip() {
        let password = generate_password().unwrap();

        let encrypted =
            protect(password.as_bytes()).unwrap();

        assert_ne!(
            encrypted.as_slice(),
            password.as_bytes()
        );

        let decrypted = unprotect(&encrypted).unwrap();

        assert!(decrypted == password.as_bytes());
    }

    #[test]
    fn reject_corrupted_data() {
        let password = generate_password().unwrap();

        let mut encrypted =
            protect(password.as_bytes()).unwrap();

        let index = encrypted.len() / 2;

        encrypted[index] ^= 0xff;

        assert!(unprotect(&encrypted).is_err());
    }

    #[test]
    fn manual_regeneration() {
        let previous = generate_password().unwrap();

        let next =
            regenerate_password(&previous).unwrap();

        assert!(previous != next);
        assert!(valid_password(&next));

        let encrypted = protect(next.as_bytes()).unwrap();

        let restored = unprotect(&encrypted).unwrap();

        assert!(restored == next.as_bytes());
        assert!(restored != previous.as_bytes());
    }

    #[test]
    fn reject_empty_input() {
        assert!(protect(&[]).is_err());
        assert!(unprotect(&[]).is_err());
    }
}
