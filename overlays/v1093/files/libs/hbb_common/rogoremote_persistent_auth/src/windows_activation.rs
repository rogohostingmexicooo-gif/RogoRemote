use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use winapi::shared::sddl::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SDDL_REVISION_1,
};
use winapi::um::accctrl::SE_FILE_OBJECT;
use winapi::um::fileapi::CreateDirectoryW;
use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
use winapi::um::aclapi::GetSecurityInfo;
use winapi::um::handleapi::CloseHandle;
use winapi::um::processthreadsapi::{
    GetCurrentProcess, OpenProcessToken,
};
use winapi::um::securitybaseapi::{
    EqualSid, GetAce, GetTokenInformation, IsWellKnownSid,
};
use winapi::um::winbase::{
    LocalFree, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT,
};
use winapi::um::winnt::*;

const MARKER: &[u8] =
    b"ROGOREMOTE_PERSISTENT_ACCESS_PILOT_V1091\n";

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Persistent access directory rejected",
    )
}

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0 as _);
        }
    }
}

struct CurrentSid(Vec<usize>);

impl CurrentSid {
    fn load() -> io::Result<Self> {
        let mut raw = null_mut();

        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &mut raw,
            )
        } == 0 {
            return Err(io::Error::last_os_error());
        }

        let token = Token(raw);
        let mut size = 0u32;

        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                null_mut(),
                0,
                &mut size,
            );
        }

        if size == 0 || size > 65536 {
            return Err(denied());
        }

        let word = std::mem::size_of::<usize>();

        let mut buffer =
            vec![0usize; (size as usize + word - 1) / word];

        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        } == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self(buffer))
    }

    fn sid(&self) -> PSID {
        unsafe {
            (*(self.0.as_ptr() as *const TOKEN_USER))
                .User.Sid
        }
    }

    fn trusted(&self, sid: PSID) -> bool {
        if sid.is_null() {
            return false;
        }

        unsafe {
            EqualSid(self.sid(), sid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(
                    sid,
                    WinBuiltinAdministratorsSid,
                ) != 0
        }
    }
}

fn check_acl(
    file: &File,
    current: &CurrentSid,
    private: bool,
) -> io::Result<()> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();

    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };

    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }

    let _descriptor = SecurityDescriptor(descriptor);

    if dacl.is_null() || !current.trusted(owner) {
        return Err(denied());
    }

    let dangerous = GENERIC_ALL
        | GENERIC_WRITE
        | WRITE_DAC
        | WRITE_OWNER
        | DELETE
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD;

    for index in 0..unsafe { (*dacl).AceCount } as u32 {
        let mut ace = null_mut();

        if unsafe {
            GetAce(dacl, index, &mut ace)
        } == 0 || ace.is_null() {
            return Err(denied());
        }

        let header = unsafe {
            &*(ace as *const ACE_HEADER)
        };

        if header.AceType == ACCESS_DENIED_ACE_TYPE as u8 {
            continue;
        }

        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
            return Err(denied());
        }

        let allowed = ace as *const ACCESS_ALLOWED_ACE;

        let sid = unsafe {
            std::ptr::addr_of!((*allowed).SidStart) as PSID
        };

        if current.trusted(sid) {
            continue;
        }

        if private {
            return Err(denied());
        }

        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
            continue;
        }

        if unsafe { (*allowed).Mask } & dangerous != 0 {
            return Err(denied());
        }
    }

    Ok(())
}

fn checked_open(
    path: &Path,
    directory: bool,
    current: &CurrentSid,
    private: bool,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(
            FILE_SHARE_READ
                | FILE_SHARE_WRITE
                | FILE_SHARE_DELETE
        )
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | FILE_FLAG_BACKUP_SEMANTICS
        )
        .open(path)?;

    let metadata = file.metadata()?;

    if metadata.file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(denied());
    }

    if directory && !metadata.is_dir() {
        return Err(denied());
    }

    if !directory && !metadata.is_file() {
        return Err(denied());
    }

    check_acl(&file, current, private)?;

    Ok(file)
}

fn validate_entries(directory: &Path, current: &CurrentSid) -> io::Result<()> {
    checked_open(directory, true, current, true)?;

    for entry in fs::read_dir(directory)? {
        let entry = entry?;

        checked_open(
            &entry.path(),
            false,
            current,
            true,
        )?;
    }

    Ok(())
}

fn validate_directory(directory: &Path, current: &CurrentSid) -> io::Result<()> {
    validate_entries(directory, current)?;
    let file = checked_open(
        &directory.join("enabled"),
        false,
        current,
        true,
    )?;

    let mut content = Vec::new();

    file.take(128).read_to_end(&mut content)?;

    if content != MARKER {
        return Err(denied());
    }

    Ok(())
}

// Do not enable permanent access in a machine/service account from the
// interactive GUI. Existing authorized V1092 credentials remain supported.
pub fn user_scope_supported() -> io::Result<bool> {
    let current = CurrentSid::load()?;
    Ok(unsafe {
        IsWellKnownSid(current.sid(), WinLocalSystemSid) == 0
            && IsWellKnownSid(current.sid(), WinLocalServiceSid) == 0
            && IsWellKnownSid(current.sid(), WinNetworkServiceSid) == 0
    })
}

fn check_parents(directory: &Path, current: &CurrentSid) -> io::Result<()> {
    let parent = directory.parent().ok_or_else(denied)?;
    for path in parent.ancestors() {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(denied());
        }
    }
    let profile = crate::windows_profile::current_profile()?;
    checked_open(&profile, true, current, false)?;
    checked_open(&profile.join("AppData"), true, current, false)?;
    checked_open(&profile.join("AppData").join("Local"), true, current, false)?;
    Ok(())
}

pub fn authorized_directory() -> io::Result<Option<PathBuf>> {
    let directory = crate::windows_profile::access_directory()?;
    match fs::symlink_metadata(directory.join("enabled")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => {},
    }
    let current = CurrentSid::load()?;
    check_parents(&directory, &current)?;
    validate_directory(&directory, &current)?;
    Ok(Some(directory))
}

// Construct a protected DACL for the process SID, SYSTEM and Administrators
// before creating the directory. Never change ACLs on an existing directory.
fn create_private_directory(directory: &Path, current: &CurrentSid) -> io::Result<()> {
    let mut sid_text: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(current.sid(), &mut sid_text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if sid_text.is_null() { return Err(denied()); }
    let _sid_buffer = SecurityDescriptor(sid_text.cast());
    let mut len = 0usize;
    while len < 256 && unsafe { *sid_text.add(len) } != 0 { len += 1; }
    if len == 0 || len == 256 { return Err(denied()); }
    let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_text, len) })
        .map_err(|_| denied())?;
    let sddl = format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(), u32::from(SDDL_REVISION_1), &mut descriptor, null_mut()
        )
    } == 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptor.is_null() { return Err(denied()); }
    let _descriptor = SecurityDescriptor(descriptor);
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let path: Vec<u16> = directory.as_os_str().encode_wide()
        .chain(std::iter::once(0)).collect();
    if unsafe { CreateDirectoryW(path.as_ptr(), &mut attrs) } == 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists { return Err(err); }
    }
    // The directory might have existed already. Validate, do not repair.
    checked_open(directory, true, current, true)?;
    Ok(())
}

fn prepare_directory(directory: &Path, current: &CurrentSid) -> io::Result<()> {
    create_private_directory(directory, current)?;
    validate_entries(directory, current)?;
    let marker = directory.join("enabled");
    match fs::symlink_metadata(&marker) {
        Ok(_) => return validate_directory(directory, current),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {},
        Err(e) => return Err(e),
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&marker)?;
    let written = file.write_all(MARKER).and_then(|_| file.sync_all());
    drop(file);
    let verified = written.and_then(|_| validate_directory(directory, current));
    if verified.is_err() {
        let _ = fs::remove_file(&marker);
    }
    verified
}

pub fn prepare_activation() -> io::Result<()> {
    if !user_scope_supported()? { return Err(denied()); }
    let directory = crate::windows_profile::access_directory()?;
    let current = CurrentSid::load()?;
    check_parents(&directory, &current)?;
    prepare_directory(&directory, &current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct TestDir(PathBuf);

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_directory() -> TestDir {
        let directory = TestDir(
            std::env::temp_dir().join(format!(
                "rogoremote-acl-test-{:016x}",
                rand::random::<u64>()
            ))
        );

        fs::create_dir(&directory.0).unwrap();

        let output = Command::new("whoami")
            .output()
            .unwrap();

        assert!(output.status.success());

        let user = String::from_utf8(output.stdout).unwrap();
        let grant = format!("{}:(OI)(CI)F", user.trim());

        let result = Command::new("icacls")
            .arg(&directory.0)
            .args([
                "/grant:r",
                grant.as_str(),
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ])
            .output()
            .unwrap();

        assert!(result.status.success());

        let result = Command::new("icacls")
            .arg(&directory.0)
            .args(["/inheritance:r"])
            .output()
            .unwrap();

        assert!(result.status.success());

        directory
    }

    #[test]
    fn native_opt_in_creates_private_marker_and_is_idempotent() {
        let dir = TestDir(std::env::temp_dir().join(format!(
            "rogoremote-opt-in-{:016x}", rand::random::<u64>()
        )));
        let current = CurrentSid::load().unwrap();
        prepare_directory(&dir.0, &current).unwrap();
        validate_directory(&dir.0, &current).unwrap();
        prepare_directory(&dir.0, &current).unwrap();
        assert_eq!(fs::read(dir.0.join("enabled")).unwrap(), MARKER);
    }

    #[test]
    fn native_opt_in_never_overwrites_bad_marker() {
        let dir = private_directory();
        fs::write(dir.0.join("enabled"), b"invalid").unwrap();
        let current = CurrentSid::load().unwrap();
        assert!(prepare_directory(&dir.0, &current).is_err());
        assert_eq!(fs::read(dir.0.join("enabled")).unwrap(), b"invalid");
    }

    #[test]
    fn native_opt_in_rejects_public_directory() {
        let dir = private_directory();
        let result = Command::new("icacls")
            .arg(&dir.0).args(["/grant:r", "*S-1-1-0:R"]).output().unwrap();
        assert!(result.status.success());
        let current = CurrentSid::load().unwrap();
        assert!(prepare_directory(&dir.0, &current).is_err());
        assert!(!dir.0.join("enabled").exists());
    }

    #[test]
    fn private_marker_accepted() {
        let dir = private_directory();

        fs::write(dir.0.join("enabled"), MARKER).unwrap();

        let current = CurrentSid::load().unwrap();

        validate_directory(&dir.0, &current).unwrap();
    }

    #[test]
    fn incorrect_marker_rejected() {
        let dir = private_directory();

        fs::write(dir.0.join("enabled"), b"invalid").unwrap();

        let current = CurrentSid::load().unwrap();

        assert!(
            validate_directory(&dir.0, &current).is_err()
        );
    }

    #[test]
    fn public_permissions_rejected() {
        let dir = private_directory();

        fs::write(dir.0.join("enabled"), MARKER).unwrap();

        let result = Command::new("icacls")
            .arg(dir.0.join("enabled"))
            .args(["/grant:r", "*S-1-1-0:R"])
            .output()
            .unwrap();

        assert!(result.status.success());

        let current = CurrentSid::load().unwrap();

        assert!(
            validate_directory(&dir.0, &current).is_err()
        );
    }
}
