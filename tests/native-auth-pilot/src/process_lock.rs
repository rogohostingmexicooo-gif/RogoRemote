use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

pub struct ProcessLock {
    file: File,
}

impl ProcessLock {
    pub fn acquire(
        path: &Path,
        timeout: Duration,
    ) -> io::Result<Self> {
        let file = open_lock(path)?;
        let start = Instant::now();

        loop {
            match try_lock(&file) {
                Ok(true) => return Ok(Self { file }),
                Ok(false) => {},
                Err(e) => return Err(e),
            }

            if start.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Credential storage busy",
                ));
            }

            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(target_os = "macos")]
fn open_lock(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{
        MetadataExt, OpenOptionsExt
    };

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Missing lock directory",
        )
    })?;

    let m = std::fs::symlink_metadata(parent)?;
    let uid = unsafe { libc::geteuid() };

    if !m.is_dir()
        || m.uid() != uid
        || m.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe lock directory",
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(
            libc::O_NOFOLLOW | libc::O_CLOEXEC
        )
        .open(path)?;

    let m = file.metadata()?;

    if !m.is_file()
        || m.uid() != uid
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe lock file",
        ));
    }

    Ok(file)
}

#[cfg(target_os = "macos")]
fn try_lock(file: &File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;

    let result = unsafe {
        libc::flock(
            file.as_raw_fd(),
            libc::LOCK_EX | libc::LOCK_NB,
        )
    };

    if result == 0 {
        return Ok(true);
    }

    let e = io::Error::last_os_error();

    if e.kind() == io::ErrorKind::WouldBlock
        || e.kind() == io::ErrorKind::Interrupted
    {
        Ok(false)
    } else {
        Err(e)
    }
}

#[cfg(windows)]
fn open_lock(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use winapi::um::winnt::{
        FILE_SHARE_READ, FILE_SHARE_WRITE
    };

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(
            FILE_SHARE_READ | FILE_SHARE_WRITE
        )
        .open(path)?;

    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid lock file",
        ));
    }

    Ok(file)
}

#[cfg(windows)]
fn try_lock(file: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use winapi::shared::winerror::ERROR_LOCK_VIOLATION;
    use winapi::um::fileapi::LockFileEx;
    use winapi::um::minwinbase::OVERLAPPED;

    let mut offset: OVERLAPPED =
        unsafe { std::mem::zeroed() };

    let result = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            0x00000002 | 0x00000001,
            0,
            1,
            0,
            &mut offset,
        )
    };

    if result != 0 {
        return Ok(true);
    }

    let e = io::Error::last_os_error();

    if e.raw_os_error()
        == Some(ERROR_LOCK_VIOLATION as i32)
    {
        Ok(false)
    } else {
        Err(e)
    }
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(
                    self.file.as_raw_fd(),
                    libc::LOCK_UN,
                );
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use winapi::um::fileapi::UnlockFileEx;
            use winapi::um::minwinbase::OVERLAPPED;

            let mut offset: OVERLAPPED =
                unsafe { std::mem::zeroed() };

            unsafe {
                UnlockFileEx(
                    self.file.as_raw_handle() as _,
                    0,
                    1,
                    0,
                    &mut offset,
                );
            }
        }
    }
}
