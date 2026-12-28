//! Inherited file descriptors (`restore --map-fd`, `judge --emit-map <fd>`).

use std::fs::File;

use crate::exit::CliError;

/// Duplicate descriptor `fd` (close-on-exec, number ≥ 3) into an owned `File`.
/// The original stays the caller's: a closed or invalid descriptor fails with
/// EBADF here instead of being adopted and closed under someone else.
#[cfg(unix)]
pub fn dup(fd: i32) -> Result<File, CliError> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: F_DUPFD_CLOEXEC either fails or returns a fresh descriptor that
    // nothing else owns.
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if new < 0 {
        return Err(CliError::Usage(format!("file descriptor {fd} is not open")));
    }
    // SAFETY: `new` is a valid descriptor we own exclusively.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(new) }))
}

#[cfg(not(unix))]
pub fn dup(_fd: i32) -> Result<File, CliError> {
    Err(CliError::Usage(
        "file descriptors are not supported on this platform".into(),
    ))
}

/// A regular file is "on disk"; a pipe or tty is not.
pub fn is_on_disk(file: &File) -> bool {
    file.metadata().map(|m| m.is_file()).unwrap_or(false)
}
