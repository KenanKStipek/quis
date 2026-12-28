//! A terminal of a test's own, and a program on it that ends with the test.
#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Child;
use std::sync::Mutex;

/// A new terminal: the person's side of it, and the program's. No program that a test starts has either of them, but for the
/// streams it is given: std opens every file so that none does, from its first moment on. (`openpty` doesn't. A program that has
/// the person's side of its own terminal keeps it open, and waits there for ever once the test is gone.)
pub fn open() -> (File, OwnedFd) {
    /// `ptsname` has one place for all its answers.
    static NAME: Mutex<()> = Mutex::new(());
    let side = |path: &str| OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY).open(path).unwrap();
    let person = side("/dev/ptmx");
    let name = {
        let _one = NAME.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the descriptor is a terminal's that is open here, and the name is copied before anybody asks for another.
        unsafe {
            assert!(libc::grantpt(person.as_raw_fd()) == 0 && libc::unlockpt(person.as_raw_fd()) == 0);
            let name = libc::ptsname(person.as_raw_fd());
            assert!(!name.is_null());
            std::ffi::CStr::from_ptr(name).to_str().unwrap().to_string()
        }
    };
    let program = side(&name);
    (person, program.into())
}

/// A program that a test started: it ends with the test, however the test ends.
pub struct Ends(pub Child);

impl std::ops::Deref for Ends {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for Ends {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for Ends {
    fn drop(&mut self) {
        // One that has been waited for is left alone: its number may be another's by now.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
