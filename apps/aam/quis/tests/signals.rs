//! SIGINT is forwarded to the child only when quis is not the terminal's
//! foreground process group. When it is, the terminal already delivered ^C to
//! the whole group (child included); forwarding would deliver it twice.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

mod pty;

/// It ends by itself after a minute, should nobody stop it.
const SCRIPT: &str = "trap 'echo got-int; exit 42' INT; trap 'exit 43' TERM; echo ready; i=0; while [ $i -lt 1200 ]; do i=$((i+1)); sleep 0.05; done";

/// `quis run -- sh -c SCRIPT` in a new session; with `tty`, a fresh pty is its
/// controlling terminal and quis's group is that terminal's foreground group.
/// Stdin is /dev/null either way (the old rule forwarded whenever stdin was
/// not a terminal).
fn spawn(tty: bool) -> (pty::Ends, BufReader<std::process::ChildStdout>, Option<(File, OwnedFd)>, tempfile::TempDir) {
    let terminal = tty.then(pty::open);
    // A HOME of its own (the caller keeps it for the test's life), so judgment memory, on by
    // default for `quis run`, never leaves its key in the shared temporary directory.
    let home_dir = tempfile::tempdir().unwrap();
    let home = home_dir.path().to_path_buf();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quis"));
    cmd.args(["run", "--", "sh", "-c", SCRIPT])
        .env("HOME", home)
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let slave = terminal.as_ref().map(|(_, slave)| slave.as_raw_fd());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = slave {
                if libc::ioctl(fd, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = pty::Ends(cmd.spawn().unwrap());
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    (child, out, terminal, home_dir)
}

fn rest(out: &mut BufReader<std::process::ChildStdout>) -> String {
    let mut s = String::new();
    std::io::Read::read_to_string(out, &mut s).unwrap();
    s
}

#[test]
fn sigint_is_not_forwarded_when_quis_is_the_terminal_foreground_group() {
    let (mut child, mut out, _terminal, _home) = spawn(true);
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    std::thread::sleep(Duration::from_millis(400));
    assert!(child.try_wait().unwrap().is_none(), "quis or its child exited on a SIGINT it should not forward");
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(43), "SIGTERM is always forwarded");
    assert!(!rest(&mut out).contains("got-int"));
}

#[test]
fn sigint_is_forwarded_without_a_controlling_terminal() {
    let (mut child, mut out, _, _home) = spawn(false);
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(42));
    assert!(rest(&mut out).contains("got-int"));
}
