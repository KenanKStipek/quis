//! `quis login` on a real terminal (a pty): the key is never echoed, Ctrl-C
//! cancels at once and leaves echo back on, and every wait has a deadline so a
//! bug fails the test instead of hanging it.

#![cfg(unix)]

mod client;
mod pty;

use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Stdio;
use std::time::{Duration, Instant};

use client::Sandbox;

struct Pty {
    master: File,
    slave: OwnedFd,
    /// The process id of the login that sits at it.
    login: libc::pid_t,
}

impl Pty {
    /// Read whatever is available within `wait`; empty on timeout.
    fn read_some(&mut self, wait: Duration) -> Vec<u8> {
        let mut pfd = libc::pollfd {
            fd: self.master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, wait.as_millis() as i32) };
        if ready <= 0 {
            return Vec::new();
        }
        let mut buf = [0u8; 1024];
        let n = unsafe { libc::read(pfd.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return Vec::new();
        }
        buf[..n as usize].to_vec()
    }

    fn write(&self, bytes: &[u8]) {
        let n = unsafe { libc::write(self.master.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(n as usize, bytes.len());
    }

    fn echo_is_on(&self) -> bool {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &mut t) },
            0
        );
        t.c_lflag & libc::ECHO != 0
    }
}

struct Outcome {
    code: Option<i32>,
    terminal_output: String,
    echo_on_after: bool,
}

/// `quis login` on a terminal of its own.
fn start(sb: &Sandbox) -> (Pty, pty::Ends) {
    let (master, slave) = pty::open();
    let mut cmd = sb.command();
    cmd.arg("login")
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::null());
    let child = pty::Ends(cmd.spawn().unwrap());
    let login = child.id() as libc::pid_t;
    let pty = Pty {
        master,
        slave,
        login,
    };
    (pty, child)
}

/// Run `quis login` on a pty. `script` is called once the child is running; it
/// gets the pty and what has been printed so far.
fn login_on_pty(sb: &Sandbox, script: impl FnOnce(&mut Pty, &mut Vec<u8>)) -> Outcome {
    let (mut pty, mut child) = start(sb);
    let mut seen = Vec::new();
    script(&mut pty, &mut seen);

    let deadline = Instant::now() + Duration::from_secs(60);
    let code = loop {
        seen.extend(pty.read_some(Duration::from_millis(50)));
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        assert!(
            Instant::now() < deadline,
            "login hung; output so far: {:?}",
            String::from_utf8_lossy(&seen)
        );
    };
    seen.extend(pty.read_some(Duration::from_millis(50)));
    Outcome {
        code,
        terminal_output: String::from_utf8_lossy(&seen).into_owned(),
        echo_on_after: pty.echo_is_on(),
    }
}

/// Collect output until `needle` shows up (or fail at the deadline).
fn wait_for(pty: &mut Pty, seen: &mut Vec<u8>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !String::from_utf8_lossy(seen).contains(needle) {
        assert!(Instant::now() < deadline, "never saw {needle:?}");
        seen.extend(pty.read_some(Duration::from_millis(50)));
    }
}

#[test]
fn the_key_is_never_echoed_and_is_stored_0600() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"sk-test-CANARY-tty\n");
    });
    assert_eq!(out.code, Some(0), "{}", out.terminal_output);
    assert!(
        !out.terminal_output.contains("CANARY"),
        "{:?}",
        out.terminal_output
    );
    assert!(out.echo_on_after, "echo must be restored");
    let path = sb.credentials_file();
    assert!(client::read(&path).contains("sk-test-CANARY-tty"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn a_key_typed_ahead_of_the_prompt_is_not_lost() {
    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, _| pty.write(b"sk-test-CANARY-ahead\n"));
    assert_eq!(out.code, Some(0), "{}", out.terminal_output);
    assert!(client::read(&sb.credentials_file()).contains("sk-test-CANARY-ahead"));
}

#[test]
fn backspace_edits_and_ctrl_c_cancels_at_once() {
    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"sk-test-CANARY-typo\x7f\x7f\x7f\x7fok\n");
    });
    assert_eq!(out.code, Some(0));
    assert!(client::read(&sb.credentials_file()).contains("\"sk-test-CANARY-ok\""));

    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"sk-test-CANARY-half\x03");
    });
    assert_eq!(out.code, Some(11), "{}", out.terminal_output);
    assert!(out.terminal_output.contains("cancelled"));
    assert!(out.echo_on_after, "Ctrl-C must leave the terminal usable");
    assert!(!sb.credentials_file().exists());
    assert!(!out.terminal_output.contains("CANARY"));
}

#[test]
fn ctrl_d_on_an_empty_line_is_a_usage_error_not_a_hang() {
    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"\x04");
    });
    assert_eq!(out.code, Some(11), "{}", out.terminal_output);
    assert!(out.echo_on_after);
    assert!(!sb.credentials_file().exists());
}

#[test]
fn ctrl_u_clears_the_line() {
    let sb = Sandbox::new();
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"sk-test-CANARY-wrong\x15sk-test-CANARY-right\n");
    });
    assert_eq!(out.code, Some(0), "{}", out.terminal_output);
    let stored = client::read(&sb.credentials_file());
    assert!(stored.contains("\"sk-test-CANARY-right\""), "{stored}");
    assert!(!stored.contains("wrong"));
}

#[test]
fn a_control_byte_in_a_typed_key_is_a_usage_error_and_nothing_is_stored() {
    let sb = Sandbox::new();
    // An arrow key sends Esc [ A.
    let out = login_on_pty(&sb, |pty, seen| {
        wait_for(pty, seen, "isn't shown):");
        pty.write(b"sk-test-CANARY-arrow\x1b[A\n");
    });
    assert_eq!(out.code, Some(11), "{}", out.terminal_output);
    assert!(out.terminal_output.contains("control character"));
    assert!(out.echo_on_after);
    assert!(!sb.credentials_file().exists());
    assert!(!out.terminal_output.contains("CANARY"));
}

/// A test that fails leaves nothing behind: its `quis login` would wait for a key for ever.
#[test]
fn a_login_ends_with_the_test_that_started_it() {
    let sb = Sandbox::new();
    let mut login = 0;
    let test = std::panic::AssertUnwindSafe(|| {
        login_on_pty(&sb, |pty, seen| {
            wait_for(pty, seen, "isn't shown):");
            login = pty.login;
            panic!("a test that fails");
        })
    });
    assert!(std::panic::catch_unwind(test).is_err() && login != 0);
    // SAFETY: signal 0 only asks whether it is there.
    let runs = unsafe { libc::kill(login, 0) } == 0;
    assert!(!runs, "quis login ({login}) still runs");
}

/// The program at a terminal doesn't hold the person's side of it open: once they are gone it is told, and ends.
#[test]
fn a_login_whose_terminal_is_gone_ends() {
    let sb = Sandbox::new();
    let (mut pty, mut child) = start(&sb);
    wait_for(&mut pty, &mut Vec::new(), "isn't shown):");
    drop(pty);
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("it still waits at a terminal that is gone");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!sb.credentials_file().exists());
}
