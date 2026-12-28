//! `quis proxy --token-file PATH`: the daemon reads its session
//! token from a private file, so no token is ever placed in a service
//! definition, an argument or a log. A file others can read is refused, and
//! the base URLs the daemon prints elide the token.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const TOKEN: &str = "CANARYtokenfile0123456789abcdef0123";

fn write_token(path: &Path, token: &str, mode: u32) {
    std::fs::write(path, format!("{token}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn proxy(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
    c.arg("proxy").args(args).env_clear().env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0").env("HOME", home);
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

fn get(port: u16, path: &str) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn the_daemon_serves_under_the_file_s_token_and_never_prints_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("proxy-token");
    write_token(&file, TOKEN, 0o600);
    let mut child = proxy(dir.path(), &["--port", "0", "--token-file", file.to_str().unwrap()], &[])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut printed = String::new();
    let mut port = 0;
    for _ in 0..8 {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some(rest) = line.split("listening on 127.0.0.1:").nth(1) {
            port = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
        }
        printed.push_str(&line);
        if line.contains("never pass them as arguments") {
            break;
        }
    }
    assert_ne!(port, 0, "{printed}");
    let health = get(port, &format!("/{TOKEN}/_quis/health"));
    let wrong = get(port, "/CANARYwrong0123456789abcdef01234567/_quis/health");
    let _ = child.kill();
    let _ = child.wait();
    assert!(health.starts_with("HTTP/1.1 200") && health.contains("\"quis\""), "{health}");
    assert!(wrong.starts_with("HTTP/1.1 403"), "{wrong}");
    assert!(!printed.contains(TOKEN), "the token was printed:\n{printed}");
    assert!(printed.contains(&format!("http://127.0.0.1:{port}/<token>/anthropic")), "{printed}");
    assert!(printed.contains("token file"), "says where the token is: {printed}");
}

#[test]
fn a_token_file_others_can_read_or_a_bad_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("proxy-token");
    for (content, mode, why) in [
        (TOKEN, 0o644, "readable by others"),
        (TOKEN, 0o640, "readable by others"),
        ("short", 0o600, "at least 32 characters"),
        ("", 0o600, "at least 32 characters"),
    ] {
        write_token(&file, content, mode);
        let out = proxy(dir.path(), &["--port", "0", "--token-file", file.to_str().unwrap()], &[]).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(11), "{mode:o} {content:?}: {stderr}");
        assert!(stderr.contains(why), "{stderr}");
        assert!(!stderr.contains(TOKEN), "{stderr}");
    }
    // Missing, and a symlink.
    let missing = dir.path().join("nope");
    let out = proxy(dir.path(), &["--port", "0", "--token-file", missing.to_str().unwrap()], &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(11));
    write_token(&file, TOKEN, 0o600);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let out = proxy(dir.path(), &["--port", "0", "--token-file", link.to_str().unwrap()], &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(11));
    assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
    // A FIFO: refused without waiting for a writer.
    let fifo = dir.path().join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
    let started = std::time::Instant::now();
    // One that waits is let go after a minute, and has failed.
    let writer = fifo.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let _ = std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(writer);
    });
    let out = proxy(dir.path(), &["--port", "0", "--token-file", fifo.to_str().unwrap()], &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(11));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
    assert!(started.elapsed() < std::time::Duration::from_secs(55));
    // Not both: the file and QUIS_PROXY_TOKEN.
    let out = proxy(
        dir.path(),
        &["--port", "0", "--token-file", file.to_str().unwrap()],
        &[("QUIS_PROXY_TOKEN", "CANARYenv0123456789abcdef0123456789")],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(11));
    assert!(String::from_utf8_lossy(&out.stderr).contains("QUIS_PROXY_TOKEN"));
}
