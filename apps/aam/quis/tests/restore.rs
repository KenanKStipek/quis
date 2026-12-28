mod client;

use client::Sandbox;

fn write_map(sb: &Sandbox, body: &str) -> std::path::PathBuf {
    let path = sb.dir.path().join("map.json");
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn restores_stdin_text_from_a_map_file_and_warns_on_stderr() {
    let sb = Sandbox::new();
    let map = write_map(
        &sb,
        "{\"SECRET_1\":\"sk-test-CANARY-1\",\"EMAIL_1\":\"jane@example.com\"}",
    );
    let run = sb.run(
        &["restore", "--map", map.to_str().unwrap()],
        Some("Use SECRET_1 and mail EMAIL_1. SECRET_10 stays; XSECRET_1 stays.\n"),
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        run.stdout,
        "Use sk-test-CANARY-1 and mail jane@example.com. SECRET_10 stays; XSECRET_1 stays.\n"
    );
    assert!(run.stderr.contains("holds the real values"), "{}", run.stderr);
    assert!(run.stderr.contains("map.json"));
    assert!(!run.stderr.contains("CANARY") && !run.stderr.contains("jane@example.com"));
}

#[test]
fn accepts_a_whole_raw_api_verdict_as_the_map() {
    let sb = Sandbox::new();
    let map = write_map(
        &sb,
        "{\"action\":\"obfuscate\",\"output_prompt\":\"x\",\"obfuscation_map\":{\"PERSON_1\":\"Ada\"}}",
    );
    let run = sb.run(
        &["restore", "--map", map.to_str().unwrap()],
        Some("Hi PERSON_1's team"),
    );
    assert_eq!(run.stdout, "Hi Ada's team");
}

#[test]
fn restores_a_file_argument_and_leaves_unmapped_text_alone() {
    let sb = Sandbox::new();
    let map = write_map(&sb, "{\"SECRET_1\":\"x\"}");
    let text = sb.dir.path().join("reply.txt");
    std::fs::write(&text, "SECRET_1 SECRET_2\n").unwrap();
    let run = sb.run(
        &[
            "restore",
            "--map",
            map.to_str().unwrap(),
            text.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(run.stdout, "x SECRET_2\n");
}

#[test]
fn map_problems_are_usage_errors_that_never_echo_the_file() {
    let sb = Sandbox::new();
    let missing = sb.dir.path().join("nope.json");
    assert_eq!(
        sb.run(&["restore", "--map", missing.to_str().unwrap()], Some("x"))
            .code,
        11
    );
    let bad = write_map(&sb, "not json sk-test-CANARY-bad");
    let run = sb.run(&["restore", "--map", bad.to_str().unwrap()], Some("x"));
    assert_eq!(run.code, 11);
    assert!(!run.stderr.contains("CANARY"));
    // Neither flag, or both, is a usage error.
    assert_eq!(sb.run(&["restore"], Some("x")).code, 11);
    assert_eq!(
        sb.run(&["restore", "--map", "a", "--map-fd", "3"], Some("x"))
            .code,
        11
    );
    assert_eq!(sb.run(&["restore", "--map-fd", "1"], Some("x")).code, 11);
}

#[cfg(unix)]
#[test]
fn map_fd_reads_a_pipe_without_the_disk_warning() {
    use std::os::fd::AsRawFd;
    let sb = Sandbox::new();
    // Hand the child a pipe on fd 3 that already holds the map.
    let (mut reader, writer) = {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        use std::os::fd::FromRawFd;
        unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    };
    {
        use std::io::Write;
        let mut w = writer;
        w.write_all(b"{\"SECRET_1\":\"sk-test-CANARY-fd\"}")
            .unwrap();
    }
    let read_fd = reader.as_raw_fd();
    let mut cmd = sb.command();
    cmd.args(["restore", "--map-fd", "3"]);
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(read_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let run = client::finish(cmd, Some("key=SECRET_1"));
    let _ = &mut reader;
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "key=sk-test-CANARY-fd");
    assert!(
        run.stderr.is_empty(),
        "a pipe is not a map on disk: {}",
        run.stderr
    );
}

#[test]
fn a_closed_map_fd_is_a_usage_error() {
    let sb = Sandbox::new();
    let run = sb.run(&["restore", "--map-fd", "77"], Some("x"));
    assert_eq!(run.code, 11);
    assert!(run.stderr.contains("not open"), "{}", run.stderr);
}

#[cfg(unix)]
#[test]
fn a_pipe_named_by_path_is_not_a_map_on_disk() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    let sb = Sandbox::new();
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (reader, mut writer) = unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    };
    std::io::Write::write_all(&mut writer, b"{\"SECRET_1\":\"sk-test-CANARY-p\"}").unwrap();
    drop(writer);
    let read_fd = reader.as_raw_fd();
    let mut cmd = sb.command();
    cmd.args(["restore", "--map", "/dev/fd/3"]);
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(read_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let run = client::finish(cmd, Some("k=SECRET_1"));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "k=sk-test-CANARY-p");
    assert!(run.stderr.is_empty(), "{}", run.stderr);
    drop(reader);
}

/// A pipe is restored as it streams (aam-core's StreamRestorer): text comes
/// out before the input ends, only a possible placeholder prefix is held back.
#[test]
fn a_pipe_is_restored_before_it_closes() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let sb = Sandbox::new();
    let map = write_map(&sb, "{\"SECRET_1\":\"sk-test-CANARY-s\"}");
    let mut child = sb
        .command()
        .args(["restore", "--map", map.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all("key=SECRET_1 é\nSECRET_".as_bytes()).unwrap();
    stdin.flush().unwrap();
    // The first line arrives while stdin is still open.
    let (tx, rx) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut lines = BufReader::new(stdout);
        let mut first = String::new();
        lines.read_line(&mut first).unwrap();
        tx.send(first).unwrap();
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut lines, &mut rest).unwrap();
        rest
    });
    let first = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the first line was held until the input closed");
    assert_eq!(first, "key=sk-test-CANARY-s é\n");
    stdin.write_all(b"1 done").unwrap();
    drop(stdin);
    assert_eq!(reader.join().unwrap(), "sk-test-CANARY-s done");
    assert!(child.wait().unwrap().success());
}

#[test]
fn input_that_is_not_utf8_is_a_usage_error() {
    let sb = Sandbox::new();
    let map = write_map(&sb, "{\"SECRET_1\":\"x\"}");
    let text = sb.dir.path().join("reply.bin");
    std::fs::write(&text, b"SECRET_1 \xff\xfe").unwrap();
    let run = sb.run(&["restore", "--map", map.to_str().unwrap(), text.to_str().unwrap()], None);
    assert_eq!(run.code, 11);
    assert!(run.stderr.contains("not valid UTF-8"), "{}", run.stderr);
}
