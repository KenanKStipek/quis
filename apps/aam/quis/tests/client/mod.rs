//! Shared helpers for the integration tests: run the real `quis` binary in a
//! sandbox HOME/XDG so no test ever reads or writes the real `~/.config`.

#![allow(dead_code)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub struct Sandbox {
    pub dir: tempfile::TempDir,
}

pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Sandbox {
    pub fn new() -> Self {
        Sandbox {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn xdg(&self) -> std::path::PathBuf {
        self.dir.path().join("xdg")
    }

    pub fn credentials_file(&self) -> std::path::PathBuf {
        self.xdg().join("quis").join("credentials")
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_quis"));
        cmd.env_clear().env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_CONFIG_HOME", self.xdg())
            .env("PATH", std::env::var("PATH").unwrap_or_default());
        cmd
    }

    pub fn run(&self, args: &[&str], stdin: Option<&str>) -> Run {
        self.run_with(args, stdin, &[])
    }

    pub fn run_with(&self, args: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Run {
        let mut cmd = self.command();
        cmd.args(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        finish(cmd, stdin)
    }
}

pub fn finish(mut cmd: Command, stdin: Option<&str>) -> Run {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(text) = stdin {
            // The child may exit before reading everything; ignore EPIPE.
            let _ = pipe.write_all(text.as_bytes());
        }
    }
    let Output {
        status,
        stdout,
        stderr,
    } = child.wait_with_output().unwrap();
    Run {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

pub mod mock;
