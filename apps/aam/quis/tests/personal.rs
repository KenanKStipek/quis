//! Personal numbers through the plugin as Claude Code's mod uses it, the sidecar of the built quis: what the model reads of
//! a file and a command's output, and that what it writes back holds every byte again. The people and numbers are made up.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

struct Sidecar {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    n: u64,
    _home: tempfile::TempDir,
}

impl Sidecar {
    fn start(config: &str) -> Sidecar {
        let home = tempfile::tempdir().unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = home.path().join("config.yaml");
        std::fs::write(&file, config).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_quis"))
            .arg("sidecar")
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("QUIS_CONFIG", &file)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        // Its first line says that it is ready.
        stdout.read_line(&mut String::new()).unwrap();
        let mut sidecar = Sidecar { stdin: child.stdin.take().unwrap(), stdout, child, n: 0, _home: home };
        sidecar.ask("begin", json!({"session": "s"}));
        sidecar
    }

    fn ask(&mut self, op: &str, body: Value) -> Value {
        self.n += 1;
        let mut message = json!({"v": 2, "id": self.n, "op": op, "deadline_ms": 60_000});
        message.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        writeln!(self.stdin, "{message}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// What the model reads of a command's output.
    fn output(&mut self, text: &str) -> String {
        let answer = self.ask("obfuscate_tool_result", json!({"tool": "Bash", "result": {"stdout": text, "stderr": "", "interrupted": false, "isImage": false}}));
        answer["result"]["stdout"].as_str().unwrap_or(text).to_string()
    }

    /// The arguments a call runs with.
    fn args(&mut self, tool: &str, args: Value) -> Value {
        self.ask("restore_tool_args", json!({"tool": tool, "args": args}))["args"].clone()
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const EXPORT: &str = "name,ssn,dob\r\nJane Roe,219099999,1987-04-12\r\nJohn Doe,078051120,1990-11-03\r\n";

#[test]
fn an_export_comes_back_byte_for_byte() {
    let mut s = Sidecar::start("");
    let shown = s.output(EXPORT);
    assert_eq!(shown, "name,ssn,dob\r\nJane Roe,SSN_1,DOB_1\r\nJohn Doe,SSN_2,DOB_2\r\n");
    assert_eq!(s.args("Write", json!({"file_path": "/w/staff.csv", "content": shown}))["content"], EXPORT);
    // The same number, written another way, in a prompt: as typed, so a name of its own.
    let prompt = s.ask("judge_user", json!({"text": "why was 219-09-9999 refused?"}));
    assert_eq!(prompt["text"], "why was SSN_3 refused?", "{prompt}");
    assert_eq!(s.args("Bash", json!({"command": "grep SSN_1 staff.csv; grep SSN_3 log"}))["command"], "grep 219099999 staff.csv; grep 219-09-9999 log");
}

#[test]
fn a_kind_can_be_kept_out_of_tool_calls() {
    let mut s = Sidecar::start("restore:\n  categories: { SSN: prose_only }\n");
    assert_eq!(s.output(EXPORT), "name,ssn,dob\r\nJane Roe,SSN_1,DOB_1\r\nJohn Doe,SSN_2,DOB_2\r\n");
    let answer = s.ask("restore_tool_args", json!({"tool": "Bash", "args": {"command": "echo SSN_1 DOB_1"}}));
    assert!(!answer.to_string().contains("219099999"), "{answer}");
}
