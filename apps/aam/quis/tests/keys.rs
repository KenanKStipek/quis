//! Keys and tokens through the plugin as Claude Code's mod uses it, the sidecar of the built quis: what the model reads of
//! a file and a command's output, and that what it writes back holds every byte again. The keys are made up here: random
//! characters behind the letters that a provider's keys start with.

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

/// `n` made-up characters of `of`, always the same ones for the same `seed`.
fn made_up(seed: u64, n: usize, of: &str) -> String {
    let of = of.as_bytes();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            of[(x >> 16) as usize % of.len()] as char
        })
        .collect()
}

const LETTERS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const CAPITALS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &str = "0123456789abcdef";

#[test]
fn the_file_that_aws_gives_comes_back_byte_for_byte() {
    let (id, secret) = (format!("AKIA{}", made_up(1, 16, CAPITALS)), made_up(2, 40, LETTERS));
    let file = format!("Access key ID,Secret access key\r\n{id},{secret}\r\n");
    let mut s = Sidecar::start("");
    let shown = s.output(&file);
    assert_eq!(shown, "Access key ID,Secret access key\r\nSECRET_1,SECRET_2\r\n");
    assert_eq!(s.args("Write", json!({"file_path": "/w/keys.csv", "content": shown}))["content"], file);
    // The same secret in a sentence has the same name.
    let prompt = s.ask("judge_user", json!({"text": format!("My AWS secret access key is {secret}")}));
    assert_eq!(prompt["text"], "My AWS secret access key is SECRET_2", "{prompt}");
}

#[test]
fn a_service_accounts_file_comes_back_byte_for_byte() {
    let line = |seed| made_up(seed, 64, LETTERS);
    let key = format!("-----BEGIN PRIVATE {0}-----\\n{1}\\n{2}\\n-----END PRIVATE {0}-----", "KEY", line(3), line(4));
    let file = format!("{{\n  \"type\": \"service_account\",\n  \"private_key\": \"{key}\\n\",\n  \"token_uri\": \"https://oauth2.example/token\"\n}}\n");
    let mut s = Sidecar::start("");
    let shown = s.output(&file);
    assert_eq!(shown, file.replace(&key, "SECRET_1"));
    assert_eq!(s.args("Write", json!({"file_path": "/w/account.json", "content": shown}))["content"], file);
}

#[test]
fn keys_by_their_shape_and_beside_their_name() {
    let mut s = Sidecar::start("");
    for (i, key) in [
        format!("GOCSPX-{}", made_up(5, 28, LETTERS)),
        format!("npm_{}", made_up(6, 36, LETTERS)),
        format!("dop_v1_{}", made_up(7, 64, HEX)),
        format!("glsa_{}_{}", made_up(8, 32, LETTERS), made_up(9, 8, HEX)),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(s.output(&format!("use {key}, please")), format!("use SECRET_{}, please", i + 1));
    }
    let key = made_up(10, 32, HEX);
    for text in ["My Datadog API key is KEY.", "| API key | KEY |", "curl --token KEY https://api.example.com", "name,api_key\nacme,KEY\n"] {
        assert_eq!(s.output(&text.replace("KEY", &key)), text.replace("KEY", "SECRET_5"));
    }
    // What anyone may see, and what is no key.
    for text in [format!("pk_live_{}", made_up(11, 24, LETTERS)), format!("commit {}", made_up(12, 40, HEX)), "An API key is required.".to_string()] {
        assert_eq!(s.output(&text), text);
    }
}
