//! `quis memory integration-key --protocol aam-jm-key/1 --dir <abs>`: the judgment-memory key for an
//! integration that can't make keychain-quiet's no-UI check itself (aam-pi, in Node). quis decides
//! where the key is (the Keychain only without a dialog, else its 0600 key file), reconciles the two,
//! and prints one line on stdout: `aam-jm-key/1 <keychain|file> <64 hex>`. Never the real Keychain
//! here: the off switch, or a stub `security` (`QUIS_TEST_SECURITY_PROGRAM`, debug builds only).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PROTOCOL: &str = "aam-jm-key/1";

struct Scratch {
    root: tempfile::TempDir,
}

impl Scratch {
    fn new() -> Scratch {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("home/tmp")).unwrap();
        Scratch { root }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn store(&self) -> PathBuf {
        self.root.path().join("judgments")
    }

    /// A tripwire `security`: every run logged; it answers as `security` does under a scratch `HOME`.
    fn tripwire(&self) -> (PathBuf, PathBuf) {
        let program = self.root.path().join("security");
        let log = self.root.path().join("security.log");
        std::fs::write(&program, format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 1\n", log.display())).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (program, log)
    }

    /// A stub `security` with a usable default keychain, the item kept in a file.
    fn keychain_stub(&self) -> (PathBuf, PathBuf) {
        let program = self.root.path().join("security-usable");
        let item = self.root.path().join("item");
        let keychain = self.root.path().join("login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nitem='{item}'\ncase \"$1\" in\n\
                 default-keychain) printf '    \"%s\"\\n' '{keychain}';;\n\
                 -i) read -r cmd a acct s svc w hex kc; printf %s \"$hex\" > \"$item\";;\n\
                 find-generic-password) [ -f \"$item\" ] || exit 44; if [ \"$6\" = -w ]; then cat \"$item\"; echo; fi;;\n\
                 delete-generic-password) [ -f \"$item\" ] || exit 44; rm \"$item\";;\n\
                 *) exit 1;;\nesac\n",
                item = item.display(),
                keychain = keychain.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (program, item)
    }

    fn quis(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
        c.args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("TMPDIR", self.home().join("tmp"))
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// `quis memory integration-key` for `dir`: (exit code, stdout, stderr).
    fn key(&self, protocol: &str, dir: &Path, env: &[(&str, &str)]) -> (i32, String, String) {
        let out = self.quis(&["memory", "integration-key", "--protocol", protocol, "--dir", dir.to_str().unwrap()], env).output().unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8(out.stdout).unwrap(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The reply's (place, hex), checked against the protocol's form.
fn reply(out: &str) -> (String, String) {
    let line = out.strip_suffix('\n').unwrap_or_else(|| panic!("one line: {out:?}"));
    assert!(!line.contains('\n'), "one line: {out:?}");
    let parts: Vec<&str> = line.split(' ').collect();
    assert_eq!(parts.len(), 3, "{out:?}");
    assert_eq!(parts[0], PROTOCOL);
    assert!(parts[1] == "keychain" || parts[1] == "file", "{out:?}");
    assert!(parts[2].len() == 64 && parts[2].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{out:?}");
    (parts[1].to_string(), parts[2].to_string())
}

#[test]
fn with_the_off_switch_the_key_is_quis_s_key_file_printed_in_the_protocol() {
    let s = Scratch::new();
    let (tripwire, log) = s.tripwire();
    let env = [("QUIS_TEST_SECURITY_PROGRAM", tripwire.to_str().unwrap())];
    let (code, out, err) = s.key(PROTOCOL, &s.store(), &env);
    assert_eq!(code, 0, "{err}");
    let (place, key) = reply(&out);
    assert_eq!(place, "file");
    let file = std::fs::read(s.store().join("key")).unwrap();
    assert_eq!(hex(&file), key);
    assert_eq!(std::fs::metadata(s.store()).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(s.store().join("key")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!err.contains(&key), "the key on stderr");
    // Asked again: the same key.
    let (code, again, _) = s.key(PROTOCOL, &s.store(), &env);
    assert_eq!((code, reply(&again).1), (0, key));
    assert!(!log.exists(), "security ran with the off switch: {:?}", std::fs::read_to_string(&log));
}

#[test]
fn it_is_the_key_quis_itself_uses() {
    let s = Scratch::new();
    // quis makes the key for its own store first (quis memory status opens none; the sidecar would):
    // here the subcommand makes it, then a second process of quis's (status) sees the same file.
    let (_, out, _) = s.key(PROTOCOL, &s.store(), &[]);
    let (_, key) = reply(&out);
    let status = s.quis(&["memory", "status"], &[("QUIS_JUDGMENT_MEMORY_DIR", s.store().to_str().unwrap())]).output().unwrap();
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(status.contains("Key: in a file in that folder that only you can read."), "{status}");
    assert_eq!(hex(&std::fs::read(s.store().join("key")).unwrap()), key);
}

#[test]
fn with_a_usable_keychain_the_key_is_there_and_a_key_file_moves_into_it() {
    let s = Scratch::new();
    let (stub, item) = s.keychain_stub();
    let usable = [("QUIS_TEST_SECURITY_PROGRAM", stub.to_str().unwrap()), ("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "1")];
    // A key file from a session without the Keychain (an integration's fallback) moves into it.
    let (_, out, _) = s.key(PROTOCOL, &s.store(), &[]);
    let (_, file_key) = reply(&out);
    let (code, out, err) = s.key(PROTOCOL, &s.store(), &usable);
    assert_eq!(code, 0, "{err}");
    assert_eq!(reply(&out), ("keychain".to_string(), file_key.clone()), "the same key, now in the Keychain");
    assert_eq!(std::fs::read_to_string(&item).unwrap(), file_key);
    assert!(!s.store().join("key").exists(), "moved");
    // A key file left beside the Keychain's key is removed; the Keychain's key wins.
    std::fs::write(s.store().join("key"), [7u8; 32]).unwrap();
    std::fs::set_permissions(s.store().join("key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let (_, out, _) = s.key(PROTOCOL, &s.store(), &usable);
    assert_eq!(reply(&out), ("keychain".to_string(), file_key));
    assert!(!s.store().join("key").exists(), "removed");
}

#[test]
fn another_protocol_a_relative_or_shared_directory_get_nothing_on_stdout() {
    let s = Scratch::new();
    let (code, out, err) = s.key("aam-jm-key/2", &s.store(), &[]);
    assert_ne!(code, 0);
    assert_eq!(out, "");
    assert!(err.contains(PROTOCOL), "{err}");
    assert!(!s.store().exists(), "nothing made for another protocol");
    let (code, out, _) = s.key(PROTOCOL, Path::new("relative/judgments"), &[]);
    assert_ne!(code, 0);
    assert_eq!(out, "");
    let shared = s.root.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (code, out, err) = s.key(PROTOCOL, &shared, &[]);
    assert_ne!(code, 0);
    assert_eq!(out, "");
    assert!(err.contains("readable by others"), "{err}");
    assert_eq!(std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777, 0o755, "never chmodded");
    assert!(!shared.join("key").exists());
}

#[test]
fn it_is_hidden_and_its_protocol_is_in_the_binary() {
    let s = Scratch::new();
    let help = s.quis(&["memory", "--help"], &[]).output().unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("status") && !help.contains("integration-key"), "{help}");
    // An integration's byte check finds the protocol string in the binary before it runs it.
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_quis")).unwrap();
    assert!(bytes.windows(PROTOCOL.len()).any(|w| w == PROTOCOL.as_bytes()));
}

#[test]
fn memory_clear_deletes_pi_s_own_key_file_and_status_counts_pi() {
    let s = Scratch::new();
    let dir = s.store();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("pi.key"), [9u8; 32]).unwrap();
    std::fs::set_permissions(dir.join("pi.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(dir.join(format!("pi-{}.jm", "a".repeat(64))), b"").unwrap();
    let env = [("QUIS_JUDGMENT_MEMORY_DIR", dir.to_str().unwrap())];
    let status = s.quis(&["memory", "status"], &env).output().unwrap();
    let status = String::from_utf8_lossy(&status.stdout).into_owned();
    assert!(status.contains("(pi 1)"), "{status}");
    assert!(status.contains("pi has a key of its own there (pi.key)"), "{status}");
    assert!(status.contains("Codex and pi"), "{status}");
    let out = s.quis(&["memory", "clear"], &env).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!dir.join("pi.key").exists(), "pi's key file deleted");
    assert!(!dir.exists(), "the directory deleted once empty");
}
