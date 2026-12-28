//! `quis folder`: the one list quis changes in a config that is the user's. Every byte outside the
//! list stays, the file it replaces is kept, and what can't be changed safely isn't.

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

const CONFIG: &str = "\
# Mine. Don't touch.
fail_mode: closed   # never open

claude_code:
  # Where quis broke my work:
  exclude_dirs:
    - OLD      # the tests

custom_terms:
  - { value: \"Plover: Ridge\", category: BIRD }  # a bird
";

struct Home {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Home {
    /// A home with folders `src/old`, `src/shop/deep` and `src/a b`, and `config` (`OLD` is `src/old`).
    fn new(config: Option<&str>) -> Home {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        for dir in ["src/old", "src/shop/deep", "src/a b"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let home = Home { tmp, root };
        if let Some(config) = config {
            fs::create_dir_all(home.config().parent().unwrap()).unwrap();
            fs::write(home.config(), home.text(config)).unwrap();
        }
        home
    }

    fn text(&self, config: &str) -> String {
        config.replace("OLD", &self.at("src/old"))
    }

    fn config(&self) -> PathBuf {
        self.root.join(".config/quis/config.yaml")
    }

    fn at(&self, dir: &str) -> String {
        self.root.join(dir).display().to_string()
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_quis"))
            .arg("folder")
            .args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", &self.root)
            .current_dir(self.root.join("src"))
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (code, out, err) = self.run(&[args, &["--json"]].concat());
        assert_eq!(err, "");
        (code, serde_json::from_str(&out).unwrap())
    }

    fn now(&self) -> String {
        fs::read_to_string(self.config()).unwrap()
    }

    /// The other files beside the config, and what they hold.
    fn beside(&self) -> Vec<(String, String)> {
        beside(&self.config())
    }
}

fn beside(config: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(config.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path() != config)
        .map(|e| (e.file_name().into_string().unwrap(), fs::read_to_string(e.path()).unwrap_or_default()))
        .collect();
    out.sort();
    out
}

/// The keys the shared vectors show for a command's answer.
fn keys(command: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/activity.json");
    let vectors: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let mut keys: Vec<String> = vectors["commands"][command].as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

fn has_keys_of(answer: &Value, command: &str) {
    let mut got: Vec<String> = answer.as_object().unwrap().keys().cloned().collect();
    got.sort();
    assert_eq!(got, keys(command), "{answer}");
}

#[test]
fn off_and_on_again() {
    let home = Home::new(Some(CONFIG));
    fs::set_permissions(home.config(), fs::Permissions::from_mode(0o640)).unwrap();
    let before = home.now();
    let (code, answer) = home.json(&["list"]);
    assert_eq!((code, &answer), (0, &json!({"v": 1, "ok": true, "dirs": [home.at("src/old")]})));
    has_keys_of(&answer, "folder_list");

    let (code, answer) = home.json(&["off", &home.at("src/shop")]);
    assert_eq!(code, 0, "{answer}");
    has_keys_of(&answer, "folder_changed");
    assert_eq!((&answer["changed"], &answer["dirs"]), (&json!(true), &json!([home.at("src/old"), home.at("src/shop")])));
    let line = format!("# the tests\n    - {}\n", home.at("src/shop"));
    assert_eq!(home.now(), before.replace("# the tests\n", &line));
    assert_eq!(fs::metadata(home.config()).unwrap().mode() & 0o777, 0o640, "its rights stay");
    let kept = home.beside();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].0.starts_with("config.yaml.bak-2") && kept[0].1 == before, "{kept:?}");
    let backup = home.config().with_file_name(&kept[0].0);
    assert_eq!(answer["backup"], json!(backup));
    assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o600, "what is kept holds the user's terms: theirs alone");

    // Off already, as itself and inside it.
    for dir in ["src/shop", "src/shop/deep", "src/shop/"] {
        let (code, answer) = home.json(&["off", &home.at(dir)]);
        assert_eq!((code, &answer["changed"], &answer["backup"]), (0, &json!(false), &Value::Null), "{dir}");
    }
    // Inside a folder that is off, it can't be on.
    let (code, answer) = home.json(&["on", &home.at("src/shop/deep")]);
    assert_eq!((code, &answer["ok"], &answer["code"]), (11, &json!(false), &json!("parent_off")));
    has_keys_of(&answer, "folder_refused");
    assert_eq!(home.beside().len(), 1);

    let (code, answer) = home.json(&["on", &home.at("src/shop")]);
    assert_eq!((code, &answer["dirs"]), (0, &json!([home.at("src/old")])));
    assert_eq!(home.now(), before, "as it was, to the byte");
    let (_, answer) = home.json(&["on", &home.at("src/shop")]);
    assert_eq!(answer["changed"], json!(false));
    has_keys_of(&answer, "folder_unchanged");
}

#[test]
fn in_words() {
    let home = Home::new(Some(CONFIG));
    assert_eq!(home.run(&["list"]).1, format!("quis is off for Claude Code in:\n  {}\n", home.at("src/old")));
    // From where it is run, by a relative name.
    let (code, out, _) = home.run(&["off", "shop/../a b"]);
    assert!(code == 0 && out.contains("quis is off for Claude Code there") && out.contains("new sessions") && out.contains(".bak-"), "{out}");
    assert!(home.now().contains(&format!("- \"{}\"\n", home.at("src/a b"))), "{}", home.now());
    assert!(home.run(&["on", "a b"]).1.contains("quis is on"));
    assert!(home.run(&["on", "a b"]).1.contains("already on"));
    let (code, out, err) = home.run(&["off", "nowhere"]);
    assert_eq!((code, out.as_str()), (11, ""));
    assert!(err.contains("no such folder"), "{err}");
    assert!(home.run(&["on", &home.at("src/old")]).1.contains("quis is on"));
    assert_eq!(home.run(&["list"]).1, "quis is on in every folder.\n");
    // The comment that stood beside it is still there.
    assert_eq!(home.now(), CONFIG.replace("- OLD      # the tests", "# the tests"));
}

#[test]
fn a_config_that_is_not_there_yet() {
    let home = Home::new(None);
    let (code, answer) = home.json(&["off", "shop"]);
    assert_eq!((code, &answer["backup"]), (0, &Value::Null), "{answer}");
    assert_eq!(home.now(), format!("claude_code:\n  exclude_dirs:\n    - {}\n", home.at("src/shop")));
    assert_eq!(fs::metadata(home.config()).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(home.root.join(".config/quis")).unwrap().mode() & 0o777, 0o700);
    assert!(home.beside().is_empty());
}

/// A config that is a link (kept in a repository of dotfiles) stays one.
#[test]
fn a_config_that_is_a_link() {
    let home = Home::new(None);
    let real = home.root.join("dotfiles/quis.yaml");
    fs::create_dir_all(real.parent().unwrap()).unwrap();
    fs::create_dir_all(home.config().parent().unwrap()).unwrap();
    fs::write(&real, home.text(CONFIG)).unwrap();
    symlink(&real, home.config()).unwrap();
    assert_eq!(home.json(&["off", "shop"]).0, 0);
    assert!(fs::symlink_metadata(home.config()).unwrap().file_type().is_symlink());
    assert!(fs::read_to_string(&real).unwrap().contains(&home.at("src/shop")));
    let kept = beside(&real);
    assert!(kept.len() == 1 && kept[0].0.starts_with("quis.yaml.bak-") && kept[0].1 == home.text(CONFIG), "{kept:?}");
}

/// Entries that name one folder in two ways, and one whose folder is gone.
#[test]
fn a_folder_by_any_of_its_names() {
    let home = Home::new(None);
    symlink(home.root.join("src/shop"), home.root.join("link")).unwrap();
    fs::create_dir_all(home.config().parent().unwrap()).unwrap();
    let text = format!("claude_code:\n  exclude_dirs: [{}, {}, {}, {}]\n", home.at("link"), home.at("src/gone"), home.at("src/shop"), home.at("src/old"));
    fs::write(home.config(), &text).unwrap();
    assert_eq!(home.json(&["off", &home.at("link")]).1["changed"], json!(false));
    assert_eq!(home.json(&["on", "shop"]).1["dirs"], json!([home.at("src/gone"), home.at("src/old")]));
    assert_eq!(home.json(&["on", "gone"]).1["dirs"], json!([home.at("src/old")]));
    assert_eq!(home.now(), format!("claude_code:\n  exclude_dirs: [{}]\n", home.at("src/old")));
}

#[test]
fn what_is_refused_changes_nothing() {
    let many = |n: usize| format!("claude_code:\n  exclude_dirs: [{}]\n", (0..n).map(|i| format!("/d{i}")).collect::<Vec<_>>().join(", "));
    for (config, dir, code) in [
        ("names: 12\n", "shop", "invalid_config"),
        ("claude_code: {}\n", "shop", "cannot_edit"),
        ("claude_code:\n  exclude_dirs: &all\n    - /a\n", "shop", "cannot_edit"),
        (CONFIG, "nowhere", "bad_folder"),
        (CONFIG, "old/../..", "bad_folder"), // the home itself: every session
        (CONFIG, "/", "bad_folder"),
        (many(64).as_str(), "shop", "too_many"),
    ] {
        let home = Home::new(Some(config));
        let before = home.now();
        let (status, answer) = home.json(&["off", dir]);
        assert_eq!((status, &answer["ok"], answer["code"].as_str()), (11, &json!(false), Some(code)), "{config:?}: {answer}");
        assert!(!answer["reason"].as_str().unwrap().is_empty());
        assert_eq!(home.now(), before);
        assert!(home.beside().is_empty(), "{config:?}: {:?}", home.beside());
    }
    let codes: Value = serde_json::from_str(&fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/activity.json")).unwrap()).unwrap();
    let codes = codes["commands"]["folder_codes"].as_array().unwrap().clone();
    let source = include_str!("../src/commands/folder.rs");
    for code in &codes {
        assert!(source.contains(&format!("\"{}\"", code.as_str().unwrap())), "{code}");
    }
}

#[test]
fn a_folder_it_may_not_write_to() {
    let home = Home::new(Some(CONFIG));
    let folder = home.root.join(".config/quis");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    let (code, answer) = home.json(&["off", "shop"]);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!((code, answer["code"].as_str()), (17, Some("not_written")), "{answer}");
    assert_eq!((home.now(), home.beside().len()), (home.text(CONFIG), 0));
}

/// A link that waits where the new file is made isn't followed: the file it leads to stays, and the
/// config is a file.
#[test]
fn a_link_in_the_new_files_place() {
    let home = Home::new(Some(CONFIG));
    let other = home.root.join("other");
    fs::write(&other, "mine").unwrap();
    // The shell becomes quis, with the same process id.
    let script = r#"ln -s "$1" "$2.quis-new-$$" && exec "$0" folder off "$3" --json"#;
    let out = Command::new("/bin/sh")
        .args(["-c", script, env!("CARGO_BIN_EXE_quis")])
        .args([&other, &home.config(), &home.root.join("src/shop")])
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", &home.root)
        .output()
        .unwrap();
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(fs::read_to_string(&other).unwrap(), "mine");
    assert!(fs::symlink_metadata(home.config()).unwrap().is_file());
    assert!(home.now().contains(&home.at("src/shop")));
}

/// What macOS keeps with the file (a Finder tag, say) is kept.
#[cfg(target_os = "macos")]
#[test]
fn what_the_system_keeps_with_the_file_stays() {
    let home = Home::new(Some(CONFIG));
    let xattr = |args: &[&str]| Command::new("/usr/bin/xattr").args(args).arg(home.config()).output().unwrap();
    assert!(xattr(&["-w", "com.example.tag", "mine"]).status.success());
    assert_eq!(home.json(&["off", "shop"]).0, 0);
    assert_eq!(xattr(&["-p", "com.example.tag"]).stdout, b"mine\n");
}

/// An editor saves while quis is changing the file: its version stays, and quis says so.
#[test]
fn a_config_changed_meanwhile() {
    let home = Home::new(Some(CONFIG));
    let mut command = Command::new(env!("CARGO_BIN_EXE_quis"));
    command
        .args(["folder", "off", &home.at("src/shop"), "--json"])
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", &home.root)
        .env("QUIS_TEST_FOLDER_DELAY_MS", "5000")
        .stdout(std::process::Stdio::piped());
    let child = command.spawn().unwrap();
    let started = std::time::Instant::now();
    while home.beside().is_empty() {
        assert!(started.elapsed().as_secs() < 60);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    fs::write(home.config(), "names: true\n").unwrap();
    let answer: Value = serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!((&answer["ok"], &answer["code"]), (&json!(false), &json!("changed_meanwhile")));
    assert_eq!((home.now().as_str(), home.beside().len()), ("names: true\n", 0));
}

/// Many at once: each one's change is there at the end, and each file it replaced.
#[test]
fn many_at_once() {
    let home = Home::new(Some(CONFIG));
    let dirs: Vec<String> = (0..12).map(|i| home.at(&format!("src/many/{i}"))).collect();
    dirs.iter().for_each(|d| fs::create_dir_all(d).unwrap());
    let done: Vec<bool> = std::thread::scope(|s| {
        let all: Vec<_> = dirs.iter().map(|d| s.spawn(|| home.json(&["off", d]))).collect();
        // One that waited too long says so, and changed nothing.
        all.into_iter().map(|t| t.join().unwrap()).inspect(|(code, a)| assert!(*code == 0 || a["code"] == "not_written", "{a}")).map(|(code, _)| code == 0).collect()
    });
    let listed = home.json(&["list"]).1["dirs"].clone();
    for (dir, done) in dirs.iter().zip(&done) {
        assert_eq!(listed.as_array().unwrap().contains(&json!(dir)), *done, "{dir}");
    }
    assert!(done.iter().any(|d| *d));
    assert_eq!(home.beside().len(), done.iter().filter(|d| **d).count());
    assert!(home.now().starts_with("# Mine. Don't touch.\n") && home.now().ends_with("# a bird\n"));
    let _ = &home.tmp;
}
