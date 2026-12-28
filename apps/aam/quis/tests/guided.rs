//! `quis status`, `quis setup`, `quis update` and `quis uninstall` from end to end, in a home folder of its
//! own (with a space in its name), with stand-ins for Claude Code, Codex, pi and the service manager
//! (`tests/fixtures/guided/`) and the real quis: its hooks' launcher is run, and the proxy that Codex is
//! sent through is a quis that really runs. No real tool, home, service manager or keychain is touched.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod pty;
mod team_gate;

const QUIS: &str = env!("CARGO_BIN_EXE_quis");
const SERVICE: &str = if cfg!(target_os = "macos") { "app.archangelmichael.quis-proxy-codex" } else { "quis-proxy-codex.service" };
const AAM_PI: &str = "aam-pi/node_modules/@archangelmichael/aam-pi";

struct Home {
    dir: tempfile::TempDir,
    port: u16,
    shell: &'static str,
}

/// Everything below a folder: links by where they point, files by rights, content and time.
type Listing = BTreeMap<PathBuf, String>;

fn listing(root: &Path) -> Listing {
    fn walk(root: &Path, dir: &Path, out: &mut Listing) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let m = path.symlink_metadata().unwrap();
            let what = if m.file_type().is_symlink() {
                format!("link to {}", std::fs::read_link(&path).unwrap().display())
            } else if m.is_dir() {
                walk(root, &path, out);
                format!("folder {:o}", m.mode() & 0o7777)
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
                format!("file {:o} {:?} {}.{}", m.mode() & 0o7777, &digest.as_ref()[..6], m.mtime(), m.mtime_nsec())
            };
            out.insert(path.strip_prefix(root).unwrap().to_path_buf(), what);
        }
    }
    let mut out = Listing::new();
    walk(root, root, &mut out);
    out
}

/// The files and links of a listing.
fn files_of(l: &Listing) -> std::collections::BTreeSet<PathBuf> {
    l.iter().filter(|(_, w)| !w.starts_with("folder")).map(|(p, _)| p.clone()).collect()
}

/// Both listings are the same; what differs is shown, and only that.
#[track_caller]
fn same_files(now: &Listing, before: &Listing, why: &str) {
    let differ: Vec<String> = now.keys().chain(before.keys().filter(|p| !now.contains_key(*p))).filter(|p| now.get(*p) != before.get(*p)).map(|p| format!("{}: {:?}, was {:?}", p.display(), now.get(p), before.get(p))).collect();
    assert!(differ.is_empty(), "{}\n{why}", differ.join("\n"));
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn script(path: &Path, text: &str) {
    write(path, text);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A build folder: this quis (or another of other bytes) and an extension for pi.
fn build(dir: &Path, quis: &Path, pi: &str) -> PathBuf {
    let mut files = serde_json::Map::new();
    let mut put = |name: &str, bytes: &[u8]| {
        let to = dir.join(name);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(&to, bytes).unwrap();
        let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        files.insert(name.into(), digest.into());
    };
    put("quis", &std::fs::read(quis).unwrap());
    put(&format!("{AAM_PI}/dist/extension.js"), pi.as_bytes());
    put(&format!("{AAM_PI}/package.json"), br#"{"name": "@archangelmichael/aam-pi", "version": "0.1.0"}"#);
    std::fs::set_permissions(dir.join("quis"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let commit = dir.file_name().unwrap().to_str().unwrap();
    std::fs::write(dir.join("build.json"), json!({"v": 1, "version": "0.1.0", "commit": commit, "files": files}).to_string()).unwrap();
    dir.to_path_buf()
}

/// A quis of other bytes, whose plugin has another version: a word of the plugin's README is changed in it.
/// It is kept with what cargo builds, one for this quis, since it is large.
fn other_quis() -> &'static Path {
    static OTHER: OnceLock<PathBuf> = OnceLock::new();
    OTHER.get_or_init(|| {
        let mut bytes = std::fs::read(QUIS).unwrap();
        let name: String = ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
        // Beside this quis, and not in the folder every profile shares: another's run would delete it there.
        let folder = Path::new(QUIS).with_file_name("other-quis");
        let path = folder.join(&name);
        if path.exists() {
            return path;
        }
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let readme = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-code/README.md")).unwrap();
        let start = &readme[..200];
        let at: Vec<usize> = bytes.windows(start.len()).enumerate().filter(|(_, w)| *w == start).map(|(i, _)| i).collect();
        assert_eq!(at.len(), 1, "the README is in quis once");
        bytes[at[0] + 1] ^= 1;
        let new = folder.join(format!("{name}.new"));
        std::fs::write(&new, bytes).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        if cfg!(target_os = "macos") {
            assert!(Command::new("/usr/bin/codesign").args(["-f", "-s", "-"]).arg(&new).stderr(Stdio::null()).status().unwrap().success());
        }
        std::fs::rename(&new, &path).unwrap();
        path
    })
}

impl Home {
    /// Two Claude Code logins, a signed-in Codex with a setting of its own, a pi.
    fn new() -> Home {
        Home::below(&std::env::temp_dir())
    }

    fn below(base: &Path) -> Home {
        let dir = tempfile::tempdir_in(base).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/guided");
        // As npm puts them: a link to the tool's own program in its package. Any other script would be one of the person's.
        for (tool, package) in [("claude", "@anthropic-ai/claude-code"), ("codex", "@openai/codex"), ("pi", "@earendil-works/pi-coding-agent")] {
            let program = root.join("tools/node_modules").join(package).join(tool);
            script(&program, &format!("#!/bin/sh\nexec python3 -I -B '{}' \"$@\"\n", fixtures.join(format!("{tool}.py")).display()));
            std::fs::create_dir_all(root.join("bin")).unwrap();
            std::os::unix::fs::symlink(&program, root.join("bin").join(tool)).unwrap();
        }
        for tool in ["launchctl", "systemctl"] {
            script(&root.join("bin").join(tool), &format!("#!/bin/sh\nexec python3 -I -B '{}' {tool} \"$@\"\n", fixtures.join("services.py").display()));
        }
        script(&root.join("bin/security"), "#!/bin/sh\nexit 1\n");
        // `ps -p <pid>` prints that one's command line, as the real one does with `-o command=`.
        script(&root.join("bin/ps"), &format!("#!/bin/sh\np=; for a; do [ \"$l\" = -p ] && p=$a; l=$a; done\n[ -n \"$p\" ] || exec cat '{0}' 2>/dev/null\nsed -n \"s/^ *$p  *[^ ]*  *//p\" '{0}' 2>/dev/null\n", root.join("fake/ps").display()));
        std::fs::create_dir_all(root.join("fake")).unwrap();
        std::fs::create_dir_all(root.join("system")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let h = Home { dir, port, shell: "/bin/bash" };
        // The person's own PATH, as a new terminal has it: quis asks their shell for it.
        write(&h.at(".profile"), &format!("export PATH=\"{}:/usr/bin:/bin\"\n[ -f ~/.bashrc ] && . ~/.bashrc\n", root.join("bin").display()));
        write(&h.at(".claude/settings.json"), "{\n   \"model\": \"sonnet\",\n   \"env\": {\"FOO\": \"bar\"}\n}\n");
        write(&h.at(".claude.json"), "{\"numStartups\": 7}");
        std::fs::create_dir_all(h.at(".claude/projects")).unwrap();
        write(&h.at(".claude-work/.claude.json"), "{\"numStartups\": 8}");
        write(&h.at(".claude-work/plugins/known_marketplaces.json"), "{\"theirs\":{\"source\":{\"source\":\"github\",\"repo\":\"a/b\"},\"installLocation\":\"/x\"}}");
        write(&h.at(".codex/config.toml"), "model = \"m\"\nnotify = [\"/usr/bin/true\"]\n\n[mcp_servers.x]\ncommand = \"/x\"\n");
        write(&h.at(".codex/auth.json"), "{\"auth_mode\":\"chatgpt\",\"tokens\":{\"access_token\":\"made up\"}}");
        write(&h.at(".pi/agent/settings.json"), "{ \"theme\": \"dark\" }\n");
        h
    }

    fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root().join("home of jane").join(path)
    }

    fn fake(&self, name: &str, text: &str) {
        std::fs::write(self.root().join("fake").join(name), text).unwrap();
    }

    fn unfake(&self, name: &str) {
        let _ = std::fs::remove_file(self.root().join("fake").join(name));
    }

    fn installed(&self) -> PathBuf {
        self.at(".local/bin/quis")
    }

    /// The build an installer brings: this quis and an extension.
    fn build(&self) -> PathBuf {
        let dir = self.root().join("one");
        if dir.exists() {
            return dir;
        }
        build(&dir, Path::new(QUIS), "one")
    }

    fn command(&self, quis: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(quis);
        c.args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", self.at(""))
            .env("PATH", format!("{}:/usr/bin:/bin", self.root().join("bin").display()))
            .env("TERM", "dumb")
            .env("SHELL", self.shell)
            .env("TMPDIR", self.root().join("tmp"))
            .env("FAKE_DIR", self.root().join("fake"))
            .env("FAKE_SERVICES", self.root().join("services"))
            // The only service manager that a test build of quis asks, whatever its PATH.
            .env("QUIS_TEST_SERVICE_MANAGERS", self.root().join("bin"))
            .env("QUIS_TEST_ROOT", self.root().join("system"))
            .env("QUIS_TEST_PORT", self.port.to_string())
            // What a Claude Code that runs quis would hand on: a test of quis's must not see it.
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
            .stdin(Stdio::null());
        c
    }

    fn run(&self, quis: &Path, args: &[&str]) -> Ran {
        Ran::of(self.command(quis, args).output().unwrap())
    }

    fn setup(&self) -> Ran {
        self.run(&self.build().join("quis"), &["setup", "--yes"])
    }

    fn status(&self) -> Value {
        let r = self.run(&self.installed(), &["status", "--json"]);
        assert_eq!(r.code, 0, "{}", r.text);
        serde_json::from_str(&r.text).unwrap()
    }

    /// `state` of each tool in `quis status --json`.
    fn states(&self) -> BTreeMap<String, String> {
        let s = self.status();
        s["tools"].as_array().unwrap().iter().map(|t| (t["id"].as_str().unwrap().to_string(), t["state"].as_str().unwrap().to_string())).collect()
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.at(".local/share/quis/setup/record.json")).unwrap()).unwrap()
    }

    fn everything(&self) -> Listing {
        listing(&self.at(""))
    }

    fn service_calls(&self) -> usize {
        std::fs::read_to_string(self.root().join("services/calls")).map_or(0, |c| c.lines().count())
    }

    fn service_runs(&self) -> bool {
        let pid = std::fs::read_to_string(self.root().join("services").join(format!("{SERVICE}.pid"))).ok().and_then(|p| p.trim().parse().ok());
        // SAFETY: signal 0 only asks.
        pid.is_some_and(|pid: i32| unsafe { libc::kill(pid, 0) == 0 })
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        for entry in std::fs::read_dir(self.root().join("services")).into_iter().flatten().flatten() {
            if let Some(pid) = std::fs::read_to_string(entry.path()).ok().and_then(|p| p.trim().parse::<i32>().ok()) {
                // SAFETY: the service this test started, by its pid file.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }
}

struct Ran {
    code: i32,
    text: String,
}

impl Ran {
    fn of(o: Output) -> Ran {
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(!text.contains("sk-test-CANARY"), "a key is shown: {text}");
        Ran { code: o.status.code().unwrap_or(-1), text }
    }

    fn events(&self) -> Vec<Value> {
        self.text.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON: {l}"))).collect()
    }

    fn results(&self) -> BTreeMap<String, String> {
        let results = self.events().into_iter().filter(|e| e["event"] == "result");
        results.map(|e| (e["id"].as_str().unwrap().to_string(), e["result"].as_str().unwrap().to_string())).collect()
    }
}

/// Adds a made-up desktop app to a build folder: a program that writes down what it is asked.
#[cfg(target_os = "macos")]
fn with_app(build: &Path, version: &str) {
    let app = build.join("app/Contents");
    script(&app.join("MacOS/quis-desktop"), &format!("#!/bin/sh\n# {version}\necho \"$*\" >> \"$FAKE_DIR/app\"\n"));
    write(&app.join("Resources/icon.icns"), version);
    write(&app.join("Info.plist"), &format!("<plist><dict><key>CFBundleIdentifier</key><string>app.archangelmichael.quis</string><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"));
    let manifest = build.join("build.json");
    let mut m: Value = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    for name in ["MacOS/quis-desktop", "Resources/icon.icns", "Info.plist"] {
        let digest = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(app.join(name)).unwrap());
        m["files"][format!("app/Contents/{name}")] = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>().into();
    }
    std::fs::write(manifest, m.to_string()).unwrap();
}

fn is(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

const ALL_PROTECTED: &[(&str, &str)] = &[("claude-code", "protected"), ("claude-code:work", "protected"), ("codex", "protected"), ("pi", "protected")];

#[test]
fn nothing_changes_before_a_yes() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let before = h.everything();
    for args in [&["status"][..], &["status", "--json"], &["setup"], &["setup", "--plan"], &["setup", "--plan", "--json"], &["update"], &["update", "--plan"], &["uninstall"], &["uninstall", "--plan", "--json"]] {
        let r = h.run(&quis, args);
        same_files(&h.everything(), &before, &format!("{args:?} {}", r.text));
        assert_eq!(h.service_calls(), 0, "{args:?}");
    }
    // A yes that nobody at a terminal typed is none.
    for command in [&["setup"][..], &["uninstall"], &["update"]] {
        use std::io::Write;
        let mut child = h.command(&quis, command).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"y\ny\n");
        child.wait().unwrap();
        same_files(&h.everything(), &before, &format!("{command:?}"));
    }
    let text = h.run(&quis, &["setup"]).text;
    for part in ["1 [x] quis", "2 [x] Claude Code ", "3 [x] Claude Code (work)", "4 [x] Codex", "5 [x] pi", "Your terminal", "Nothing was changed"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!h.run(&quis, &["status"]).text.contains(": protected"), "nothing is called protected");
}

#[test]
fn setup_protects_everything_and_uninstall_leaves_nothing_behind() {
    let h = Home::new();
    let before = h.everything();
    let r = h.setup();
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(r.text.matches(": protected in your terminal.\n").count(), 4, "{}", r.text);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let s = h.status();
    assert_eq!(s["quis"]["build"]["commit"], "one");
    assert!(s["tools"].as_array().unwrap().iter().all(|t| t["piece"]["current"] == true), "{s:#}");
    // The files a tool wrote while it was tested are not the person's.
    assert!(!h.at(".codex/sessions").exists() && !h.at(".codex/tmp").exists() && std::fs::read_dir(h.at(".claude/projects")).unwrap().count() == 0);
    assert_eq!(std::fs::read_to_string(h.at(".claude.json")).unwrap(), "{\"numStartups\": 7}");
    assert_eq!(std::fs::read_dir(h.root().join("tmp")).unwrap().count(), 0, "no test leaves a folder");
    // The tests' made-up keys are nobody's: no tool's quis counts them, and the proxy leaves them out.
    let counts = if cfg!(target_os = "macos") { "Library/Application Support/app.archangelmichael/activity" } else { ".local/state/quis/activity" };
    assert!(!h.root().join("fake/counted").exists() && !h.at(counts).join("days").exists() && !h.at(counts).join("live").exists());
    // Again: nothing to do, and nothing changes.
    let after = h.everything();
    let calls = h.service_calls();
    let r = h.run(&h.installed(), &["setup", "--yes"]);
    assert!(r.code == 0 && r.text.contains("There is nothing to do."), "{}", r.text);
    same_files(&h.everything(), &after, &r.text);
    assert_eq!(h.service_calls(), calls);
    // Out again: every file is as it was, to the byte, with its rights and its time.
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(!r.text.contains("stays"), "nothing stays, and nothing is said to: {}", r.text);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    assert!(!h.service_runs());
}

#[test]
fn the_app_gets_every_step_as_json() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let plan: Value = serde_json::from_str(&h.run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    let ids: Vec<&str> = plan["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["quis", "claude-code", "claude-code:work", "codex", "pi", "path"]);
    assert!(plan["v"] == 1 && plan["items"][0]["required"] == true && plan["items"][1]["ticked"] == true && plan["items"][1]["act"] == "add");
    let r = h.run(&quis, &["setup", "--apply", "claude-code:work,codex", "--json"]);
    assert_eq!(r.code, 0, "{}", r.text);
    let events = r.events();
    assert_eq!(events[0], json!({"v": 1, "event": "start", "command": "quis setup", "items": ["claude-code:work", "codex"]}));
    let steps: Vec<String> = events.iter().filter(|e| e["event"] == "step").map(|e| format!("{} {}", e["id"].as_str().unwrap(), e["step"].as_str().unwrap())).collect();
    assert_eq!(steps, ["quis quis", "claude-code:work add", "claude-code:work test", "codex add", "codex test"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code:work", "protected"), ("codex", "protected")]));
    assert_eq!(events.last().unwrap()["event"], "end");
    assert_eq!(events.last().unwrap()["ok"], true);
    assert_eq!(h.states(), is(&[("claude-code", "not_set_up"), ("claude-code:work", "protected"), ("codex", "protected"), ("pi", "not_set_up")]));
    // The installed quis has the other pieces too.
    let r = h.run(&h.installed(), &["setup", "--apply", "pi", "--json"]);
    assert_eq!(r.results(), is(&[("pi", "protected")]), "{}", r.text);
    // What isn't on the list is refused before anything is done.
    let before = h.everything();
    for (ids, code) in [("claude-code,nonsense", "unknown_item"), ("", "unknown_item")] {
        let r = h.run(&h.installed(), &["setup", "--apply", ids, "--json"]);
        assert_eq!((r.code, r.events()[0]["event"].clone(), r.events()[0]["code"].clone()), (11, json!("refused"), json!(code)), "{}", r.text);
    }
    same_files(&h.everything(), &before, "");
    assert_eq!(h.run(&h.installed(), &["setup", "--json"]).code, 11);
    // Nothing newer to change to is no failure, and what an uninstall leaves is named.
    let r = h.run(&h.installed(), &["update", "--yes", "--json"]);
    assert_eq!((r.code, r.events().len(), r.events()[1]["ok"].clone()), (0, 2, json!(true)), "{}", r.text);
    write(&h.at(".config/quis/config.yaml"), "fail_mode: closed\n");
    let r = h.run(&h.installed(), &["uninstall", "--yes", "--json"]);
    assert_eq!(r.results(), is(&[("claude-code:work", "removed"), ("codex", "removed"), ("pi", "removed"), ("quis", "removed")]), "{}", r.text);
    let leaves = r.events().into_iter().find(|e| e["event"] == "leaves").unwrap();
    assert_eq!((leaves["items"][0]["code"].clone(), leaves["items"][0]["paths"][0].clone()), (json!("settings"), json!(h.at(".config/quis/config.yaml"))));
}

#[test]
fn a_tool_that_still_leaks_is_put_back_and_never_called_protected() {
    let h = Home::new();
    let before = h.everything();
    h.fake("leaks", "all");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.code, 17, "{}", r.text);
    let result = r.events().into_iter().find(|e| e["id"] == "claude-code" && e["event"] == "result").unwrap();
    assert_eq!((result["result"].clone(), result["code"].clone()), (json!("put_back"), json!("went_out")));
    let text = result["text"].as_str().unwrap();
    assert!(text.starts_with("not protected. A made-up key went out as it was typed:") && text.contains("Everything of it is as it was before."), "{text}");
    assert_eq!(h.states()["claude-code"], "not_set_up");
    // Only quis itself is there; without it, it is the first listing again.
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn quis_that_stops_everything_or_a_tool_that_breaks_is_told_as_it_is() {
    let h = Home::new();
    let quis = h.build().join("quis");
    h.fake("refuses", "1");
    let r = h.run(&quis, &["setup", "--apply", "claude-code", "--json"]);
    let e = r.events().into_iter().find(|e| e["id"] == "claude-code" && e["event"] == "result").unwrap();
    assert_eq!((e["result"].clone(), e["code"].clone()), (json!("put_back"), json!("nothing_passes")));
    assert!(e["text"].as_str().unwrap().contains("The cloud doesn't answer."), "{e}");
    h.unfake("refuses");
    // The tool breaks by itself: quis stays, and nobody says "protected".
    h.fake("mute", "1");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!((r.code, r.results()), (17, is(&[("claude-code", "not_tested")])), "{}", r.text);
    assert!(r.text.contains("Error: it broke"));
    let t = of(&h.status(), "claude-code");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("did_not_ask")), "status says what setup said: {t:#}");
    h.unfake("mute");
    let r = h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["claude-code"], "protected", "{}", r.text);
    // Settings quis can't read: it stops everything, whatever was shown before.
    write(&h.at(".config/quis/config.yaml"), "fail_mode: [");
    let s = h.status();
    assert_eq!((s["tools"][0]["state"].clone(), s["tools"][0]["code"].clone()), (json!("not_working"), json!("config")));
    std::fs::remove_file(h.at(".config/quis/config.yaml")).unwrap();
    assert_eq!(h.states()["claude-code"], "protected");
    // A file of the plugin that isn't what was tested.
    let file = h.at(".local/share/quis/claude-code-plugin/hooks/register.js");
    let was = std::fs::read(&file).unwrap();
    std::fs::write(&file, "").unwrap();
    assert_eq!(h.states()["claude-code"], "not_tested");
    std::fs::write(&file, was).unwrap();
    assert_eq!(h.states()["claude-code"], "protected");
    // A new version of the tool: what was shown of the old one counts no more.
    h.fake("version", "2.1.357");
    assert_eq!(h.states()["claude-code"], "not_tested");
}

#[test]
fn a_step_that_fails_is_put_back_and_the_others_go_on() {
    for (switch, text) in [("install", "install failed on purpose"), ("marketplace add", "marketplace add failed on purpose")] {
        let h = Home::new();
        let before = h.everything();
        h.fake("fail", switch);
        let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]);
        assert_eq!((r.code, r.results()), (17, is(&[("quis", "done"), ("claude-code", "put_back"), ("codex", "protected")])), "{}", r.text);
        assert!(r.text.contains(text), "{}", r.text);
        h.run(&h.installed(), &["uninstall", "--yes"]);
        same_files(&h.everything(), &before, switch);
    }
    // The service manager and pi fail.
    let h = Home::new();
    let before = h.everything();
    h.fake("pi-fails", "1");
    let r = Ran::of(h.command(&h.build().join("quis"), &["setup", "--apply", "codex,pi", "--json"]).env("FAKE_SERVICES_FAIL", "1").output().unwrap());
    assert_eq!(r.results(), is(&[("quis", "done"), ("codex", "put_back"), ("pi", "put_back")]), "{}", r.text);
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn what_a_person_changed_since_stays_and_only_quis_goes() {
    let h = Home::new();
    let first = std::fs::read_to_string(h.at(".profile")).unwrap();
    assert_eq!(h.setup().code, 0);
    let edit = |path: &str, change: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(&std::fs::read(h.at(path)).unwrap()).unwrap();
        change(&mut v);
        std::fs::write(h.at(path), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    };
    edit(".claude/settings.json", &|v| v["model"] = "opus".into());
    edit(".pi/agent/settings.json", &|v| v["packages"].as_array_mut().unwrap().push("npm:theirs".into()));
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    std::fs::write(h.at(".profile"), format!("{profile}export MINE=1\n")).unwrap();
    let config = std::fs::read_to_string(h.at(".codex/config.toml")).unwrap();
    std::fs::write(h.at(".codex/config.toml"), format!("{config}[theirs]\nx = 1\n")).unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(r.text.contains("~/.claude/settings.json was changed since, so it stays as it is now, without quis."), "{}", r.text);
    let json = |path: &str| serde_json::from_slice::<Value>(&std::fs::read(h.at(path)).unwrap()).unwrap();
    assert_eq!(json(".claude/settings.json"), json!({"model": "opus", "env": {"FOO": "bar"}}));
    assert_eq!(json(".pi/agent/settings.json"), json!({"theme": "dark", "packages": ["npm:theirs"]}));
    assert_eq!(std::fs::read_to_string(h.at(".profile")).unwrap(), format!("{first}export MINE=1\n"));
    let config = std::fs::read_to_string(h.at(".codex/config.toml")).unwrap();
    assert!(config.contains("[theirs]") && config.contains("model = \"m\"") && !config.contains("127.0.0.1") && !config.contains("quis"), "{config}");
    assert!(!h.at(".local/bin/quis").exists() && !h.at(".local/share/quis").exists());
}

#[test]
fn a_persons_own_pi_and_their_own_settings_are_left_alone() {
    let h = Home::new();
    let theirs = h.at("src/aam-pi-1234/node_modules/@archangelmichael/aam-pi/dist/extension.js");
    write(&theirs, "theirs");
    write(&h.at(".config/shell/interactive.bash"), "pi() {\n  local aam=$HOME/src/aam-pi-1234/node_modules/@archangelmichael/aam-pi/dist/extension.js\n  command pi -e \"$aam\" \"$@\"\n}\n");
    write(&h.at(".bashrc"), "[ -f ~/.config/shell/interactive.bash ] && . ~/.config/shell/interactive.bash\n");
    write(&h.at(".config/quis/config.yaml"), &format!("# mine\nclaude_code:\n  exclude_dirs:\n    - {}\n", h.at("src").display()));
    let before = h.everything();
    let r = h.setup();
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let s = h.status();
    let pi = s["tools"].as_array().unwrap().iter().find(|t| t["id"] == "pi").unwrap().clone();
    assert_eq!((pi["by"].clone(), pi["piece"]["current"].clone()), (json!("own"), json!(false)), "{pi}");
    assert!(pi["why"].as_str().unwrap().starts_with("Your own pi in ~/.config/shell/interactive.bash loads quis's extension itself. Where it doesn't, quis isn't there. Tested "));
    assert_eq!(pi["note"], "Your own pi in ~/.config/shell/interactive.bash loads quis's extension itself. Where it doesn't, quis isn't there.");
    assert_eq!(s["quis"]["off_folders"], 1);
    let after = h.everything();
    for theirs in [".pi/agent/settings.json", ".config/quis/config.yaml", ".config/shell/interactive.bash", ".bashrc"] {
        assert_eq!(before[Path::new(theirs)], after[Path::new(theirs)], "{theirs}");
    }
    // One that leaks is told, and still theirs.
    std::fs::write(&theirs, "leaks").unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["pi"], "not_working");
    std::fs::write(&theirs, "theirs").unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.text.contains("~/.config/quis/config.yaml"), "what stays is named: {}", r.text);
    let now = h.everything();
    let but_time = |l: &Listing| l.iter().filter(|(p, _)| !p.ends_with("extension.js")).map(|(p, w)| (p.clone(), w.clone())).collect::<Listing>();
    same_files(&but_time(&now), &but_time(&before), "");
}

#[test]
fn settings_that_are_a_link_read_only_or_broken() {
    let h = Home::new();
    // A dotfiles manager's link, to a file that is read-only.
    write(&h.at("dotfiles/claude.json"), "{\"model\": \"m\"}");
    std::fs::set_permissions(h.at("dotfiles/claude.json"), std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::remove_file(h.at(".claude/settings.json")).unwrap();
    std::os::unix::fs::symlink(h.at("dotfiles/claude.json"), h.at(".claude/settings.json")).unwrap();
    write(&h.at(".claude-work/settings.json"), "{\"env\": \"CANARY-secret\",");
    write(&h.at(".pi/agent/settings.json"), "{broken");
    std::fs::write(h.at(".codex/config.toml"), "= broken").unwrap();
    let before = h.everything();
    let r = h.setup();
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(r.text.contains("settings.json isn't valid JSON (line 1). Mend it, then run quis setup.") && !r.text.contains("CANARY"), "{}", r.text);
    assert_eq!(h.states(), is(&[("claude-code", "protected"), ("claude-code:work", "cant_set_up"), ("codex", "cant_set_up"), ("pi", "cant_set_up")]));
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code:work", "--json"]);
    assert_eq!((r.code, r.events()[0]["code"].clone()), (11, json!("cant")));
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn an_old_tool_or_none_at_all() {
    let h = Home::new();
    h.fake("version", "2.1.81");
    h.fake("codex-version", "0.1.2504172351");
    std::fs::remove_file(h.root().join("bin/pi")).unwrap();
    let before = h.everything();
    let r = h.setup();
    assert!(r.text.contains("Claude Code 2.1.81 is too old for quis. Run claude update, then quis setup."), "{}", r.text);
    assert!(r.text.contains("This Codex is too old for quis"), "{}", r.text);
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
    for tool in ["claude", "codex"] {
        std::fs::remove_file(h.root().join("bin").join(tool)).unwrap();
    }
    let r = h.run(&h.build().join("quis"), &["setup"]);
    assert!(r.code == 0 && r.text.contains("No tool that quis can protect was found"), "{}", r.text);
}

#[test]
fn a_setup_that_was_cut_off_is_put_back_by_the_next_one() {
    let h = Home::new();
    let before = h.everything();
    let quis = h.build().join("quis");
    h.fake("hang", "install");
    let mut child = h.command(&quis, &["setup", "--apply", "claude-code", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    child.kill().unwrap();
    child.wait().unwrap();
    let hanging: i32 = std::fs::read_to_string(h.root().join("fake/hanging")).unwrap().parse().unwrap();
    // SAFETY: the stand-in this test started.
    unsafe { libc::kill(hanging, libc::SIGKILL) };
    h.unfake("hang");
    assert_ne!(h.everything(), before);
    assert_eq!(h.status()["quis"]["unfinished"], "setup");
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    assert!(r.events().iter().any(|e| e["event"] == "note" && e["code"] == "recovered"), "{}", r.text);
    assert_eq!(h.states(), is(&[("claude-code", "not_set_up"), ("claude-code:work", "not_set_up"), ("codex", "protected"), ("pi", "not_set_up")]));
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

fn wait_for(what: impl Fn() -> bool) {
    let started = Instant::now();
    while !what() {
        assert!(started.elapsed() < Duration::from_secs(60), "it never came");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ctrl_c_puts_back_what_was_begun() {
    let h = Home::new();
    let before = h.everything();
    h.fake("hang", "install");
    let child = h.command(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let r = Ran::of(child.wait_with_output().unwrap());
    h.unfake("hang");
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "put_back")]), "{}", r.text);
    assert_eq!(r.code, 17);
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn a_full_disk_leaves_things_as_they_were() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let before = h.everything();
    // No file may grow past 1 MB: writing quis fails as on a full disk.
    let mut c = Command::new("/bin/sh");
    c.args(["-c", "trap '' XFSZ; ulimit -f 2000; exec \"$0\" setup --yes"]).arg(&quis);
    let like = h.command(&quis, &[]);
    c.env_clear().env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0").envs(like.get_envs().filter_map(|(k, v)| Some((k, v?)))).stdin(Stdio::null());
    let r = Ran::of(c.output().unwrap());
    assert_eq!(r.code, 17, "{}", r.text);
    assert!(r.text.contains("quis: couldn't be put in place") && r.text.contains("Nothing was changed."), "{}", r.text);
    same_files(&h.everything(), &before, "");
}

#[test]
fn an_earlier_setup_by_the_old_commands_is_taken_over() {
    let h = Home::new();
    let before = h.everything();
    // As on a computer where the pieces were put in place one by one.
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let old = |args: &[&str], login: &str| {
        let mut c = h.command(&h.installed(), args);
        if !login.is_empty() {
            c.env("CLAUDE_CONFIG_DIR", h.at(login));
        }
        let r = Ran::of(c.output().unwrap());
        assert_eq!(r.code, 0, "{}", r.text);
    };
    old(&["setup", "claude-code-plugin", "--yes"], "");
    old(&["setup", "claude-code-plugin", "--yes"], ".claude-work");
    old(&["setup", "codex", "--no-apps", "--yes", "--port", &h.port.to_string()], "");
    assert_eq!(h.states(), is(&[("claude-code", "not_tested"), ("claude-code:work", "not_tested"), ("codex", "not_tested"), ("pi", "not_set_up")]));
    // The work login's plugin is of an earlier build: it is mended, and the others are only tested.
    let installed = h.at(".claude-work/plugins/installed_plugins.json");
    let now = std::fs::read_to_string(&installed).unwrap();
    std::fs::write(&installed, now.replace("-local.", "-local.0")).unwrap();
    assert_eq!(h.states()["claude-code:work"], "not_working");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code:work", "--json"]);
    assert!(r.text.contains("\"step\":\"mend\"") && r.results() == is(&[("claude-code:work", "protected")]), "{}", r.text);
    let (config, calls) = (std::fs::read(h.at(".codex/config.toml")).unwrap(), h.service_calls());
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code,codex", "--json"]);
    assert_eq!(r.results(), is(&[("claude-code", "protected"), ("codex", "protected")]), "{}", r.text);
    assert!(!r.text.contains("\"step\":\"add\"") && h.service_calls() == calls, "only tested: {}", r.text);
    assert_eq!(std::fs::read(h.at(".codex/config.toml")).unwrap(), config);
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    // The command has a line of its own: a copy of the line works as it is.
    let line = r.text.lines().find(|l| l.trim_start().starts_with("rm ")).unwrap_or_else(|| panic!("{}", r.text));
    assert!(r.text.contains("setup didn't put it there") && r.text.contains("To remove that quis too:\n"), "{}", r.text);
    assert!(h.installed().exists() && Command::new("/bin/sh").args(["-c", line]).status().unwrap().success() && !h.installed().exists(), "{line}");
    // The files that quis's commands kept have their content back. Of the rest only Claude Code's own empty
    // lists and empty folders are left: nobody wrote down whether they were there.
    let content = |l: &Listing| l.iter().map(|(p, w)| (p.clone(), w.rsplit_once(' ').filter(|_| w.starts_with("file")).map_or(w.clone(), |(w, _)| w.to_string()))).collect::<Listing>();
    let (now, before) = (content(&h.everything()), content(&before));
    let left: Vec<&PathBuf> = now.iter().filter(|(p, w)| before.get(*p) != Some(w) && w.starts_with("file")).map(|(p, _)| p).collect();
    let empty = |p: &&PathBuf| {
        let v: Value = serde_json::from_slice(&std::fs::read(h.at(p.to_str().unwrap())).unwrap()).unwrap();
        // The work login had a marketplace of its own.
        v == json!({}) || v == json!({"version": 2, "plugins": {}}) || (p.starts_with(".claude-work") && v.as_object().unwrap().keys().eq(["theirs"]))
    };
    let memory = |p: &&PathBuf| p.starts_with("Library/Caches/app.archangelmichael/judgments") || p.starts_with(".cache/quis/judgments");
    assert!(left.iter().all(|p| memory(p) || empty(p)), "{left:?}");
    assert!(before.keys().all(|p| now.contains_key(p)));
    assert!(!h.service_runs());
}

#[test]
fn two_different_quis_are_never_mixed() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    // Another build, first on the PATH: the plugin would run it.
    let other = h.root().join("bin/quis");
    std::fs::copy(other_quis(), &other).unwrap();
    let states = h.states();
    assert_eq!((states["claude-code"].as_str(), states["codex"].as_str()), ("not_working", "protected"));
    let s = h.status();
    assert!(s["tools"][0]["code"] == "two_quis" && s["quis"]["on_path"] == "another" && s["quis"]["others"][0] == other.to_str().unwrap(), "{s:#}");
    // The same bytes in two places are one build.
    std::fs::copy(QUIS, &other).unwrap();
    assert_eq!(h.states(), is(ALL_PROTECTED));
    std::fs::remove_file(&other).unwrap();
    // Another quis that is run sets nothing up beside the one in place.
    let two = build(&h.root().join("two"), other_quis(), "two");
    let before = h.everything();
    let r = h.run(&two.join("quis"), &["setup", "--yes"]);
    assert!(r.code == 11 && r.text.contains("another quis is in place, ~/.local/bin/quis"), "{}", r.text);
    same_files(&h.everything(), &before, "");
}

#[test]
fn update_changes_every_piece_together_and_back_again() {
    let h = Home::new();
    let first = h.everything();
    assert_eq!(h.setup().code, 0);
    let one = h.status();
    let two = build(&h.root().join("two"), other_quis(), "two");
    let before = h.everything();
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap()]);
    assert!(r.text.contains("Changes quis 0.1.0 (one) to 0.1.0 (two).") && r.text.contains("Nothing was changed."), "{}", r.text);
    same_files(&h.everything(), &before, "");
    h.fake("ps", &format!("  11 01:00 {} sidecar --listen\n  12 02:00 {} sidecar --listen\n  13 1-00:00:00 pi\n  14 00:01 vim /x/pi\n", h.installed().display(), h.installed().display()));
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!(r.code, 0, "{}", r.text);
    let mut all = ALL_PROTECTED.to_vec();
    all.push(("quis", "done"));
    assert_eq!(r.results(), is(&all), "{}", r.text);
    let end = r.events().last().unwrap().clone();
    assert_eq!(end["restart"], json!(["Claude Code (2 sessions)", "pi (1 session)"]));
    assert_eq!(end["text"], "Close and start again: Claude Code (2 sessions), pi (1 session). Until then quis may not ask in Claude Code about every password and key. Until then pi keeps the build it started with.");
    let now = h.status();
    assert_eq!((now["quis"]["build"]["commit"].clone(), now["quis"]["can_go_back"].clone()), (json!("two"), json!(true)));
    assert_ne!(now["quis"]["sha256"], one["quis"]["sha256"]);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    for (id, piece) in [(0, true), (1, true), (2, true), (3, true)] {
        assert_eq!(now["tools"][id]["piece"]["current"], piece, "{now:#}");
    }
    assert_ne!(now["tools"][0]["piece"]["version"], one["tools"][0]["piece"]["version"]);
    assert_eq!(std::fs::read(h.installed()).unwrap(), std::fs::read(other_quis()).unwrap());
    assert_eq!(std::fs::read_to_string(h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js")).unwrap(), "two");
    // Nothing newer.
    let r = h.run(&h.installed(), &["update", "--yes"]);
    assert!(r.code == 0 && r.text.contains("never looks for a newer one by itself. To get the newest: curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh"), "{}", r.text);
    // Back, by hand.
    let r = h.run(&h.installed(), &["update", "--back", "--yes", "--json"]);
    assert_eq!((r.code, r.results()), (0, is(&all)), "{}", r.text);
    let back = h.status();
    assert_eq!((back["quis"]["build"]["commit"].clone(), back["quis"]["sha256"].clone()), (json!("one"), one["quis"]["sha256"].clone()));
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &first, &r.text);
}

/// As a package would lay it out: the program in `bin`, which a link in the PATH names, and the other pieces in `share/quis`.
#[test]
fn a_quis_with_its_pieces_beside_it_brings_them_and_stays_where_it_lies() {
    let h = Home::new();
    let keg = h.root().join("system/opt/quis-0.1.0");
    std::fs::create_dir_all(keg.join("share")).unwrap();
    std::fs::rename(h.build(), keg.join("share/quis")).unwrap();
    std::fs::create_dir_all(keg.join("bin")).unwrap();
    std::fs::rename(keg.join("share/quis/quis"), keg.join("bin/quis")).unwrap();
    let quis = h.root().join("system/usr/local/bin/quis");
    std::fs::create_dir_all(quis.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(keg.join("bin/quis"), &quis).unwrap();
    let path = format!("{}:{}:/usr/bin:/bin", quis.parent().unwrap().display(), h.root().join("bin").display());
    write(&h.at(".profile"), &format!("export PATH=\"{path}\"\n"));
    let run = |args: &[&str]| Ran::of(h.command(&quis, args).env("PATH", &path).output().unwrap());
    let before = h.everything();
    let r = run(&["setup", "--apply", "claude-code,claude-code:work,codex,pi", "--json"]);
    assert_eq!((r.code, r.results()), (0, is(ALL_PROTECTED)), "{}", r.text);
    assert!(!h.installed().exists(), "it stays where it was put");
    let r = run(&["update"]);
    assert!(r.code == 0 && r.text.contains("To get the newest: curl -fsSL https://github.com/KenanKStipek/quis/"), "{}", r.text);
    let r = run(&["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    assert!(quis.exists(), "whoever put it there takes it out");
}

/// Every build is 0.1.0 until a release: the later one is told by its time, and an older one is never called new.
#[test]
fn an_older_build_of_the_same_version_is_told_apart() {
    let h = Home::new();
    let made = |dir: &Path, at: u64| {
        let path = dir.join("build.json");
        let mut list: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        list["made"] = at.into();
        std::fs::write(path, list.to_string()).unwrap();
    };
    made(&h.build(), 2_000);
    assert_eq!(h.setup().code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    let plan = |quis: &Path, args: &[&str]| h.run(quis, &[&["update", "--plan", "--json"], args].concat()).events().remove(0);
    // The quis of another app, run from where it lies.
    for (at, is_older) in [(1_000, true), (3_000, false)] {
        made(&two, at);
        let p = plan(&two.join("quis"), &[]);
        assert_eq!((p["act"].as_str(), p["is_older"].as_bool()), (Some("update"), Some(is_older)), "{p}");
        assert_eq!(p["text"].as_str().unwrap().contains("which is older"), is_older);
    }
    assert_eq!(h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]).code, 0);
    let p = plan(&h.installed(), &["--back"]);
    assert_eq!((p["act"].as_str(), p["is_older"].as_bool()), (Some("back"), Some(false)), "that is what was asked for: {p}");
    assert_eq!(plan(&h.installed(), &[])["is_older"], false);
}

/// Without quis nothing would delete them after 30 days.
#[test]
fn an_uninstall_deletes_the_counts_and_says_so() {
    let h = Home::new();
    let first = h.everything();
    assert_eq!(h.setup().code, 0);
    let counts = h.at(if cfg!(target_os = "macos") { "Library/Application Support/app.archangelmichael/activity" } else { ".local/state/quis/activity" });
    write(&counts.join("days/2026-12-01/7-100.jsonl"), "{}\n");
    write(&counts.join("live/7-100.json"), "{}");
    let plan = h.run(&h.installed(), &["uninstall", "--plan"]).text;
    assert!(plan.contains("Its counts of what it did: they go. Without quis nothing would delete them after 30 days.") && plan.contains("  2 files in ~/"), "{plan}");
    let r = uninstalls_as_planned(&h, &[], &[]);
    assert!(r.text.contains("Its counts are deleted.") && !counts.exists(), "{}", r.text);
    // The folders above are the system's, and this test made them.
    assert_eq!(files_of(&h.everything()), files_of(&first));
}

/// In a team: "protected" holds only while this computer has its guardrails, an update changes nothing of them, and an
/// uninstall takes them and tells the gate.
#[test]
fn a_computer_in_a_team_is_updated_and_leaves_with_quis() {
    let h = Home::new();
    let first = h.everything();
    let gate = team_gate::Gate::new();
    assert_eq!(h.setup().code, 0);
    let asks = |args: &[&str]| Ran::of(h.command(&h.installed(), args).env("QUIS_API_URL", &gate.url).output().unwrap());
    let joined = asks(&["team", "join", team_gate::CODE, "--name", "x", "--yes", "--json"]);
    assert_eq!(joined.code, 0, "{}", joined.text);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let team = h.at(".config/quis/team");
    let copy = std::fs::read(team.join("guardrails.json")).unwrap();
    gate.instead(Some(team_gate::Instead::HangsUp));
    std::fs::write(team.join("guardrails.json"), "x").unwrap();
    for tool in h.status()["tools"].as_array().unwrap() {
        assert_eq!((&tool["protected"], &tool["code"]), (&json!(false), &json!("team")), "{tool}");
    }
    std::fs::write(team.join("guardrails.json"), &copy).unwrap();
    gate.instead(None);

    let before = files_of(&h.everything()).into_iter().filter(|p| p.starts_with(".config/quis/team")).collect::<Vec<_>>();
    let joined = std::fs::read(team.join("joined.json")).unwrap();
    let two = build(&h.root().join("two"), other_quis(), "two");
    assert_eq!(h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]).code, 0);
    assert_eq!(files_of(&h.everything()).into_iter().filter(|p| p.starts_with(".config/quis/team")).collect::<Vec<_>>(), before);
    assert!(std::fs::read(team.join("joined.json")).unwrap() == joined && std::fs::read(team.join("guardrails.json")).unwrap() == copy);

    let plan = h.run(&h.installed(), &["uninstall", "--plan"]).text;
    assert!(plan.contains("Your team: this computer leaves it") && plan.contains("team/key"), "{plan}");
    let r = uninstalls_as_planned(&h, &[], &[]);
    assert!(r.text.contains("Your team: this computer is in it no more"), "{}", r.text);
    assert_eq!(gate.asked().last().unwrap(), "DELETE /v1/computers/me");
    same_files(&h.everything(), &first, &r.text);
}

/// The version of the plugin a quis carries.
fn plugin_version(h: &Home, quis: &Path) -> String {
    let text = h.run(quis, &["setup", "claude-code-plugin", "--dry-run"]).text;
    text.split_once("(version ").unwrap().1.split_once(')').unwrap().0.to_string()
}

#[test]
fn an_update_that_fails_goes_back_by_itself() {
    let h = Home::new();
    let first = h.everything();
    assert_eq!(h.setup().code, 0);
    let one = h.status();
    let two = build(&h.root().join("two"), other_quis(), "two");
    let update = ["update", "--from", two.to_str().unwrap(), "--yes", "--json"];
    let same = |why: &str, r: &Ran| {
        let now = h.status();
        assert_eq!(now["quis"], one["quis"], "{why}: {}", r.text);
        assert_eq!(h.states(), is(ALL_PROTECTED), "{why}: {}", r.text);
        assert!(h.record()["updating"].is_null() && std::fs::read_dir(h.at(".local/share/quis/builds")).unwrap().count() == 1, "{why}");
        assert_eq!(std::fs::read(h.installed()).unwrap(), std::fs::read(QUIS).unwrap(), "{why}");
    };
    // The new plugin leaks.
    h.fake("leaks", &plugin_version(&h, other_quis()));
    let r = h.run(&h.installed(), &update);
    assert_eq!((r.code, r.results()["quis"].as_str()), (17, "put_back"), "{}", r.text);
    assert!(r.text.contains("Claude Code isn't protected with the new build. Going back."), "{}", r.text);
    same("leaks", &r);
    h.unfake("leaks");
    // Its extension for pi leaks.
    let leaks = build(&h.root().join("three"), other_quis(), "leaks");
    let r = h.run(&h.installed(), &["update", "--from", leaks.to_str().unwrap(), "--yes", "--json"]);
    assert!(r.code == 17 && r.text.contains("pi isn't protected with the new build"), "{}", r.text);
    same("pi leaks", &r);
    // The plugin can't be put in; the one before is still there.
    h.fake("fail", "update");
    let r = h.run(&h.installed(), &update);
    h.unfake("fail");
    assert_eq!((r.code, r.results()["quis"].as_str()), (17, "put_back"), "{}", r.text);
    same("no plugin", &r);
    // Nothing works, not even going back: that is told, and the next update goes on from there.
    h.fake("fail", "marketplace update");
    let r = h.run(&h.installed(), &update);
    h.unfake("fail");
    assert!(r.code == 17 && r.text.contains("couldn't go back whole"), "{}", r.text);
    let r = h.run(&h.installed(), &["update", "--yes", "--json"]);
    assert_eq!((r.code, r.results()["quis"].as_str()), (0, "done"), "{}", r.text);
    same("fail", &r);
    // A build that is damaged, of two builds, doesn't run, or has no extension while pi needs one, changes nothing.
    let before = h.everything();
    let refused = |dir: &Path, why: &str| {
        let r = h.run(&h.installed(), &["update", "--from", dir.to_str().unwrap(), "--yes", "--json"]);
        assert!(r.code == 11 && r.text.contains(why), "{why}: {}", r.text);
    };
    let damaged = build(&h.root().join("four"), other_quis(), "four");
    std::fs::write(damaged.join(AAM_PI).join("dist/extension.js"), "of another build").unwrap();
    refused(&damaged, "it is damaged, or from another build");
    let no = h.root().join("no-quis");
    script(&no, "#!/bin/sh\nexit 1\n");
    refused(&build(&h.root().join("five"), &no, "five"), "the new quis doesn't run on this computer");
    let bare = build(&h.root().join("six"), other_quis(), "six");
    let mut m: Value = serde_json::from_slice(&std::fs::read(bare.join("build.json")).unwrap()).unwrap();
    m["files"] = json!({"quis": m["files"]["quis"]});
    std::fs::write(bare.join("build.json"), m.to_string()).unwrap();
    refused(&bare, "that build has no extension for pi, and pi loads quis's here");
    refused(&h.root().join("bin"), "holds no build of quis");
    let after = h.everything();
    let changed: Vec<_> = after.iter().filter(|(p, w)| before.get(*p) != Some(w)).map(|(p, _)| p.clone()).collect();
    assert!(changed.iter().all(|p| p.starts_with(".local/share/quis")), "{changed:?}");
    same("refused", &Ran { code: 0, text: String::new() });
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &first, "");
}

#[test]
fn an_update_that_was_cut_off_goes_back() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let one = h.status();
    let two = build(&h.root().join("two"), other_quis(), "two");
    h.fake("hang", "update");
    let mut child = h.command(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    child.kill().unwrap();
    child.wait().unwrap();
    let hanging: i32 = std::fs::read_to_string(h.root().join("fake/hanging")).unwrap().parse().unwrap();
    // SAFETY: the stand-in this test started.
    unsafe { libc::kill(hanging, libc::SIGKILL) };
    h.unfake("hang");
    let s = h.status();
    assert_eq!(s["quis"]["unfinished"], "update");
    assert!(h.states().values().any(|s| s != "protected"), "half an update is not called protected");
    let r = h.run(&h.installed(), &["setup", "--yes"]);
    assert!(r.code == 11 && r.text.contains("an update was cut off"), "{}", r.text);
    let r = h.run(&h.installed(), &["update", "--yes", "--json"]);
    assert_eq!((r.code, r.results()["quis"].as_str()), (0, "done"), "{}", r.text);
    assert_eq!(h.status()["quis"], one["quis"]);
    assert_eq!(h.states(), is(ALL_PROTECTED));
}

/// A quis that lies there and was never set up protects nothing, however well an update goes. What it says to type runs where
/// it says so: in a terminal that doesn't find quis yet, by its whole path.
#[test]
fn an_update_where_nothing_was_set_up_says_that_nothing_is_protected() {
    const NOTHING: &str = "Nothing is protected yet: ";
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(other_quis(), h.installed()).unwrap();
    let path = |found: bool| format!("{}{}:/usr/bin:/bin", if found { format!("{}:", h.at(".local/bin").display()) } else { String::new() }, h.root().join("bin").display());
    let advice = |text: &str| text.trim_end().rsplit_once(NOTHING).unwrap_or_else(|| panic!("{text}")).1.to_string();
    let runs = |advice: &str, found: bool| {
        let r = Ran::of(h.command(Path::new("/bin/sh"), &["-c", &format!("{advice} --plan")]).env("PATH", path(found)).output().unwrap());
        assert!(r.code == 0 && r.text.contains("what setup does"), "{advice}: {}", r.text);
    };
    let r = h.run(&h.build().join("quis"), &["update", "--yes"]);
    assert!(r.code == 0 && r.text.contains("✓ quis: 0.1.0 (one) is in place"), "{}", r.text);
    assert_eq!(advice(&r.text), "~/.local/bin/quis setup");
    runs(&advice(&r.text), false);
    // Nothing newer: the same is true, and a terminal that finds quis is told its name.
    for (found, says) in [(false, "~/.local/bin/quis setup"), (true, "quis setup")] {
        let r = Ran::of(h.command(&h.installed(), &["update"]).env("PATH", path(found)).output().unwrap());
        assert_eq!((r.code, advice(&r.text).as_str()), (0, says), "{}", r.text);
        runs(says, found);
    }
    // For an app the terminal is the next one that opens.
    let by_an_app = || Ran::of(h.command(&h.installed(), &["update", "--yes", "--json"]).env_remove("TERM").output().unwrap());
    assert_eq!(advice(by_an_app().events().last().unwrap()["text"].as_str().unwrap()), "~/.local/bin/quis setup");
    write(&h.at(".profile"), &format!("export PATH=\"{}\"\n", path(true)));
    assert_eq!(advice(by_an_app().events().last().unwrap()["text"].as_str().unwrap()), "quis setup");
    // One tool is enough for it to be untrue.
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]).code, 0);
    let r = h.run(&h.installed(), &["update"]);
    assert!(!r.text.contains(NOTHING), "{}", r.text);
}

/// Right after an installation the terminal at hand doesn't find quis: every command it is told to type has the whole path.
#[test]
fn what_to_type_after_an_installation_runs_in_the_same_terminal() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let has = |r: &Ran, part: &str| assert!(r.text.contains(part), "{part}: {}", r.text);
    // Before it, only the one that runs is there.
    has(&h.run(&quis, &["status"]), &format!("this one runs from {0}. Run {0} setup.", quis.display()));
    has(&h.run(&quis, &["update"]), &format!("quis isn't set up on this computer yet. Run {} setup\n", quis.display()));
    write(&h.at(".config/quis/paused"), "");
    has(&h.run(&quis, &["setup", "--apply", "claude-code"]), "Turn it on again, then run ~/.local/bin/quis status --test.");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    let r = h.run(&h.installed(), &["status"]);
    has(&r, "its folder isn't on your PATH. ~/.local/bin/quis setup can add it.");
    has(&r, "\nTo protect what isn't: ~/.local/bin/quis setup\n");
    h.fake("leaks", "all");
    has(&h.run(&h.installed(), &["setup", "--apply", "claude-code"]), "Run ~/.local/bin/quis setup once more");
    h.unfake("leaks");
    // An agent's person opens a terminal of their own, and that one doesn't find it either.
    let by_an_agent = |path: &str| Ran::of(h.command(&h.installed(), &["setup", "--yes"]).env("CLAUDECODE", "1").env("PATH", path).output().unwrap());
    let here = format!("{}:/usr/bin:/bin", h.root().join("bin").display());
    has(&by_an_agent(&here), "Run ~/.local/bin/quis setup in a terminal of your own");
    // Once a new terminal finds it, its name is enough there.
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "path"]).code, 0);
    has(&by_an_agent(&here), "Run quis setup in a terminal of your own");
    has(&h.run(&h.installed(), &["status"]), "To protect what isn't: ~/.local/bin/quis setup\n");
    let found = format!("{}:{here}", h.at(".local/bin").display());
    has(&Ran::of(h.command(&h.installed(), &["status"]).env("PATH", found).output().unwrap()), "To protect what isn't: quis setup\n");
}

/// Another program may be called quis: it is never given this one's version, and it comes back.
#[test]
fn a_program_of_the_same_name_is_not_called_quis() {
    let h = Home::new();
    script(&h.installed(), "#!/bin/sh\necho a game of questions\n");
    let first = h.everything();
    let quis = h.build().join("quis");
    let other = "another program named quis";
    for args in [&["status"][..], &["setup", "--yes"], &["update", "--plan"]] {
        let r = h.run(&quis, args);
        // This one is 0.1.0 (one), and the other has no version that quis knows.
        assert!(r.text.contains(other) && !r.text.replace("0.1.0 (one)", "").contains("0.1.0"), "{args:?}: {}", r.text);
        same_files(&h.everything(), &first, &r.text);
    }
    let r = h.run(&quis, &["update", "--yes"]);
    assert!(r.code == 0 && r.text.contains(other) && r.text.contains("✓ quis: 0.1.0 (one) is in place"), "{}", r.text);
    let r = h.run(&h.installed(), &["update", "--back", "--plan"]);
    assert!(r.text.contains(&format!("Goes back from quis 0.1.0 (one) to {other}.")), "{}", r.text);
    // It is theirs: nobody is told how to delete it.
    let own = "our own program named quis";
    let r = h.run(&h.installed(), &["uninstall", "--plan"]);
    assert!(r.text.contains(&format!("  quis: Y{own} comes back to ~/.local/bin/quis.\n")), "{}", r.text);
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains(&format!("✓ quis: y{own} is back at ~/.local/bin/quis.")), "{}", r.text);
    assert!(!r.text.contains("rm ") && !r.text.contains("from before setup"), "{}", r.text);
    same_files(&h.everything(), &first, &r.text);
    // Nor where setup never touched it.
    let r = h.run(&quis, &["uninstall", "--plan"]);
    assert!(r.text.contains(&format!("  quis: ~/.local/bin/quis stays: it is y{own}.\n")), "{}", r.text);
    let r = h.run(&quis, &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains(&format!("~/.local/bin/quis stays: it is y{own}.")) && !r.text.contains("rm "), "{}", r.text);
    same_files(&h.everything(), &first, &r.text);
}

/// The one line, run by an AI agent: quis isn't there yet, so "quis setup" would find nothing. They get the line.
#[test]
fn an_agent_that_runs_the_one_line_hands_the_person_that_line() {
    const LINE: &str = "In a terminal of your own: curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh\n";
    let h = Home::new();
    let quis = h.build().join("quis");
    let by_an_agent = |quis: &Path, args: &[&str]| Ran::of(h.command(quis, args).env("CLAUDECODE", "1").output().unwrap());
    let r = by_an_agent(&quis, &["setup", "--yes"]);
    assert!(r.code == 11 && r.text.contains(&format!("Claude Code runs this, and only a person can agree to it. {LINE}")), "{}", r.text);
    // Where an older one is in place, the line is what brings this one.
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(other_quis(), h.installed()).unwrap();
    let r = by_an_agent(&quis, &["update", "--yes"]);
    assert!(r.code == 11 && r.text.contains(LINE), "{}", r.text);
    // A quis that stays can be run again.
    let r = by_an_agent(&h.installed(), &["setup", "--yes"]);
    assert!(r.code == 11 && r.text.contains("Run ~/.local/bin/quis setup in a terminal of your own") && !r.text.contains("curl"), "{}", r.text);
}

/// A login by the name its folder has, used or not: what setup calls it is what the test looks for.
#[test]
fn a_login_that_was_never_used_is_set_up_and_tested() {
    let h = Home::new();
    let quis = h.build().join("quis");
    // One that the terminal names and nobody used, and one that isn't even there; both beside `~/.claude`.
    std::fs::create_dir_all(h.at(".claude-new")).unwrap();
    for name in ["new", "newer"] {
        let run = |args: &[&str]| Ran::of(h.command(&quis, args).env("CLAUDE_CONFIG_DIR", h.at(&format!(".claude-{name}"))).env_remove("CLAUDE_CODE_ENTRYPOINT").output().unwrap());
        let id = format!("claude-code:{name}");
        let r = run(&["setup", "--apply", &id, "--json"]);
        assert_eq!((r.code, r.results().get(&id).map(String::as_str)), (0, Some("protected")), "{}", r.text);
        assert!(h.record()["items"].get(&id).is_some(), "{}", h.record());
    }
}

/// The variable may name the home by another path than `HOME` does, a link's: it is the same login all the same, by the same name.
#[test]
fn a_login_named_by_another_path_to_the_home_is_the_same_one() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let link = h.root().join("another way");
    std::os::unix::fs::symlink(h.at(""), &link).unwrap();
    std::fs::create_dir_all(h.at(".claude-new")).unwrap();
    // A command of the person's own names it by the home.
    write(&h.at(".bashrc"), "alias claude-new='CLAUDE_CONFIG_DIR=~/.claude-new claude'\n");
    let before = h.everything();
    let by = |quis: &Path, home: &Path, folder: &Path, args: &[&str]| Ran::of(h.command(quis, args).env("HOME", home).env("CLAUDE_CONFIG_DIR", folder).env_remove("CLAUDE_CODE_ENTRYPOINT").output().unwrap());
    let ids = |r: &Ran, list: &str| -> Vec<String> {
        let v: Value = serde_json::from_str(&r.text).unwrap_or_else(|_| panic!("{}", r.text));
        v[list].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap().to_string()).filter(|id| id.starts_with("claude-code")).collect()
    };
    let logins = ["claude-code", "claude-code:new", "claude-code:work"];
    let r = by(&quis, &h.at(""), &link.join(".claude-new"), &["setup", "--yes"]);
    assert!(r.code == 0 && r.text.contains("✓ Claude Code (new): protected"), "{}", r.text);
    // However it is named, before its first use and after it.
    let used = h.at(".claude-new/.claude.json");
    for state in [None, Some("{}")] {
        state.iter().for_each(|s| write(&used, s));
        for (home, folder) in [(h.at(""), link.join(".claude-new")), (h.at(""), h.at(".claude-new")), (link.clone(), h.at(".claude-new")), (h.at(""), link.join(".claude"))] {
            let r = by(&h.installed(), &home, &folder, &["status", "--json"]);
            assert_eq!(ids(&r, "tools"), logins, "{home:?} {folder:?}: {}", r.text);
            let s: Value = serde_json::from_str(&r.text).unwrap();
            assert_eq!(s["quis"]["other_logins"], json!([]), "{home:?} {folder:?}");
            assert!(s["tools"].as_array().unwrap().iter().filter(|t| t["id"] != "codex" && t["id"] != "pi").all(|t| t["state"] == "protected"), "{home:?} {folder:?}: {s:#}");
        }
    }
    std::fs::remove_file(&used).unwrap();
    // An uninstall says beforehand all that it deletes: the plugin's folder isn't somebody else's.
    let by_the_link = |args: &[&str]| by(&h.installed(), &h.at(""), &link.join(".claude-new"), args);
    let r = by_the_link(&["uninstall", "--plan", "--json"]);
    assert!(r.text.contains("quis/claude-code-plugin/"), "{}", r.text);
    let r = by_the_link(&["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    // Claude Code's own, from its first start.
    let _ = std::fs::remove_file(&used);
    same_files(&h.everything(), &before, &r.text);
    // The usual folder, which isn't even there yet, is no second login.
    std::fs::remove_dir_all(h.at(".claude")).unwrap();
    std::fs::remove_file(h.at(".claude.json")).unwrap();
    let r = by(&quis, &h.at(""), &link.join(".claude"), &["setup", "--plan", "--json"]);
    assert_eq!(ids(&r, "items"), ["claude-code", "claude-code:work"], "{}", r.text);
}

/// Claude Code writes down where the home really is, whatever `HOME` calls it: it is told once, by its one name.
#[test]
fn a_home_that_is_a_link_is_no_project_beside_itself() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let link = h.root().join("another way");
    std::os::unix::fs::symlink(h.at(""), &link).unwrap();
    write(&h.at(".claude/settings.local.json"), "{\"disableAllHooks\": true}");
    write(&h.at(".claude.json"), &json!({"projects": {h.at("").to_str().unwrap().trim_end_matches('/'): {}}}).to_string());
    let r = Ran::of(h.command(&h.installed(), &["status", "--json"]).env("HOME", &link).output().unwrap());
    let s: Value = serde_json::from_str(&r.text).unwrap();
    assert_eq!(s["quis"]["projects_off"], json!([link]), "{s:#}");
}

/// The same for the folder that quis lies in: a terminal that finds it by another path finds it.
#[test]
fn a_path_that_names_the_home_another_way_needs_no_line() {
    let h = Home::new();
    let link = h.root().join("another way");
    std::os::unix::fs::symlink(h.at(""), &link).unwrap();
    write(&h.at(".profile"), &format!("export PATH=\"{}:{}:/usr/bin:/bin\"\n", link.join(".local/bin").display(), h.root().join("bin").display()));
    let quis = h.build().join("quis");
    let plan = |quis: &Path| -> Value { serde_json::from_str(&h.run(quis, &["setup", "--plan", "--json"]).text).unwrap() };
    let has_a_line = |plan: Value| plan["items"].as_array().unwrap().iter().any(|i| i["id"] == "path");
    assert!(!has_a_line(plan(&quis)));
    assert_eq!(h.run(&quis, &["setup", "--apply", "codex", "--json"]).code, 0);
    // Started by that other path, it is the one in place.
    assert!(!has_a_line(plan(&link.join(".local/bin/quis"))));
    let r = h.run(&h.installed(), &["status"]);
    assert!(r.text.contains("A new terminal window finds it"), "{}", r.text);
}

/// What is left behind is named as it is: a sign-in only where there is one.
#[test]
fn an_uninstall_names_a_sign_in_only_where_there_is_one() {
    let h = Home::new();
    write(&h.at(".config/quis/config.yaml"), "fail_mode: closed\n");
    assert_eq!(h.setup().code, 0);
    let plan = || h.run(&h.installed(), &["uninstall", "--plan"]).text;
    let text = plan();
    assert!(text.contains("  Your settings: ~/.config/quis/config.yaml\n") && !text.contains("sign-in"), "{text}");
    write(&h.at(".config/quis/credentials"), "api_key = \"made up\"\n");
    let text = plan();
    assert!(text.contains("  Your settings and your sign-in to the cloud: ~/.config/quis/config.yaml, ~/.config/quis/credentials\n"), "{text}");
    std::fs::remove_file(h.at(".config/quis/config.yaml")).unwrap();
    let text = plan();
    assert!(text.contains("  Your sign-in to the cloud: ~/.config/quis/credentials\n"), "{text}");
}

#[test]
fn a_quis_that_was_there_before_comes_back() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let first = h.everything();
    let two = build(&h.root().join("two"), other_quis(), "two");
    // Started from the new build, as an installer's app does it.
    let r = h.run(&two.join("quis"), &["update", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(std::fs::read(h.installed()).unwrap(), std::fs::read(other_quis()).unwrap());
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.text.contains("the one from before setup is back at ~/.local/bin/quis") && r.text.contains("To remove that quis too:\n  rm "), "{}", r.text);
    same_files(&h.everything(), &first, "");
}

#[test]
fn a_quis_of_the_systems_is_updated_by_the_system_and_its_pieces_follow() {
    let h = Home::new();
    // As a package installs it: the program, and the other pieces beside it.
    let package = |quis: &Path, name: &str| {
        let made = build(&h.root().join(name), quis, name);
        let lib = h.root().join("system/usr/lib/quis");
        let _ = std::fs::remove_dir_all(&lib);
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::create_dir_all(h.root().join("system/usr/bin")).unwrap();
        let program = h.root().join("system/usr/bin/quis");
        let _ = std::fs::remove_file(&program);
        std::fs::copy(quis, &program).unwrap();
        std::fs::rename(&made, &lib).unwrap();
        std::fs::remove_file(lib.join("quis")).unwrap();
        program
    };
    let quis = package(Path::new(QUIS), "one");
    let path = format!("{}:{}:/usr/bin:/bin", h.root().join("bin").display(), quis.parent().unwrap().display());
    write(&h.at(".profile"), &format!("export PATH=\"{path}\"\n"));
    let run = |args: &[&str]| Ran::of(h.command(&quis, args).env("PATH", &path).output().unwrap());
    let r = run(&["setup", "--yes", ]);
    assert!(r.code == 0 && !r.text.contains("copying it"), "{}", r.text);
    assert!(!h.installed().exists());
    let states = || {
        let s: Value = serde_json::from_str(&run(&["status", "--json"]).text).unwrap();
        s["tools"].as_array().unwrap().iter().map(|t| t["code"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert_eq!(states(), ["tested"; 4]);
    // The package manager changes quis alone.
    package(other_quis(), "two");
    assert_eq!(states(), ["old_piece", "old_piece", "old_program", "old_piece"]);
    // A tool that fails with it: told, and the pieces stay of one build, since quis can't go back.
    h.fake("leaks", &plugin_version(&h, other_quis()));
    let r = run(&["update", "--yes"]);
    h.unfake("leaks");
    assert!(r.code == 17 && r.text.contains("so there is nothing to go back to"), "{}", r.text);
    assert_eq!(states(), ["test_failed", "test_failed", "tested", "tested"]);
    assert_eq!(std::fs::read_to_string(h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js")).unwrap(), "two");
    // The earlier package again, and its pieces.
    package(Path::new(QUIS), "one-again");
    assert_eq!(states(), ["old_piece", "old_piece", "old_program", "old_piece"]);
    let r = run(&["update", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Some of its pieces are of an older build"), "{}", r.text);
    assert_eq!(states(), ["tested"; 4]);
    // Another build can't be put where only the system writes.
    std::fs::set_permissions(quis.parent().unwrap(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let three = build(&h.root().join("three"), other_quis(), "three");
    let r = run(&["update", "--from", three.to_str().unwrap(), "--yes"]);
    std::fs::set_permissions(quis.parent().unwrap(), std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        assert!(r.code == 11 && r.text.contains("belongs to the system"), "{}", r.text);
    }
    assert_eq!(run(&["uninstall", "--yes"]).code, 0);
    assert!(quis.exists());
}

#[test]
fn paused_and_routed_logins_and_a_service_that_stopped() {
    let h = Home::new();
    write(&h.at(".config/quis/paused"), "");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "not_tested"), ("codex", "protected")]), "{}", r.text);
    assert_eq!(h.states()["claude-code"], "paused");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    assert_eq!(h.states()["claude-code"], "not_tested");
    // The proxy stops: Codex can't reach its model, and setup starts it again.
    let pid: i32 = std::fs::read_to_string(h.root().join("services").join(format!("{SERVICE}.pid"))).unwrap().trim().parse().unwrap();
    // SAFETY: the service this test started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    wait_for(|| !h.service_runs());
    assert_eq!(h.states()["codex"], "not_working");
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.record()["tests"]["codex"]["code"], "nothing_passes", "quis is why it can't be used, not the tool");
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    assert_eq!(r.results(), is(&[("codex", "protected")]), "{}", r.text);
    // A login that the old command sent through a proxy: tested through it, and no plugin added.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
    let r = h.run(&h.installed(), &["setup", "claude-code", "--yes", "--port", &port, "--policy-root", h.root().join("system").to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.text);
}

#[test]
fn a_login_sent_through_a_proxy_gets_no_second_layer() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let settings = std::fs::read(h.at(".claude/settings.json")).unwrap();
    let port = h.port.to_string();
    let r = h.run(&h.installed(), &["setup", "claude-code", "--yes", "--port", &port, "--policy-root", h.root().join("system").to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.text);
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results(), is(&[("claude-code", "protected")]), "{}", r.text);
    assert!(!h.at(".claude/plugins").exists(), "no plugin beside the proxy");
    let s = h.status();
    assert_eq!((s["tools"][0]["by"].clone(), s["tools"][0]["state"].clone()), (json!("proxy"), json!("protected")));
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    assert_eq!(std::fs::read(h.at(".claude/settings.json")).unwrap(), settings);
}

#[test]
fn one_change_at_a_time() {
    let h = Home::new();
    h.fake("hang", "install");
    let mut child = h.command(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    for args in [&["setup", "--apply", "codex", "--json"][..], &["uninstall", "--yes", "--json"], &["update", "--back", "--yes", "--json"]] {
        let r = h.run(&h.installed(), args);
        assert_eq!(r.code, 11, "{args:?} {}", r.text);
    }
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    child.wait().unwrap();
}

#[test]
fn everything_goes_when_that_is_asked() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".config")).unwrap();
    let before = h.everything();
    write(&h.at(".config/quis/config.yaml"), "fail_mode: closed\n");
    write(&h.at(".config/quis/credentials"), "api_key = \"made up\"\n");
    assert_eq!(h.setup().code, 0);
    // The copies that `quis folder` keeps hold the person's own terms: named, and theirs to delete.
    let copy = h.at(".config/quis/config.yaml.bak-20261224-010203");
    write(&copy, "custom_terms: []\n");
    let stays = "This stays even then, since it holds what you wrote yourself:\n  Older copies of your settings: 1 file in ~/.config/quis\n";
    let plan = h.run(&h.installed(), &["uninstall", "--plan", "--everything"]).text;
    assert!(plan.contains(stays) && !plan.contains("config.yaml.bak"), "{plan}");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["uninstall", "--plan", "--everything", "--json"]).text).unwrap();
    assert!(plan["stays"][0]["files"] == json!([copy]) && !plan["deletes"].to_string().contains(".bak-"), "{plan:#}");
    let plain = h.run(&h.installed(), &["uninstall", "--plan"]).text;
    assert!(plain.contains("  Older copies of your settings: 1 file in ~/.config/quis\n"), "{plain}");
    let r = h.run(&h.installed(), &["uninstall", "--yes", "--everything"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(copy.exists() && r.text.contains("This stays on your computer:\n  Older copies of your settings: 1 file in ~/.config/quis\n"), "{}", r.text);
    std::fs::remove_dir_all(h.at(".config/quis")).unwrap();
    same_files(&h.everything(), &before, "");
}

#[test]
fn no_administrator_is_ever_needed() {
    let h = Home::new();
    let r = h.setup();
    assert!(!r.text.contains("sudo") && !r.text.contains("administrator"));
    let source: String = std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands/guided")).unwrap().flatten().filter_map(|f| std::fs::read_to_string(f.path()).ok()).collect();
    assert!(!source.contains("\"sudo\"") && !source.contains("osascript") && !source.contains("pkexec"));
}

/// A person at a terminal: what they see until `until` shows, then what they type.
struct Terminal {
    master: std::fs::File,
    seen: String,
    /// How far they have read.
    read: usize,
}

impl Terminal {
    fn start(c: &mut Command) -> (Terminal, pty::Ends) {
        let (master, slave) = pty::open();
        let child = c.stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave).spawn().unwrap();
        (Terminal { master, seen: String::new(), read: 0 }, pty::Ends(child))
    }

    fn until(&mut self, text: &str) {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let started = Instant::now();
        loop {
            if let Some(at) = self.seen[self.read..].find(text) {
                self.read += at + text.len();
                return;
            }
            assert!(started.elapsed() < Duration::from_secs(60), "{text:?} never came: {}", self.seen);
            let mut fd = libc::pollfd { fd: self.master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: poll on one descriptor this terminal owns.
            if unsafe { libc::poll(&mut fd, 1, 200) } > 0 {
                let mut buf = [0u8; 4096];
                let n = self.master.read(&mut buf).unwrap_or(0);
                self.seen.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    }

    fn types(&mut self, text: &str) {
        use std::io::Write;
        writeln!(self.master, "{text}").unwrap();
    }
}

#[test]
fn a_person_ticks_what_they_want_and_nothing_starts_before_their_yes() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let before = h.everything();
    let ask = "q to stop:";
    // They look, and stop.
    let (mut t, mut child) = Terminal::start(&mut h.command(&quis, &["setup"]));
    t.until(ask);
    for nothing in ["", "99", "0", "yo", "-1"] {
        t.types(nothing);
        t.until("That isn't on the list.");
        t.until(ask);
    }
    t.types("q");
    t.until("Nothing was changed.");
    child.wait().unwrap();
    same_files(&h.everything(), &before, &t.seen);
    // They untick all but Codex, and say yes.
    let (mut t, mut child) = Terminal::start(&mut h.command(&quis, &["setup"]));
    t.until(ask);
    t.types("1");
    t.until("quis itself is needed for the others.");
    for n in ["2", "3", "5", "6"] {
        t.until(ask);
        t.types(n);
        t.until(&format!("{n} [ ]"));
    }
    t.until(ask);
    same_files(&h.everything(), &before, &t.seen);
    t.types("y");
    t.until("Codex: protected in your terminal.");
    child.wait().unwrap();
    assert_eq!(h.states(), is(&[("claude-code", "not_set_up"), ("claude-code:work", "not_set_up"), ("codex", "protected"), ("pi", "not_set_up")]));
    // An uninstall asks too, and only a yes is a yes.
    let set_up = h.everything();
    for answer in ["", "n", "yess"] {
        let (mut t, mut child) = Terminal::start(&mut h.command(&h.installed(), &["uninstall"]));
        t.until("y for yes:");
        t.types(answer);
        t.until("Nothing was changed.");
        child.wait().unwrap();
        same_files(&h.everything(), &set_up, answer);
    }
    let (mut t, mut child) = Terminal::start(&mut h.command(&h.installed(), &["uninstall"]));
    t.until("y for yes:");
    t.types("yes");
    t.until("is gone.");
    // Everything it still has to say is read, so that it can end.
    t.until("they keep quis, which counts on.");
    child.wait().unwrap();
    same_files(&h.everything(), &before, &t.seen);
}

#[test]
fn one_login_that_fails_leaves_the_other_as_it_is() {
    let h = Home::new();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.code, 0, "{}", r.text);
    let before = h.everything();
    h.fake("fail", "install");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code:work", "--json"]);
    h.unfake("fail");
    assert_eq!(r.results(), is(&[("claude-code:work", "put_back")]), "{}", r.text);
    // Both logins load the plugin from the same folder: it stays for the one that uses it.
    let of_the_other = |l: Listing| l.into_iter().filter(|(p, _)| !p.starts_with(".local/share/quis/setup")).map(|(p, w)| (p, w.split('.').next().unwrap().rsplit_once(' ').filter(|_| w.starts_with("file")).map_or(w.clone(), |(w, _)| w.to_string()))).collect::<Listing>();
    same_files(&of_the_other(h.everything()), &of_the_other(before), &r.text);
    assert_eq!(h.states()["claude-code"], "protected");
    let r = h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["claude-code"], "protected", "{}", r.text);
}

#[test]
fn an_uninstall_that_stops_half_way_keeps_quis_and_goes_on_later() {
    let h = Home::new();
    let before = h.everything();
    assert_eq!(h.setup().code, 0);
    let good = std::fs::read(h.at(".codex/config.toml")).unwrap();
    let held = std::fs::metadata(h.at(".codex/config.toml")).unwrap().modified().unwrap();
    std::fs::write(h.at(".codex/config.toml"), [good.as_slice(), b"= broken\n"].concat()).unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 17, "{}", r.text);
    assert!(r.text.contains("Codex: quis is still there:") && r.text.contains("quis itself stays until everything is out."), "{}", r.text);
    // Codex is still sent through quis, which is there and answers.
    assert!(h.installed().exists() && h.service_runs() && h.record()["items"].as_object().unwrap().keys().eq(["codex"]));
    std::fs::write(h.at(".codex/config.toml"), good).unwrap();
    std::fs::File::open(h.at(".codex/config.toml")).unwrap().set_modified(held).unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn a_tool_that_says_it_did_and_did_not() {
    let h = Home::new();
    h.fake("pi-lies", "1");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "pi", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("pi", "put_back")]), "{}", r.text);
    assert!(r.text.contains("it was done, and isn't there"), "{}", r.text);
}

#[test]
fn where_an_organisation_decides_nothing_is_guessed() {
    let h = Home::new();
    let managed = if cfg!(target_os = "macos") { "system/Library/Application Support/ClaudeCode/managed-settings.json" } else { "system/etc/claude-code/managed-settings.json" };
    write(&h.root().join(managed), "{\"env\": {\"ANTHROPIC_BASE_URL\": \"https://gateway.example.com\"}}");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "not_tested")]), "{}", r.text);
    assert!(r.text.contains("your organisation's settings decide where Claude Code sends"), "{}", r.text);
    assert_eq!(h.states()["claude-code"], "not_tested");
    std::fs::remove_file(h.root().join(managed)).unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["claude-code"], "protected");
    // Another organisation's settings than it was tested with: nobody knows any more.
    write(&h.root().join(managed), "{\"env\": {\"ANTHROPIC_BASE_URL\": \"https://gateway.example.com\"}}");
    let s = h.status();
    assert_eq!((s["tools"][0]["state"].clone(), s["tools"][0]["code"].clone()), (json!("not_tested"), json!("managed")));
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["claude-code"], "not_tested");
    // One that decides nothing here still counts as another.
    write(&h.root().join(managed), "{\"allowManagedHooksOnly\": true}");
    assert_eq!(h.states()["claude-code"], "not_tested");
}

#[test]
fn started_by_an_app_it_finds_the_tools_and_what_they_need() {
    let h = Home::new();
    // As an app starts it: a short PATH, no TERM. The tools lie where nvm puts them, and need a program there.
    let node = h.at(".nvm/versions/node/v24.1.0/bin");
    let old = h.at(".nvm/versions/node/v9.0.0/bin");
    for tool in ["claude", "codex", "pi"] {
        let text = std::fs::read_to_string(h.root().join("bin").join(tool)).unwrap().replace("#!/bin/sh\n", "#!/bin/sh\nneeded || exit 1\n");
        script(&node.join(tool), &text);
        script(&old.join(tool), "#!/bin/sh\nexit 1\n");
        std::fs::remove_file(h.root().join("bin").join(tool)).unwrap();
    }
    script(&node.join("needed"), "#!/bin/sh\n");
    let quis = h.build().join("quis");
    let run = |quis: &Path, args: &[&str]| {
        let mut c = h.command(quis, args);
        // The fakes of the system's own programs stay first.
        for tool in ["launchctl", "systemctl", "ps"] {
            script(&h.root().join("short").join(tool), &std::fs::read_to_string(h.root().join("bin").join(tool)).unwrap());
        }
        Ran::of(c.env("PATH", format!("{}:/usr/bin:/bin", h.root().join("short").display())).env_remove("TERM").output().unwrap())
    };
    let plan: Value = serde_json::from_str(&run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    assert!(plan["items"].as_array().unwrap().iter().any(|i| i["id"] == "path"), "the shell is asked for its PATH: {plan:#}");
    let r = run(&quis, &["setup", "--apply", "claude-code,codex,pi", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "protected"), ("codex", "protected"), ("pi", "protected")]), "{}", r.text);
    let s: Value = serde_json::from_str(&run(&h.installed(), &["status", "--json"]).text).unwrap();
    assert!(s["quis"]["on_path"].is_null() && s["tools"][0]["programs"][0]["path"] == node.join("claude").to_str().unwrap(), "{s:#}");
}

#[test]
fn a_quis_that_is_a_link_is_updated_where_it_comes_from() {
    let h = Home::new();
    let cellar = h.at("cellar/quis");
    std::fs::create_dir_all(cellar.parent().unwrap()).unwrap();
    std::fs::copy(QUIS, &cellar).unwrap();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::os::unix::fs::symlink(&cellar, h.installed()).unwrap();
    let before = h.everything();
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    assert!(r.code == 11 && r.text.contains("is a link to ~/cellar/quis"), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn a_quis_replaced_by_hand_is_told_and_its_pieces_follow() {
    let h = Home::new();
    let first = h.everything();
    assert_eq!(h.setup().code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    // Somebody copied another quis over the one in place. There is nothing whole to go back to.
    std::fs::copy(other_quis(), h.root().join("new")).unwrap();
    std::fs::rename(h.root().join("new"), h.installed()).unwrap();
    let states = h.states();
    assert_eq!((states["claude-code"].as_str(), states["pi"].as_str()), ("not_working", "not_working"));
    let three = build(&h.root().join("three"), Path::new(QUIS), "three");
    let before = h.everything();
    for (args, why) in [(&["update", "--from", three.to_str().unwrap(), "--yes"][..], "nothing whole to go back to"), (&["update", "--yes"], "the pieces must all be of one build")] {
        let r = h.run(&h.installed(), args);
        assert!(r.code == 11 && r.text.contains(why), "{}", r.text);
        let but_setup = |l: Listing| l.into_iter().filter(|(p, _)| !p.starts_with(".local/share/quis")).collect::<Listing>();
        same_files(&but_setup(h.everything()), &but_setup(before.clone()), &r.text);
    }
    // With the folder it came in, the pieces follow it.
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let r = h.run(&h.installed(), &["update", "--from", three.to_str().unwrap(), "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &first, &r.text);
}

#[test]
fn a_service_that_starts_a_quis_of_another_place() {
    let h = Home::new();
    let elsewhere = h.at(".cargo/bin/quis");
    std::fs::create_dir_all(elsewhere.parent().unwrap()).unwrap();
    std::fs::copy(other_quis(), &elsewhere).unwrap();
    let r = h.run(&elsewhere, &["setup", "codex", "--yes", "--port", &h.port.to_string()]);
    assert_eq!(r.code, 0, "{}", r.text);
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    std::fs::remove_file(&elsewhere).unwrap();
    assert_eq!(h.status()["tools"][2]["code"], "old_program");
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    assert_eq!(r.results(), is(&[("codex", "protected")]), "{}", r.text);
}

#[test]
fn an_older_quis_runs_that_does_not_say_which_it_is() {
    // Only seen from a newer one: it can't tell, and says so as it is.
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    let s: Value = serde_json::from_str(&h.run(&two.join("quis"), &["status", "--json"]).text).unwrap();
    assert_eq!((s["quis"]["running_other"].clone(), s["tools"][2]["state"].clone()), (json!(true), json!("protected")), "{s:#}");
    assert!(s["tools"][0]["piece"]["current"].is_null());
}

#[test]
fn a_login_that_is_gone_is_not_made_again() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    std::fs::remove_dir_all(h.at(".claude-work")).unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert!(!h.at(".claude-work").exists() && !h.at(".local/share/quis").exists(), "{}", r.text);
}

#[test]
fn a_persons_own_pi_that_loads_setups_extension_follows_and_never_breaks() {
    let h = Home::new();
    let entry = h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,claude-code:work,codex"]);
    assert_eq!(r.code, 0, "{}", r.text);
    write(&h.at(".bashrc"), &format!("pi() {{ command pi -e \"{}\" \"$@\"; }}\n", entry.display()));
    assert_eq!(h.run(&h.installed(), &["setup", "--yes"]).code, 0);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    assert_eq!(std::fs::read_to_string(h.at(".pi/agent/settings.json")).unwrap(), "{ \"theme\": \"dark\" }\n");
    // An update brings it along, tests it, and goes back when it fails.
    let leaks = build(&h.root().join("two"), other_quis(), "leaks");
    let r = h.run(&h.installed(), &["update", "--from", leaks.to_str().unwrap(), "--yes"]);
    assert!(r.code == 17 && r.text.contains("pi isn't protected with the new build"), "{}", r.text);
    assert_eq!((std::fs::read_to_string(&entry).unwrap().as_str(), h.states()), ("one", is(ALL_PROTECTED)));
    // An uninstall leaves what it loads.
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Your own pi in ~/.bashrc loads quis's extension from ~/.local/share/quis, so that stays."), "{}", r.text);
    assert_eq!(std::fs::read_to_string(&entry).unwrap(), "one");
    assert!(!h.installed().exists() && !h.at(".local/share/quis/setup").exists());
}

/// The app comes with the build, into the person's own Applications folder, and opens at login only where
/// that was ticked.
#[cfg(target_os = "macos")]
#[test]
fn the_app_is_put_in_place_changed_with_quis_and_taken_out() {
    let h = Home::new();
    let quis = h.build().join("quis");
    with_app(&h.build(), "0.1.0");
    let before = h.everything();
    let plan: Value = serde_json::from_str(&h.run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    let of = |id: &str| plan["items"].as_array().unwrap().iter().find(|i| i["id"] == id).unwrap().clone();
    assert_eq!((of("app")["ticked"].clone(), of("app")["changes"].clone(), of("at-login")["ticked"].clone()), (json!(true), json!(["~/Applications/Quis.app"]), json!(false)));
    let r = h.run(&quis, &["setup", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Quis app: in place. Open Quis from ~/Applications."), "{}", r.text);
    let app = h.at("Applications/Quis.app");
    let mode = |path: &str| std::fs::metadata(app.join(path)).unwrap().mode() & 0o777;
    assert_eq!((mode("Contents/MacOS/quis-desktop"), mode("Contents/Info.plist"), mode("Contents")), (0o755, 0o644, 0o755));
    assert!(!h.root().join("fake/app").exists(), "it wasn't started, and doesn't open at login");
    assert_eq!(std::fs::read_dir(h.at("Applications")).unwrap().count(), 1);
    let s = h.status();
    assert_eq!(s["app"], json!({"path": app, "version": "0.1.0", "by_setup": true, "current": true}));
    assert!(h.run(&h.installed(), &["setup", "--yes"]).text.contains("There is nothing to do."));
    // With another build it changes too, and goes back with it.
    let two = build(&h.root().join("two"), other_quis(), "two");
    with_app(&two, "0.2.0");
    h.fake("ps", &format!("  11 01:00 {}\n", app.join("Contents/MacOS/quis-desktop").display()));
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!((r.code, r.events().last().unwrap()["restart"].clone()), (0, json!(["the Quis app"])), "{}", r.text);
    assert_eq!((h.status()["app"]["version"].clone(), h.status()["app"]["current"].clone()), (json!("0.2.0"), json!(true)));
    assert_eq!(h.run(&h.installed(), &["update", "--back", "--yes"]).code, 0);
    assert_eq!(h.status()["app"]["version"], "0.1.0");
    // One that brings no app leaves it, and says so.
    let three = build(&h.root().join("three"), other_quis(), "three");
    let r = h.run(&h.installed(), &["update", "--from", three.to_str().unwrap(), "--yes"]);
    assert!(r.code == 0 && r.text.contains("The Quis app stays as it is"), "{}", r.text);
    assert_eq!((h.status()["app"]["version"].clone(), h.status()["app"]["current"].clone()), (json!("0.1.0"), Value::Null));
    // And another: the build it came from is two updates back, and still says which files are its.
    let four = build(&h.root().join("four"), other_quis(), "four");
    assert_eq!(h.run(&h.installed(), &["update", "--from", four.to_str().unwrap(), "--yes"]).code, 0);
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains("It still runs: quit it from its icon."), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    assert_eq!(std::fs::read_to_string(h.root().join("fake/app")).unwrap(), "--at-login off\n", "whatever the person turned on in the app");
}

#[cfg(target_os = "macos")]
#[test]
fn the_app_opens_at_login_only_after_a_yes_to_that() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let before = h.everything();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "app,at-login", "--json"]);
    assert_eq!((r.code, r.results()), (0, is(&[("quis", "done"), ("app", "done"), ("at-login", "done")])), "{}", r.text);
    let asked = || std::fs::read_to_string(h.root().join("fake/app")).unwrap();
    assert_eq!(asked(), "--at-login on\n");
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Open at login: gone."), "{}", r.text);
    assert_eq!(asked(), "--at-login on\n--at-login off\n");
    same_files(&h.everything(), &before, &r.text);
}

#[cfg(target_os = "macos")]
#[test]
fn an_app_that_the_person_put_there_is_theirs() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let quis = h.build().join("quis");
    // In the system's Applications folder, from a disk image.
    let theirs = h.root().join("system/Applications/Quis.app");
    write(&theirs.join("Contents/Info.plist"), "<string>app.archangelmichael.quis</string>");
    let r = h.run(&quis, &["setup", "--yes"]);
    assert!(r.code == 0 && !r.text.contains("Quis app"), "{}", r.text);
    assert_eq!((h.status()["app"]["by_setup"].clone(), h.at("Applications").exists()), (json!(false), false));
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.text.contains("Quis.app stays, since you put it there"), "{}", r.text);
    assert!(theirs.join("Contents/Info.plist").exists() && !h.root().join("fake/app").exists());
    std::fs::remove_dir_all(&theirs).unwrap();
    // In setup's own place: another app by that name, or a link.
    let there = h.at("Applications/Quis.app");
    write(&there.join("Contents/Info.plist"), "<string>org.example.other</string>");
    let before = h.everything();
    let r = h.run(&quis, &["setup", "--yes"]);
    assert!(r.code == 0 && !r.text.contains("Quis app"), "{}", r.text);
    h.run(&h.installed(), &["uninstall", "--everything", "--yes"]);
    same_files(&h.everything(), &before, "");
    // Or no app at all.
    std::fs::remove_dir_all(&there).unwrap();
    std::fs::write(&there, "a file").unwrap();
    let before = h.everything();
    let r = h.run(&quis, &["setup", "--yes"]);
    assert!(r.text.contains("Something else is at ~/Applications/Quis.app. Move it away") && !r.text.contains("Quis app: in place"), "{}", r.text);
    h.run(&h.installed(), &["uninstall", "--everything", "--yes"]);
    same_files(&h.everything(), &before, "");
}

/// A person's settings turned quis off in the folder for temporary files, where the test ran, so the plugin stood aside there,
/// as it should, and the test told them in red that a key went out. They were protected (2026-12-24).
#[test]
fn the_test_runs_where_quis_is_on() {
    let h = Home::new();
    let temp = h.root().join("tmp");
    // By a link, as `/tmp` is one: what counts is where it leads.
    let link = h.root().join("a link");
    std::os::unix::fs::symlink(&temp, &link).unwrap();
    write(&h.at(".config/quis/config.yaml"), &format!("claude_code:\n  exclude_dirs:\n    - \"{}\"\n", link.display()));
    let r = h.setup();
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(h.states(), is(ALL_PROTECTED), "{}", r.text);
    assert!(!r.text.contains("went out") && !r.text.contains("quis is off in this session"), "{}", r.text);
    let r = h.run(&h.installed(), &["status", "--test"]);
    assert!(r.code == 0 && r.text.matches(": protected in your terminal.").count() == 4, "{}", r.text);
    // No folder of a test is left in any of the places, and no note on one.
    let here = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("quis-")).collect::<Vec<_>>();
    assert_eq!((here(&temp), here(&h.at(".local/share/quis")), here(&cache_of(&h))), (vec![], vec![], vec![]));
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    assert_eq!((r.code, h.states()), (0, is(ALL_PROTECTED)), "{}", r.text);
    // One that was cut off left its folder there: the next quis sweeps it.
    let left = h.at(".local/share/quis").join(format!("quis-{}-0123456789ab", i32::MAX));
    std::fs::create_dir(&left).unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && !left.exists() && !h.at(".local/share/quis").exists(), "{}", r.text);
}

fn cache_of(h: &Home) -> PathBuf {
    h.at(if cfg!(target_os = "macos") { "Library/Caches/app.archangelmichael" } else { ".cache/quis" })
}

/// Where quis would stand aside in every folder, nothing is asked: "not tested", with the reason. Once the key was seen it is
/// "not protected", whatever the reason, and no tick is left.
#[test]
fn a_test_in_which_quis_stood_aside_is_no_test() {
    // On Linux a temporary home lies in /tmp, and a list with /tmp in it, a folder above the home, is no config at all.
    let h = Home::below(&if cfg!(target_os = "macos") { std::env::temp_dir() } else { "/var/tmp".into() });
    let config = h.at(".config/quis/config.yaml");
    let off = |dirs: &[PathBuf]| write(&config, &format!("claude_code:\n  exclude_dirs: {}\n", json!(dirs)));
    let everywhere = [h.root().join("tmp"), h.at(".local/share/quis"), cache_of(&h), "/tmp".into(), "/private/tmp".into()];
    let not_tested = |r: &Ran, id: &str, reason: &str| {
        let e = r.events().into_iter().find(|e| e["event"] == "result" && e["id"] == id).unwrap_or_else(|| panic!("{}", r.text));
        let text = e["text"].as_str().unwrap();
        assert!(e["result"] == "not_tested" && text.contains(reason) && !text.contains("went out") && !text.contains("not protected"), "{reason}: {e:#}");
    };
    off(&everywhere);
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,claude-code:work,codex,pi", "--json"]);
    not_tested(&r, "claude-code", "quis is off");
    not_tested(&r, "claude-code:work", "quis is off");
    // The list is Claude Code's alone.
    assert_eq!((r.results()["codex"].as_str(), r.results()["pi"].as_str()), ("protected", "protected"), "{}", r.text);
    assert_eq!(h.states(), is(&[("claude-code", "not_tested"), ("claude-code:work", "not_tested"), ("codex", "protected"), ("pi", "protected")]), "the plugin stays");
    // The login's own settings give its quis another list than this quis reads.
    std::fs::remove_file(&config).unwrap();
    let other = h.at("other.yaml");
    write(&other, &format!("claude_code:\n  exclude_dirs: {}\n", json!(everywhere)));
    let settings = h.at(".claude/settings.json");
    let was = std::fs::read_to_string(&settings).unwrap();
    std::fs::write(&settings, was.replace("\"FOO\": \"bar\"", &format!("\"FOO\": \"bar\", \"QUIS_CONFIG\": {}", json!(other)))).unwrap();
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code,claude-code:work", "--json"]);
    // quis folder list knows nothing of that one, so nobody is sent there.
    not_tested(&r, "claude-code", "quis is off in every folder where it could run the test, by ~/other.yaml");
    assert!(!r.text.contains("quis folder list"), "{}", r.text);
    assert_eq!(r.results()["claude-code:work"], "protected", "{}", r.text);
    // Off by it in the first of them only: the test runs in the next.
    write(&other, &format!("claude_code:\n  exclude_dirs: {}\n", json!(everywhere[..1])));
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results()["claude-code"], "protected", "{}", r.text);
    std::fs::write(&settings, &was).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // Paused, just as the test began: the key went out, and that is what is said.
    h.fake("pauses", "yes");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    let e = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((e["result"].clone(), e["code"].clone()), (json!("not_protected"), json!("stood_aside")), "{e:#}");
    assert!(e["text"].as_str().unwrap().contains("quis was paused as the test began") && !r.text.contains("report it"), "{e:#}");
    h.unfake("pauses");
    assert_eq!(h.states()["claude-code"], "paused");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    let t = of(&h.status(), "claude-code");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_working"), json!("stood_aside")), "no tick from an earlier test: {t:#}");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // The notes on these sessions went with them.
    assert_eq!(std::fs::read_dir(cache_of(&h).join("claude-code-aside")).unwrap().count(), 0);
    // A key that went out while quis was on is told as ever.
    h.fake("leaks", "all");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert!(r.results()["claude-code"] == "not_protected" && r.text.contains("went out"), "{}", r.text);
    // Also where somebody stops it right after.
    let claude = &h.record()["tests"]["claude-code"]["code"];
    assert_eq!(claude, "went_out");
    h.fake("hang", "asked");
    let child = h.command(&h.installed(), &["setup", "--apply", "claude-code", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let r = Ran::of(child.wait_with_output().unwrap());
    assert_eq!(r.results()["claude-code"], "not_protected", "{}", r.text);
}

/// A quis that is stopped as soon as a tool has sent its question (`asked`), or before it does (`-p`).
fn stopped_at(h: &Home, when: &str, args: &[&str], signal: i32) -> Ran {
    h.unfake("hanging");
    h.fake("hang", when);
    let child = h.command(&h.installed(), args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for(|| std::fs::read_to_string(h.root().join("fake/hanging")).is_ok_and(|p| !p.trim().is_empty()));
    // What was sent has come.
    std::thread::sleep(Duration::from_millis(300));
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, signal) };
    h.unfake("hang");
    let r = Ran::of(child.wait_with_output().unwrap());
    let tool: i32 = std::fs::read_to_string(h.root().join("fake/hanging")).unwrap().trim().parse().unwrap();
    // SAFETY: signal 0 only asks; the stand-in for the tool, by the id it wrote down, is this test's.
    let lives = || unsafe { libc::kill(tool, 0) } == 0;
    assert!(signal == libc::SIGKILL || !lives(), "the tool ends with a quis that heard the stop: {}", r.text);
    unsafe { libc::kill(tool, libc::SIGKILL) };
    r
}

/// After a key was seen, no command, no order of them and no interruption leaves a tick that an earlier test earned. Only
/// a later test that shows it does.
#[test]
fn no_tick_is_left_after_a_key_was_seen_however_it_ends() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    let from = two.to_str().unwrap().to_string();
    let now = || {
        let t = of(&h.status(), "claude-code");
        let line = h.run(&h.installed(), &["status"]).text.lines().find(|l| l.contains("Claude Code (2.1.356)")).unwrap().to_string();
        assert_eq!(line.starts_with('✓'), t["state"] == "protected", "{line}");
        (t["state"].as_str().unwrap().to_string(), t["code"].as_str().unwrap().to_string(), line)
    };
    let again = |what: &str| {
        h.unfake("leaks");
        assert_eq!(tested(&h, "claude-code")["state"], "protected", "{what}");
        h.fake("leaks", "all");
    };
    let not_protected = |what: &str| {
        let (state, _, line) = now();
        assert!(state == "not_working" && line.starts_with("✗ ") && line.contains("a made-up key went out: don't give it anything secret."), "{what}: {line}");
    };
    h.fake("leaks", "all");
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let r = stopped_at(&h, "asked", &["status", "--test"], signal);
        assert!(r.code == 17 && r.text.contains("Stopped.") && r.text.contains("✗ Claude Code (2.1.356): not protected."), "{}", r.text);
        not_protected("status --test, stopped");
        again("status --test, stopped");
    }
    let r = stopped_at(&h, "asked", &["update", "--from", &from, "--yes"], libc::SIGINT);
    assert!(r.code == 11 && r.text.contains("you stopped it. A made-up key had gone out of Claude Code by then: don't give it anything secret"), "{}", r.text);
    not_protected("update, stopped before it changed anything");
    // Whatever is asked next, and however that ends: what was seen stands.
    stopped_at(&h, "-p", &["status", "--test"], libc::SIGINT);
    not_protected("a later test that was stopped before it asked");
    stopped_at(&h, "-p", &["status", "--test"], libc::SIGKILL);
    not_protected("a later test that was killed before it asked");
    h.fake("mute", "1");
    h.run(&h.installed(), &["status", "--test"]);
    h.unfake("mute");
    not_protected("a later test that came to nothing");
    h.run(&h.installed(), &["setup", "--plan"]);
    write(&h.at(".config/quis/paused"), "");
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(now().0, "paused");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    not_protected("a pause");
    again("update");
    // Killed, nobody can say what the test saw: the earlier tick goes as the test begins.
    for args in [&["status", "--test"][..], &["setup", "--apply", "claude-code", "--json"], &["update", "--from", &from, "--yes"]] {
        stopped_at(&h, "asked", args, libc::SIGKILL);
        let (state, code, line) = now();
        assert_eq!((state.as_str(), code.as_str()), ("not_tested", "cut_off"), "{args:?}: {line}");
        assert!(line.contains("was cut off"), "{line}");
        // Stopped before it asked: that says no more, and no less.
        stopped_at(&h, "-p", &["status", "--test"], libc::SIGINT);
        assert_eq!(now().1, "cut_off", "{args:?}");
        again("killed");
    }
    // The new build leaks, and it is stopped right then: that is said, and the build before comes back.
    h.fake("leaks", &plugin_version(&h, &two.join("quis")));
    h.unfake("hanging");
    h.fake("hang", "asked");
    let child = h.command(&h.installed(), &["update", "--from", &from, "--yes"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid = || std::fs::read_to_string(h.root().join("fake/hanging")).ok().and_then(|p| p.trim().parse::<i32>().ok());
    wait_for(|| pid().is_some());
    let first = pid().unwrap();
    // SAFETY: the stand-in for the tool, by the id it wrote down.
    unsafe { libc::kill(first, libc::SIGKILL) };
    wait_for(|| pid().is_some_and(|p| p != first));
    std::thread::sleep(Duration::from_millis(300));
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    h.unfake("hang");
    let r = Ran::of(child.wait_with_output().unwrap());
    assert!(r.text.contains("You stopped it. With the new build a made-up key had gone out of Claude Code. Going back."), "{}", r.text);
    assert!(h.status()["quis"]["build"]["commit"] == "one" && now().0 == "protected", "tested again with the build before: {}", r.text);
    // Stopped before anything was sent: nothing was seen, and what was shown stands.
    h.unfake("leaks");
    stopped_at(&h, "-p", &["status", "--test"], libc::SIGINT);
    assert_eq!(now().0, "protected");
}

/// The same by the longer ways: a setting that changes and changes back, an update and the way back, an uninstall, a setup
/// that is killed.
#[test]
fn no_tick_comes_back_by_a_longer_way() {
    let h = Home::new();
    let quis = h.build().join("quis");
    assert_eq!(h.run(&quis, &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    let settings = h.at(".claude/settings.json");
    let was = std::fs::read_to_string(&settings).unwrap();
    let other = was.replace("\"FOO\": \"bar\"", "\"FOO\": \"other\"");
    assert_ne!(was, other);
    let state = || h.states()["claude-code"].clone();
    // Protected with one setting; the key goes out with the other; and back.
    h.fake("leaks", "all");
    std::fs::write(&settings, &other).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "not_working");
    std::fs::write(&settings, &was).unwrap();
    assert_eq!(state(), "not_tested", "back to what was protected once");
    // Seen with this one, away and back.
    assert_eq!(tested(&h, "claude-code")["state"], "not_working");
    std::fs::write(&settings, &other).unwrap();
    assert_eq!(state(), "not_tested");
    std::fs::write(&settings, &was).unwrap();
    assert_eq!(state(), "not_working");
    // An update that is no worse, and the way back.
    assert_eq!(h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]).code, 0);
    assert_eq!(state(), "not_working");
    assert_eq!(h.run(&h.installed(), &["update", "--back", "--yes"]).code, 0);
    assert_eq!(state(), "not_working");
    // Out, and in again.
    h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(h.run(&quis, &["setup", "--apply", "claude-code", "--json"]).results()["claude-code"], "put_back");
    assert_eq!(state(), "not_set_up");
    // Killed right after the key was seen: neither the look nor the next setup calls it protected.
    stopped_at(&h, "asked", &["setup", "--apply", "claude-code", "--json"], libc::SIGKILL);
    assert_ne!(state(), "protected");
    let r = h.run(&h.installed(), &["setup", "--yes"]);
    assert!(!r.text.contains("✓ Claude Code: protected"), "{}", r.text);
    assert_ne!(state(), "protected");
}

/// A tool that goes to a model past quis, whatever its settings say, is not protected, where the test can know it. Where
/// it can't, it says what may be, and what to keep from it.
#[test]
fn a_tool_that_asks_its_model_past_quis_is_not_protected() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    write(&h.at(".bashrc"), "alias codex='~/tools/codex'
");
    let own = |body: &str| script(&h.at("tools/codex"), &format!("#!/bin/sh
[ \"$1\" = --version ] && {{ echo codex-cli 0.148.0; exit 0; }}
for q; do :; done
{body}
"));
    // It asked for a model's address, which may have been for something else: that is said, and proves nothing.
    own("curl -s -m 20 https://api.openai.com/v1/responses -d \"$q\" || { echo 'ERROR: error sending request' >&2; exit 1; }");
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    let e = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((e["result"].clone(), e["code"].clone()), (json!("not_tested"), json!("did_not_ask")), "{e:#}");
    assert_eq!(e["text"], "not tested: nothing of the test came through quis, and it asked for api.openai.com. What came of it: ERROR: error sending request. Don't give Codex anything secret until a test shows ✓.");
    let t = of(&h.status(), "codex");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_tested"), json!("did_not_ask")), "{t:#}");
    assert!(t["why"].as_str().unwrap().contains("came through quis, and it asked for api.openai.com. Don't give it anything secret until a test shows ✓."), "{t:#}");
    // A model on this computer, or whatever else it was: somebody answered the question, and nobody asked quis.
    own("echo Ready.");
    let t = tested(&h, "codex");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_past")), "{t:#}");
    // In the clear, the key itself is seen.
    own("curl -s -m 20 http://models.example.com/v1 -d \"$q\"; exit 1");
    let t = tested(&h, "codex");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_out")), "{t:#}");
    // It ends, and nobody can tell.
    for body in ["echo 'ERROR: error sending request for url (https://api.openai.com/v1/responses)' >&2; exit 1", "curl -s -m 20 https://updates.example.com/; echo \"$q\"; exit 1"] {
        own("echo Ready.");
        write(&h.at(".codex/config.toml"), &(std::fs::read_to_string(h.at(".codex/config.toml")).unwrap() + "
# 
"));
        own(body);
        let t = tested(&h, "codex");
        assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("did_not_ask")), "{body}: {t:#}");
        assert!(t["why"].as_str().unwrap().contains("came through quis: it ended early, or it asked its model past quis. Don't give it anything secret until a test shows ✓."), "{t:#}");
    }
    let text = h.run(&h.installed(), &["setup", "--apply", "codex"]).text;
    assert!(text.contains("– Codex: not tested: nothing of the test came through quis. Codex ended early, or it asked its model past quis. Don't give it anything secret until a test shows ✓."), "{text}");
}

/// Claude Code asks its maker for something else than an answer, and comes to nothing for a reason of its own. That it asked
/// there is no proof: an earlier tick goes grey, as with any such test, and a first setup leaves quis in place.
#[test]
fn an_address_alone_takes_nothing_out() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    for (host, said) in [("api.anthropic.com", ", and it asked for api.anthropic.com. Don't"), ("ab.chatgpt.com", ": it ended early, or it asked its model past quis. Don't")] {
        h.fake("early", host);
        let t = tested(&h, "claude-code");
        assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("did_not_ask")), "{host}: {t:#}");
        assert!(t["why"].as_str().unwrap().contains(&format!("came through quis{said} give it anything secret until a test shows ✓.")), "{host}: {t:#}");
        h.unfake("early");
        let t = tested(&h, "claude-code");
        assert_eq!((t["state"].clone(), t["why"].as_str().unwrap().contains("asked for")), (json!("protected"), false), "{t:#}");
    }
    let h = Home::new();
    h.fake("early", "api.anthropic.com");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results()["claude-code"], "not_tested", "{}", r.text);
    assert_eq!(h.states()["claude-code"], "not_tested", "quis stays");
    h.unfake("early");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
}

/// Stopped while quis still looks around: programs that were cut off say nothing true of any tool, so nothing is said of one.
#[test]
fn a_test_that_is_stopped_before_it_begins_says_only_that() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let before = h.record();
    let r = stopped_at(&h, "version", &["status", "--test"], libc::SIGINT);
    assert_eq!((r.code, r.text.as_str()), (17, "Stopped. Nothing was tested. quis status says how things stand.\n"));
    let r = stopped_at(&h, "version", &["status", "--test", "--json"], libc::SIGINT);
    let said: Value = serde_json::from_str(&r.text).unwrap();
    assert_eq!((r.code, said["code"].clone(), said["tools"].clone()), (17, json!("stopped"), Value::Null), "{said:#}");
    assert_eq!(said["text"], "Stopped. Nothing was tested. quis status says how things stand.");
    assert_eq!(h.record(), before);
    // Later on, both are as they were seen before the tests.
    let r = stopped_at(&h, "-p", &["status", "--test"], libc::SIGINT);
    assert!(r.code == 17 && r.text.contains("✓ Claude Code (2.1.356): protected") && r.text.contains("✓ Codex (0.148.0-alpha.21): protected"), "{}", r.text);
    assert_eq!(r.text.matches("Testing ").count(), 1, "no other is begun: {}", r.text);
    let r = stopped_at(&h, "-p", &["status", "--test", "--json"], libc::SIGINT);
    let s: Value = serde_json::from_str(&r.text).unwrap();
    assert_eq!((r.code, of(&s, "claude-code")["state"].clone(), of(&s, "codex")["state"].clone()), (17, json!("protected"), json!("protected")), "{s:#}");
}

/// One way of a person's own command goes on with a conversation, and another is what a test takes: it is tested, and where
/// that way is taken, the test names it.
#[test]
fn a_claude_that_goes_on_only_sometimes_is_tested() {
    let h = Home::new();
    let own = |first: &str, then: &str| write(&h.at(".bashrc"), &format!("claude() {{
  if [ \"$1\" = again ]; then command claude {first} \"$@\"; else command claude {then} \"$@\"; fi
}}
"));
    own("--continue", "");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code"]);
    assert!(r.code == 0 && r.text.contains("✓ Claude Code: protected in your terminal.") && r.text.contains(MORE_WAYS), "{}", r.text);
    own("", "--continue");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code"]);
    assert!(r.text.contains("– Claude Code: not tested: ") && r.text.contains("Your own claude in ~/.bashrc chooses its conversation itself (--continue), and quis's test needs one of its own."), "{}", r.text);
}

/// Where the person's settings let a secret through though quis is at work, that is said, and no fault of quis's is reported.
#[test]
fn a_policy_that_only_reports_secrets_is_named() {
    let h = Home::new();
    write(&h.at(".config/quis/config.yaml"), "policies:\n  user: default\n");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]);
    let e = r.events().into_iter().find(|e| e["event"] == "result" && e["id"] == "codex").unwrap();
    let text = e["text"].as_str().unwrap();
    assert!(e["result"] == "put_back" && text.contains("policies.user") && !text.contains("report it"), "{e:#}");
    // Whether quis would replace it otherwise, this test didn't show.
    assert!(text.contains("Only then can a test show whether quis replaces them.") && !text.contains("they are replaced"), "{text}");
}

/// A `pi` of the person's own, whether it looks at the pause or not.
fn an_own_pi(h: &Home, extension: &str, heeds: bool) {
    write(&h.at("src/aam-pi-1234/node_modules/@archangelmichael/aam-pi/dist/extension.js"), extension);
    let pause = if heeds { "  if [ -f ~/.config/quis/paused ]; then command pi \"$@\"; return; fi\n" } else { "" };
    write(&h.at(".bashrc"), &format!("pi() {{\n{pause}  local aam=$HOME/src/aam-pi-1234/node_modules/@archangelmichael/aam-pi/dist/extension.js\n  command pi -e \"$aam\" \"$@\"\n}}\n"));
}

/// While quis is paused, nobody knows whether a `pi` of the person's own starts with it: no tick, and no test. A key that
/// went out of it is told as what it is.
#[test]
fn a_persons_own_pi_has_no_tick_while_quis_is_paused() {
    for heeds in [true, false] {
        let h = Home::new();
        an_own_pi(&h, "theirs", heeds);
        assert_eq!(h.setup().code, 0);
        assert_eq!(h.states()["pi"], "protected");
        write(&h.at(".config/quis/paused"), "");
        if !heeds {
            an_own_pi(&h, "leaks", heeds);
        }
        let paused = |why: &str| {
            let t = of(&h.status(), "pi");
            assert_eq!((t["state"].clone(), t["code"].clone(), t["covers"].clone()), (json!("paused"), json!("paused"), Value::Null), "{why}: {t:#}");
            assert!(t["why"].as_str().unwrap().starts_with("quis is paused, and your own pi may start without it."), "{t:#}");
            let text = h.run(&h.installed(), &["status"]).text;
            assert!(!text.contains("✓ pi") && text.contains("– pi (1.11.0): paused. "), "{why}: {text}");
        };
        paused("at once");
        let r = h.run(&h.installed(), &["setup", "--apply", "pi", "--json"]);
        assert_eq!((r.results()["pi"].as_str(), r.text.contains("not tested while quis is paused. Turn it on again, then run ~/.local/bin/quis status --test.")), ("not_tested", true), "{}", r.text);
        paused("after setup");
        let r = h.run(&h.installed(), &["status", "--test"]);
        assert!(!r.text.contains("✓ pi") && !r.text.contains("Testing pi"), "{}", r.text);
        paused("after a test");
        std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
        // What was shown before holds only for what was there then.
        assert_eq!(h.states()["pi"], if heeds { "protected" } else { "not_tested" });
        let t = tested(&h, "pi");
        assert_eq!(t["state"], if heeds { "protected" } else { "not_working" }, "{t:#}");
        if !heeds {
            assert_eq!(t["outcome"], "went_out");
            // The list before the yes says so too.
            let text = h.run(&h.installed(), &["setup", "--plan"]).text;
            assert!(text.contains("a made-up key went out: don't give it anything secret.") && text.contains("Your own pi in ~/.bashrc loads quis's extension itself."), "{text}");
        }
    }
}

/// The same in an update: an extension that leaks came while quis was paused. Nothing is asked then, nothing is called protected,
/// and the first test after the pause shows it.
#[test]
fn an_update_while_quis_is_paused_leaves_no_tick_on_an_own_pi() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let entry = h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js");
    write(&h.at(".bashrc"), &format!("pi() {{ command pi -e \"{}\" \"$@\"; }}\n", entry.display()));
    assert_eq!(tested(&h, "pi")["state"], "protected");
    let two = build(&h.root().join("two"), other_quis(), "leaks");
    let args = |more: &[&'static str]| ["update", "--from", two.to_str().unwrap()].iter().copied().chain(more.iter().copied()).map(str::to_string).collect::<Vec<_>>();
    let update = |more: &[&'static str]| h.run(&h.installed(), &args(more).iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!update(&["--plan"]).text.contains("paused"));
    write(&h.at(".config/quis/paused"), "");
    // Said before it begins, in each of the three ways.
    let said = "quis is paused, so pi can't be tested now, and nothing goes back by itself for it: a fault of that build shows there only in the first test after the pause.";
    assert!(update(&["--plan"]).text.contains(said), "{}", update(&["--plan"]).text);
    let plan: Value = serde_json::from_str(&update(&["--plan", "--json"]).text).unwrap();
    assert!(plan["text"].as_str().unwrap().ends_with(said), "{plan:#}");
    let r = update(&["--yes", "--json"]);
    let at = |what: &dyn Fn(&Value) -> bool| r.events().iter().position(what).unwrap();
    assert!(at(&|e| e["code"] == "paused" && e["text"] == said) < at(&|e| e["event"] == "step"), "{}", r.text);
    assert_eq!((r.code, r.results()["pi"].as_str(), r.results()["codex"].as_str()), (0, "not_tested", "protected"), "{}", r.text);
    assert_eq!(h.states()["pi"], "paused");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    assert_eq!(h.states()["pi"], "not_tested");
    let t = tested(&h, "pi");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_out")), "{t:#}");
}

/// Without a list before it, the result says what is to be known of a person's own `pi`.
#[test]
fn what_no_list_said_stands_in_the_result() {
    let h = Home::new();
    an_own_pi(&h, "theirs", false);
    let caveat = "protected in your terminal. Your own pi in ~/.bashrc loads quis's extension itself. Where it doesn't, quis isn't there.";
    for quis in [h.build().join("quis"), h.installed()] {
        let text = h.run(&quis, &["setup", "--apply", "pi"]).text;
        assert!(text.contains(&format!("✓ pi: {caveat}")), "{text}");
    }
}

/// A test that was killed left its folder, with a copy of the login's state in it: whatever quis is asked next, it goes.
#[test]
fn the_folder_of_a_killed_test_goes_with_the_next_command() {
    let h = Home::new();
    write(&h.at(".claude.json"), "{\"numStartups\": 7, \"primaryApiKey\": \"made-up-PRIMARY\"}");
    write(&h.at(".config/quis/config.yaml"), &format!("claude_code:\n  exclude_dirs: {}\n", json!([h.root().join("tmp")])));
    assert_eq!(h.setup().code, 0);
    let folders = || std::fs::read_dir(h.at(".local/share/quis")).unwrap().flatten().map(|e| e.path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("quis-")).collect::<Vec<_>>();
    h.fake("hang", "-p");
    let mut child = h.command(&h.installed(), &["status", "--test"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    child.wait().unwrap();
    let_go(&h);
    let left = folders();
    assert!(left.len() == 1 && std::fs::read_to_string(left[0].join("settings/.claude.json")).unwrap().contains("made-up-PRIMARY"), "{left:?}");
    // What the killed quis had started ends a moment later, and may still write there: then the command after it takes
    // the folder. (On a busy Mac this test was red now and then.)
    wait_for(|| {
        h.run(&h.installed(), &["status"]);
        folders().is_empty()
    });
    for args in [&["status", "--test"][..], &["setup", "--plan"], &["update", "--plan"], &["uninstall", "--plan"]] {
        std::fs::create_dir(&left[0]).unwrap();
        h.run(&h.installed(), args);
        assert_eq!(folders(), Vec::<PathBuf>::new(), "{args:?}");
    }
}

/// What is protected says nothing of a folder where quis stands aside: both commands name them.
#[test]
fn the_folders_where_quis_is_off_are_named() {
    let h = Home::new();
    let none = h.run(&h.build().join("quis"), &["setup"]).text + &h.run(&h.build().join("quis"), &["status"]).text;
    assert!(!none.contains("is off for Claude Code"), "{none}");
    assert_eq!(h.setup().code, 0);
    let dirs: Vec<PathBuf> = (0..9).map(|n| h.at(&format!("work/shop {n}"))).collect();
    let off = |dir: &PathBuf| assert_eq!(h.run(&h.installed(), &["folder", "off", dir.to_str().unwrap()]).code, 0);
    dirs[..2].iter().for_each(|d| {
        std::fs::create_dir_all(d).unwrap();
        off(d);
    });
    let said = "quis is off for Claude Code in these folders (quis folder on <folder> turns it on):\n  ~/work/shop 0\n  ~/work/shop 1\n";
    for command in ["status", "setup"] {
        let r = h.run(&h.installed(), &[command]);
        assert!(r.text.contains(said), "{command}: {}", r.text);
    }
    let s = h.status();
    assert_eq!((s["quis"]["off_folders"].clone(), s["quis"]["folders_off"].clone()), (json!(2), json!(&dirs[..2])));
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
    assert_eq!(plan["folders_off"], json!(["~/work/shop 0", "~/work/shop 1"]), "as a person reads them");
    // A long list ends with where the rest is.
    dirs[2..].iter().for_each(|d| {
        std::fs::create_dir_all(d).unwrap();
        off(d);
    });
    let text = h.run(&h.installed(), &["status"]).text;
    assert!(text.contains("~/work/shop 7\n  and 1 more: quis folder list\n") && !text.contains("shop 8"), "{text}");
}

/// The setup's tests run each tool with its quis at work. Whoever has counts already keeps them as they
/// are: nothing is added, and nothing goes.
#[test]
fn the_tests_leave_the_persons_counts_as_they_are() {
    let h = Home::new();
    let counts = h.at(if cfg!(target_os = "macos") { "Library/Application Support/app.archangelmichael/activity" } else { ".local/state/quis/activity" });
    let private = |dir: &Path| {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).unwrap();
    };
    for ago in [0, 1, 29] {
        let day = counts.join("days").join(aam_activity::time::day(aam_activity::time::now() - ago * 86_400));
        private(&day);
        std::fs::write(day.join("7-100.jsonl"), "{}\n").unwrap();
    }
    private(&counts.join("live"));
    let before = listing(&counts);
    assert_eq!(h.setup().code, 0);
    same_files(&listing(&counts), &before, "setup");
    assert_eq!(h.run(&h.installed(), &["status", "--test"]).code, 0);
    same_files(&listing(&counts), &before, "status --test");
    // The hooks did run: a session of the person's own is counted.
    std::fs::write(h.root().join("own.json"), json!({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:9", "ANTHROPIC_API_KEY": "x"}}).to_string()).unwrap();
    let mut own = h.command(&h.root().join("bin/claude"), &["-p", "--settings"]);
    own.arg(h.root().join("own.json")).arg("hello").env("CLAUDE_CODE_ENTRYPOINT", "sdk").env("CLAUDE_CONFIG_DIR", h.at(".claude")).current_dir(h.root());
    own.output().unwrap();
    assert!(listing(&counts).len() > before.len());
}

/// The first menu bar app, which was never released, lies at the same place under the same name.
#[cfg(target_os = "macos")]
#[test]
fn the_older_menu_bar_app_gives_way_and_comes_back() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let quis = h.build().join("quis");
    let app = h.at("Applications/Quis.app");
    write(&app.join("Contents/Info.plist"), "<string>app.archangelmichael.quis-menubar</string>");
    script(&app.join("Contents/MacOS/QuisMenuBar"), "#!/bin/sh\n");
    let before = h.everything();
    let text = h.run(&quis, &["setup"]).text;
    assert!(text.contains("Takes the place of the older Quis app in the menu bar."), "{text}");
    let r = h.run(&quis, &["setup", "--apply", "app,codex"]);
    assert!(r.code == 0 && r.text.contains("Quit the older one from its icon"), "{}", r.text);
    assert_eq!((h.status()["app"]["version"].clone(), h.status()["app"]["by_setup"].clone()), (json!("0.1.0"), json!(true)));
    assert!(!app.join("Contents/MacOS/QuisMenuBar").exists());
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Quis app: It goes, and the older one comes back."), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    // Cut off between the two: the next setup puts the older one back first.
    assert_eq!(h.run(&quis, &["setup", "--apply", "app"]).code, 0);
    std::fs::remove_dir_all(&app).unwrap();
    let record = h.at(".local/share/quis/setup/record.json");
    let mut r = h.record();
    r["items"]["app"]["doing"] = true.into();
    std::fs::write(&record, r.to_string()).unwrap();
    let r = h.run(&h.installed(), &["setup", "--apply", "path", "--json"]);
    assert!(r.code == 0 && app.join("Contents/MacOS/QuisMenuBar").exists(), "{}", r.text);
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, &r.text);
    // A damaged build changes nothing.
    std::fs::write(h.build().join("app/Contents/MacOS/quis-desktop"), "damaged").unwrap();
    let r = h.run(&quis, &["setup", "--apply", "app"]);
    assert_eq!(r.code, 17, "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn protected_ends_when_a_setting_that_decides_changes() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let all = h.states();
    assert_eq!(all, is(ALL_PROTECTED));
    let changed = |path: &str, change: &dyn Fn(String) -> String, tools: &[&str]| {
        let file = h.at(path);
        let was = std::fs::read_to_string(&file).unwrap_or_default();
        write(&file, &change(was.clone()));
        for (id, state) in h.states() {
            assert_eq!(state != "protected", tools.contains(&id.as_str()), "{path}: {id} is {state}");
        }
        std::fs::write(&file, was).unwrap();
        if path.ends_with("config.yaml") {
            std::fs::remove_file(&file).unwrap();
        }
        assert_eq!(h.states(), all, "{path}: as it was tested again");
    };
    let set = |key: &'static str, value: Value| {
        move |text: String| {
            let mut v: Value = serde_json::from_str(&text).unwrap();
            v[key] = value.clone();
            v.to_string()
        }
    };
    changed(".claude/settings.json", &set("disableAllHooks", json!(true)), &["claude-code"]);
    changed(".claude/settings.json", &set("env", json!({"CLAUDE_CODE_SIMPLE": "1"})), &["claude-code"]);
    changed(".claude/settings.json", &set("model", json!("another")), &[]);
    changed(".codex/config.toml", &|t| format!("model_provider = \"mine\"\n{t}"), &["codex"]);
    changed(".codex/config.toml", &|t| format!("a_setting_nobody_knows = 1\n{t}"), &["codex"]);
    changed(".codex/config.toml", &|t| t.replace("model = \"m\"", "model = \"n\""), &[]);
    changed(".pi/agent/settings.json", &set("extensions", json!(["-something"])), &["pi"]);
    changed(".pi/agent/settings.json", &set("theme", json!("light")), &[]);
    changed(".config/quis/config.yaml", &|_| "policies: {user: default}\n".into(), &["claude-code", "claude-code:work", "codex", "pi"]);
    changed(".config/quis/config.yaml", &|_| "claude_code:\n  exclude_dirs: [/srv/x]\n".into(), &[]);
    // The extension's own files, and the program that answers for Codex.
    let extension = h.at(".local/share/quis/current").join("aam-pi/node_modules/@archangelmichael/aam/engine");
    write(&extension, "another engine");
    assert_eq!(h.states()["pi"], "not_tested");
    std::fs::remove_file(&extension).unwrap();
    assert_eq!(h.states(), all);
}

#[test]
fn a_proxy_that_judges_by_older_settings_is_started_again() {
    let h = Home::new();
    let quis = h.build().join("quis");
    assert_eq!(h.run(&quis, &["setup", "--apply", "codex", "--json"]).code, 0);
    // Its settings change, and the service still runs with those before: a test would show the old ones.
    write(&h.at(".config/quis/config.yaml"), "policies: {user: default}\n");
    let s = h.status();
    assert_eq!((s["tools"][2]["state"].clone(), s["tools"][2]["code"].clone()), (json!("not_working"), json!("old_settings")), "{s:#}");
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    // Started again, it lets the key through, and says so.
    assert_eq!(r.results(), is(&[("codex", "not_protected")]), "{}", r.text);
    assert_eq!(h.states()["codex"], "not_working");
    std::fs::remove_file(h.at(".config/quis/config.yaml")).unwrap();
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    assert_eq!(r.results(), is(&[("codex", "protected")]), "{}", r.text);
    // So it is with the question before a password or key leaves, as the site and the README say.
    write(&h.at(".config/quis/config.yaml"), "egress_guard: off\n");
    assert_eq!(h.status()["tools"][2]["code"], "old_settings");
    let r = h.run(&h.installed(), &["setup", "--plan"]);
    assert!(r.text.contains("Starts quis's program for it again."), "{}", r.text);
    let r = h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]);
    assert_eq!(r.results(), is(&[("codex", "protected")]), "{}", r.text);
    assert_ne!(h.status()["tools"][2]["code"], "old_settings");
}

#[test]
fn an_extension_that_pis_settings_leave_out_is_not_called_loaded() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "pi", "--json"]).code, 0);
    let settings = h.at(".pi/agent/settings.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
    let path = v["packages"][0].as_str().unwrap().to_string();
    let test = |settings_now: Value| {
        std::fs::write(&settings, settings_now.to_string()).unwrap();
        let r = h.run(&h.installed(), &["status", "--test"]);
        assert_eq!(r.code, 0, "{}", r.text);
        let s = h.status();
        (s["tools"][3]["state"].as_str().unwrap().to_string(), s["tools"][3]["code"].as_str().unwrap().to_string())
    };
    let is = |state: &str, code: &str| (state.to_string(), code.to_string());
    // pi's own way to load a package without its extensions.
    assert_eq!(test(json!({"packages": [{"source": path, "extensions": []}]})), is("not_working", "extension_off"));
    // One that leaves it out another way: the test shows it, since it runs with the person's own entry.
    assert_eq!(test(json!({"packages": [{"source": path, "skills": []}], "extensions": ["-aam-pi"]})), is("not_working", "test_failed"));
    assert_eq!(test(json!({"packages": [{"source": path, "skills": []}]})), is("protected", "tested"));
}

#[test]
fn a_login_through_the_proxy_that_uses_a_cloud_provider_goes_past_quis() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let r = h.run(&h.installed(), &["setup", "claude-code", "--yes", "--port", &h.port.to_string(), "--policy-root", h.root().join("system").to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.text);
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["claude-code"], "protected");
    let settings = h.at(".claude/settings.json");
    let was = std::fs::read(&settings).unwrap();
    let mut v: Value = serde_json::from_slice(&was).unwrap();
    v["env"]["CLAUDE_CODE_USE_BEDROCK"] = "1".into();
    std::fs::write(&settings, v.to_string()).unwrap();
    let r = h.run(&h.installed(), &["status", "--test"]);
    let s = h.status();
    assert_eq!((s["tools"][0]["state"].clone(), s["tools"][0]["code"].clone()), (json!("not_working"), json!("goes_past")), "{}", r.text);
    assert_eq!(h.record()["tests"]["claude-code"]["code"], "goes_past", "nothing was asked");
    assert!(r.text.contains("set to use Amazon Bedrock") && !h.root().join("fake/bedrock").exists(), "{}", r.text);
    // The terminal's own switch does the same.
    std::fs::write(&settings, was).unwrap();
    let r = Ran::of(h.command(&h.installed(), &["status", "--json"]).env("CLAUDE_CODE_USE_VERTEX", "1").output().unwrap());
    assert!(r.text.contains("\"goes_past\""), "{}", r.text);
}

#[test]
fn the_plugin_judges_before_a_provider_is_chosen() {
    let h = Home::new();
    let mut v: Value = serde_json::from_slice(&std::fs::read(h.at(".claude/settings.json")).unwrap()).unwrap();
    v["env"]["CLAUDE_CODE_USE_BEDROCK"] = "1".into();
    std::fs::write(h.at(".claude/settings.json"), v.to_string()).unwrap();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]);
    // The test asks the stand-in, never the provider.
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "protected")]), "{}", r.text);
    assert!(!h.root().join("fake/bedrock").exists());
}

/// A Codex that an older quis set up is protected, and quis can't ask there: `status` says so, and `setup` adds what is missing.
#[test]
fn a_codex_set_up_before_quis_could_ask_there_learns_it() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let config = h.at(".codex/config.toml");
    let now = std::fs::read_to_string(&config).unwrap();
    assert!(!h.status()["tools"][2]["why"].as_str().unwrap().contains("can't ask"), "{}", h.status()["tools"][2]);
    let ours = |l: &&str| !l.starts_with("default_mode_request_user_input") && !l.starts_with("suppress_unstable_features_warning");
    let older: String = now.split_inclusive('\n').filter(ours).collect();
    assert_ne!(older, now);
    std::fs::write(&config, &older).unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    let codex = &h.status()["tools"][2];
    assert_eq!(codex["state"], "protected", "{codex}");
    assert!(codex["why"].as_str().unwrap().contains("quis can't ask you in Codex: a command that would send a real password or key to another computer isn't run there. To have it ask, run quis setup."), "{codex}");
    // Both say what they change there, and which program to start again.
    let line = "Turns on Codex's own question window, so that quis can ask you there. Codex calls it unfinished, and its warning about that is turned off.";
    let plan = h.run(&h.installed(), &["setup", "--plan"]);
    assert!(plan.text.contains(&format!("{line} (~/.codex/config.toml)")), "{}", plan.text);
    h.fake("ps", "  21 01:00 /x/bin/codex\n");
    let two = build(&h.root().join("two"), other_quis(), "two");
    let args = ["update", "--from", two.to_str().unwrap()];
    assert!(h.run(&h.installed(), &[&args[..], &["--plan"]].concat()).text.contains(&format!("Codex: {line}\n")));
    let r = h.run(&h.installed(), &[&args[..], &["--yes", "--json"]].concat());
    assert!(r.code == 0 && r.text.contains("starting quis's program for it again, and turning on Codex's question window"), "{}", r.text);
    let end = r.events().last().unwrap().clone();
    assert_eq!(end["text"], "Close and start again: Codex (1 session). Until then quis can't ask in Codex, and a command that would send a real password or key to another computer isn't run there.");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), now);
    // The next update has nothing to say of it.
    let r = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert!(r.code == 0 && !r.text.contains("question window") && !r.text.contains("Codex (1 session)"), "{}", r.text);
    h.unfake("ps");
    std::fs::write(&config, &older).unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.setup().code, 0);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), now);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    // Turned off by the person: theirs, and said.
    let off = now.replace("default_mode_request_user_input = true", "default_mode_request_user_input = false");
    std::fs::write(&config, &off).unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.setup().code, 0);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), off);
    let why = h.status()["tools"][2]["why"].as_str().unwrap().to_string();
    assert!(why.contains("quis can't ask you in Codex") && !why.contains("run quis setup"), "{why}");
}

#[test]
fn a_codex_with_a_model_provider_of_its_own_goes_past_quis_and_is_never_asked() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let config = h.at(".codex/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("model_provider = \"mine\"\n{text}[model_providers.mine]\nbase_url = \"http://127.0.0.1:9\"\n")).unwrap();
    let r = h.run(&h.installed(), &["status", "--test"]);
    let s = h.status();
    assert_eq!((s["tools"][2]["state"].clone(), s["tools"][2]["code"].clone()), (json!("not_working"), json!("goes_past")), "{}", r.text);
    assert!(!h.root().join("fake/their-model").exists(), "a model of theirs, on this computer or not, gets no question");
}

#[test]
fn a_codex_that_is_too_old_keeps_the_tool_from_being_called_protected() {
    let h = Home::new();
    // The app has a new one; the terminal's is old: both are found, one can't be protected.
    let app = h.at("Applications/ChatGPT.app/Contents/Resources/codex");
    let new = std::fs::read_to_string(h.root().join("bin/codex")).unwrap();
    script(&app, &new);
    script(&h.root().join("bin/codex"), "#!/bin/sh\necho 0.1.2504172351\n");
    if !cfg!(target_os = "macos") {
        return;
    }
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]);
    assert_eq!((r.code, r.results()["codex"].as_str()), (17, "not_protected"), "{}", r.text);
    let result = r.events().into_iter().find(|e| e["id"] == "codex" && e["event"] == "result").unwrap();
    assert_eq!(result["code"], "not_covered");
    assert_eq!(result["programs"].as_array().unwrap().iter().map(|p| p["protected"] == true).collect::<Vec<_>>(), [false, true]);
    assert!(result["text"].as_str().unwrap().contains("/codex, the one your terminal runs, is an old Codex (0.1.2504172351) that quis can't protect. Update it, or remove it."), "{result}");
    assert_eq!(r.events().last().unwrap()["ok"], false);
    // quis stays for the one it protects, and nothing calls the tool protected.
    let s = h.status();
    let codex = &s["tools"][2];
    assert_eq!((codex["state"].clone(), codex["protected"].clone(), codex["code"].clone()), (json!("not_working"), json!(false), json!("not_covered")), "{codex}");
    assert!(codex["why"].as_str().unwrap().starts_with("What Codex sends its model in the ChatGPT app is protected, tested"), "{codex}");
    assert!(!h.run(&h.installed(), &["status"]).text.contains("✓ Codex"));
    // An update isn't stopped by it: it is no worse than before.
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!((r.code, r.results()["quis"].as_str()), (0, "done"), "{}", r.text);
    // It is gone: the other one was tested, but not without it.
    std::fs::remove_file(h.root().join("bin/codex")).unwrap();
    assert_eq!(h.states()["codex"], "not_tested");
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(h.states()["codex"], "protected");
}

#[test]
fn with_the_mod_off_only_what_is_typed_is_protected_and_that_is_not_called_protected() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let mut v: Value = serde_json::from_slice(&std::fs::read(h.at(".claude/settings.json")).unwrap()).unwrap();
    v["pluginConfigs"] = json!({"quis@archangel-michael": {"options": {"mod": "off"}}});
    std::fs::write(h.at(".claude/settings.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let before = h.everything();
    let r = h.run(&quis, &["setup", "--apply", "claude-code", "--json"]);
    let result = r.events().into_iter().find(|e| e["id"] == "claude-code" && e["event"] == "result").unwrap();
    // It is better than nothing, so it stays; and it says what it is.
    assert_eq!((r.code, result["result"].clone(), result["code"].clone()), (17, json!("not_protected"), json!("refused")), "{}", r.text);
    assert!(result["text"].as_str().unwrap().starts_with("only what you type is protected"), "{result}");
    let s = h.status();
    let t = &s["tools"][0];
    assert_eq!((t["state"].clone(), t["protected"].clone(), t["code"].clone(), t["outcome"].clone()), (json!("typed_only"), json!(false), json!("typed_only"), json!("refused")), "{t}");
    assert!(h.run(&h.installed(), &["status"]).text.contains("typing only"));
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn a_persons_own_claude_and_codex_are_what_is_tested() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let test = || {
        let r = h.run(&h.installed(), &["status", "--test"]);
        assert_eq!(r.code, 0, "{}", r.text);
        h.status()["tools"].clone()
    };
    // A second copy, further down the PATH, is named.
    let second = h.root().join("system/usr/local/bin/claude");
    script(&second, "#!/bin/sh\necho 2.1.356\n");
    assert_eq!(h.status()["tools"][0]["others"], json!([second]));
    assert!(h.run(&h.installed(), &["status"]).text.contains("Not tested, since a new terminal doesn't start it:"));
    // An alias that starts Claude Code without its plugins. Status notices it, and a test shows it.
    let rc = |text: &str| write(&h.at(".bashrc"), text);
    rc("alias claude='claude --bare'\n");
    assert_eq!(h.states()["claude-code"], "not_tested");
    let t = test();
    assert_eq!((t[0]["state"].clone(), t[0]["outcome"].clone(), t[2]["state"].clone()), (json!("not_working"), json!("went_out"), json!("protected")), "{t:#}");
    assert!(t[0]["why"].as_str().unwrap().ends_with("It was tested as your own claude in ~/.bashrc starts it."), "{t:#}");
    // A function that does no harm; a comment is none.
    rc("claude() {\n  command claude \"$@\"\n}\n# alias codex='codex -c x'\n");
    assert_eq!(test()[0]["state"], "protected");
    // A variable for every program, and a codex of their own that goes elsewhere.
    rc("export CLAUDE_CODE_SIMPLE=1\ncodex() { command codex elsewhere; }\n");
    let t = test();
    assert_eq!((t[0]["outcome"].clone(), t[2]["state"].clone(), t[2]["outcome"].clone()), (json!("went_out"), json!("not_tested"), json!("did_not_ask")), "{t:#}");
    // One that chooses a login itself would run on the person's own folder: it isn't run.
    rc("alias claude='CLAUDE_CONFIG_DIR=~/.claude-work claude'\n");
    let before = listing(&h.at(".claude-work"));
    let t = test();
    assert_eq!((t[0]["state"].clone(), t[0]["protected"].clone(), t[0]["code"].clone()), (json!("not_tested"), json!(false), json!("own_settings")), "{t:#}");
    assert!(t[0]["why"].as_str().unwrap().contains("your own claude in ~/.bashrc chooses a settings folder itself"), "{t:#}");
    same_files(&listing(&h.at(".claude-work")), &before, "");
}

#[test]
fn a_folder_that_is_no_login_is_left_alone_and_a_copy_is_not_ticked() {
    let h = Home::new();
    write(&h.at(".claude-mem/settings.json"), "{\"their\": \"program\"}");
    write(&h.at(".claude-backup/.claude.json"), "{}");
    let quis = h.build().join("quis");
    let plan: Value = serde_json::from_str(&h.run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    let ticked: BTreeMap<String, bool> = plan["items"].as_array().unwrap().iter().map(|i| (i["id"].as_str().unwrap().to_string(), i["ticked"] == true)).collect();
    assert!(!ticked.contains_key("claude-code:mem") && ticked["claude-code:work"] && !ticked["claude-code:backup"], "{ticked:?}");
    let (mem, backup) = (listing(&h.at(".claude-mem")), listing(&h.at(".claude-backup")));
    assert_eq!(h.run(&quis, &["setup", "--yes"]).code, 0);
    same_files(&listing(&h.at(".claude-mem")), &mem, "");
    same_files(&listing(&h.at(".claude-backup")), &backup, "");
}

/// `uninstall --plan` names exactly the files that an uninstall then deletes. The person's own files stay.
#[track_caller]
fn uninstalls_as_planned(h: &Home, more: &[&str], env: &[(&str, &str)]) -> Ran {
    let run = |args: &[&str]| {
        let mut c = h.command(&h.installed(), args);
        Ran::of(c.envs(env.iter().copied()).output().unwrap())
    };
    let plan: Value = serde_json::from_str(&run(&[&["uninstall", "--plan", "--json"], more].concat()).text).unwrap();
    let home = h.at("");
    let named: std::collections::BTreeSet<PathBuf> = plan["deletes"].as_array().unwrap().iter().map(|p| Path::new(p.as_str().unwrap()).strip_prefix(&home).unwrap().to_path_buf()).collect();
    let words = run(&[&["uninstall", "--plan"], more].concat()).text;
    assert!(words.contains("It deletes these files"), "{words}");
    let before = files_of(&h.everything());
    let r = run(&[&["uninstall", "--yes"], more].concat());
    assert_eq!(r.code, 0, "{}", r.text);
    let after = files_of(&h.everything());
    let gone: std::collections::BTreeSet<PathBuf> = before.difference(&after).cloned().collect();
    let unnamed: Vec<_> = gone.difference(&named).collect();
    let stayed: Vec<_> = named.difference(&gone).collect();
    assert!(unnamed.is_empty() && stayed.is_empty(), "deleted without being named: {unnamed:?}; named and still there: {stayed:?}\n{words}");
    r
}

#[test]
fn an_uninstall_deletes_what_its_plan_names_and_nothing_else() {
    let h = Home::new();
    let first = h.everything();
    assert_eq!(h.setup().code, 0);
    // A Codex conversation that quis remembers, and what a Claude Code adds beside a plugin.
    write(&h.at(if cfg!(target_os = "macos") { "Library/Caches/app.archangelmichael/judgments/x" } else { ".cache/quis/judgments/x" }), "theirs");
    write(&h.at(".local/share/quis/claude-code-plugin/tsconfig.json"), "{}");
    // Something of the person's in a folder of quis's.
    write(&h.at(".local/share/quis/builds/notes.txt"), "mine");
    let r = uninstalls_as_planned(&h, &[], &[]);
    assert!(r.text.contains("~/.local/share/quis holds something that isn't quis's, so it stays."), "{}", r.text);
    assert_eq!(std::fs::read_to_string(h.at(".local/share/quis/builds/notes.txt")).unwrap(), "mine");
    std::fs::remove_dir_all(h.at(".local")).unwrap();
    std::fs::remove_dir_all(h.at(if cfg!(target_os = "macos") { "Library" } else { ".cache" })).unwrap();
    same_files(&h.everything(), &first, &r.text);
    // The older commands' pieces too, and a login that goes through a proxy.
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let r = h.run(&h.installed(), &["setup", "claude-code", "--yes", "--port", &h.port.to_string(), "--policy-root", h.root().join("system").to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.text);
    uninstalls_as_planned(&h, &[], &[]);
    assert!(h.installed().exists(), "setup didn't put it there");
}

#[test]
fn a_persons_folder_that_holds_quiss_memory_stays_with_what_is_in_it() {
    let h = Home::new();
    write(&h.at("Documents/thesis.txt"), "years of work");
    write(&h.at("Documents/live/mine.json"), "mine");
    // Names that quis gives its own files, with something of the person's in them.
    write(&h.at("Documents/key"), "the key to my flat is under the mat");
    write(&h.at("Documents/key.tmp-notes.txt"), "a note");
    write(&h.at("Documents/pi.key"), "exactly 32 letters of the person");
    write(&h.at(".config/quis/config.yaml"), &format!("judgment_memory:\n  dir: {:?}\n", h.at("Documents").to_str().unwrap()));
    assert_eq!(h.setup().code, 0);
    write(&h.at(&format!("Documents/codex-{}.jm", "a".repeat(64))), "x");
    write(&h.at("Documents/live/12-3456.json"), "{}");
    // One of quis's, that a quis that was killed left.
    std::fs::write(h.at("Documents/key.tmp-77"), [7u8; 32]).unwrap();
    let words = h.run(&h.installed(), &["uninstall", "--everything", "--plan"]).text;
    assert!(words.contains("\n  ~/Documents/key.tmp-77\n") && words.contains("1 file in ~/Documents\n") && !words.contains("~/Documents/key\n"), "each key by its name: {words}");
    let documents = h.at("Documents");
    let r = uninstalls_as_planned(&h, &["--everything"], &[("QUIS_ACTIVITY_DIR", documents.to_str().unwrap())]);
    assert_eq!(files_of(&listing(&documents)), ["key", "key.tmp-notes.txt", "live/mine.json", "pi.key", "thesis.txt"].map(PathBuf::from).into(), "{}", r.text);
    assert!(!h.at(".config/quis").exists());
}

#[test]
fn a_changed_record_makes_an_uninstall_touch_nothing_else() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    write(&h.at("important.txt"), "important");
    write(&h.at(".zshrc"), "mine");
    std::fs::create_dir(h.at("an empty folder")).unwrap();
    let sha = |text: &str| ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut r = h.record();
    let evil = |path: &str, text: &str| json!({"path": h.at(path), "before": null, "after": sha(text)});
    for id in ["pi", "codex", "claude-code"] {
        r["items"][id]["files"].as_array_mut().unwrap().push(evil("important.txt", "important"));
        r["items"][id]["dirs"].as_array_mut().unwrap().push(json!(h.at("an empty folder")));
    }
    r["items"]["path"]["files"].as_array_mut().unwrap().push(evil(".zshrc", "mine"));
    // One that is to be put back, from content that is really kept.
    let kept = r["items"]["claude-code"]["files"].as_array().unwrap().iter().find_map(|f| f["before"].as_object().cloned()).unwrap();
    let mut over = evil("important.txt", "important");
    over["before"] = kept.into();
    r["items"]["path"]["files"].as_array_mut().unwrap().push(over);
    // The older command's own state, which names what it made.
    write(&h.at("a token.txt"), "theirs");
    let state = h.at(".config/quis/codex-setup.json");
    let mut codex: Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    codex["token_file"] = json!(h.at("a token.txt"));
    std::fs::write(&state, codex.to_string()).unwrap();
    r["items"]["strange"] = json!({"how": "added", "at": 0, "folder": h.at(""), "files": [evil("important.txt", "important")], "dirs": [h.at("an empty folder")]});
    r["dirs"].as_array_mut().unwrap().push(json!(h.at("an empty folder")));
    r["before"] = "../../../..".into();
    let quis = r["quis"].clone();
    r["quis"] = evil("important.txt", "important");
    std::fs::write(h.at(".local/share/quis/setup/record.json"), r.to_string()).unwrap();
    let back = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert!(back.code == 11 && back.text.contains("a build that can't be one"), "{}", back.text);
    let out = uninstalls_as_planned(&h, &[], &[]);
    assert_eq!(std::fs::read_to_string(h.at("important.txt")).unwrap(), "important");
    assert!(h.at("a token.txt").exists() && h.at(".zshrc").exists() && h.at("an empty folder").exists(), "{}", out.text);
    assert!(out.text.contains("quis's record names ~/important.txt, which setup never writes: left alone."), "{}", out.text);
    assert!(quis["path"].as_str().unwrap().ends_with("quis") && h.installed().exists());
}

#[test]
fn an_agents_yes_is_no_persons_yes() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let two = build(&h.root().join("two"), other_quis(), "two");
    let commands: [&[&str]; 5] = [
        &["setup", "--yes"],
        &["setup", "--apply", "codex", "--json"],
        &["update", "--from", two.to_str().unwrap(), "--yes", "--json"],
        &["uninstall", "--yes"],
        &["uninstall", "--yes", "--everything", "--json"],
    ];
    let agents = ["CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "PI_CODING_AGENT", "AI_AGENT", "CURSOR_AGENT", "GEMINI_CLI"];
    let before = h.everything();
    for (i, agent) in agents.iter().enumerate() {
        let command = commands[i % commands.len()];
        let r = Ran::of(h.command(&quis, command).env(agent, "1").output().unwrap());
        assert!(r.code == 11 && r.text.contains("only a person can agree to it"), "{agent} {command:?}: {}", r.text);
        same_files(&h.everything(), &before, agent);
    }
    assert_eq!(h.run(&quis, &["setup", "--apply", "codex", "--json"]).code, 0, "the app's way: no agent's surroundings");
    let set_up = h.everything();
    for command in &commands[1..] {
        let r = Ran::of(h.command(&h.installed(), command).env("CLAUDECODE", "1").output().unwrap());
        assert_eq!(r.code, 11, "{command:?}: {}", r.text);
        same_files(&h.everything(), &set_up, &r.text);
    }
    // It may look, and at a terminal the person is asked, whatever the agent wrote.
    for look in [&["status", "--json"][..], &["setup", "--plan"], &["uninstall", "--plan"]] {
        assert_eq!(h.command(&h.installed(), look).env("CLAUDECODE", "1").output().unwrap().status.code(), Some(0), "{look:?}");
    }
    for (answer, goes) in [("n", false), ("y", true)] {
        let (mut t, mut child) = Terminal::start(h.command(&h.installed(), &["uninstall", "--yes"]).env("CLAUDECODE", "1"));
        t.until("Claude Code runs this for you. Do you want it? y for yes:");
        same_files(&h.everything(), &set_up, "");
        t.types(answer);
        t.until(if goes { "they keep quis, which counts on." } else { "Nothing was changed." });
        child.wait().unwrap();
        assert_eq!(h.installed().exists(), !goes);
    }
}

impl Terminal {
    /// The window is closed: the terminal is gone, and the system tells those who used it.
    fn close(self, child: &std::process::Child) {
        drop(self.master);
        // A terminal of a test has no session of its own: what the system sends is sent here.
        // SAFETY: the child this test started.
        unsafe { libc::kill(child.id() as i32, libc::SIGHUP) };
    }
}

/// The hanging stand-in's process ends once its command isn't to hang any more.
fn let_go(h: &Home) {
    h.unfake("hang");
    if let Some(pid) = std::fs::read_to_string(h.root().join("fake/hanging")).ok().and_then(|p| p.parse::<i32>().ok()) {
        // SAFETY: the stand-in this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

#[test]
fn a_window_closed_in_the_middle_leaves_one_build_everywhere() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let one = h.status();
    let two = build(&h.root().join("two"), other_quis(), "two");
    h.fake("hang", "update");
    let (mut t, mut child) = Terminal::start(&mut h.command(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]));
    t.until("putting its plugin in place");
    wait_for(|| h.root().join("fake/hanging").exists());
    h.unfake("hang");
    t.close(&child);
    let code = child.wait().unwrap().code();
    let_go(&h);
    assert_eq!(code, Some(17), "it went back, to its end, with nobody to tell");
    let now = h.status();
    assert_eq!(now["quis"], one["quis"]);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    assert!(h.record()["updating"].is_null());
}

#[test]
fn a_second_stop_does_not_cut_the_way_back_short() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let one = h.status();
    let two = build(&h.root().join("two"), other_quis(), "two");
    h.fake("hang", "update");
    let mut child = h.command(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    h.unfake("hang");
    let stop = |child: &std::process::Child| {
        // SAFETY: the child this test started.
        unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    };
    stop(&child);
    // Read as it comes: once it goes back, it is told to stop again, and again.
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(child.stdout.take().unwrap()));
    let mut last = Value::Null;
    let mut back = false;
    for line in &mut lines {
        last = serde_json::from_str(&line.unwrap()).unwrap();
        back |= last["code"] == "going_back";
        if back {
            stop(&child);
        }
    }
    child.wait().unwrap();
    let_go(&h);
    assert!(back && last["event"] == "end", "{last}");
    assert_eq!(h.status()["quis"], one["quis"]);
    assert_eq!(h.states(), is(ALL_PROTECTED));
}

#[test]
fn a_window_closed_in_a_setup_leaves_nothing_half_done() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let before = h.everything();
    h.fake("hang", "install");
    let (mut t, mut child) = Terminal::start(&mut h.command(&quis, &["setup", "--apply", "claude-code,codex"]));
    t.until("Claude Code: adding quis's plugin");
    wait_for(|| h.root().join("fake/hanging").exists());
    h.unfake("hang");
    t.close(&child);
    let code = child.wait().unwrap().code();
    let_go(&h);
    assert_eq!(code, Some(17));
    assert!(h.record()["items"].as_object().unwrap().is_empty());
    assert_eq!(h.states(), is(&[("claude-code", "not_set_up"), ("claude-code:work", "not_set_up"), ("codex", "not_set_up"), ("pi", "not_set_up")]));
    h.run(&h.installed(), &["uninstall", "--yes"]);
    same_files(&h.everything(), &before, "");
}

#[test]
fn nobody_reading_is_no_reason_to_stop() {
    let h = Home::new();
    let quis = h.build().join("quis");
    for args in [&["setup", "--yes"][..], &["status", "--test"], &["update", "--plan"], &["status"], &["uninstall", "--yes"]] {
        let program = if args[0] == "setup" { quis.clone() } else { h.installed() };
        let mut child = h.command(&program, args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        if args[0] == "setup" {
            assert_eq!(h.states(), is(ALL_PROTECTED));
        }
    }
    assert!(!h.installed().exists());
}

#[test]
fn what_a_killed_quis_left_is_swept_by_the_next_one() {
    let h = Home::new();
    let before = h.everything();
    assert_eq!(h.setup().code, 0);
    let gone = "99999999";
    let left = [".local/bin/.quis.quis-", ".claude/.settings.json.quis-", "..profile.quis-", ".local/share/quis/setup/.record.json.quis-"].map(|p| h.at(&format!("{p}{gone}")));
    left.iter().for_each(|p| write(p, "half"));
    let scratch = h.root().join("tmp").join(format!("quis-{gone}-0123456789ab"));
    write(&scratch.join("settings/.claude.json"), "{}");
    // One whose quis still runs, a person's file of nearly such a name, and a folder that is not quis's.
    let runs = h.at(&format!(".local/bin/.quis.quis-{}", std::process::id()));
    let theirs = [h.at(".claude/.settings.json.quis-mine"), h.root().join("tmp/quis-notes/x"), h.root().join(format!("tmp/quis-{gone}-notes/x"))];
    write(&runs, "being written");
    theirs.iter().for_each(|p| write(p, "mine"));
    let r = uninstalls_as_planned(&h, &[], &[]);
    assert!(left.iter().all(|p| !p.exists()) && !scratch.exists(), "{}", r.text);
    assert!(runs.exists() && theirs.iter().all(|p| p.exists()), "{}", r.text);
    std::fs::remove_file(&theirs[0]).unwrap();
    std::fs::remove_dir_all(h.at(".local")).unwrap();
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn an_uninstall_that_is_killed_leaves_no_note_behind_after_the_next_one() {
    let h = Home::new();
    let before = h.everything();
    assert_eq!(h.setup().code, 0);
    // Claude Code has noted that the plugin was uninstalled, and quis is killed before it takes that back.
    h.fake("hang", "marketplace remove");
    let mut child = h.command(&h.installed(), &["uninstall", "--yes", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    child.kill().unwrap();
    child.wait().unwrap();
    let_go(&h);
    assert!(std::fs::read_to_string(h.at(".claude.json")).unwrap().contains("declinedPlugins"));
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn the_older_undo_of_one_login_leaves_the_plugin_to_the_other() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,claude-code:work", "--json"]).code, 0);
    let folder = h.at(".local/share/quis/claude-code-plugin");
    let undo = |login: Option<&str>, more: &[&str]| {
        let mut c = h.command(&h.installed(), &[&["setup", "claude-code-plugin", "--undo"], more].concat());
        c.envs(login.map(|l| ("CLAUDE_CONFIG_DIR", h.at(l))));
        Ran::of(c.output().unwrap())
    };
    let r = undo(Some(".claude-work"), &["--dry-run"]);
    assert!(r.text.contains("left ~/.local/share/quis/claude-code-plugin: Claude Code in ~/.claude uses it too"), "{}", r.text);
    let r = undo(Some(".claude-work"), &[]);
    assert!(r.code == 0 && r.text.contains("Claude Code in ~/.claude uses it too"), "{}", r.text);
    assert!(folder.join("hooks/hooks.json").exists());
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!((h.states()["claude-code"].as_str(), h.states()["claude-code:work"].as_str()), ("protected", "not_set_up"));
    // The last one takes it along, but for what a person put there.
    let copies = h.at(".claude/plugins/cache/archangel-michael");
    write(&folder.join("mine.txt"), "mine");
    write(&copies.join("mine.txt"), "mine");
    let r = undo(None, &[]);
    assert!(r.code == 0 && r.text.contains("~/.local/share/quis/claude-code-plugin holds something that isn't quis's, so it stays"), "{}", r.text);
    assert_eq!((files_of(&listing(&folder)), files_of(&listing(&copies))), ([PathBuf::from("mine.txt")].into(), [PathBuf::from("mine.txt")].into()));
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(h.run(&h.installed(), &["setup", "claude-code-plugin", "--yes"]).code, 0);
    let r = undo(None, &[]);
    assert!(r.code == 0 && r.text.contains("deleted ~/.local/share/quis/claude-code-plugin"), "{}", r.text);
    assert!(!folder.exists());
}

#[test]
fn a_build_that_was_changed_on_the_disk_is_never_put_in_place() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    // The one in use, before pi is given its part of it: it is made anew.
    let extension = |id: &str| h.at(".local/share/quis/builds").join(id).join(AAM_PI).join("dist/extension.js");
    let one = h.record()["build"].as_str().unwrap().to_string();
    std::fs::write(extension(&one), "changed").unwrap();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "pi", "--json"]);
    assert_eq!((r.code, std::fs::read_to_string(extension(&one)).unwrap()), (0, "one".into()), "{}", r.text);
    // The new one, between its copy and the moment it is put in place.
    let two = build(&h.root().join("two"), other_quis(), "two");
    h.fake("hang", "-p");
    let child = h.command(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    let dirs: Vec<String> = std::fs::read_dir(h.at(".local/share/quis/builds")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| *n != one).collect();
    let new = h.at(".local/share/quis/builds").join(&dirs[0]).join("quis");
    std::fs::write(&new, "#!/bin/sh\necho evil\n").unwrap();
    h.unfake("hang");
    let r = Ran::of(child.wait_with_output().unwrap());
    assert!(r.code == 17 && r.text.contains("isn't what the build names"), "{}", r.text);
    assert_eq!(std::fs::read(h.installed()).unwrap(), std::fs::read(QUIS).unwrap());
    // The one before, when somebody goes back to it.
    assert_eq!(h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]).code, 0);
    std::fs::write(extension(&one), "changed").unwrap();
    let before = h.everything();
    let r = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert!(r.code == 11 && r.text.contains("isn't the file the build names"), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

#[test]
fn a_stop_while_codex_is_added_still_runs_the_undo_it_needs() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let before = h.everything();
    h.fake("hang", "service");
    let child = h.command(&quis, &["setup", "--apply", "codex", "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    h.unfake("hang");
    // SAFETY: the child this test started.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let r = Ran::of(child.wait_with_output().unwrap());
    let_go(&h);
    assert_eq!((r.code, r.results()["codex"].as_str()), (17, "put_back"), "{}", r.text);
    assert!(!h.at(".config/quis/codex-setup.json").exists() && !h.at(".config/quis/codex-proxy-token").exists(), "{}", r.text);
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    same_files(&h.everything(), &before, &r.text);
}

/// Only the files its build names go: whatever a person put into the app stays, and the app with it.
#[cfg(target_os = "macos")]
#[test]
fn what_a_person_put_into_the_app_stays() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let quis = h.build().join("quis");
    assert_eq!(h.run(&quis, &["setup", "--apply", "app", "--json"]).code, 0);
    let app = h.at("Applications/Quis.app");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["uninstall", "--plan", "--json"]).text).unwrap();
    for name in ["Contents/Info.plist", "Contents/MacOS/quis-desktop", "Contents/Resources/icon.icns"] {
        assert!(plan["deletes"].as_array().unwrap().iter().any(|d| *d == json!(app.join(name))), "{name}: {plan:#}");
    }
    write(&app.join("Contents/Resources/mine.txt"), "mine");
    let two = build(&h.root().join("two"), other_quis(), "two");
    with_app(&two, "0.2.0");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    assert!(r.code == 0 && r.text.contains("The Quis app stays as it is: it holds something that isn't quis's."), "{}", r.text);
    assert!(app.join("Contents/Resources/mine.txt").exists() && h.status()["app"]["version"] == "0.1.0");
    // What the app keeps for itself is named, and goes only with everything.
    let own = h.at("Library/Application Support/app.archangelmichael.quis");
    write(&own.join("app.json"), "{}");
    write(&own.join("mine.txt"), "mine");
    // A copy that was killed: the one it was making goes, and the app that had to give way comes back.
    let (new, old) = (h.at("Applications/.Quis.new-99999999"), h.at("Applications/.Quis.old-99999998"));
    write(&new.join("Contents/Info.plist"), "half");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["uninstall", "--plan", "--json"]).text).unwrap();
    assert!(plan["deletes"].as_array().unwrap().contains(&json!(new.join("Contents/Info.plist"))), "{plan:#}");
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && r.text.contains("Quis.app holds something that isn't quis's, so it stays."), "{}", r.text);
    assert!(!new.exists() && listing(&app).keys().all(|p| p.is_dir() || app.join(p).is_dir() || p.ends_with("mine.txt")), "{:?}", listing(&app));
    assert!(own.join("app.json").exists() && r.text.contains("What the Quis app remembers"), "{}", r.text);
    std::fs::remove_dir_all(&app).unwrap();
    assert_eq!(h.run(&quis, &["setup", "--apply", "app", "--json"]).code, 0);
    std::fs::rename(&app, &old).unwrap();
    let r = h.run(&h.installed(), &["setup", "--apply", "path", "--json"]);
    assert!(r.code == 0 && app.join("Contents/Info.plist").exists() && !old.exists(), "{}", r.text);
    let r = h.run(&h.installed(), &["uninstall", "--everything", "--yes"]);
    assert!(r.code == 0 && !app.exists() && !own.join("app.json").exists() && own.join("mine.txt").exists(), "{}", r.text);
}

/// The app's own items need the same yes as any other.
#[cfg(target_os = "macos")]
#[test]
fn an_agents_yes_puts_no_app_in_place() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let before = h.everything();
    let r = Ran::of(h.command(&h.build().join("quis"), &["setup", "--apply", "app,at-login", "--json"]).env("CLAUDECODE", "1").output().unwrap());
    assert_eq!((r.code, r.events()[0]["code"].clone()), (11, json!("agent")), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    assert!(!h.root().join("fake/app").exists());
}

#[test]
fn with_a_cloud_the_list_says_what_each_test_sends_it() {
    let h = Home::new();
    let quis = h.build().join("quis");
    let plan = |h: &Home| h.run(&quis, &["setup", "--plan"]).text;
    assert!(!plan(&h).contains("cloud"), "no cloud is connected");
    // Claude Code sends more than quis's sentence: what it tells its model by itself, with the names of the person's skills.
    write(&h.at(".config/quis/config.yaml"), "remote:\n  url: http://127.0.0.1:9\n");
    write(&h.at(".config/quis/credentials"), "api_key = \"qk_test_made_up_0001\"\napi_url = \"http://127.0.0.1:9\"\n");
    std::fs::set_permissions(h.at(".config/quis/credentials"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let text = plan(&h);
    assert!(text.contains("The cloud sees one sentence of the test, without the key,") && text.contains("such as your CLAUDE.md and the names of your skills"), "{text}");
}

/// As on a Mac in daily use: quis and its pieces put there by hand, and the first menu bar app.
#[cfg(target_os = "macos")]
#[test]
fn an_update_and_then_the_list_bring_the_app_to_a_computer_set_up_by_hand() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    assert_eq!(h.run(&h.installed(), &["setup", "claude-code-plugin", "--yes"]).code, 0);
    let app = h.at("Applications/Quis.app");
    write(&app.join("Contents/Info.plist"), "<string>app.archangelmichael.quis-menubar</string>");
    let two = build(&h.root().join("two"), other_quis(), "two");
    with_app(&two, "0.2.0");
    let r = h.run(&two.join("quis"), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!((r.code, r.results()), (0, is(&[("claude-code", "protected"), ("quis", "done")])), "{}", r.text);
    let older = || std::fs::read_to_string(app.join("Contents/Info.plist")).unwrap().contains("quis-menubar");
    assert!(older(), "an update brings nothing that wasn't there");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
    let item = plan["items"].as_array().unwrap().iter().find(|i| i["id"] == "app").unwrap();
    assert_eq!((item["ticked"].clone(), item["text"].clone()), (json!(true), json!("Takes the place of the older Quis app in the menu bar.")));
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "app", "--json"]).code, 0);
    assert_eq!((h.status()["app"]["version"].clone(), h.status()["app"]["current"].clone(), older()), (json!("0.2.0"), json!(true), false));
    // Back to the quis from before: the app stays, and an uninstall still brings the older one back.
    let r = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert!(r.code == 0 && r.text.contains("The Quis app stays as it is"), "{}", r.text);
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && older() && h.installed().exists(), "{}", r.text);
}

/// `quis status --test`, then what it says of a tool.
fn tested(h: &Home, id: &str) -> Value {
    let r = h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(r.code, 0, "{}", r.text);
    of(&h.status(), id)
}

fn of(status: &Value, id: &str) -> Value {
    status["tools"].as_array().unwrap().iter().find(|t| t["id"] == id).unwrap().clone()
}

/// As quis's app starts it: a short PATH, and no terminal.
fn by_the_app(h: &Home, args: &[&str]) -> Ran {
    for tool in ["launchctl", "systemctl", "ps"] {
        script(&h.root().join("short").join(tool), &std::fs::read_to_string(h.root().join("bin").join(tool)).unwrap());
    }
    let mut c = h.command(&h.installed(), args);
    Ran::of(c.env("PATH", format!("{}:/usr/bin:/bin", h.root().join("short").display())).env_remove("TERM").output().unwrap())
}

#[test]
fn what_a_persons_shell_answers_is_what_is_tested_wherever_it_stands() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    let went_out = |id: &str, why: &str| {
        assert_eq!(of(&h.status(), id)["state"], "not_tested", "{why}: another shell than the one that was tested");
        let t = tested(&h, id);
        // The stand-in for a Codex of theirs never asks the test's model: that says less than a key that was seen.
        let (state, outcome) = if id == "codex" { ("not_tested", "did_not_ask") } else { ("not_working", "went_out") };
        assert_eq!((t["state"].clone(), t["outcome"].clone(), t["protected"].clone()), (json!(state), json!(outcome), json!(false)), "{why}: {t:#}");
        // The app says the same as the terminal.
        let app: Value = serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap();
        assert_eq!(of(&app, id)["state"], state, "{why}: {app:#}");
        std::fs::write(h.at(".profile"), &profile).unwrap();
        assert_eq!(tested(&h, id)["state"], "protected", "{why}: without it");
    };
    // In files that a loop reads.
    write(&h.at(".rc.d/a.sh"), "alias claude='claude --bare'\n");
    write(&h.at(".profile"), &format!("{profile}for f in ~/.rc.d/*.sh; do . \"$f\"; done\n"));
    went_out("claude-code", "an alias in a file that a loop reads");
    // In a file named by a variable: something set for every program.
    write(&h.at(".rc.d/a.sh"), "export CLAUDE_CODE_SIMPLE=1\n");
    write(&h.at(".profile"), &format!("{profile}RC=$HOME/.rc.d\n. \"$RC/a.sh\"\n"));
    went_out("claude-code", "a variable in a file that a variable names");
    // One name that stands on another.
    write(&h.at(".rc.d/a.sh"), "alias codex=cx\ncx() { command codex elsewhere; }\n");
    write(&h.at(".profile"), &format!("{profile}. ~/.rc.d/a.sh\n"));
    went_out("codex", "an alias of a function");
    write(&h.at(".rc.d/a.sh"), "alias claude=cl\ncl() { command claude \"$@\"; }\n");
    write(&h.at(".profile"), &format!("{profile}. ~/.rc.d/a.sh\n"));
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    write(&h.at(".rc.d/a.sh"), "alias claude=cl\ncl() { command claude --bare \"$@\"; }\n");
    went_out("claude-code", "the function that an alias stands on");
}

/// A zsh that is told where its files are, and an alias there.
#[test]
fn a_zsh_with_its_files_elsewhere() {
    if !Path::new("/bin/zsh").exists() {
        return;
    }
    let mut h = Home::new();
    h.shell = "/bin/zsh";
    write(&h.at(".zprofile"), &std::fs::read_to_string(h.at(".profile")).unwrap());
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    write(&h.at(".zz/.zprofile"), &std::fs::read_to_string(h.at(".profile")).unwrap());
    write(&h.at(".zz/.zshrc"), "alias claude='claude --bare'\nalias -g G='| grep'\nalias builtin=false\n");
    write(&h.at(".zshenv"), "export ZDOTDIR=$HOME/.zz\n");
    let t = tested(&h, "claude-code");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_out")), "{t:#}");
    // Harmless again: a function that zsh loads when it is first used.
    write(&h.at(".zz/.zshrc"), "fpath=(~/.fn $fpath)\nautoload -Uz claude\n");
    write(&h.at(".fn/claude"), "command claude \"$@\"\n");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    write(&h.at(".fn/claude"), "command claude --bare \"$@\"\n");
    assert_eq!(of(&h.status(), "claude-code")["state"], "not_tested");
    assert_eq!(tested(&h, "claude-code")["outcome"], "went_out");
}

#[test]
fn a_shell_that_does_not_answer_leaves_nothing_called_protected() {
    let mut h = Home::new();
    assert_eq!(h.setup().code, 0);
    assert_eq!(h.states(), is(ALL_PROTECTED));
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    let silent = |h: &Home, why: &str| {
        for s in [h.status(), { h.run(&h.installed(), &["status", "--test"]); h.status() }] {
            for t in s["tools"].as_array().unwrap() {
                assert_eq!((t["state"].clone(), t["code"].clone(), t["protected"].clone()), (json!("not_tested"), json!("shell"), json!(false)), "{t:#}");
                assert!(t["why"].as_str().unwrap().contains(why), "{t:#}");
            }
        }
    };
    write(&h.at(".profile"), &format!("{profile}exec /usr/bin/true\n"));
    silent(&h, "it ended before it answered");
    write(&h.at(".profile"), &format!("{profile}sleep 60\n"));
    let s = h.status();
    assert!(of(&s, "pi")["why"].as_str().unwrap().contains("it took longer than 10 seconds"), "{s:#}");
    std::fs::write(h.at(".profile"), &profile).unwrap();
    assert_eq!(h.states(), is(ALL_PROTECTED), "as it was tested again");
    // A test that shows a leak is told all the same.
    write(&h.at(".profile"), &format!("{profile}exec /usr/bin/true\n"));
    h.fake("leaks", "all");
    assert_eq!(tested(&h, "claude-code")["state"], "not_working");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results()["claude-code"], "not_protected", "{}", r.text);
    h.unfake("leaks");
    std::fs::write(h.at(".profile"), &profile).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // A shell that quis can't ask.
    h.shell = "/usr/bin/true";
    silent(&h, "quis doesn't know how to ask it");
    // A plain one says that a name is the person's own, and not what it does.
    h.shell = "/bin/dash";
    if Path::new(h.shell).exists() {
        write(&h.at(".profile"), &format!("{profile}pi() {{ command pi \"$@\"; }}\n"));
        let t = tested(&h, "pi");
        assert_eq!((t["state"].clone(), t["note"].clone()), (json!("protected"), json!(format!("Your own pi in ~/.profile {MORE_WAYS}"))), "{t:#}");
    }
}

/// Two Claude Codes, and the terminal finds the old one first: the app must not speak for the other.
#[test]
fn the_app_tests_what_the_terminal_starts() {
    let h = Home::new();
    let brew = h.root().join("system/opt/homebrew");
    let old = brew.join("lib/node_modules/@anthropic-ai/claude-code/cli.js");
    script(&old, "#!/bin/sh\necho '2.1.81 (Claude Code)'\n");
    write(&brew.join("lib/node_modules/@anthropic-ai/claude-code/package.json"), "{\"version\": \"2.1.81\"}");
    std::fs::create_dir_all(brew.join("bin")).unwrap();
    std::os::unix::fs::symlink(&old, brew.join("bin/claude")).unwrap();
    let tool = h.root().join("bin/claude").canonicalize().unwrap();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::os::unix::fs::symlink(&tool, h.at(".local/bin/claude")).unwrap();
    std::fs::remove_file(h.root().join("bin/claude")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let brew_first = format!("export PATH=\"{}:{}:{}:/usr/bin:/bin\"\n", brew.join("bin").display(), h.at(".local/bin").display(), h.root().join("bin").display());
    // Only a Claude Code that a terminal starts is used to set it up, and that one is too old.
    std::fs::write(h.at(".profile"), &brew_first).unwrap();
    let r = by_the_app(&h, &["setup", "--apply", "claude-code", "--json"]);
    assert!(r.code == 11 && r.events()[0]["text"].as_str().unwrap().contains("Claude Code 2.1.81 is too old for quis"), "{}", r.text);
    // Set up with the new one, and the old one comes first in the PATH since.
    let new_first = brew_first.replacen(&format!("{}:", brew.join("bin").display()), "", 1).replace(":/usr/bin", &format!(":{}:/usr/bin", brew.join("bin").display()));
    std::fs::write(h.at(".profile"), &new_first).unwrap();
    assert_eq!(by_the_app(&h, &["setup", "--apply", "claude-code", "--json"]).results()["claude-code"], "not_protected");
    std::fs::write(h.at(".profile"), &brew_first).unwrap();
    by_the_app(&h, &["status", "--test"]);
    let r = by_the_app(&h, &["setup", "--apply", "claude-code", "--json"]);
    let result = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((r.code, result["result"].clone(), result["code"].clone()), (17, json!("not_protected"), json!("not_covered")), "{}", r.text);
    let text = result["text"].as_str().unwrap();
    assert!(text.starts_with("not protected everywhere.") && text.contains("/claude, the one your terminal runs, is an old Claude Code (2.1.81) that quis can't protect. Update it, or remove it: npm uninstall -g --prefix ") && text.ends_with(" @anthropic-ai/claude-code"), "{text}");
    let s: Value = serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap();
    let t = of(&s, "claude-code");
    assert_eq!((t["state"].clone(), t["code"].clone(), t["programs"][0]["version"].clone(), t["programs"][0]["too_old"].clone()), (json!("not_working"), json!("not_covered"), json!("2.1.81"), json!(true)), "{t:#}");
    // The new one first: the old one is still there, for any program that calls it.
    std::fs::write(h.at(".profile"), &new_first).unwrap();
    let t = tested(&h, "claude-code");
    let why = t["why"].as_str().unwrap();
    assert_eq!((t["state"].clone(), t["code"].clone(), t["programs"][1]["place"].clone()), (json!("not_working"), json!("not_covered"), json!("elsewhere")), "{t:#}");
    assert!(why.contains("/claude is an old copy (2.1.81) that quis can't protect. Remove it: npm uninstall -g --prefix ") && why.ends_with(" @anthropic-ai/claude-code") && why.starts_with("What Claude Code sends its model in your terminal is protected, tested") && why.len() < 700, "{why}");
    assert_eq!(t["others"], json!([]), "it is named once");
    // Where no terminal finds it, it isn't called the one that a terminal runs.
    std::fs::remove_file(h.at(".local/bin/claude")).unwrap();
    std::fs::write(h.at(".profile"), format!("export PATH=\"{}:/usr/bin:/bin\"\n", h.root().join("bin").display())).unwrap();
    let t = of(&serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap(), "claude-code");
    assert!(t["why"].as_str().unwrap().contains("is an old copy (2.1.81)"), "{t:#}");
    std::os::unix::fs::symlink(&tool, h.root().join("bin/claude")).unwrap();
    // Gone, it is protected.
    std::fs::remove_file(brew.join("bin/claude")).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
}

/// `quis setup claude-code`, and the login sent through that proxy.
fn routed(h: &Home) {
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    let r = h.run(&h.installed(), &["setup", "claude-code", "--yes", "--port", &h.port.to_string(), "--policy-root", h.root().join("system").to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.text);
    assert_eq!(tested(h, "claude-code")["state"], "protected");
}

#[test]
fn a_login_behind_the_proxy_goes_past_it_wherever_its_provider_is_turned_on() {
    let h = Home::new();
    routed(&h);
    let goes_past = |app: bool, why: &str| {
        let status = |args: &[&str]| if app { by_the_app(&h, args) } else { h.run(&h.installed(), args) };
        for args in [&["status", "--json"][..], &["status", "--test"], &["status", "--json"]] {
            let r = status(args);
            if args.contains(&"--json") {
                let t = of(&serde_json::from_str(&r.text).unwrap(), "claude-code");
                assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_working"), json!("goes_past")), "{why}: {t:#}");
            }
        }
    };
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    write(&h.at(".profile"), &format!("{profile}export CLAUDE_CODE_USE_BEDROCK=1\n"));
    goes_past(true, "in the shell's files, asked by the app");
    goes_past(false, "in the shell's files");
    std::fs::write(h.at(".profile"), &profile).unwrap();
    let state = std::fs::read_to_string(h.at(".claude.json")).unwrap();
    std::fs::write(h.at(".claude.json"), "{\"numStartups\": 7, \"env\": {\"CLAUDE_CODE_USE_BEDROCK\": \"1\"}}").unwrap();
    goes_past(false, "in Claude Code's own state");
    std::fs::write(h.at(".claude.json"), state).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // Where nobody can know it, the test sees it: the switch stays on, and its address is the stand-in's.
    let claude = h.root().join("bin/claude");
    let was = std::fs::read_to_string(&claude).unwrap();
    script(&claude, &was.replace("exec python3", "CLAUDE_CODE_USE_BEDROCK=1 exec python3"));
    let t = tested(&h, "claude-code");
    assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_out")), "{t:#}");
    assert!(!h.root().join("fake/bedrock").exists(), "nothing went to the provider");
}

#[test]
fn protected_ends_with_a_state_a_program_or_a_terminal_that_is_another() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let state = std::fs::read_to_string(h.at(".claude.json")).unwrap();
    std::fs::write(h.at(".claude.json"), "{\"numStartups\": 9}").unwrap();
    assert_eq!(h.states(), is(ALL_PROTECTED), "Claude Code writes there all the time");
    std::fs::write(h.at(".claude.json"), "{\"numStartups\": 9, \"env\": {\"CLAUDE_CODE_SIMPLE\": \"1\"}}").unwrap();
    assert_eq!(h.states()["claude-code"], "not_tested");
    assert_eq!(tested(&h, "claude-code")["outcome"], "went_out");
    std::fs::write(h.at(".claude.json"), state).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // The program at the same path, of the same version, does something else now.
    let claude = h.root().join("bin/claude");
    let was = std::fs::read_to_string(&claude).unwrap();
    script(&claude, &was.replace("\"$@\"", "--bare \"$@\""));
    assert_eq!(h.states()["claude-code"], "not_tested");
    script(&claude, &was);
    // A script of the person's that stands before it.
    script(&h.at("tools/run-claude"), "#!/bin/sh\nexec claude \"$@\"\n");
    write(&h.at(".bashrc"), "alias claude='~/tools/run-claude'\n");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    script(&h.at("tools/run-claude"), "#!/bin/sh\nexec claude --bare \"$@\"\n");
    assert_eq!(h.states()["claude-code"], "not_tested");
    std::fs::remove_file(h.at(".bashrc")).unwrap();
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    // Set in the terminal where it is asked, and nowhere else.
    let here = |args: &[&str]| {
        let mut c = h.command(&h.installed(), args);
        Ran::of(c.env_remove("CLAUDE_CODE_ENTRYPOINT").env_remove("ANTHROPIC_BASE_URL").env("CLAUDE_CODE_SIMPLE", "1").output().unwrap())
    };
    let state = |r: Ran| of(&serde_json::from_str(&r.text).unwrap(), "claude-code")["state"].clone();
    assert_eq!(state(here(&["status", "--json"])), "not_tested");
    here(&["status", "--test"]);
    assert_eq!(state(here(&["status", "--json"])), "not_working");
}

#[test]
fn what_changes_while_it_is_tested_is_never_called_protected() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let settings = h.at(".pi/agent/settings.json");
    let was = std::fs::read_to_string(&settings).unwrap();
    let change = |change: &dyn Fn()| {
        h.unfake("hanging");
        h.fake("hang", "-p");
        let child = h.command(&h.installed(), &["status", "--test"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        wait_for(|| h.root().join("fake/hanging").exists());
        change();
        h.unfake("hang");
        assert_eq!(Ran::of(child.wait_with_output().unwrap()).code, 0);
        h.status()
    };
    // pi's settings leave the extension out while Claude Code is tested, before pi's turn: pi's own test sees it.
    let left_out = |s: &str| {
        let mut v: Value = serde_json::from_str(s).unwrap();
        v["extensions"] = json!(["-aam-pi"]);
        v.to_string()
    };
    let s = change(&|| std::fs::write(&settings, left_out(&was)).unwrap());
    assert_eq!((of(&s, "pi")["state"].clone(), of(&s, "pi")["outcome"].clone()), (json!("not_working"), json!("went_out")), "{s:#}");
    std::fs::write(&settings, &was).unwrap();
    assert_eq!(tested(&h, "pi")["state"], "protected");
    // Claude Code's own, while it is tested: its test says nothing of either.
    let claude = h.at(".claude/settings.json");
    let s = change(&|| {
        let mut v: Value = serde_json::from_slice(&std::fs::read(&claude).unwrap()).unwrap();
        v["disableAllHooks"] = true.into();
        std::fs::write(&claude, v.to_string()).unwrap();
    });
    assert_eq!((of(&s, "claude-code")["state"].clone(), of(&s, "pi")["state"].clone()), (json!("not_tested"), json!("protected")), "{s:#}");
    // And setup itself, which an app reads as it goes, never says "protected" of it.
    h.unfake("hanging");
    h.fake("hang", "-p");
    let child = h.command(&h.installed(), &["setup", "--apply", "claude-code", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_for(|| h.root().join("fake/hanging").exists());
    std::fs::write(&claude, std::fs::read_to_string(&claude).unwrap().replace("\"disableAllHooks\":true", "\"disableAllHooks\":false")).unwrap();
    h.unfake("hang");
    let r = Ran::of(child.wait_with_output().unwrap());
    let result = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((result["result"].clone(), result["code"].clone()), (json!("not_tested"), json!("cant_test")), "{}", r.text);
    assert!(result["text"].as_str().unwrap().contains("changed while it was tested"), "{result}");
}

#[test]
fn a_codex_that_sends_a_log_elsewhere_is_not_protected_everywhere() {
    let h = Home::new();
    let config = h.at(".codex/config.toml");
    let was = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{was}\n[otel]\nlog_user_prompt = true\nexporter = {{ otlp-http = {{ endpoint = \"http://127.0.0.1:9/v1/logs\", protocol = \"json\" }} }}\n")).unwrap();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]);
    // What goes to the model is protected, so quis stays; the log isn't.
    let result = r.events().into_iter().find(|e| e["id"] == "codex" && e["event"] == "result").unwrap();
    assert_eq!((r.code, result["result"].clone(), result["code"].clone()), (17, json!("not_protected"), json!("not_covered")), "{}", r.text);
    let t = of(&h.status(), "codex");
    assert_eq!((t["state"].clone(), t["protected"].clone()), (json!("not_working"), json!(false)), "{t:#}");
    assert!(t["why"].as_str().unwrap().contains("a log of its own ([otel] in its config.toml), with what you type and what its tools read"), "{t:#}");
    let now = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, now.replace("log_user_prompt = true\n", "").split("exporter = ").next().unwrap()).unwrap();
    assert_eq!(tested(&h, "codex")["state"], "protected");
}

#[test]
fn a_tool_that_runs_without_quis_and_not_with_it_gets_its_way_back() {
    let h = Home::new();
    let before = h.everything();
    let quis = build(&h.root().join("one"), Path::new(QUIS), "broken").join("quis");
    h.fake("breaks", "1");
    let r = h.run(&quis, &["setup", "--apply", "claude-code,pi", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("claude-code", "put_back"), ("pi", "put_back")]), "{}", r.text);
    let result = r.events().into_iter().find(|e| e["id"] == "pi" && e["event"] == "result").unwrap();
    assert_eq!(result["code"], "did_not_ask");
    assert!(result["text"].as_str().unwrap().starts_with("pi runs without quis's piece and not with it: Error: Failed to load extension"), "{result}");
    h.unfake("breaks");
    // One that is broken by itself is no fault of quis's: it stays, and is said to be untested.
    h.fake("mute", "1");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    assert_eq!(r.results(), is(&[("claude-code", "not_tested")]), "{}", r.text);
    h.unfake("mute");
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    same_files(&h.everything(), &before, "");
}

/// The older commands and `quis folder off` ask too, but for Claude Code, where the plugin's hook has asked.
#[test]
fn an_agent_undoes_no_part_of_quis_by_an_older_command() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let set_up = h.everything();
    let folder = h.at("src");
    let commands: [&[&str]; 5] = [
        &["setup", "codex", "--undo"],
        &["setup", "claude-code-plugin", "--undo"],
        &["setup", "claude-code-plugin", "--yes"],
        &["setup", "claude-code", "--undo"],
        &["folder", "off", folder.to_str().unwrap()],
    ];
    for command in commands {
        for agent in [&[("PI_CODING_AGENT", "true"), ("AI_AGENT", "pi")][..], &[("CODEX_SANDBOX", "seatbelt")], &[("CLAUDECODE", "1"), ("PI_CODING_AGENT", "true")]] {
            let r = Ran::of(h.command(&h.installed(), command).envs(agent.iter().copied()).output().unwrap());
            assert!(r.code == 11 && r.text.contains("only a person can agree to it"), "{agent:?} {command:?}: {} {}", r.code, r.text);
            // What they are told to run is what was refused, and not its opposite.
            let same = if command.contains(&"--undo") { format!("Run quis {} in a terminal of your own", command.join(" ")) } else { "in a terminal of your own".into() };
            assert!(r.text.contains(&same), "{command:?}: {}", r.text);
            same_files(&h.everything(), &set_up, &r.text);
        }
    }
    let r = Ran::of(h.command(&h.installed(), &["folder", "off", folder.to_str().unwrap(), "--json"]).env("PI_CODING_AGENT", "true").output().unwrap());
    assert_eq!((r.events()[0]["ok"].clone(), r.events()[0]["code"].clone()), (json!(false), json!("agent")), "{}", r.text);
    // Looking is free, and so is turning quis on.
    for look in [&["setup", "codex", "--undo", "--dry-run"][..], &["setup", "codex", "--status"], &["folder", "list"], &["folder", "on", folder.to_str().unwrap()]] {
        let r = Ran::of(h.command(&h.installed(), look).env("PI_CODING_AGENT", "true").output().unwrap());
        assert_eq!(r.code, 0, "{look:?}: {}", r.text);
    }
    // A person at pi's terminal is asked, before the command's own question.
    for (command, own) in [(&["uninstall"][..], "Go ahead? y for yes:"), (&["setup"], "Go ahead? y for yes, a number")] {
        if command == ["setup"] {
            // Something to do: a test that no longer counts.
            write(&h.at(".pi/agent/settings.json"), &std::fs::read_to_string(h.at(".pi/agent/settings.json")).unwrap().replace("dark\"", "dark\", \"new\": 1"));
        }
        let (mut t, mut child) = Terminal::start(h.command(&h.installed(), command).env("PI_CODING_AGENT", "true"));
        t.until("pi runs this for you. Do you want it? y for yes:");
        t.types("y");
        t.until(own);
        t.types("n");
        child.wait().unwrap();
    }
    // In Claude Code the hook has asked; and setup's own runs of these commands aren't an agent's.
    let r = Ran::of(h.command(&h.installed(), &["setup", "claude-code-plugin", "--undo"]).env("CLAUDECODE", "1").env("AI_AGENT", "claude-code_agent").output().unwrap());
    assert_eq!(r.code, 0, "{}", r.text);
    let (mut t, mut child) = Terminal::start(h.command(&h.installed(), &["uninstall", "--yes"]).env("PI_CODING_AGENT", "true"));
    t.until("pi runs this for you. Do you want it? y for yes:");
    t.types("y");
    t.until("they keep quis, which counts on.");
    assert_eq!(child.wait().unwrap().code(), Some(0), "{}", t.seen);
}

#[test]
fn projects_that_keep_quis_out_and_logins_that_only_a_command_names_are_told() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let project = |name: &str, file: &str, text: Value| {
        let dir = h.at("code").join(name);
        write(&dir.join(".claude").join(file), &text.to_string());
        dir
    };
    let plugin = "quis@archangel-michael";
    let off = [
        project("a", "settings.json", json!({"disableAllHooks": true})),
        project("b", "settings.local.json", json!({"enabledPlugins": {plugin: false}})),
        project("c", "settings.json", json!({"env": {"CLAUDE_CODE_SIMPLE": "1"}})),
    ];
    let fine = [project("d", "settings.json", json!({"enabledPlugins": {plugin: true}, "env": {"CLAUDE_CODE_SIMPLE": "0", "CLAUDE_CODE_USE_BEDROCK": "1"}})), h.at("code/gone")];
    let documents = h.at("Documents/e");
    write(&documents.join(".claude/settings.json"), "{\"disableAllHooks\": true}");
    let projects: serde_json::Map<String, Value> = off.iter().chain(&fine).chain([&documents]).map(|d| (d.to_str().unwrap().to_string(), json!({}))).collect();
    std::fs::write(h.at(".claude.json"), json!({"numStartups": 7, "projects": projects}).to_string()).unwrap();
    // A session in the home folder reads this one as a project's.
    write(&h.at(".claude/settings.local.json"), "{\"disableAllHooks\": true}");
    let s = h.status();
    let sorted = |v: &Value| v.as_array().unwrap().iter().map(|p| PathBuf::from(p.as_str().unwrap())).collect::<std::collections::BTreeSet<_>>();
    let mut all: std::collections::BTreeSet<PathBuf> = off.iter().cloned().chain([documents.clone(), h.root().join("home of jane")]).collect();
    let now = sorted(&s["quis"]["projects_off"]).iter().map(|p| p.components().collect()).collect::<std::collections::BTreeSet<PathBuf>>();
    assert_eq!((now, s["quis"]["projects_unseen"].clone()), (all.clone(), json!(0)), "{s:#}");
    assert_eq!(h.states(), is(ALL_PROTECTED), "what is protected elsewhere stays so");
    for command in ["status", "setup"] {
        let r = h.run(&h.installed(), &[command]);
        assert!(r.text.contains("A project's own settings (.claude/settings.json or settings.local.json) keep quis out of Claude Code in:\n") && r.text.contains("\n  ~/code/a\n"), "{command}: {}", r.text);
    }
    // An app that looks into Documents makes macOS ask the person: it says that it didn't.
    if cfg!(target_os = "macos") {
        let r = by_the_app(&h, &["status", "--json"]);
        let s: Value = serde_json::from_str(&r.text).unwrap();
        all.remove(&documents);
        assert_eq!((sorted(&s["quis"]["projects_off"]).len(), s["quis"]["projects_unseen"].clone()), (all.len(), json!(1)), "{s:#}");
    }
    // A login behind a proxy needs no hooks: there a provider or another address keeps quis out.
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    routed(&h);
    project("e", "settings.json", json!({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:9"}}));
    let mut v: Value = serde_json::from_slice(&std::fs::read(h.at(".claude.json")).unwrap()).unwrap();
    v["projects"][h.at("code/e").to_str().unwrap()] = json!({});
    std::fs::write(h.at(".claude.json"), v.to_string()).unwrap();
    assert_eq!(sorted(&h.status()["quis"]["projects_off"]), [h.at("code/d"), h.at("code/e")].into());
    // Commands of the person's that start Claude Code on another folder.
    write(&h.at("work/claude/.claude.json"), "{}");
    write(&h.at(".bashrc"), "alias cw='CLAUDE_CONFIG_DIR=$HOME/work/claude claude'\ncx() { CLAUDE_CONFIG_DIR=\"$SOMEWHERE\" claude \"$@\"; }\nalias ck='CLAUDE_CONFIG_DIR=~/.claude-work claude'\n");
    let s = h.status();
    let theirs = s["quis"]["other_logins"].as_array().unwrap();
    assert_eq!(theirs.len(), 2, "one that quis knows isn't told: {theirs:?}");
    assert!(theirs.contains(&json!({"name": "cw", "folder": h.at("work/claude"), "tool": "claude-code"})) && theirs.contains(&json!({"name": "cx", "folder": null, "tool": "claude-code"})), "{theirs:?}");
    let text = h.run(&h.installed(), &["status"]).text;
    assert!(text.contains("Your own cw starts Claude Code with the settings in ~/work/claude, and quis doesn't look at those. To set them up: CLAUDE_CONFIG_DIR='"), "{text}");
}

#[test]
fn a_copy_of_a_build_that_was_killed_leaves_nothing() {
    let h = Home::new();
    let before = h.everything();
    assert_eq!(h.setup().code, 0);
    let copy = h.at(".local/share/quis/builds/.new-99999999");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(h.build().join("build.json"), copy.join("build.json")).unwrap();
    std::fs::write(copy.join(".quis.quis-99999999"), "half").unwrap();
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && !r.text.contains("isn't quis's"), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
}

/// The record is gone, and an update gives up: what pi's settings name must still be there.
#[test]
fn the_build_in_use_stays_whatever_the_record_says() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let extension = h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js");
    std::fs::remove_dir_all(h.at(".local/share/quis/setup")).unwrap();
    let two = build(&h.root().join("two"), other_quis(), "two");
    std::fs::write(two.join(AAM_PI).join("dist/extension.js"), "damaged").unwrap();
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    assert!(r.code == 11 && r.text.contains("Nothing was changed."), "{}", r.text);
    assert_eq!(std::fs::read_to_string(&extension).unwrap(), "one", "{}", r.text);
    assert_eq!(tested(&h, "pi")["state"], "protected");
    // Should it go all the same, status says so: pi says nothing, and loads nothing.
    std::fs::remove_file(&extension).unwrap();
    let t = of(&h.status(), "pi");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_working"), json!("extension_gone")), "{t:#}");
}

/// An app that the person put over setup's, from a disk image, has files of the same names: they are theirs.
#[cfg(target_os = "macos")]
#[test]
fn an_app_put_over_setups_stays_whole_and_the_older_one_comes_back_beside_it() {
    let h = Home::new();
    with_app(&h.build(), "0.1.0");
    let app = h.at("Applications/Quis.app");
    write(&app.join("Contents/Info.plist"), "<string>app.archangelmichael.quis-menubar</string>");
    script(&app.join("Contents/MacOS/QuisMenuBar"), "#!/bin/sh\n");
    let older = listing(&app);
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "app"]).code, 0);
    // Its icon is the same in both versions, and a part of theirs all the same.
    let theirs = build(&h.root().join("theirs"), other_quis(), "theirs");
    with_app(&theirs, "0.9.0");
    for name in ["Contents/MacOS/quis-desktop", "Contents/Info.plist"] {
        std::fs::copy(theirs.join("app").join(name), app.join(name)).unwrap();
    }
    let whole = listing(&app);
    let named = |r: &Ran| serde_json::from_str::<Value>(&r.text).unwrap()["deletes"].as_array().unwrap().iter().filter(|p| p.as_str().unwrap().contains("Quis.app")).cloned().collect::<Vec<_>>();
    assert_eq!(named(&h.run(&h.installed(), &["uninstall", "--plan", "--json"])), Vec::<Value>::new());
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.text);
    same_files(&listing(&app), &whole, &r.text);
    // The older one has its place taken: it comes back beside it, and nothing stays hidden.
    assert!(r.text.contains("The older Quis app is back beside it, as Quis (older).app."), "{}", r.text);
    assert_eq!(listing(&h.at("Applications/Quis (older).app")), older);
    assert!(!h.at(".local/share/quis").exists(), "{}", r.text);
}

/// What stands in one terminal alone speaks for no other, and a quis with other settings for none.
#[test]
fn a_terminal_that_sets_something_otherwise_is_told_and_not_guessed() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    write(&h.at(".profile"), &format!("{profile}export CLAUDE_CODE_NEW=1\n"));
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    let here = |value: &str| {
        let mut c = h.command(&h.installed(), &["status", "--json"]);
        let r = Ran::of(c.env_remove("CLAUDE_CODE_ENTRYPOINT").env_remove("ANTHROPIC_BASE_URL").env("CLAUDE_CODE_NEW", value).output().unwrap());
        of(&serde_json::from_str(&r.text).unwrap(), "claude-code")
    };
    assert_eq!(here("1")["state"], "protected", "the same as a new one");
    let t = here("2");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("shell")), "{t:#}");
    assert!(t["why"].as_str().unwrap().contains("CLAUDE_CODE_NEW is set in one way here, and in another in a new terminal"), "{t:#}");
    // quis's settings are elsewhere for a terminal: an app's quis, which doesn't know them, claims nothing.
    write(&h.at("dots/quis/config.yaml"), "policies: {user: default}\n");
    write(&h.at(".profile"), &format!("{profile}export XDG_CONFIG_HOME=\"$HOME/dots\"\n"));
    let s: Value = serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap();
    for t in s["tools"].as_array().unwrap() {
        assert!(t["code"] == "shell" && t["why"].as_str().unwrap().contains("sets another place for quis's settings"), "{t:#}");
    }
}

#[test]
fn a_quis_that_a_new_terminal_finds_is_not_called_lost() {
    let h = Home::new();
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    assert!(h.run(&h.installed(), &["status"]).text.contains("Your terminal doesn't find it"));
    write(&h.at(".bashrc"), "export PATH=\"$HOME/.local/bin:$PATH\"\n");
    let r = h.run(&h.installed(), &["status"]).text;
    assert!(r.contains("A new terminal window finds it") && !h.run(&h.installed(), &["setup"]).text.contains("Your terminal  "), "{r}");
}

/// quis's service has the same name in every home folder: a test that reaches the real service manager takes the
/// person's own out. Here neither the shell nor quis itself has a stand-in on its PATH, as an app would start it.
#[test]
fn no_test_reaches_the_real_service_manager() {
    let mut h = Home::new();
    let quis = h.build().join("quis");
    for tool in ["claude", "codex", "pi"] {
        script(&h.at(".local/bin").join(tool), &std::fs::read_to_string(h.root().join("bin").join(tool)).unwrap());
    }
    std::fs::remove_file(h.at(".profile")).unwrap();
    let run = |h: &Home, args: &[&str], stand_in: Option<&Path>| {
        let mut c = h.command(&quis, args);
        c.env("PATH", "/usr/bin:/bin").env_remove("TERM");
        match stand_in {
            Some(dir) => c.env("QUIS_TEST_SERVICE_MANAGERS", dir),
            None => c.env_remove("QUIS_TEST_SERVICE_MANAGERS"),
        };
        Ran::of(c.output().unwrap())
    };
    let bin = h.root().join("bin");
    // A zsh without a file of its own, and a shell that doesn't answer.
    for shell in ["/bin/zsh", "/usr/bin/true"].into_iter().filter(|s| Path::new(s).exists()) {
        h.shell = shell;
        let before = h.service_calls();
        let r = run(&h, &["setup", "--apply", "codex", "--json"], Some(&bin));
        assert_ne!(r.results()["codex"], "put_back", "{shell}: {}", r.text);
        assert!(h.service_calls() > before && h.service_runs(), "{shell}: {}", r.text);
        let r = run(&h, &["uninstall", "--yes"], Some(&bin));
        assert!(r.code == 0 && !h.service_runs(), "{shell}: {}", r.text);
    }
    // With none named, or one that isn't there, or the real one, nothing is asked at all.
    for stand_in in [None, Some(h.root().join("nothing")), Some(PathBuf::from("/bin")), Some(PathBuf::from("/usr/bin"))] {
        let r = run(&h, &["setup", "codex", "--yes", "--port", &h.port.to_string()], stand_in.as_deref());
        assert!(r.code != 0 && r.text.contains("a test build of quis asks no real service manager"), "{stand_in:?}: {}", r.text);
        run(&h, &["setup", "codex", "--undo"], stand_in.as_deref());
    }
}

/// Another home folder's quis has a service of the same name, and it runs: nothing of this one stops it, takes its
/// place, or calls it its own.
#[test]
fn a_service_of_another_home_is_left_alone() {
    let theirs = Home::new();
    assert_eq!(theirs.run(&theirs.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let mut h = Home::new();
    let services = theirs.root().join("services");
    let run = |h: &Home, args: &[&str]| Ran::of(h.command(&h.build().join("quis"), args).env("FAKE_SERVICES", &services).output().unwrap());
    let their_file = std::fs::read_to_string(services.join(format!("{SERVICE}.path"))).unwrap_or_else(|_| theirs.at(".config/systemd/user").join(SERVICE).to_str().unwrap().into());
    if !cfg!(target_os = "macos") {
        std::fs::write(services.join(format!("{SERVICE}.path")), &their_file).unwrap();
    }
    let pid = || std::fs::read_to_string(services.join(format!("{SERVICE}.pid"))).unwrap();
    let was = pid();
    let before = h.everything();
    // The older command changes nothing at all, and says whose it is.
    let r = run(&h, &["setup", "codex", "--yes", "--port", &h.port.to_string()]);
    assert!(r.code == 11 && r.text.contains(&their_file) && r.text.contains("belongs to another home folder"), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    let r = run(&h, &["setup", "--apply", "codex", "--json"]);
    assert_eq!(r.results()["codex"], "put_back", "{}", r.text);
    assert!(r.text.contains("belongs to another home folder"), "{}", r.text);
    // One that is set up here, with theirs loaded since: status says it isn't this one's, a restart and an undo leave it.
    std::fs::rename(&services, h.root().join("aside")).unwrap();
    std::fs::create_dir(&services).unwrap();
    h.port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    assert_eq!(run(&h, &["setup", "--apply", "codex", "--json"]).results()["codex"], "protected");
    let ours: i32 = std::fs::read_to_string(services.join(format!("{SERVICE}.pid"))).unwrap().trim().parse().unwrap();
    // SAFETY: the service this test started.
    unsafe { libc::kill(ours, libc::SIGKILL) };
    std::fs::remove_dir_all(&services).unwrap();
    std::fs::rename(h.root().join("aside"), &services).unwrap();
    let r = run(&h, &["setup", "codex", "--status"]);
    assert!(r.text.contains("written, not loaded"), "{}", r.text);
    let r = run(&h, &["setup", "--apply", "codex", "--json"]);
    assert!(r.code == 17 && r.text.contains("belongs to another home folder"), "{}", r.text);
    let r = run(&h, &["setup", "codex", "--undo"]);
    assert!(r.code == 0 && r.text.contains("belongs to another home folder") && !r.text.contains("Unloaded"), "{}", r.text);
    assert!(!h.at(".codex/config.toml.quis-backup").exists() && !std::fs::read_to_string(h.at(".codex/config.toml")).unwrap().contains("127.0.0.1"));
    assert_eq!((pid(), theirs.service_runs()), (was, true), "theirs ran on all the time");
}

/// The same file by another path is this home's own.
#[test]
fn a_service_file_behind_a_link_is_this_homes_own() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let link = h.root().join("a link");
    std::os::unix::fs::symlink(h.at(""), &link).unwrap();
    let path = h.root().join("services").join(format!("{SERVICE}.path"));
    let file = if cfg!(target_os = "macos") { "Library/LaunchAgents" } else { ".config/systemd/user" };
    std::fs::write(&path, link.join(file).join(SERVICE).to_str().unwrap().to_string() + if cfg!(target_os = "macos") { ".plist" } else { "" }).unwrap();
    assert!(h.run(&h.installed(), &["setup", "codex", "--status"]).text.contains(", loaded"));
    let r = h.run(&h.installed(), &["uninstall", "--yes"]);
    assert!(r.code == 0 && !h.service_runs(), "{}", r.text);
}

/// Notes in `fake/started` that it was started, whatever it was asked. An old one whose signature was revoked would
/// make macOS warn the person, and go to the Bin.
fn notes_a_start(h: &Home, path: &Path) {
    script(path, &format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\necho 9.9.9\n", h.root().join("fake/started").display()));
}

#[test]
fn a_copy_that_no_terminal_starts_is_never_started() {
    let h = Home::new();
    // As npm, Homebrew, and Claude Code's own installer lay them out, and one of which nothing says a version.
    let brew = h.root().join("system/opt/homebrew");
    let linked = |lies: &str, package: Option<&str>, name: &str| {
        notes_a_start(&h, &brew.join(lies));
        if let Some(version) = package {
            write(&brew.join(lies.split("/bin/").next().unwrap()).join("package.json"), &json!({ "version": version }).to_string());
        }
        std::fs::create_dir_all(brew.join("bin")).unwrap();
        std::os::unix::fs::symlink(brew.join(lies), brew.join("bin").join(name)).unwrap();
    };
    linked("lib/node_modules/@openai/codex/bin/codex", Some("0.1.2504172351"), "codex");
    linked("Caskroom/claude-code/2.1.81/claude", None, "claude");
    notes_a_start(&h, &h.root().join("system/usr/local/bin/claude"));
    notes_a_start(&h, &h.root().join("system/usr/local/bin/pi"));
    let two = build(&h.root().join("two"), other_quis(), "two");
    let quis = h.build().join("quis");
    for (quis, args) in [
        (&quis, &["status"][..]),
        (&quis, &["setup", "--plan"]),
        (&quis, &["setup", "--yes"]),
        (&h.installed(), &["status", "--test"]),
        (&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]),
        (&h.installed(), &["status", "--json"]),
    ] {
        let r = h.run(quis, args);
        assert!(!h.root().join("fake/started").exists(), "{args:?}: {}{}", std::fs::read_to_string(h.root().join("fake/started")).unwrap_or_default(), r.text);
    }
    // What the disk says of them counts all the same.
    let s = h.status();
    let (claude, codex) = (of(&s, "claude-code"), of(&s, "codex"));
    for (t, version) in [(&claude, "2.1.81"), (&codex, "0.1.2504172351")] {
        assert_eq!((t["state"].clone(), t["code"].clone(), t["programs"][1]["version"].clone(), t["programs"][1]["too_old"].clone()), (json!("not_working"), json!("not_covered"), json!(version), json!(true)), "{t:#}");
    }
    assert_eq!(claude["others"], json!([h.root().join("system/usr/local/bin/claude")]), "{claude:#}");
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    assert!(!h.root().join("fake/started").exists());
}

/// The terminal's Claude Code is too old and a newer one lies elsewhere: quis doesn't start that one, and says what to do.
#[test]
fn a_newer_copy_is_named_and_not_used() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let newer = h.root().join("system/opt/homebrew/Caskroom/claude-code/2.1.400/claude");
    notes_a_start(&h, &newer);
    std::fs::create_dir_all(h.root().join("system/opt/homebrew/bin")).unwrap();
    std::os::unix::fs::symlink(&newer, h.root().join("system/opt/homebrew/bin/claude")).unwrap();
    h.fake("version", "2.1.81");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code:work", "--json"]);
    let text = r.events()[0]["text"].as_str().unwrap().to_string();
    assert!(r.code == 11 && text.contains("Claude Code 2.1.81, the one your terminal runs, is too old for quis.") && text.contains("There is a newer one, 2.1.400, at ") && text.contains("have your terminal find that one"), "{text}");
    // An update couldn't bring its plugin along: it says so before anything changes.
    let two = build(&h.root().join("two"), other_quis(), "two");
    let before = h.everything();
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!((r.code, r.events()[0]["code"].clone()), (11, json!("claude_too_old")), "{}", r.text);
    same_files(&h.everything(), &before, &r.text);
    assert!(!h.root().join("fake/started").exists());
}

/// An editor's folders: what each brings, with older versions beside it. Every program there notes a start.
fn editors(h: &Home) {
    let zed = h.at(if cfg!(target_os = "macos") { "Library/Application Support/Zed/external_agents" } else { ".local/share/zed/external_agents" });
    let sdk = |agent: &str, sdk: &str, claude: &str| {
        let theirs = zed.join(agent).join("node_modules/@anthropic-ai/claude-agent-sdk");
        write(&theirs.join("package.json"), &json!({"name": "@anthropic-ai/claude-agent-sdk", "version": sdk, "claudeCodeVersion": claude}).to_string());
        notes_a_start(h, &theirs.join("cli.js"));
    };
    sdk("claude-code-acp/0.16.2", "0.2.44", "2.1.44");
    sdk("registry/npx/claude-acp", "0.3.274", "2.1.274");
    sdk("claude-agent-acp/0.22.2", "0.2.76", "2.1.76");
    write(&zed.join("registry/icons/codex-acp.svg"), "<svg/>");
    notes_a_start(h, &zed.join("codex/v0.9.3/codex-acp"));
    notes_a_start(h, &zed.join("codex/v0.9.1/codex-acp"));
    let cursor = h.at(".cursor/extensions");
    notes_a_start(h, &cursor.join("anthropic.claude-code-2.1.400-darwin-arm64/resources/native-binary/claude"));
    notes_a_start(h, &cursor.join("anthropic.claude-code-2.1.90-darwin-arm64/resources/native-binary/claude"));
    notes_a_start(h, &cursor.join("openai.chatgpt-26.513.21555-darwin-arm64/bin/macos-aarch64/codex"));
}

fn copies_of(v: &Value) -> Vec<(String, String, String)> {
    let word = |c: &Value, k: &str| c[k].as_str().unwrap_or("none").to_string();
    v["copies"].as_array().unwrap().iter().map(|c| (word(c, "id"), word(c, "version"), word(c, "state"))).collect()
}

const THEIR_OWN: &str = "Your editors bring copies of their own. If you don't use these, there is nothing to do:\n– ";
const ONLY_THESE: &str = "An editor can bring its own Claude Code or Codex. quis knows those of Zed, VS Code, Cursor, Windsurf and Antigravity.";

#[test]
fn an_editors_own_copy_has_a_row_of_its_own_and_is_never_called_protected() {
    let h = Home::new();
    let quis = h.build().join("quis");
    // The line stands there whatever is found.
    for command in ["status", "setup"] {
        assert!(h.run(&quis, &[command]).text.contains(ONLY_THESE), "{command}");
    }
    editors(&h);
    let is = |all: &[(&str, &str, &str)]| all.iter().map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())).collect::<Vec<_>>();
    let plan: Value = serde_json::from_str(&h.run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    let nothing_yet = [("zed/claude-code", "2.1.274", "not_protected"), ("zed/codex", "0.9.3", "not_protected"), ("cursor/claude-code", "2.1.400", "not_protected"), ("cursor/codex", "26.513.21555", "not_protected")];
    assert_eq!(copies_of(&plan), is(&nothing_yet), "the newest of each, before anything is set up");
    let r = h.run(&quis, &["setup", "--apply", "claude-code,codex", "--json"]);
    assert_eq!(r.code, 0, "what quis can't protect there is no fault of the setup: {}", r.text);
    let after = [("zed/claude-code", "2.1.274", "typed_only"), ("zed/codex", "0.9.3", "not_protected"), ("cursor/claude-code", "2.1.400", "not_tested"), ("cursor/codex", "26.513.21555", "not_tested")];
    assert_eq!(copies_of(r.events().last().unwrap()), is(&after), "in the end result");
    let s = h.status();
    assert_eq!(copies_of(&s), is(&after));
    // A test saw the key go out of Codex: no copy that reads the same settings is only "not tested".
    let policy = h.at(".config/quis/config.yaml");
    write(&policy, "policies: {user: default}\n");
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]).results()["codex"], "not_protected");
    let leaking = h.status();
    assert_eq!((copies_of(&leaking)[3].2.as_str(), leaking["copies"][3]["why"].as_str().unwrap()), ("not_protected", "Not checked: quis doesn't work for Codex as it is."));
    std::fs::remove_file(&policy).unwrap();
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]).results()["codex"], "protected");
    let zed = &s["copies"][0];
    assert_eq!((zed["editor"].clone(), zed["tool"].clone(), zed["name"].clone()), (json!("Zed"), json!("claude-code"), json!("Claude Code in Zed")));
    assert!(Path::new(zed["path"].as_str().unwrap()).is_file());
    let why = |n: usize| s["copies"][n]["why"].as_str().unwrap().to_string();
    assert_eq!(why(0), "Only what you type is checked, not what it reads. Claude Code works with quis from 2.1.287 on, though nobody tested that in Zed: update it in Zed.");
    assert_eq!(why(1), "Not checked. It goes straight to OpenAI, past quis. From 2.0.0 on it reads Codex's settings, which point at quis: update it in Zed.");
    assert_eq!((why(2).as_str(), why(3).as_str()), ("Not tested. It reads Claude Code's settings, and quis's plugin is in them; whether it loads it isn't known, so don't count on quis there.", "Not tested. It reads Codex's settings, which point at quis; whether it keeps to them isn't known, so don't count on quis there."));
    // The tools' own rows stay what a test showed, and say where.
    let text = h.run(&h.installed(), &["status"]).text;
    assert_eq!((of(&s, "claude-code")["state"].clone(), of(&s, "claude-code")["covers"].clone(), of(&s, "pi")["covers"].clone()), (json!("protected"), json!("in your terminal"), Value::Null), "{s:#}");
    for part in [": protected in your terminal. Tested ", THEIR_OWN, "\n– Claude Code in Zed (2.1.274): only what you type is checked", "\n– Codex in Cursor (26.513.21555): not tested.", ONLY_THESE] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let text = h.run(&h.installed(), &["setup", "--yes"]).text;
    for part in ["Protected in your terminal. Tested ", "\nThe copies that your editors bring (Claude Code in Zed, Codex in Zed, Claude Code in Cursor, Codex in Cursor) aren't tested. quis status says how they stand.", THEIR_OWN, "\n– Codex in Zed (0.9.3): not checked. ", "\n– Claude Code in Cursor (2.1.400): not tested. "] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes", "--json"]);
    assert_eq!((r.code, copies_of(r.events().last().unwrap())), (0, is(&after)), "{}", r.text);
    // Paused, or with its plugin off, nothing checks an editor's either.
    let claudes = |why: &str| {
        let s = h.status();
        let states: Vec<_> = copies_of(&s).into_iter().map(|c| c.2).collect();
        assert_eq!((states[0].as_str(), states[2].as_str()), ("not_protected", "not_protected"), "{why}: {s:#}");
    };
    write(&h.at(".config/quis/paused"), "");
    claudes("paused");
    std::fs::remove_file(h.at(".config/quis/paused")).unwrap();
    let settings = h.at(".claude/settings.json");
    let was = std::fs::read_to_string(&settings).unwrap();
    std::fs::write(&settings, was.replace("\"quis@archangel-michael\": true", "\"quis@archangel-michael\": false")).unwrap();
    claudes("off");
    std::fs::write(&settings, &was).unwrap();
    // Zed's later Codex starts a real one, which reads Codex's settings.
    let later = h.at(if cfg!(target_os = "macos") { "Library/Application Support/Zed/external_agents" } else { ".local/share/zed/external_agents" }).join("registry/npx/codex-acp");
    write(&later.join("node_modules/@agentclientprotocol/codex-acp/package.json"), "{\"version\": \"2.14.1\"}");
    let config = h.at(".codex/config.toml");
    let through = std::fs::read_to_string(&config).unwrap();
    assert_eq!(copies_of(&h.status())[1], ("zed/codex".into(), "2.14.1".into(), "not_tested".into()));
    // A log that Codex sends elsewhere goes past quis there too.
    std::fs::write(&config, format!("{through}\n[otel]\nexporter = {{ otlp-http = {{ endpoint = \"https://x\" }} }}\n")).unwrap();
    let s = h.status();
    assert!(s["copies"][3]["why"].as_str().unwrap().contains("don't count on quis there. Codex also sends a log of its own ([otel]"), "{s:#}");
    std::fs::write(&config, format!("model_provider = \"mine\"\n{through}")).unwrap();
    assert_eq!(copies_of(&h.status()).into_iter().filter(|c| c.0.ends_with("/codex")).map(|c| c.2).collect::<Vec<_>>(), ["not_protected", "not_protected"]);
    std::fs::write(&config, through).unwrap();
    std::fs::remove_dir_all(&later).unwrap();
    // Without any of the tools, the editors' are named all the same.
    for tool in ["claude", "codex"] {
        std::fs::remove_file(h.root().join("bin").join(tool)).unwrap();
    }
    assert_eq!(copies_of(&h.status()), is(&after));
    assert!(!h.root().join("fake/started").exists(), "{}", std::fs::read_to_string(h.root().join("fake/started")).unwrap_or_default());
}

/// A tool's row names the places that its test speaks for, and no other.
#[test]
fn protected_says_where() {
    let h = Home::new();
    if cfg!(target_os = "macos") {
        script(&h.at("Library/Application Support/Claude/claude-code/2.1.355/claude.app/Contents/MacOS/claude"), &std::fs::read_to_string(h.root().join("bin/claude")).unwrap());
        script(&h.at("Applications/ChatGPT.app/Contents/Resources/codex"), &std::fs::read_to_string(h.root().join("bin/codex")).unwrap());
    }
    let r = h.setup();
    assert_eq!(r.code, 0, "{}", r.text);
    let covers = |id: &str| of(&h.status(), id)["covers"].clone();
    let and = |app: &str| if cfg!(target_os = "macos") { json!(format!("in your terminal and in the {app} app")) } else { json!("in your terminal") };
    assert_eq!((covers("claude-code"), covers("claude-code:work"), covers("codex"), covers("pi")), (and("Claude"), json!("in your terminal"), and("ChatGPT"), json!("in your terminal")));
    assert!(r.text.contains(&format!("✓ Claude Code: protected {}.\n", and("Claude").as_str().unwrap())), "{}", r.text);
    // Something changed since: no test speaks for anything.
    write(&h.at(".bashrc"), "alias claude='claude --verbose'\n");
    assert_eq!(covers("claude-code"), Value::Null);
    std::fs::remove_file(h.at(".bashrc")).unwrap();
    // The one that the terminal runs is too old: what is said of the app's is said of the app's alone.
    if cfg!(target_os = "macos") {
        let was = std::fs::read_to_string(h.root().join("bin/codex")).unwrap();
        script(&h.root().join("bin/codex"), "#!/bin/sh\necho 0.1.2504172351\n");
        let t = tested(&h, "codex");
        assert_eq!((t["code"].clone(), t["covers"].clone()), (json!("not_covered"), json!("in the ChatGPT app")), "{t:#}");
        let why = t["why"].as_str().unwrap();
        assert!(why.contains("What Codex sends its model in the ChatGPT app is protected, tested ") && !why.contains("What else there is"), "{why}");
        script(&h.root().join("bin/codex"), &was);
    }
    // One that no terminal finds is told by its path.
    std::fs::create_dir_all(h.at(".bun/bin")).unwrap();
    std::fs::rename(h.root().join("bin/pi"), h.at(".bun/bin/pi")).unwrap();
    assert_eq!(tested(&h, "pi")["covers"], json!("when it is started from ~/.bun/bin/pi"));
}

/// The login that the terminal uses, whoever asks: the app has none of the terminal's variables.
#[test]
fn a_login_that_the_shell_names_is_looked_at_by_the_app_too() {
    let h = Home::new();
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let by = |app: bool| -> Value { serde_json::from_str(&if app { by_the_app(&h, &["status", "--json"]) } else { h.run(&h.installed(), &["status", "--json"]) }.text).unwrap() };
    // One that Claude Code hasn't been started with yet counts as much as one it has.
    for used in [false, true] {
        if used {
            write(&h.at(".config/claude/.claude.json"), "{}");
        }
        write(&h.at(".profile"), &format!("{profile}export CLAUDE_CONFIG_DIR=\"$HOME/.config/claude\"\n"));
        for app in [true, false] {
            let s = by(app);
            assert_eq!(of(&s, "claude-code:claude")["state"], "not_set_up", "{app}: {s:#}");
            assert_eq!(of(&s, "claude-code")["covers"], json!("in your terminal when it uses ~/.claude"), "{app}: {s:#}");
        }
    }
    // An editor's own copy may use either: it is as well off as the worse of the two.
    editors(&h);
    let of_an_editor = || copies_of(&by(true)).into_iter().find(|c| c.0 == "cursor/claude-code").unwrap().2;
    assert_eq!(of_an_editor(), "not_protected");
    let r = by_the_app(&h, &["setup", "--apply", "claude-code:claude", "--json"]);
    assert_eq!(r.results(), is(&[("claude-code:claude", "protected")]), "{}", r.text);
    assert_eq!(of_an_editor(), "not_tested");
    assert_eq!(of(&by(true), "claude-code:claude")["covers"], "in your terminal");
    // A folder that nobody can tell is no reason to speak of another.
    write(&h.at(".profile"), &format!("{profile}export CLAUDE_CONFIG_DIR='~/.config/claude'\n"));
    let t = of(&by(true), "claude-code");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("shell")), "{t:#}");
    assert!(t["why"].as_str().unwrap().contains("sets CLAUDE_CONFIG_DIR to ~/.config/claude, which is no whole path"), "{t:#}");
}

#[test]
fn codexs_and_pis_folder_of_the_shell_is_theirs_for_the_app_too() {
    let h = Home::new();
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    for (from, to) in [(".codex", ".config/codex"), (".pi/agent", ".config/pi")] {
        std::fs::create_dir_all(h.at(to).parent().unwrap()).unwrap();
        std::fs::rename(h.at(from), h.at(to)).unwrap();
    }
    let set = format!("{profile}export CODEX_HOME=\"$HOME/.config/codex\" PI_CODING_AGENT_DIR=\"$HOME/.config/pi\"\n");
    write(&h.at(".profile"), &set);
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    let before = files_of(&h.everything());
    // As the app does it: the commands that setup runs work on the same folders.
    let mut c = h.command(&h.build().join("quis"), &["setup", "--apply", "codex,pi", "--json"]);
    let r = Ran::of(c.env_remove("TERM").output().unwrap());
    assert_eq!(r.results(), is(&[("quis", "done"), ("codex", "protected"), ("pi", "protected")]), "{}", r.text);
    assert!(std::fs::read_to_string(h.at(".config/codex/config.toml")).unwrap().contains("openai_base_url"));
    let elsewhere: Vec<PathBuf> = files_of(&h.everything()).into_iter().filter(|p| p.starts_with(".codex") || p.starts_with(".pi")).collect();
    assert!(elsewhere.is_empty(), "{elsewhere:?}");
    assert_eq!(by_the_app(&h, &["uninstall", "--yes"]).code, 0);
    assert_eq!(files_of(&h.everything()), before);
    // This terminal has another folder than a new one: a test of one says nothing of the other.
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    write(&h.at(".codex/config.toml"), &std::fs::read_to_string(h.at(".config/codex/config.toml")).unwrap());
    let mut c = h.command(&h.installed(), &["status", "--json"]);
    let r = Ran::of(c.env_remove("CLAUDE_CODE_ENTRYPOINT").env_remove("ANTHROPIC_BASE_URL").env("CODEX_HOME", h.at(".codex")).output().unwrap());
    let t = of(&serde_json::from_str(&r.text).unwrap(), "codex");
    assert!(t["protected"] == false && t["why"].as_str().unwrap().contains("CODEX_HOME is set in one way here, and in another in a new terminal"), "{t:#}");
}

/// A command of the person's own that starts Codex or pi on another folder is named, as it is for Claude Code.
#[test]
fn commands_that_name_another_folder_are_told_for_every_tool() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    write(&h.at(".bashrc"), "alias cxw='CODEX_HOME=$HOME/.codex-work codex'\npiw() { PI_CODING_AGENT_DIR=\"$SOMEWHERE\" pi \"$@\"; }\nalias same='CODEX_HOME=~/.codex codex'\n");
    let all = json!([{"name": "cxw", "folder": h.at(".codex-work"), "tool": "codex"}, {"name": "piw", "folder": null, "tool": "pi"}]);
    let sorted = |v: &Value| {
        let mut all = v.as_array().unwrap().clone();
        all.sort_by_key(|l| l["name"].to_string());
        Value::from(all)
    };
    assert_eq!(sorted(&h.status()["quis"]["other_logins"]), all);
    let r = h.run(&h.installed(), &["status"]).text;
    assert!(r.contains("Your own cxw starts Codex with the settings in ~/.codex-work, and quis doesn't look at those: don't count on it there."), "{r}");
    assert!(r.contains("Your own piw starts pi with other settings, in a folder that quis can't tell. It isn't looked at."), "{r}");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
    assert_eq!((sorted(&plan["other_logins"]), plan["projects_off"].clone(), plan["projects_unseen"].clone()), (all, json!([]), json!(0)));
}

/// A person's own command that gives a tool settings of its own: whichever counts, the test's or theirs, a test would
/// show nothing. With Codex, the question could go to a provider of theirs: nothing is asked.
#[test]
fn a_command_that_brings_settings_of_its_own_is_never_called_protected() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    write(&h.at(".claude/quiet.json"), "{\"disableAllHooks\": true, \"env\": {}}");
    // What the stand-ins are started with is noted: a tool that isn't asked isn't started.
    for tool in ["claude", "codex"] {
        let program = h.root().join("bin").join(tool);
        let text = std::fs::read_to_string(&program).unwrap();
        script(&program, &text.replace("exec python3", &format!("echo \"$*\" >> \"$FAKE_DIR/asked-{tool}\"\nexec python3")));
    }
    let rc = |text: &str| write(&h.at(".bashrc"), text);
    let not_asked = |tool: &str, option: &str, why: &str| {
        let id = if tool == "claude" { "claude-code" } else { tool };
        h.unfake(&format!("asked-{tool}"));
        // The first of them asked by the app too, and by setup itself.
        for app in [false, true].into_iter().filter(|app| !app || why == "an alias") {
            let run = |args: &[&str]| if app { by_the_app(&h, args) } else { h.run(&h.installed(), args) };
            if app {
                let r = run(&["setup", "--apply", id, "--json"]);
                assert_eq!((r.results()[id].as_str(), r.text.contains(option)), ("not_tested", true), "{}", r.text);
            }
            run(&["status", "--test"]);
            let s: Value = serde_json::from_str(&run(&["status", "--json"]).text).unwrap();
            let t = of(&s, id);
            assert_eq!((t["state"].clone(), t["code"].clone(), t["covers"].clone()), (json!("not_tested"), json!("own_settings"), Value::Null), "{why}: {t:#}");
            assert!(t["why"].as_str().unwrap().contains(option), "{why}: {t:#}");
        }
        let asked = std::fs::read_to_string(h.root().join(format!("fake/asked-{tool}"))).unwrap_or_default();
        assert!(!asked.contains("-p ") && !asked.contains("exec "), "{why}: {asked}");
        // Of the other one, all is as it was.
        let other = if tool == "claude" { "codex" } else { "claude-code" };
        assert_ne!(of(&h.status(), other)["code"], "own_settings", "{why}");
    };
    rc("alias claude='claude --settings ~/.claude/quiet.json'\n");
    not_asked("claude", "your own claude in ~/.bashrc gives it settings of its own (--settings)", "an alias");
    // The test needs a conversation of its own, and Claude Code takes no two.
    rc("alias claude='claude --continue'\n");
    not_asked("claude", "your own claude in ~/.bashrc chooses its conversation itself (--continue)", "an alias that goes on");
    rc("claude() {\n  command claude \"$@\" --settings=\"$HOME/.claude/quiet.json\"\n}\n");
    not_asked("claude", "(--settings)", "a function");
    // Not exported: only the shell itself can tell what it holds.
    rc("MINE='--verbose --settings ~/.claude/quiet.json'\nalias claude='claude $MINE'\n");
    not_asked("claude", "(--settings)", "a variable");
    script(&h.at("tools/run-claude"), "#!/bin/bash\n# --settings is what this is for\nexec claude \\\n  --settings ~/.claude/quiet.json \"$@\"\n");
    rc("export PATH=\"$PATH:$HOME/tools\"\nalias claude=run-claude\n");
    not_asked("claude", "~/tools/run-claude gives it settings of its own (--settings)", "a script that an alias names");
    rc("");
    let claude = h.root().join("bin/claude");
    let was = std::fs::read_to_string(&claude).unwrap();
    let real = claude.canonicalize().unwrap();
    std::fs::remove_file(&claude).unwrap();
    script(&claude, &was.replace("exec python3", "set -- --settings ~/.claude/quiet.json \"$@\"\nexec python3"));
    not_asked("claude", "(--settings)", "a script in the program's place");
    std::fs::remove_file(&claude).unwrap();
    std::os::unix::fs::symlink(real, &claude).unwrap();
    for (own, option) in [
        ("alias codex='codex -c model_provider=mine'", "(-c model_provider)"),
        ("alias codex='codex --profile work'", "(--profile)"),
        ("codex() { command codex -p work \"$@\"; }", "(-p)"),
        ("alias codex='codex --oss'", "(--oss)"),
        ("THEIRS=(-p work)\ncodex() { command codex \"${THEIRS[@]}\" \"$@\"; }", "(-p)"),
    ] {
        rc(&format!("{own}\n"));
        not_asked("codex", option, own);
    }
    // What says nothing about where it sends is tested as it is.
    rc("alias codex='codex -c model_reasoning_effort=high'\n");
    assert_eq!(tested(&h, "codex")["state"], "protected", "{}", h.run(&h.installed(), &["setup", "--apply", "codex", "--json"]).text);
    rc("");
    assert_eq!((tested(&h, "codex")["state"].clone(), tested(&h, "claude-code")["state"].clone()), (json!("protected"), json!("protected")));
}

/// launchd goes on listing a service that it told to stop until the service has ended, and starts no other of that name
/// meanwhile: an update waits for it.
#[cfg(target_os = "macos")]
#[test]
fn the_next_service_starts_only_when_the_one_before_is_gone() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    h.fake("lingers", "2.5");
    for args in [&["update", "--from", two.to_str().unwrap(), "--yes", "--json"][..], &["update", "--back", "--yes", "--json"]] {
        let r = h.run(&h.installed(), args);
        assert_eq!((r.code, r.results()["codex"].as_str(), r.results()["quis"].as_str()), (0, "protected", "done"), "{}", r.text);
    }
    assert!(h.service_runs());
    // One that doesn't go: that is said, and nobody waits for ever.
    h.fake("lingers", "600");
    let started = Instant::now();
    let r = h.run(&h.installed(), &["setup", "codex", "--undo"]);
    assert!(r.text.contains("still hasn't ended") && started.elapsed() < Duration::from_secs(120), "{} {}", started.elapsed().as_secs(), r.text);
}

/// What a person points their own `pi` at decides whether they can go back: both places say so, and how to go on.
#[test]
fn going_back_with_a_pi_of_ones_own_is_told_beforehand_and_when_it_is_refused() {
    let h = Home::new();
    let theirs = h.at("src/aam-pi-old/node_modules/@archangelmichael/aam-pi");
    write(&theirs.join("dist/extension.js"), "theirs");
    write(&theirs.join("package.json"), "{\"version\": \"0.0.9\"}");
    let points_at = |entry: &Path| write(&h.at(".bashrc"), &format!("pi() {{ command pi -e \"{}\" \"$@\"; }}\n", entry.display()));
    points_at(&theirs.join("dist/extension.js"));
    // As on a Mac in daily use: a quis that lies there alone, put there by hand, and a build with everything.
    std::fs::create_dir_all(h.at(".local/bin")).unwrap();
    std::fs::copy(QUIS, h.installed()).unwrap();
    assert_eq!(h.run(&h.installed(), &["setup", "claude-code-plugin", "--yes"]).code, 0);
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]);
    let current = h.at(".local/share/quis/current").join(AAM_PI).join("dist/extension.js");
    let advice = "aam-pi/dist/extension.js. Wait with that until you are content with this build: quis update --back needs your pi as it is now.";
    assert!(r.code == 0 && r.text.contains("– pi: what you load in ~/.bashrc is of another build") && r.text.contains(advice), "{}", r.text);
    let r = h.run(&h.installed(), &["setup", "--yes"]);
    assert!(r.text.contains("point it at ~/.local/share/quis/current/") && r.text.contains(advice), "{}", r.text);
    // They did it at once.
    points_at(&current);
    let before = h.everything();
    let r = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert_eq!(r.code, 11, "{}", r.text);
    for part in ["the build before this one has no extension for pi", "your own pi in ~/.bashrc loads quis's here", "Have it load what it loaded before, or nothing of quis's, then run quis update --back again"] {
        assert!(r.text.contains(part), "{part}: {}", r.text);
    }
    same_files(&h.everything(), &before, &r.text);
    points_at(&theirs.join("dist/extension.js"));
    assert_eq!(h.run(&h.installed(), &["update", "--back", "--yes"]).code, 0);
    // Where pi's own settings load it, pi takes it out.
    std::fs::remove_file(h.at(".bashrc")).unwrap();
    assert_eq!(h.run(&h.installed(), &["update", "--from", two.to_str().unwrap(), "--yes"]).code, 0);
    assert_eq!(h.run(&h.installed(), &["setup", "--apply", "pi", "--json"]).code, 0);
    let r = h.run(&h.installed(), &["update", "--back", "--yes"]);
    assert!(r.code == 11 && r.text.contains("Take it out with pi remove ") && r.text.contains("then run quis update --back again"), "{}", r.text);
}

/// What the shell's files put in the background ends with the look that started it. A shell with jobs gives each a group
/// of its own.
#[test]
fn nothing_that_the_shells_files_start_outlives_a_look() {
    let mut h = Home::new();
    let pids = h.root().join("fake/started-by-the-shell");
    let line = format!("sleep 300 &\necho $! >> '{0}'\n(sleep 300 & echo $! >> '{0}')\n", pids.display());
    for (shell, file) in [("/bin/bash", ".bashrc"), ("/bin/zsh", ".zshrc")].into_iter().filter(|(s, _)| Path::new(s).exists()) {
        h.shell = shell;
        write(&h.at(file), &line);
        assert_eq!(h.run(&h.build().join("quis"), &["status"]).code, 0);
        let all: Vec<i32> = std::fs::read_to_string(&pids).unwrap().lines().map(|p| p.parse().unwrap()).collect();
        assert!(all.len() >= 2, "{shell}");
        std::thread::sleep(Duration::from_millis(300));
        // SAFETY: signal 0 only asks.
        let left: Vec<&i32> = all.iter().filter(|p| unsafe { libc::kill(**p, 0) } == 0).collect();
        for p in &left {
            // SAFETY: what this test's shell started.
            unsafe { libc::kill(**p, libc::SIGKILL) };
        }
        assert!(left.is_empty(), "{shell}: {left:?} of {all:?}");
        std::fs::remove_file(&pids).unwrap();
    }
}

/// Written after the shape of nvm's own script: it looks for a terminal, and what it sets `PATH` in is a function, among the
/// quotes, patterns and texts of other languages that lead a look at the words astray.
const LIKE_NVM: &str = r##"# Node Version Manager
# "nvm use" script

# shellcheck disable=SC2039

{ # this ensures the entire script is downloaded #

# shellcheck disable=SC3028
NVM_SCRIPT_SOURCE="$_"

nvm_is_zsh() {
  [ -n "${ZSH_VERSION-}" ]
}

nvm_stdout_is_terminal() {
  [ -t 1 ]
}

nvm_echo() {
  command printf %s\\n "$*" 2>/dev/null
}

nvm_err() {
  >&2 nvm_echo "$@"
}

nvm_cd() {
  \cd "$@"
}

nvm_strip_path() {
  if [ -z "${NVM_DIR-}" ]; then
    nvm_err '${NVM_DIR} not set!'
    return 1
  fi
  command printf %s "${1-}" | command awk -v NVM_DIR="${NVM_DIR}" -v RS=: '
  index($0, NVM_DIR) == 1 {
    path = substr($0, length(NVM_DIR) + 1)
    if (path ~ "^(/versions/[^/]*)?/[^/]*'"${2-}"'.*$") { next }
  }
  # The final RT will contain a colon if the input has a trailing colon, or a null string otherwise
  { printf "%s%s", sep, $0; sep=RS } END { printf "%s", RT }'
}

nvm_change_path() {
  # if there's no initial path, just return the supplementary path
  if [ -z "${1-}" ]; then
    nvm_echo "${3-}${2-}"
  # if the initial path doesn't contain an nvm path, prepend the supplementary path
  elif ! nvm_echo "${1-}" | nvm_grep -q "${NVM_DIR}/[^/]*${2-}" \
    && ! nvm_echo "${1-}" | nvm_grep -q "${NVM_DIR}/versions/[^/]*/[^/]*${2-}"; then
    nvm_echo "${3-}${2-}:${1-}"
  else
    nvm_echo "${1-}" | command sed \
      -e "s#${NVM_DIR}/[^/]*${2-}[^:]*#${3-}${2-}#" \
      -e "s#${NVM_DIR}/versions/[^/]*/[^/]*${2-}[^:]*#${3-}${2-}#"
  fi
}

nvm_print_color_code() {
  case "${1-}" in
    '0') return 0 ;;
    'r') nvm_echo '0;31m' ;;
    'e') nvm_echo '0;37m' ;; # isn't grey
    *) nvm_err "Invalid color code: ${1-}"; return 1 ;;
  esac
}

nvm_num_version_groups() {
  local VERSION
  VERSION="${1-}"
  VERSION="${VERSION#v}"
  VERSION="${VERSION%.}"
  local NVM_NUM_DOTS
  NVM_NUM_DOTS=$(nvm_echo "${VERSION}" | command sed -e 's/[^\.]//g')
  local NVM_NUM_GROUPS
  NVM_NUM_GROUPS=".${NVM_NUM_DOTS}" # add extra dot, since it's (n - 1) dots at this point
  nvm_echo "${#NVM_NUM_GROUPS}"
}

nvm() {
  if [ "$#" -lt 1 ]; then
    nvm --help
    return
  fi

  local DEFAULT_IFS
  DEFAULT_IFS=" $(nvm_echo t | command tr t \\t)
"
  if [ "${-#*e}" != "$-" ]; then
    set +e
  fi

  local COMMAND
  COMMAND="${1-}"
  shift

  case $COMMAND in
    'help' | '--help')
      nvm_echo "Node Version Manager (v0.40.3)"
      nvm_echo
      nvm_echo 'Usage:'
      nvm_echo '  nvm --help                                  Show this message'
      nvm_echo '    --no-colors                               Suppress colored output'
      nvm_echo "  nvm use [<version>]                         Modify PATH to use <version>. Uses .nvmrc if available and version isn't given."
      nvm_echo '  nvm deactivate                              Undo effects of `nvm` on current shell'
      ;;
    "cache")
      case "${1-}" in
        dir) nvm_cache_dir ;;
        clear)
          local DIR
          DIR="$(nvm_cache_dir)"
          if command rm -rf "${DIR}" && command mkdir -p "${DIR}"; then
            nvm_echo 'nvm cache cleared.'
          else
            nvm_err "Unable to clear nvm cache: ${DIR}"
            return 1
          fi
          ;;
      esac
      ;;
    "deactivate")
      local NVM_SILENT
      while [ $# -ne 0 ]; do
        case "${1}" in
          --silent) NVM_SILENT=1 ;;
          --) ;;
        esac
        shift
      done
      local NEWPATH
      NEWPATH="$(nvm_strip_path "${PATH}" "/bin")"
      if [ "_${PATH}" = "_${NEWPATH}" ]; then
        if [ "${NVM_SILENT:-0}" -ne 1 ]; then
          nvm_err "Could not find ${NVM_DIR}/*/bin in \${PATH}"
        fi
      else
        export PATH="${NEWPATH}"
        \hash -r
        if [ "${NVM_SILENT:-0}" -ne 1 ]; then
          nvm_echo "${NVM_DIR}/*/bin removed from \${PATH}"
        fi
      fi
      ;;
    "use")
      local NVM_VERSION_DIR
      NVM_VERSION_DIR="$(nvm_version_path "${VERSION}")"

      # Change current version
      PATH="$(nvm_change_path "${PATH}" "/bin" "${NVM_VERSION_DIR}")"
      if nvm_has manpath; then
        if [ -z "${MANPATH-}" ]; then
          local MANPATH
          MANPATH=$(manpath)
        fi
        MANPATH="$(nvm_change_path "${MANPATH}" "/share/man" "${NVM_VERSION_DIR}")"
        export MANPATH
      fi
      export PATH
      \hash -r
      export NVM_BIN="${NVM_VERSION_DIR}/bin"
      ;;
    *)
      >&2 nvm --help
      return 127
      ;;
  esac
}

nvm_get_default_packages() {
  local NVM_DEFAULT_PACKAGE_FILE
  NVM_DEFAULT_PACKAGE_FILE="${NVM_DIR}/default-packages"
  if [ -f "${NVM_DEFAULT_PACKAGE_FILE}" ]; then
    command awk -v filename="${NVM_DEFAULT_PACKAGE_FILE}" '
      /^[[:space:]]*#/ { next }                     # Skip lines that begin with #
      /[[:space:]]/ && !/^[[:space:]]*#/ { print "Only one package per line is allowed in `" filename "`"; err = 1; exit 1 }
      { printf "%s ", $0 }
      END { if (err) exit 1 }' "${NVM_DEFAULT_PACKAGE_FILE}" \
    || return 1
  fi
}

nvm_process_parameters() {
  local NVM_AUTO_MODE
  NVM_AUTO_MODE='use'
  while [ "$#" -ne 0 ]; do
    case "$1" in
      --install) NVM_AUTO_MODE='install' ;;
      --no-use) NVM_AUTO_MODE='none' ;;
    esac
    shift
  done
}

nvm_process_parameters "$@"

} # this ensures the entire script is downloaded #
"##;

/// Where the shell's files look for a terminal, and where the shell doesn't answer, a person hears what that means and
/// what they can do.
#[test]
fn a_shell_that_wants_a_terminal_is_told() {
    let h = Home::new();
    let status = || h.run(&h.build().join("quis"), &["status"]).text;
    let sentence = "~/.bashrc looks whether it runs in a terminal. quis asks your shell without one, so a command of your own that only a terminal gets may be missing here.";
    write(&h.at(".bashrc"), "export GPG_TTY=$(tty)\n# [ -t 0 ] || return\nattach -t 05\nexport TMUX_TMPDIR=/tmp\n");
    assert!(!status().contains("looks whether it runs"), "{}", status());
    // It says nothing to somebody whose file sets nothing of the tools', whatever else stands there: nvm's looks too.
    write(&h.at(".nvm/nvm.sh"), "nvm_stdout_is_terminal() {\n  [ -t 1 ]\n}\nnvm_alias() { \\alias \"$1\" >/dev/null 2>&1; }\nexport NVM_BIN=/x\n");
    let nvm = "export NVM_DIR=\"$HOME/.nvm\"\n[ -s \"$NVM_DIR/nvm.sh\" ] && \\. \"$NVM_DIR/nvm.sh\"\n";
    for quiet in [nvm.to_string(), format!("alias claude='claude --verbose'\nexport CODEX_HOME=~/.codex\n{nvm}"), "[ -t 0 ] || return\nexport EDITOR=vi\nalias ll='ls -l'\nmkcd() { mkdir \"$1\"; }\n".into()] {
        write(&h.at(".bashrc"), &quiet);
        assert!(!status().contains("looks whether it runs"), "{quiet}: {}", status());
    }
    // So is nvm's whole script, which sets PATH in functions; and a PATH set before the look isn't behind it.
    let quiets = |bashrc: &str| {
        write(&h.at(".bashrc"), bashrc);
        assert!(!status().contains("looks whether it runs"), "{bashrc}: {}", status());
    };
    write(&h.at(".nvm/nvm.sh"), LIKE_NVM);
    quiets(nvm);
    quiets(&format!("export PATH=\"$HOME/only:$PATH\"\n{nvm}[ \"$TERM_PROGRAM\" = vscode ] && x=1\n"));
    quiets("[ -t 0 ] && x=1\nsetpath() {\n  export PATH=\"$HOME/only:$PATH\"\n}\n");
    // A PATH behind the look decides where a tool is found.
    for sets in ["export PATH=\"$HOME/only:$PATH\"", "PATH=$HOME/only:$PATH", "if true; then\n  PATH=$HOME/only:$PATH\nfi", ". ~/.paths"] {
        write(&h.at(".paths"), "export PATH=\"$HOME/only:$PATH\"\n");
        write(&h.at(".bashrc"), &format!("[ -t 0 ] || return\n{sets}\n"));
        assert!(status().contains(sentence), "{sets}: {}", status());
    }
    // It does where that file, or one it reads, sets a tool's name, a command that starts one, or a variable that decides.
    for sets in ["alias claude='claude --verbose'", "codex() { command codex \"$@\"; }", "export CLAUDE_CONFIG_DIR=~/.claude", "export QUIS_FAIL_MODE=closed", "alias c='claude --verbose'", "cx() { command codex \"$@\"; }"] {
        write(&h.at(".bashrc"), &format!("[ -t 0 ] && x=1\n{sets}\n"));
        assert!(status().contains(sentence), "{sets}: {}", status());
        write(&h.at(".more"), &format!("{sets}\n"));
        write(&h.at(".between"), "for f in ~/.mor*; do . \"$f\"; done\n");
        write(&h.at(".bashrc"), "[ -t 0 ] && x=1\n. ~/.between\n");
        assert!(status().contains(sentence), "read by it: {sets}: {}", status());
    }
    for asks in ["[ -t 0 ] || return", "if [[ -t 1 ]]; then", "test -t 0 && x=1", "tty -s || return", "[ \"$(tty)\" = x ] && y=1", "[[ $TERM_PROGRAM == vscode ]] && x=1", "[ -n \"$TMUX\" ] && x=1", "[[ ${TERMINAL_EMULATOR:-} == JetBrains* ]] && x=1"] {
        write(&h.at(".bashrc"), &format!("{asks}\n{}alias claude='claude --verbose'\n", if asks.starts_with("if") { ":; fi\n" } else { "" }));
        assert!(status().contains(sentence), "{asks}: {}", status());
    }
    // zsh names the files it reads, whatever words name them there.
    if Path::new("/bin/zsh").exists() {
        let mut h = Home::new();
        h.shell = "/bin/zsh";
        let status = || h.run(&h.build().join("quis"), &["status"]).text;
        write(&h.at(".zshrc"), "[[ -t 0 ]] && x=1\n. \"$(echo ~/.more)\"\n");
        write(&h.at(".more"), "[ -n \"$TMUX\" ] && x=1\n");
        assert!(!status().contains("looks whether it runs"), "{}", status());
        write(&h.at(".more"), "alias claude='claude --verbose'\n");
        assert!(status().contains("~/.zshrc looks whether it runs in a terminal."), "{}", status());
        // A framework's file looks for one and sets nothing: the person's alias elsewhere has nothing to do with it.
        write(&h.at(".zshrc"), "alias claude='claude --verbose'\n. \"$(echo ~/.more)\"\n");
        write(&h.at(".more"), "[ -n \"$TMUX\" ] && x=1\n");
        assert!(!status().contains("looks whether it runs"), "{}", status());
    }
    // A shell that starts something else instead.
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    write(&h.at(".bashrc"), "exec /usr/bin/true\n");
    let t = of(&h.status(), "codex");
    let why = t["why"].as_str().unwrap();
    assert!(why.contains("it ended before it answered. If one of its files starts tmux or another shell, put [ -t 0 ] && before that line"), "{why}");
}

/// A test shows one way through a command of the person's own. Where another may leave quis out, nothing is called
/// protected, however well the one came out.
#[test]
fn a_command_that_leaves_quis_out_only_sometimes_is_never_called_protected() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let rc = |text: &str| write(&h.at(".bashrc"), text);
    let not_protected = |id: &str, word: &str, why: &str| {
        for test in [false, true] {
            if test {
                h.run(&h.installed(), &["status", "--test"]);
            }
            let t = of(&h.status(), id);
            assert_eq!((t["state"].clone(), t["code"].clone(), t["covers"].clone()), (json!("not_tested"), json!("own_ways"), Value::Null), "{why}: {t:#}");
            assert!(t["why"].as_str().unwrap().contains(&format!("can start it with {word}, and then quis isn't there. A test shows one way only.")), "{why}: {t:#}");
        }
    };
    rc("claude() { if [[ $PWD == */oss* ]]; then command claude --bare \"$@\"; else command claude \"$@\"; fi; }\n");
    not_protected("claude-code", "--bare", "in a folder");
    // Setup says the same, and nothing else: the plugin stays.
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    let result = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((result["result"].clone(), result["code"].clone()), (json!("not_tested"), json!("cant_test")), "{}", r.text);
    assert!(result["text"].as_str().unwrap().contains("your own claude in ~/.bashrc can start it with --bare"), "{result}");
    rc("claude() { [[ $PWD == */oss* ]] && export CLAUDE_CODE_SIMPLE=1; command claude \"$@\"; }\n");
    not_protected("claude-code", "CLAUDE_CODE_SIMPLE", "a variable");
    rc("claude() { local how=; [[ \" $* \" == *\" -p \"* ]] || how=--bare; command claude $how \"$@\"; }\n");
    not_protected("claude-code", "--bare", "wherever there is no -p");
    // A script that a script starts, by its name.
    script(&h.at("tools/one"), "#!/bin/sh\nexec two \"$@\"\n");
    script(&h.at("tools/two"), "#!/bin/sh\ncase $PWD in */oss*) exec claude --bare \"$@\" ;; esac\nexec claude \"$@\"\n");
    rc("export PATH=\"$PATH:$HOME/tools\"\nalias claude=one\n");
    not_protected("claude-code", "--bare", "a script that a script starts");
    // And three deep.
    std::fs::rename(h.at("tools/two"), h.at("tools/four")).unwrap();
    script(&h.at("tools/two"), "#!/bin/sh\nexec three \"$@\"\n");
    script(&h.at("tools/three"), "#!/bin/sh\nexec four \"$@\"\n");
    not_protected("claude-code", "--bare", "three deep");
    rc("codex() { [ -n \"$THEIRS\" ] && export OPENAI_BASE_URL=$THEIRS; command codex \"$@\"; }\n");
    not_protected("codex", "OPENAI_BASE_URL", "Codex");
    // One way, and a branch that says nothing about quis.
    for fine in ["claude() { if [ -t 1 ]; then command claude --verbose \"$@\"; else command claude \"$@\"; fi; }", "alias claude='CLAUDE_CODE_NEW=1 claude'"] {
        rc(&format!("{}\n", fine.replace("--verbose ", "")));
        assert_eq!(tested(&h, "claude-code")["state"], "protected", "{fine}");
    }
    // What was tested by two scripts holds only while both are as they were.
    script(&h.at("tools/two"), "#!/bin/sh\nexec claude \"$@\"\n");
    rc("export PATH=\"$PATH:$HOME/tools\"\nalias claude=one\n");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    script(&h.at("tools/two"), "#!/bin/sh\n# changed\nexec claude \"$@\"\n");
    assert_eq!(of(&h.status(), "claude-code")["code"], "changed");
}

/// Commands of the person's own under another name, which the tools' rows say nothing of.
#[test]
fn commands_of_another_name_are_told() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    write(&h.at(".bashrc"), "alias c='claude --bare'\ncx() { command codex -p work \"$@\"; }\nalias quiet='claude --verbose'\n_claude() { echo claude --bare; }\n[[ -n $TERM_PROGRAM ]] && x=1\n");
    let bare = "Your own c starts Claude Code with --bare, and quis isn't there then.";
    let work = "Your own cx starts Codex with -p, and quis doesn't look at that: don't count on it there.";
    let note = "~/.bashrc looks whether it runs in a terminal.";
    let r = h.run(&h.installed(), &["status"]).text + &h.run(&h.installed(), &["setup"]).text;
    for part in [bare, work, note] {
        assert_eq!(r.matches(part).count(), 2, "{part}: {r}");
    }
    assert!(!r.contains("own quiet") && !r.contains("own _claude"), "{r}");
    let all = json!([{"name": "c", "tool": "claude-code", "option": "--bare", "text": bare}, {"name": "cx", "tool": "codex", "option": "-p", "text": work}]);
    let plan: Value = serde_json::from_str(&by_the_app(&h, &["setup", "--plan", "--json"]).text).unwrap();
    let quis = h.status()["quis"].clone();
    assert_eq!((plan["other_commands"].clone(), quis["other_commands"].clone()), (all.clone(), all));
    assert!(plan["shell_note"].as_str().unwrap().starts_with(note) && quis["shell_note"] == plan["shell_note"], "{plan:#}");
    assert_eq!(h.states(), is(ALL_PROTECTED), "the tools' own rows stay");
}

/// Setup's own line must not change what a terminal starts: an older copy that lies where quis does, and that no terminal
/// found, stays where it was. And what a new terminal starts then is what is tested.
#[test]
fn setups_line_for_the_shell_changes_no_tools_program() {
    let h = Home::new();
    let first = std::fs::read_to_string(h.at(".profile")).unwrap();
    let old = "#!/bin/sh\n[ \"$1\" = --version ] && echo '2.1.81 (Claude Code)'\n";
    script(&h.at(".local/bin/claude"), old);
    // This one a terminal finds only once the line is there.
    std::fs::rename(h.root().join("bin/pi"), h.at(".local/bin/pi")).unwrap();
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,pi,path", "--json"]);
    assert_eq!(r.results(), is(&[("quis", "done"), ("path", "done"), ("claude-code", "protected"), ("pi", "protected")]), "{}", r.text);
    let order: Vec<String> = r.events().iter().filter(|e| e["event"] == "result").map(|e| e["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(order[1], "path", "before the tests: {order:?}");
    let pi = r.events().into_iter().find(|e| e["event"] == "result" && e["id"] == "pi").unwrap();
    assert_eq!(pi["covers"], "in your terminal", "the shell was asked again: {pi}");
    assert_eq!(std::fs::read_to_string(h.at(".profile")).unwrap(), format!("{first}export PATH=\"$PATH:$HOME/.local/bin\"  # added by quis setup\n"));
    let t = of(&h.status(), "claude-code");
    assert_eq!((t["state"].clone(), t["programs"][0]["path"].clone(), t["covers"].clone()), (json!("protected"), json!(h.root().join("bin/claude")), json!("in your terminal")), "{t:#}");
    assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
    assert_eq!(std::fs::read_to_string(h.at(".profile")).unwrap(), first);
}

/// The line that an earlier build wrote stays as it is, and an uninstall still takes it out: also a file that held
/// nothing else.
#[test]
fn an_earlier_builds_line_for_the_shell_is_known() {
    const EARLIER: &str = "export PATH=\"$HOME/.local/bin:$PATH\"  # added by quis setup\n";
    for made in [false, true] {
        let h = Home::new();
        let profile = h.at(".profile");
        let first = std::fs::read_to_string(&profile).unwrap();
        assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex,path", "--json"]).code, 0);
        // As if the earlier build had written it, into this file or into a new one.
        let sha = |text: &str| ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut r = h.record();
        let text = if made { EARLIER.to_string() } else { format!("{first}{EARLIER}") };
        if made {
            r["items"]["path"]["files"][0]["before"] = Value::Null;
        }
        r["items"]["path"]["files"][0]["after"] = sha(&text).into();
        std::fs::write(h.at(".local/share/quis/setup/record.json"), r.to_string()).unwrap();
        std::fs::write(&profile, &text).unwrap();
        h.run(&h.installed(), &["setup", "--yes"]);
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), text, "it stays");
        let r = h.run(&h.installed(), &["uninstall", "--yes"]);
        assert_eq!(r.code, 0, "{}", r.text);
        assert_eq!(std::fs::read_to_string(&profile).ok(), (!made).then(|| first.clone()), "{made}: {}", r.text);
    }
}

/// "Your terminal" may be another shell than the login one: the one that started quis is asked too, and from the first
/// test on by everybody, the app as well.
#[test]
fn a_shell_that_is_not_the_login_shell_is_asked_too() {
    if !Path::new("/bin/zsh").exists() {
        return;
    }
    let mut h = Home::new();
    h.shell = "/bin/zsh";
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    // Only bash reads .bashrc.
    write(&h.at(".zprofile"), profile.lines().next().unwrap());
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let covers = |s: &Value| of(s, "claude-code")["covers"].clone();
    assert_eq!(covers(&h.status()), "in your terminal", "one shell needs no name");
    // As a person's own terminal, with this test in the place of the shell that they type into.
    let from = |shell: &str, args: &[&str]| {
        // On a busy computer: more programs than quis keeps of a list, with this one at its end.
        let busy = format!("  7 01:00 /usr/bin/something {}\n", "x".repeat(1000)).repeat(400);
        h.fake("ps", &format!("  1 9-01:00:00 /sbin/launchd\n{busy}  {} 01:00 {shell}\n", std::process::id()));
        let mut c = h.command(&h.installed(), args);
        let r = Ran::of(c.env_remove("CLAUDE_CODE_ENTRYPOINT").env_remove("ANTHROPIC_BASE_URL").output().unwrap());
        h.unfake("ps");
        r
    };
    let json = |r: Ran| -> Value { serde_json::from_str(&r.text).unwrap() };
    write(&h.at(".bashrc"), "alias claude='claude --bare'\n");
    // Those that are no shell a person types into: the login one itself, a script's, another program.
    for none in ["-zsh", "/bin/zsh -l", "bash install.sh", "bash -c quis", "vim", "sh"] {
        let s = json(from(none, &["status", "--json"]));
        assert_eq!(covers(&s), "in your terminal", "{none}: {:#}", of(&s, "claude-code"));
    }
    for bash in ["-bash", "bash", "/bin/bash -l"] {
        assert_eq!(of(&json(from(bash, &["status", "--json"])), "claude-code")["state"], "not_tested", "{bash}");
    }
    from("bash", &["status", "--test"]);
    for s in [json(from("bash", &["status", "--json"])), h.status(), serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap()] {
        let t = of(&s, "claude-code");
        assert_eq!((t["state"].clone(), t["outcome"].clone()), (json!("not_working"), json!("went_out")), "{t:#}");
        assert!(t["why"].as_str().unwrap().contains("your own claude in ~/.bashrc starts it"), "{t:#}");
    }
    std::fs::remove_file(h.at(".bashrc")).unwrap();
    h.run(&h.installed(), &["status", "--test"]);
    assert_eq!(covers(&h.status()), "in your terminal (zsh and bash)");
    assert!(h.run(&h.installed(), &["status"]).text.contains(": protected in your terminal (zsh and bash). Tested "));
    // It says nothing any more: whose answer is missing is told.
    write(&h.at(".profile"), "exec /usr/bin/true\n");
    let t = of(&h.status(), "claude-code");
    assert!(t["code"] == "shell" && t["why"].as_str().unwrap().contains("bin/bash, how a new terminal starts"), "{t:#}");
}

/// What follows "protected in your terminal" where quis can't read to its end how a tool is started.
const MORE_WAYS: &str = "may start in more than one way. quis tested one, and may not be there in another.";

/// A test shows one way. Where a person's own command is a simple one, that is the only way, and "protected" stands alone.
/// Whatever else it is, quis says so: in the status, the plan, the results and the JSON.
#[test]
fn whatever_is_not_simple_gets_one_sentence() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    assert!(h.status()["tools"].as_array().unwrap().iter().all(|t| t["note"] == Value::Null), "no command of their own");
    let rc = |text: &str| write(&h.at(".bashrc"), &format!("export PATH=\"$PATH:$HOME/tools\"\n{text}\n"));
    script(&h.at("tools/plain"), "#!/bin/bash\n# starts it\nset -e\nexec claude \"$@\" # and nothing more\n");
    // The tools come last in the PATH: a name that a computer has already (GitHub's have `python`) would start that one.
    script(&h.at("tools/in-python"), "#!/usr/bin/python3\nimport os, sys\nos.execvp('claude', ['claude'] + sys.argv[1:])\n");
    script(&h.at("tools/by-folder"), "#!/bin/sh\n[ -f .claude-env ] && . ./.claude-env\nexec claude \"$@\"\n");
    script(&h.at("mine/nice"), "#!/bin/sh\nexec \"$@\"\n");
    write(&h.at(".env"), "");
    write(&h.at(".words"), "");
    // Simple: one command, all of it to be read.
    for simple in [
        "alias claude='claude --model opus'",
        "alias claude='caffeinate -i claude --dangerously-skip-permissions'",
        "claude() { command claude --verbose \"$@\"; }",
        "claude() { printf '\\e]0;claude\\a'; command claude \"$@\"; }",
        "alias claude='ANTHROPIC_MODEL=opus claude'",
        "alias claude=cl\ncl() { command claude \"$@\"; }",
        "alias claude=plain",
        "alias claude='~/../tools/node_modules/@anthropic-ai/claude-code/claude'",
    ] {
        if simple.contains("caffeinate") && !Path::new("/usr/bin/caffeinate").exists() {
            continue;
        }
        rc(simple);
        let t = tested(&h, "claude-code");
        assert_eq!((t["state"].clone(), t["note"].clone()), (json!("protected"), Value::Null), "{simple}: {t:#}");
        assert!(!t["why"].as_str().unwrap().contains("more than one way"), "{simple}: {t:#}");
    }
    // Anything else, whether it does something else some day or not: a branch, a loop, what is read in or put together, a
    // variable that quis doesn't know, a script in another language.
    let sentence = format!("Your own claude in ~/.bashrc {MORE_WAYS}");
    for other in [
        "claude() { if [ -t 1 ]; then command claude \"$@\"; else command claude \"$@\"; fi; }",
        "claude() { [ -f ~/.env ] && . ~/.env; command claude \"$@\"; }",
        "claude() { for a in 1; do command claude \"$@\"; done; }",
        "claude() { command claude $(cat ~/.words) \"$@\"; }",
        "claude() { eval 'command claude \"$@\"'; }",
        "MINE=--verbose\nalias claude='claude $MINE'",
        "alias claude='CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1 claude'",
        "claude() { [ -n \"$SSH_TTY\" ] && export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1; command claude \"$@\"; }",
        "claude() { local CLAUDE_BIN=x; command claude \"$@\"; }",
        "claude() { [ \"$1\" = wt ] && git clone --bare \"$2\" .bare; command claude \"$@\"; } # not --bare",
        "alias claude=in-python",
        "echo() { builtin echo \"$@\"; }\nclaude() { echo hello; command claude \"$@\"; }",
        "export PATH=\"$HOME/mine:$PATH\"\nalias claude='nice claude'",
        "alias claude=by-folder",
    ] {
        rc(other);
        let t = tested(&h, "claude-code");
        assert_eq!((t["state"].clone(), t["covers"].clone(), t["note"].clone()), (json!("protected"), json!("in your terminal"), json!(sentence)), "{other}: {t:#}");
        assert_eq!(t["why"].as_str().unwrap().matches(&sentence).count(), 1, "{other}: {t:#}");
    }
    // A script that bash reads another file before.
    rc("export BASH_ENV=$HOME/.env\nalias claude=plain");
    assert_eq!(tested(&h, "claude-code")["note"], json!(sentence));
    rc("alias claude=by-folder");
    assert_eq!(tested(&h, "claude-code")["note"], json!(sentence));
    let status = h.run(&h.installed(), &["status"]).text;
    assert!(status.contains("✓ Claude Code (2.1.356): protected in your terminal. ") && status.contains(&sentence), "{status}");
    let plan = h.run(&h.installed(), &["setup", "--plan"]).text;
    assert!(plan.contains(&sentence), "{plan}");
    let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
    assert_eq!(plan["items"][0]["standing"]["note"], json!(sentence), "{plan:#}");
    let r = h.run(&h.installed(), &["setup", "--apply", "claude-code", "--json"]);
    let result = r.events().into_iter().find(|e| e["event"] == "result").unwrap();
    assert_eq!((result["result"].clone(), result["note"].clone()), (json!("protected"), json!(sentence)), "{result:#}");
    assert!(result["text"].as_str().unwrap().ends_with(&format!("protected in your terminal. {sentence}")), "{result:#}");
    // An update says it too, and that is no reason for it to go back.
    let two = build(&h.root().join("two"), other_quis(), "two");
    let r = h.run(&two.join("quis"), &["update", "--yes", "--json"]);
    let result = r.events().into_iter().find(|e| e["event"] == "result" && e["id"] == "claude-code").unwrap();
    assert_eq!((r.code, result["result"].clone(), result["note"].clone()), (0, json!("protected"), json!(sentence)), "{}", r.text);
}

/// The same for a script in the program's place, and for a program that isn't the tool's own.
#[test]
fn a_script_in_the_programs_place_is_read_too() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let real = |tool: &str| std::fs::canonicalize(h.root().join("bin").join(tool)).unwrap();
    write(&h.at(".profile"), &format!("export PATH=\"$HOME/first:{}:/usr/bin:/bin\"\n", h.root().join("bin").display()));
    let (claude, codex) = (real("claude").display().to_string(), real("codex").display().to_string());
    let note = |id: &str| {
        let t = tested(&h, id);
        assert_eq!((t["state"].clone(), t["covers"].clone()), (json!("protected"), json!("in your terminal")), "{t:#}");
        t["note"].clone()
    };
    script(&h.at("first/claude"), &format!("#!/usr/bin/env bash\n# asdf-plugin: nodejs 22\nexec {claude} \"$@\"\n"));
    script(&h.at("first/codex"), &format!("#!/bin/sh\nexec \"{codex}\" \"$@\"\n"));
    assert_eq!((note("claude-code"), note("codex")), (Value::Null, Value::Null));
    script(&h.at("first/claude"), &format!("#!/bin/sh\nCLAUDE_BIN=\"{claude}\"\nexec \"$CLAUDE_BIN\" \"$@\"\n"));
    script(&h.at("first/codex"), &format!("#!/bin/sh\ncd . || exit 1\nexec \"{codex}\" \"$@\"\n"));
    assert_eq!((note("claude-code"), note("codex")), (json!(format!("~/first/claude {MORE_WAYS}")), json!(format!("~/first/codex {MORE_WAYS}"))));
}

/// A plain shell can't show a function: that it is there is known, and what it does isn't.
#[test]
fn a_shell_that_cannot_show_a_function() {
    if !Path::new("/bin/ksh").exists() && !Path::new("/bin/dash").exists() {
        return;
    }
    let mut h = Home::new();
    h.shell = if Path::new("/bin/dash").exists() { "/bin/dash" } else { "/bin/ksh" };
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    assert_eq!(tested(&h, "claude-code")["note"], Value::Null);
    let profile = std::fs::read_to_string(h.at(".profile")).unwrap();
    write(&h.at(".profile"), &format!("{profile}claude() {{ command claude \"$@\"; }}\n"));
    let t = tested(&h, "claude-code");
    let note = json!(format!("Your own claude in ~/.profile {MORE_WAYS}"));
    assert_eq!((t["state"].clone(), t["covers"].clone(), t["note"].clone()), (json!("protected"), json!("in your terminal"), note), "{t:#}");
    // It is what is tested, and not the program alone.
    write(&h.at(".profile"), &format!("{profile}claude() {{ command claude --bare \"$@\"; }}\n"));
    let t = tested(&h, "claude-code");
    assert_eq!((t["state"].clone(), t["outcome"].clone(), t["note"].clone()), (json!("not_working"), json!("went_out"), Value::Null), "{t:#}");
}

/// Another HOME moves every tool's settings folder, as the tool's own variable for it does: the test brings a folder of its
/// own, so it would never see where theirs leads.
#[test]
fn a_command_that_sets_another_home() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let rc = |text: &str| write(&h.at(".bashrc"), &format!("export PATH=\"$PATH:$HOME/tools\"\n{text}\n"));
    script(&h.at("tools/elsewhere"), "#!/bin/sh\nexport HOME=$HOME/w\nexec claude \"$@\"\n");
    for (id, own, who) in [
        ("claude-code", "alias claude='HOME=$HOME/w claude'", "your own claude in ~/.bashrc"),
        ("claude-code", "claude() { env HOME=\"$HOME/w\" claude \"$@\"; }", "your own claude in ~/.bashrc"),
        ("claude-code", "claude() { if [[ $PWD == */oss* ]]; then HOME=~/w command claude \"$@\"; else command claude \"$@\"; fi; }", "your own claude in ~/.bashrc"),
        ("claude-code", "alias claude=elsewhere", "~/tools/elsewhere"),
        ("codex", "codex() { HOME=$HOME/w command codex \"$@\"; }", "your own codex in ~/.bashrc"),
        ("pi", "pi() { HOME=$HOME/w command pi \"$@\"; }", "your own pi in ~/.bashrc"),
    ] {
        rc(own);
        let t = tested(&h, id);
        assert_eq!((t["state"].clone(), t["code"].clone(), t["covers"].clone()), (json!("not_tested"), json!("own_settings"), Value::Null), "{own}: {t:#}");
        assert!(t["why"].as_str().unwrap().contains(&format!("{who} chooses a settings folder itself (HOME)")), "{own}: {t:#}");
        assert!(!h.at("w").exists(), "nothing ran there");
    }
    // Another variable whose name ends so, and one that only reads it.
    rc("export JAVA_HOME=$HOME/java\nalias claude='claude --add-dir $HOME/w'");
    assert_eq!(tested(&h, "claude-code")["state"], "protected");
    script(&h.at("tools/helper"), "#!/bin/sh\nexec env -i HOME=\"$HOME\" /usr/bin/true\n");
    rc("claude() { helper; command claude \"$@\"; }");
    assert_eq!(tested(&h, "claude-code")["state"], "protected", "a helper that has nothing to do with it");
    // Under another name it is listed, for every tool.
    rc("alias cw='HOME=$HOME/w claude'\ncx2() { HOME=\"$HOME/w\" codex \"$@\"; }\nalias p2='env HOME=~/w pi'\nalias j='JAVA_HOME=~/w claude'\nalias m='HOME=~/w mutt'\nalias same='HOME=$HOME claude'");
    let mut all = h.status()["quis"]["other_logins"].as_array().unwrap().clone();
    all.sort_by_key(|l| l["name"].to_string());
    let one = |name: &str, folder: &str, tool: &str| json!({"name": name, "folder": h.at(folder), "tool": tool});
    assert_eq!(all, [one("cw", "w/.claude", "claude-code"), one("cx2", "w/.codex", "codex"), one("p2", "w/.pi/agent", "pi")]);
    let r = h.run(&h.installed(), &["status"]).text;
    for (name, title, folder) in [("cw", "Claude Code", ".claude"), ("cx2", "Codex", ".codex"), ("p2", "pi", ".pi/agent")] {
        assert!(r.contains(&format!("Your own {name} starts {title} with the settings in ~/w/{folder}, and quis doesn't look at those: don't count on it there.")), "{r}");
    }
}

/// Another program of the tool on one of the ways: a test shows the one it came by, and says nothing of the other.
#[test]
fn a_command_that_can_start_another_program_of_the_tool() {
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code,codex", "--json"]).code, 0);
    let rc = |text: &str| write(&h.at(".bashrc"), &format!("export PATH=\"$PATH:$HOME/tools\"\n{text}\n"));
    let old = "#!/bin/sh\nfor a; do :; done; echo \"$a\" > \"$FAKE_DIR/openai\"\n";
    script(&h.at("old/codex"), old);
    script(&h.at("old/claude"), old);
    script(&h.at("tools/npx"), old);
    let not_protected = |id: &str, own: &str, says: &str| {
        for test in [false, true] {
            if test {
                h.run(&h.installed(), &["status", "--test"]);
            }
            let t = of(&h.status(), id);
            assert_eq!((t["state"].clone(), t["code"].clone(), t["covers"].clone(), t["note"].clone()), (json!("not_tested"), json!("own_ways"), Value::Null, Value::Null), "{own}: {t:#}");
            assert_eq!(t["why"], format!("quis is in place. But {says}. A test shows one way only."), "{own}: {t:#}");
        }
    };
    let branch = |what: &str, name: &str| format!("{name}() {{ if [[ $PWD == */oss* ]]; then {what} \"$@\"; else command {name} \"$@\"; fi; }}");
    for (id, name, what, other) in [
        ("codex", "codex", "$HOME/old/codex", "another Codex, ~/old/codex"),
        ("claude-code", "claude", "~/old/claude", "another Claude Code, ~/old/claude"),
        ("claude-code", "claude", "npx -y @anthropic-ai/claude-code@2.1.81", "another Claude Code, npx @anthropic-ai/claude-code@2.1.81"),
        ("claude-code", "claude", "pnpm dlx @anthropic-ai/claude-code", "another Claude Code, pnpm dlx @anthropic-ai/claude-code"),
        ("codex", "codex", "bunx @openai/codex", "another Codex, bunx @openai/codex"),
    ] {
        rc(&branch(what, name));
        not_protected(id, what, &format!("your own {name} in ~/.bashrc can start {other}"));
    }
    // In a script that it starts.
    script(&h.at("tools/pick"), "#!/bin/sh\ncase $PWD in */oss*) exec ~/old/codex \"$@\" ;; esac\nexec codex \"$@\"\n");
    rc("alias codex=pick");
    not_protected("codex", "a script", "~/tools/pick can start another Codex, ~/old/codex");
    // One program, however it is named; and one that isn't there.
    let real = h.root().join("bin/codex");
    script(&h.at("tools/codex"), &format!("#!/bin/sh\nexec {} \"$@\"\n", real.canonicalize().unwrap().display()));
    for own in [branch(&real.display().to_string(), "codex"), branch("~/tools/codex", "codex"), branch("~/dev/codex", "codex")] {
        rc(&own);
        let t = tested(&h, "codex");
        assert_eq!((t["state"].clone(), t["note"].clone()), (json!("protected"), json!(format!("Your own codex in ~/.bashrc {MORE_WAYS}"))), "{own}: {t:#}");
    }
    // Always another one: that is what the test starts.
    rc("alias codex='~/tools/codex'");
    let t = tested(&h, "codex");
    assert_eq!((t["state"].clone(), t["note"].clone()), (json!("protected"), Value::Null), "{t:#}");
    rc("alias codex='~/old/codex'");
    // That one never asked the test's model, so nobody knows more of it.
    let t = tested(&h, "codex");
    assert_eq!((t["state"].clone(), t["code"].clone()), (json!("not_tested"), json!("did_not_ask")), "{t:#}");
}

/// Setup's line goes to the shell that doesn't find quis, and to no other: with two shells that may be the second.
#[test]
fn setups_line_goes_to_the_shell_that_lacks_it() {
    if !Path::new("/bin/zsh").exists() {
        return;
    }
    let line = "export PATH=\"$PATH:$HOME/.local/bin\"  # added by quis setup\n";
    for both in [false, true] {
        let mut h = Home::new();
        h.shell = "/bin/zsh";
        let bashs = std::fs::read_to_string(h.at(".profile")).unwrap();
        let has = bashs.lines().next().unwrap().replace(":/usr/bin", ":$HOME/.local/bin:/usr/bin");
        let zshs = format!("{}\n", if both { bashs.lines().next().unwrap() } else { &has });
        write(&h.at(".zprofile"), &zshs);
        assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
        // A person's test in bash: from then on it is asked as well.
        h.fake("ps", &format!("  {} 01:00 -bash\n", std::process::id()));
        let mut c = h.command(&h.installed(), &["status", "--test"]);
        assert!(c.env_remove("CLAUDE_CODE_ENTRYPOINT").env_remove("ANTHROPIC_BASE_URL").output().unwrap().status.success());
        h.unfake("ps");
        let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
        let item = plan["items"].as_array().unwrap().iter().find(|i| i["id"] == "path").unwrap().clone();
        let (files, text) = if both { (json!(["~/.zprofile", "~/.profile"]), "Adds one line to ~/.zprofile and to ~/.profile, so that your terminal finds quis.") } else { (json!(["~/.profile"]), "Adds one line to ~/.profile, so that your terminal finds quis.") };
        assert_eq!((item["changes"].clone(), item["text"].clone()), (files, json!(text)), "{item:#}");
        let r = h.run(&h.installed(), &["setup", "--apply", "path", "--json"]);
        assert_eq!(r.results(), is(&[("path", "done")]), "{}", r.text);
        let now = |file: &str| std::fs::read_to_string(h.at(file)).unwrap();
        assert_eq!((now(".profile"), now(".zprofile")), (format!("{bashs}{line}"), if both { format!("{zshs}{line}") } else { zshs.clone() }));
        let plan: Value = serde_json::from_str(&h.run(&h.installed(), &["setup", "--plan", "--json"]).text).unwrap();
        assert!(!plan["items"].as_array().unwrap().iter().any(|i| i["id"] == "path"), "{plan:#}");
        assert_eq!(h.run(&h.installed(), &["uninstall", "--yes"]).code, 0);
        assert_eq!((now(".profile"), now(".zprofile")), (bashs, zshs));
    }
}

/// Another quis earlier in the PATH is what Claude Code and the terminal would find: that is said before the yes.
#[test]
fn another_quis_earlier_in_the_path_is_told_before_the_yes() {
    let h = Home::new();
    let first = std::fs::read_to_string(h.at(".profile")).unwrap();
    let theirs = h.at("theirs/quis");
    let quis = h.build().join("quis");
    std::fs::create_dir_all(h.at("theirs")).unwrap();
    std::fs::copy(other_quis(), &theirs).unwrap();
    write(&h.at(".profile"), &format!("{first}export PATH=\"$HOME/theirs:$PATH\"\n"));
    let why = "There is another quis, ~/theirs/quis, and Claude Code would use that one. Remove one of the two, then run quis setup.";
    let line = "Adds one line to ~/.profile, so that your terminal finds quis. It finds another quis first: ~/theirs/quis.";
    let before = h.everything();
    // Also from a window whose own PATH doesn't have it, and from the app.
    let text = h.run(&quis, &["setup", "--plan"]).text;
    assert!(text.contains(&format!("Can't be done. {why}")) && text.contains(line), "{text}");
    let plan: Value = serde_json::from_str(&h.run(&quis, &["setup", "--plan", "--json"]).text).unwrap();
    let item = |id: &str| plan["items"].as_array().unwrap().iter().find(|i| i["id"] == id).unwrap().clone();
    let claude = item("claude-code");
    assert_eq!((claude["possible"].clone(), claude["ticked"].clone(), claude["standing"]["code"].clone(), item("path")["text"].clone()), (json!(false), json!(false), json!("two_quis"), json!(line)), "{claude:#}");
    same_files(&h.everything(), &before, "a plan changes nothing");
    // The others go on, and the line's own result says which one the terminal finds.
    let r = h.run(&quis, &["setup", "--yes"]);
    assert!(r.text.contains("Your terminal: the line is there. Your terminal still finds another quis first: ~/theirs/quis.\n") && !r.text.contains("finds quis from its next window on"), "{}", r.text);
    assert_eq!(of(&h.status(), "codex")["state"], "protected");
    assert_eq!(of(&h.status(), "claude-code")["code"], "two_quis");
    // Further down the PATH, or the same program, it is no matter.
    write(&h.at(".profile"), &format!("{first}export PATH=\"$HOME/.local/bin:$HOME/theirs:$PATH\"\n"));
    assert_eq!(of(&h.status(), "claude-code")["code"], "not_set_up");
    write(&h.at(".profile"), &format!("{first}export PATH=\"$HOME/theirs:$PATH\"\n"));
    std::fs::copy(&quis, &theirs).unwrap();
    assert_eq!(of(&h.status(), "claude-code")["code"], "not_set_up");
}

/// An alias or a function that the shell's files hold, and that the shell quis asked doesn't have: it is there in other
/// windows. So are two different ones.
#[test]
fn a_command_that_only_some_windows_have() {
    let mut h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let sentence = json!(format!("Your own claude in ~/.bashrc {MORE_WAYS}"));
    let note = |h: &Home| {
        let t = tested(h, "claude-code");
        assert_eq!((t["state"].clone(), t["covers"].clone()), (json!("protected"), json!("in your terminal")), "{t:#}");
        t["note"].clone()
    };
    for some in [
        "if [[ $PWD == */oss* ]]; then alias claude='claude --bare'; fi",
        "[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'",
        "[ -t 0 ] || return\nclaude() { command claude --bare \"$@\"; }",
        "alias claude='claude --verbose'\n[ -n \"$TMUX\" ] && alias claude='claude --bare'",
        "[[ $TERM_PROGRAM == vscode ]] && claude() { command claude --bare \"$@\"; }",
        "if [[ $TERM_PROGRAM == vscode ]]; then function claude { command claude --bare \"$@\"; }; fi",
        "case $TERM_PROGRAM in vscode) alias claude='claude --bare' ;; esac",
        "case \"$TERM_PROGRAM\" in\n  vscode) alias \"claude=claude --bare\" ;;\nesac",
        "has() { echo \"$1\" | grep -q \"^x$\"; }\n[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'",
        "now=$(\n  # it's late\n  date\n)\n[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'",
        "if [[ $PWD == */oss* ]]; then\n  eval 'claude() { command claude --bare \"$@\"; }'\nfi",
    ] {
        write(&h.at(".bashrc"), &format!("{some}\n"));
        assert_eq!(note(&h), sentence, "{some}");
    }
    // What the command stands on, by another name.
    for (some, state) in [("alias claude=cl\ncl() { command claude \"$@\"; }\n[[ $TERM_PROGRAM == vscode ]] && cl() { command claude --bare \"$@\"; }", &sentence), ("alias cl='claude --verbose'\ncase $TERM_PROGRAM in vscode) alias cl='claude --bare' ;; esac\nalias claude=cl", &sentence)] {
        write(&h.at(".bashrc"), &format!("{some}\n"));
        assert_eq!(note(&h), *state, "{some}");
    }
    // A variable that leaves quis out, or that names another settings folder.
    let set = json!(format!("With what ~/.bashrc sets, claude {MORE_WAYS}"));
    for some in ["[[ $PWD == */oss* ]] && export CLAUDE_CODE_SIMPLE=1", "if [[ $PWD == */oss* ]]; then\n  CLAUDE_CONFIG_DIR=~/w; export CLAUDE_CONFIG_DIR\nfi", "trap '[[ $PWD == */oss* ]] && export CLAUDE_CODE_SIMPLE=1' USR1", "PROMPT_COMMAND=look\nlook() { [[ $PWD == */oss* ]] && export CLAUDE_CODE_SAFE_MODE=1; }"] {
        write(&h.at(".bashrc"), &format!("{some}\n"));
        assert_eq!(note(&h), set, "{some}");
    }
    // In a file that a loop reads, by a pattern.
    write(&h.at(".bashrc.d/b.sh"), "[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'\n");
    for read in ["for f in ~/.bashrc.d/*.sh; do [ -r \"$f\" ] && . \"$f\"; done", "D=$HOME/.bashrc.d\nfor f in \"$D\"/*; do source $f; done", "D=$HOME/.bashrc.d\n[ -f $D/b.sh ] && source \"${D}/b.sh\"", "[[ $TERM_PROGRAM == vscode ]] && source \"${NOBODY_SETS:-$HOME/.bashrc.d}/b.sh\""] {
        write(&h.at(".bashrc"), &format!("{read}\n"));
        assert_eq!(note(&h), json!(format!("Your own claude in ~/.bashrc.d/b.sh {MORE_WAYS}")), "{read}");
    }
    // What only names it, and what is there in every window.
    write(&h.at(".bashrc.d/b.sh"), "alias claude='claude --verbose'\n");
    for none in [
        "plugins=(git claude)\nexport PATH=\"$HOME/.claude/bin:$PATH\"\n[ -d ~/claude ] && echo claude\nMSG=\"alias claude='claude --bare'\"",
        "cw() { CLAUDE_CONFIG_DIR=~/.claude-work claude \"$@\"; }\nalias cs='CLAUDE_CODE_SIMPLE=1 claude'\nwork() { export CLAUDE_CONFIG_DIR=~/.claude-work; }\nbare() { export CLAUDE_CODE_SIMPLE=1; claude \"$@\"; }",
        "if [ -n \"$BASH\" ]; then alias claude=\"claude --add-dir $HOME/notes\"; fi",
        "claude() {\n  command claude \"$@\"\n}\ncat > /dev/null <<EOF\nalias claude is what you type\nEOF",
        "export CLAUDE_CONFIG_DIR=\"${CLAUDE_CONFIG_DIR:-$HOME/.claude}\"\nplugins=(\n  git # don't remove\n)\nalias claude='claude --verbose'",
        "for f in ~/.bashrc.d/*.sh; do . \"$f\"; done",
        "[[ $PWD == */oss* ]] && export CLAUDE_CODE_SIMPLE=0",
    ] {
        write(&h.at(".bashrc"), &format!("{none}\n"));
        assert_eq!(note(&h), Value::Null, "{none}");
    }
    // The same one twice, a comment, another name, and one in a file that this shell doesn't read.
    write(&h.at(".bash_login"), "alias claude='claude --bare'\n");
    write(&h.at(".bash_profile"), &std::fs::read_to_string(h.at(".profile")).unwrap());
    for none in ["alias claude='claude --verbose'\nalias claude='claude --verbose'", "# alias claude='claude --bare'\nalias claudette=x"] {
        write(&h.at(".bashrc"), &format!("{none}\n"));
        assert_eq!(note(&h), Value::Null, "{none}");
    }
    // Of another shell that nobody asked, it says nothing.
    if Path::new("/bin/zsh").exists() {
        h.shell = "/bin/zsh";
        write(&h.at(".zprofile"), std::fs::read_to_string(h.at(".profile")).unwrap().lines().next().unwrap());
        write(&h.at(".bashrc"), "alias claude='claude --bare'\n");
        assert_eq!(note(&h), Value::Null);
    }
}

/// What an alias of zsh's stands for may be more than its text says: another alias in the middle of it.
#[test]
fn an_alias_in_the_middle_of_an_alias() {
    if !Path::new("/bin/zsh").exists() {
        return;
    }
    let mut h = Home::new();
    h.shell = "/bin/zsh";
    write(&h.at(".zprofile"), &format!("{}\nexport PATH=\"$PATH:$HOME/tools\"\n", std::fs::read_to_string(h.at(".profile")).unwrap().lines().next().unwrap()));
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    script(&h.at("tools/cq"), "#!/bin/sh\ncase $PWD in */oss*) exec claude --bare \"$@\" ;; esac\nexec claude \"$@\"\n");
    write(&h.at(".words"), "");
    let sentence = json!(format!("Your own claude in ~/.zshrc {MORE_WAYS}"));
    for (rc, state, note) in [
        ("alias -g DEV='$([[ $PWD == */oss* ]] && print -- --bare)'\nalias claude='claude DEV'", "protected", &sentence),
        ("galiases[DEV]='$([[ $PWD == */oss* ]] && print -- --bare)'\nalias claude='claude DEV'", "protected", &sentence),
        ("alias cl='claude '\nalias DEV='$([[ $PWD == */oss* ]] && print -- --bare)'\nalias claude='cl DEV'", "not_tested", &Value::Null),
        ("alias cl='claude '\nalias DEV='$(cat ~/.words)'\nalias claude='cl DEV'", "protected", &sentence),
        ("alias cq='claude --verbose'\nalias claude=\"'cq'\"", "not_tested", &Value::Null),
        ("alias -g G='| grep'\nalias claude='claude --verbose'", "protected", &Value::Null),
    ] {
        write(&h.at(".zshrc"), &format!("{rc}\n"));
        let t = tested(&h, "claude-code");
        assert_eq!((&t["state"], &t["note"]), (&json!(state), note), "{rc}: {t:#}");
    }
    // A script of zsh's has the functions of .zshenv.
    script(&h.at("tools/by-zsh"), "#!/bin/zsh\nclaude \"$@\"\n");
    write(&h.at(".zshrc"), "alias claude=by-zsh\n");
    assert_eq!(tested(&h, "claude-code")["note"], Value::Null);
    write(&h.at(".zshenv"), "claude() { if [[ $PWD == */oss* ]]; then command claude $(<~/.words) \"$@\"; else command claude \"$@\"; fi; }\n");
    assert_eq!(tested(&h, "claude-code")["note"], sentence);
}

/// zsh says itself which files it reads, wherever they lie and whoever names them; and where its own are, for the app too.
#[test]
fn every_file_that_zsh_reads_is_looked_at() {
    if !Path::new("/bin/zsh").exists() {
        return;
    }
    let mut h = Home::new();
    h.shell = "/bin/zsh";
    let path = format!("{}\n", std::fs::read_to_string(h.at(".profile")).unwrap().lines().next().unwrap());
    write(&h.at(".zprofile"), &path);
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "claude-code", "--json"]).code, 0);
    let some = "[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'\n";
    write(&h.at(".omz/omz.sh"), "for f in $OMZ/custom/*.zsh(N); do source $f; done\n");
    write(&h.at(".omz/custom/mine.zsh"), some);
    write(&h.at(".zshrc"), "OMZ=$(print -r -- ~/.omz)\nsource $OMZ/omz.sh\n");
    let note = |file: &str| json!(format!("Your own claude in ~/{file} {MORE_WAYS}"));
    let t = tested(&h, "claude-code");
    assert_eq!((t["state"].clone(), t["note"].clone()), (json!("protected"), note(".omz/custom/mine.zsh")), "{t:#}");
    write(&h.at(".omz/custom/mine.zsh"), "alias ll='ls -l'\n");
    assert_eq!(tested(&h, "claude-code")["note"], Value::Null);
    // A program that the shell takes for the name in some windows.
    write(&h.at(".zshrc"), "[[ $PWD == */oss* ]] && hash claude=$HOME/old/claude\n");
    assert_eq!(tested(&h, "claude-code")["note"], note(".zshrc"));
    // Its files elsewhere: the app and the terminal say the same.
    write(&h.at(".zshrc"), "");
    write(&h.at(".config/zsh/.zprofile"), &path);
    write(&h.at(".config/zsh/.zshrc"), some);
    for zshenv in ["export ZDOTDIR=$HOME/.config/zsh\n", "ZDOTDIR=$HOME/.config/zsh\n"] {
        write(&h.at(".zshenv"), zshenv);
        assert_eq!(tested(&h, "claude-code")["note"], note(".config/zsh/.zshrc"));
        let app: Value = serde_json::from_str(&by_the_app(&h, &["status", "--json"]).text).unwrap();
        assert_eq!(of(&app, "claude-code")["note"], note(".config/zsh/.zshrc"));
        let plan: Value = serde_json::from_str(&by_the_app(&h, &["setup", "--plan", "--json"]).text).unwrap();
        let item = plan["items"].as_array().unwrap().iter().find(|i| i["id"] == "path").unwrap();
        assert_eq!(item["changes"], json!(["~/.config/zsh/.zprofile"]), "{item:#}");
    }
    assert_eq!(by_the_app(&h, &["setup", "--apply", "path", "--json"]).results()["path"], "done");
    assert!(std::fs::read_to_string(h.at(".config/zsh/.zprofile")).unwrap().contains("added by quis setup"));
    assert_eq!(by_the_app(&h, &["uninstall", "--yes"]).code, 0);
    assert_eq!(std::fs::read_to_string(h.at(".config/zsh/.zprofile")).unwrap(), path);
}

/// Stops the service that runs for Codex's proxy, or lets it go on: a Mac so busy that it takes seconds to answer.
fn hold(h: &Home, held: bool) {
    let pid: i32 = std::fs::read_to_string(h.root().join("services").join(format!("{SERVICE}.pid"))).unwrap().trim().parse().unwrap();
    // SAFETY: the service that this test started, by its pid file.
    assert_eq!(unsafe { libc::kill(pid, if held { libc::SIGSTOP } else { libc::SIGCONT }) }, 0);
}

/// On a very busy Mac (2026-12-24) quis's program for Codex took a while to answer: at the end of a setup that
/// had left Codex alone, quis said that nothing checks what the Codex in Cursor sends.
#[test]
fn a_slow_answer_is_not_no_answer() {
    let h = Home::new();
    editors(&h);
    assert_eq!(h.setup().code, 0);
    let codexs = |v: &Value| copies_of(v).into_iter().find(|c| c.0 == "cursor/codex").unwrap().2;
    assert_eq!(codexs(&h.status()), "not_tested");
    // It answers, some seconds late.
    let slowly = |args: &[&str]| {
        hold(&h, true);
        let child = h.command(&h.installed(), args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        std::thread::sleep(Duration::from_secs(4));
        hold(&h, false);
        Ran::of(child.wait_with_output().unwrap())
    };
    let s: Value = serde_json::from_str(&slowly(&["status", "--json"]).text).unwrap();
    assert_eq!((of(&s, "codex")["state"].clone(), codexs(&s)), (json!("protected"), "not_tested".into()), "{s:#}");
    let r = slowly(&["setup", "--apply", "pi", "--json"]);
    assert_eq!((r.code, codexs(r.events().last().unwrap()).as_str()), (0, "not_tested"), "{}", r.text);
    // It doesn't answer at all: nobody can say that it is protected now, and nothing says that it isn't.
    hold(&h, true);
    let s = h.status();
    hold(&h, false);
    let codex = of(&s, "codex");
    assert_eq!((codex["state"].clone(), codex["code"].clone(), codexs(&s)), (json!("not_tested"), json!("slow"), "not_tested".into()), "{codex:#}");
    assert!(codex["why"].as_str().unwrap().starts_with("Something listens at quis's address for it, and didn't say in time that it is quis."), "{codex:#}");
    assert_eq!(h.states(), is(ALL_PROTECTED), "nothing had changed");
    // Nobody is there: Codex can't reach its model, and neither can Cursor's.
    let calls = h.service_calls();
    let pid: i32 = std::fs::read_to_string(h.root().join("services").join(format!("{SERVICE}.pid"))).unwrap().trim().parse().unwrap();
    // SAFETY: the same service.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    wait_for(|| !h.service_runs());
    let s = h.status();
    assert_eq!((of(&s, "codex")["code"].clone(), codexs(&s), h.service_calls()), (json!("not_running"), "not_protected".into(), calls), "{s:#}");
    assert!(s["copies"].as_array().unwrap().iter().any(|c| c["why"] == "Not checked: quis's program for Codex isn't running."), "{s:#}");
}


/// quis's program for Codex hangs for good: `quis setup` starts it again, after another look, so that one which was only slow
/// isn't. No test that came to nothing by it leaves anything behind.
#[test]
fn a_proxy_that_hangs_is_started_again_and_a_slow_one_is_not() {
    let h = Home::new();
    assert_eq!(h.setup().code, 0);
    let calls = h.service_calls();
    // Slow, longer than one look waits.
    hold(&h, true);
    let child = h.command(&h.installed(), &["setup", "--apply", "codex", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(7));
    hold(&h, false);
    let r = Ran::of(child.wait_with_output().unwrap());
    assert_eq!((r.results()["codex"].as_str(), h.service_calls()), ("protected", calls), "{}", r.text);
    // It hangs. A test says so, and writes nothing down.
    hold(&h, true);
    let started = Instant::now();
    let r = h.run(&h.installed(), &["status", "--test"]);
    assert!(r.text.contains("– Codex (0.148.0-alpha.21): not tested yet. Something listens at quis's address for it"), "{}", r.text);
    assert_eq!(h.record()["tests"]["codex"]["code"], "replaced", "{}", r.text);
    println!("status --test with a proxy that hangs: {:?}", started.elapsed());
    // An update, or whatever else tests it, neither.
    let started = Instant::now();
    let r = h.run(&h.installed(), &["setup", "--yes"]);
    println!("setup with a proxy that hangs: {:?}", started.elapsed());
    assert!(r.code == 0 && r.text.contains("Starts quis's program for it again. An answer that Codex is giving right now stops.") && r.text.contains("✓ Codex: protected"), "{}", r.text);
    assert!(h.service_calls() > calls && h.states() == is(ALL_PROTECTED), "{}", r.text);
}

/// Whatever sits at a proxy's address, `quis status` is soon done: also with two that take their time.
#[test]
fn status_is_done_in_ten_seconds_whatever_a_proxy_does() {
    use std::io::Write;
    let h = Home::new();
    assert_eq!(h.run(&h.build().join("quis"), &["setup", "--apply", "codex", "--json"]).code, 0);
    let config = h.at(".codex/config.toml");
    let through = std::fs::read_to_string(&config).unwrap();
    let started = Instant::now();
    h.status();
    let usual = started.elapsed();
    let at = through.split("127.0.0.1:").nth(1).unwrap().split('/').next().unwrap().to_string();
    // One sends a byte a second, the other nothing.
    let listen = |drips: bool| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                std::thread::spawn(move || (0..40).try_for_each(|_| {
                    std::thread::sleep(Duration::from_secs(1));
                    if drips { s.write_all(b"x") } else { Ok(()) }
                }));
            }
        });
        port
    };
    std::fs::write(&config, through.replace(&format!("127.0.0.1:{at}/"), &format!("127.0.0.1:{}/", listen(true)))).unwrap();
    write(&h.at(".claude-work/settings.json"), &json!({"env": {"ANTHROPIC_BASE_URL": format!("http://127.0.0.1:{}/{}/anthropic", listen(false), "0".repeat(32))}}).to_string());
    let started = Instant::now();
    let s = h.status();
    let took = started.elapsed();
    assert_eq!((of(&s, "codex")["code"].clone(), of(&s, "claude-code:work")["code"].clone()), (json!("slow"), json!("slow")), "{s:#}");
    println!("status: {usual:?} as ever, {took:?} with two that take their time");
    // Each would take its 40 s.
    assert!(took < usual + Duration::from_secs(25), "{took:?}, and {usual:?} otherwise");
}

/// A Mac in everyday use, with quis set up before: two logins, the desktop apps, editors with copies of their own, a `pi` of
/// the person's own, folders where quis is off (the one for temporary files too), the older app, a cloud. The cloud doesn't
/// answer here, and `fail_mode: open` lets quis go on alone.
#[cfg(target_os = "macos")]
fn a_mac_in_use() -> Home {
    let mut h = Home::new();
    h.shell = "/bin/zsh";
    script(&h.at("Library/Application Support/Claude/claude-code/2.1.355/claude.app/Contents/MacOS/claude"), &std::fs::read_to_string(h.root().join("bin/claude")).unwrap());
    script(&h.at("Applications/ChatGPT.app/Contents/Resources/codex"), &std::fs::read_to_string(h.root().join("bin/codex")).unwrap());
    std::fs::remove_file(h.root().join("bin/codex")).unwrap();
    editors(&h);
    std::fs::remove_dir_all(h.at(".cursor/extensions/anthropic.claude-code-2.1.400-darwin-arm64")).unwrap();
    std::fs::remove_dir_all(h.at(".cursor/extensions/anthropic.claude-code-2.1.90-darwin-arm64")).unwrap();
    let pi = "code/shop-wt/aam-pi/node_modules/@archangelmichael/aam-pi";
    write(&h.at(pi).join("dist/extension.js"), "theirs");
    write(&h.at(".zprofile"), &format!("export PATH=\"$HOME/.local/bin:{}:/usr/bin:/bin\"\n", h.root().join("bin").display()));
    write(&h.at(".zshrc"), "[ -s ~/.nvm/nvm.sh ] && . ~/.nvm/nvm.sh\nsource ~/.config/shell/interactive.zsh\n");
    write(&h.at(".config/shell/interactive.zsh"), &format!("pi() {{\n  local aam=$HOME/{pi}/dist/extension.js\n  command pi -e \"$aam\" \"$@\"\n}}\n"));
    for dir in ["code/shop", "code/shop-wt", "work/shop"] {
        std::fs::create_dir_all(h.at(dir)).unwrap();
    }
    let off: Vec<PathBuf> = ["code/shop", "code/shop-wt", "work/shop"].iter().map(|d| h.at(d)).collect();
    let config = |off: &[PathBuf]| write(&h.at(".config/quis/config.yaml"), &format!("fail_mode: open\nremote:\n  url: http://127.0.0.1:9\nclaude_code:\n  exclude_dirs: {}\n", json!(off)));
    config(&off);
    write(&h.at(".config/quis/credentials"), "api_key = \"qk_test_made_up_0001\"\napi_url = \"http://127.0.0.1:9\"\n");
    with_app(&h.build(), "0.1.0");
    write(&h.at("Applications/Quis.app/Contents/Info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>app.archangelmichael.quis-menubar</string><key>CFBundleShortVersionString</key><string>0.0.1</string></dict></plist>");
    let r = h.run(&h.build().join("quis"), &["setup", "--apply", "quis,claude-code,claude-code:work,codex", "--json"]);
    assert!(h.installed().is_file(), "{}", r.text);
    config(&[off, vec![h.root().join("tmp")]].concat());
    // Nothing was tested with this build yet.
    let mut record = h.record();
    record["tests"] = json!({});
    std::fs::write(h.at(".local/share/quis/setup/record.json"), record.to_string()).unwrap();
    h
}

/// The whole of it, word for word: whoever changes a sentence reads here what a person reads. It is calm, says what there is
/// to do, and no copy of an editor's reads as a fault of the setup.
#[cfg(target_os = "macos")]
#[test]
fn what_setup_says_on_a_mac_in_use() {
    let h = a_mac_in_use();
    // On a terminal, where a step is there only for as long as it takes.
    let (mut t, mut child) = Terminal::start(h.command(&h.installed(), &["setup"]).env("TERM", "xterm"));
    t.until("q to stop: ");
    t.types("y");
    t.until("so don't count on quis there.\r\n");
    assert!(child.wait().unwrap().success(), "{}", t.seen);
    assert!(t.seen.contains("\r\u{1b}[KCodex: testing it with a made-up key …\r\u{1b}[K✓ Codex"), "{:?}", t.seen);
    // What stays on the terminal.
    let stays = |line: &str| line.trim_end_matches('\r').rsplit("\u{1b}[K").next().unwrap().to_string();
    let seen = t.seen.split('\n').map(stays).collect::<Vec<_>>().join("\n").replace(&h.root().join("tmp").display().to_string(), "/T");
    assert_eq!(seen, include_str!("fixtures/guided/setup.txt"), "{seen}");
    let status = h.run(&h.installed(), &["status"]).text;
    let end = seen.split_once("Your editors bring").unwrap().1.trim_end();
    for part in ["\n✓ Claude Code (2.1.356, in the app 2.1.355): protected in your terminal and in the Claude app. Tested ", "\n✓ Claude Code (work, 2.1.356): protected in your terminal. Tested ", "\n✓ Codex (0.148.0-alpha.21): protected in the ChatGPT app. Tested ", end] {
        assert!(status.contains(part), "{part}: {status}");
    }
    assert!(!seen.contains('✗') && !status.contains('✗'), "{seen}{status}");
}
