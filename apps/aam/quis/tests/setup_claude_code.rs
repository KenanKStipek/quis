//! `quis setup claude-code` (`docs/aam-plugin.md` §8.1): a user service for
//! `quis proxy`, loaded only with consent, and — with explicit consent, a
//! backup and mode 600 — the token-bearing `ANTHROPIC_BASE_URL` in Claude
//! Code's user settings. `--undo` puts everything back.
//!
//! Every test runs on a temporary HOME with `launchctl` and `systemctl` shims
//! first on PATH that only record their arguments: nothing is ever loaded into
//! the real service manager, and the real `~/.claude` is never touched.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

const PLIST: &str = "Library/LaunchAgents/app.archangelmichael.quis-proxy.plist";
const UNIT: &str = ".config/systemd/user/quis-proxy.service";
const TOKEN_FILE: &str = ".config/quis/proxy-token";
const SETTINGS: &str = ".claude/settings.json";
const BACKUP: &str = ".claude/settings.json.quis-backup";
const GATEWAY: &str = "https://gateway.example.com/anthropic";
const PUBLIC_API: &str = "https://api.anthropic.com";

/// The value the service file sets for `var`, from either format.
fn service_env(body: &str, var: &str) -> Option<String> {
    let key = format!("<key>{var}</key>");
    if let Some(at) = body.find(&key) {
        let rest = &body[at + key.len()..];
        let start = rest.find("<string>")? + "<string>".len();
        let end = rest.find("</string>")?;
        return Some(rest[start..end].replace("&amp;", "&"));
    }
    let prefix = format!("Environment=\"{var}=");
    let line = body.lines().find(|l| l.starts_with(&prefix))?;
    Some(line[prefix.len()..line.len() - 1].replace("%%", "%").replace("$$", "$"))
}

struct Sandbox {
    dir: tempfile::TempDir,
    shims: PathBuf,
    log: PathBuf,
    policy: PathBuf,
    /// A free port, used unless a test names one: the default (8800) may be
    /// taken on the machine running the tests. Replaced when another process
    /// takes it between choosing it and setup binding it ([`Sandbox::run_env`]).
    port: std::cell::Cell<u16>,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("service-manager.log");
        let policy = dir.path().join("policy-root");
        std::fs::create_dir_all(&policy).unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        Sandbox {
            dir,
            shims: shims().to_path_buf(),
            log,
            policy,
            port: std::cell::Cell::new(free_port()),
        }
    }

    fn port(&self) -> u16 {
        self.port.get()
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.home().join(rel)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    /// Run setup. When the sandbox chose the port and another process took it
    /// meanwhile (tests run in parallel, and free ports are handed out again),
    /// choose another and run again: a refusal changes nothing.
    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let ours = !args.contains(&"--port") && !args.contains(&"--undo") && !args.contains(&"--status");
        for _ in 0..5 {
            let out = self.run_once(args, env, ours);
            let taken = String::from_utf8_lossy(&out.stderr).contains("is in use by another program");
            if !(ours && taken && out.status.code() == Some(11)) {
                return out;
            }
            self.port.set(free_port());
        }
        self.run_once(args, env, ours)
    }

    fn run_once(&self, args: &[&str], env: &[(&str, &str)], ours: bool) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
        c.args(["setup", "claude-code"]).args(args);
        if ours {
            c.args(["--port", &self.port().to_string()]);
        }
        c.args(["--policy-root", self.policy.to_str().unwrap()])
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", self.home())
            .env("SHIM_LOG", &self.log)
            .env("QUIS_TEST_SERVICE_MANAGERS", &self.shims)
            .env("PATH", format!("{}:/usr/bin:/bin", self.shims.display()));
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    /// What the service manager was asked to do.
    fn manager_calls(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn settings(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.path(SETTINGS)).unwrap()).unwrap()
    }

    fn write_settings(&self, text: &str, mode: u32) {
        let path = self.path(SETTINGS);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn token(&self) -> String {
        std::fs::read_to_string(self.path(TOKEN_FILE)).unwrap().trim().to_string()
    }

    fn files(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![self.home()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p.strip_prefix(self.home()).unwrap().display().to_string());
                }
            }
        }
        out.sort();
        out
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn assert_ok(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", text(out));
}

fn service_args() -> [&'static str; 2] {
    ["--service", if cfg!(target_os = "macos") { "launchd" } else { "systemd" }]
}

fn service_file() -> &'static str {
    if cfg!(target_os = "macos") {
        PLIST
    } else {
        UNIT
    }
}

/// What a stand-in does: it writes down each call, keeps the file a job was loaded from, and says it when it is asked
/// whose the job is, as the real ones do.
const SHIM: &str = r#"case "$1 $2" in
print*) [ -f "$SHIM_LOG.job" ] || { echo 'Could not find service' >&2; exit 113; }; printf '\tpath = %s\n' "$(cat "$SHIM_LOG.job")"; exit 0 ;;
"--user show") for unit; do :; done; own="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit"; [ -f "$own" ] && printf 'FragmentPath=%s\nActiveState=active\n' "$own"; exit 0 ;;
esac
printf '%s %s\n' "${0##*/}" "$*" >> "$SHIM_LOG"
case "$1" in
bootstrap) printf '%s' "$3" > "$SHIM_LOG.job" ;;
bootout) rm -f "$SHIM_LOG.job" ;;
esac
[ -n "$SHIM_ON_CALL" ] && sh -c "$SHIM_ON_CALL"
exit 0
"#;

/// `launchctl` and `systemctl` stand-ins that only append their arguments to
/// `$SHIM_LOG`. Written once per test run: macOS scans every new executable on
/// its first run, which can take seconds on a busy machine.
fn shims() -> &'static Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        for tool in ["launchctl", "systemctl"] {
            // `$SHIM_ON_CALL`, when set, runs too: a test's way to act mid-setup.
            let script = format!(
                "#!/bin/sh\n{SHIM}"
            );
            std::fs::write(dir.path().join(tool), script).unwrap();
            std::fs::set_permissions(dir.path().join(tool), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    })
    .path()
}

// ---- consent ------------------------------------------------------------------------------------

#[test]
fn without_a_terminal_or_yes_it_prints_the_plan_and_changes_nothing() {
    let s = Sandbox::new();
    let out = s.run(&[]);
    assert_ok(&out);
    let t = text(&out);
    for needle in [
        "~/.config/quis/proxy-token",
        &format!("quis proxy --port {} --token-file", s.port()),
        "--session-ttl 8h",
        "one proxy session per Claude Code session, each forgotten after 8h idle",
        "in a new folder only you can open (mode 700)",
        "~/.claude/settings.json",
        "ANTHROPIC_BASE_URL",
        &format!("http://127.0.0.1:{}/<token>/anthropic", s.port()),
        "backup",
        "mode 600",
        "--undo",
        "Restart Claude Code",
        "Nothing was changed",
        "--yes",
    ] {
        assert!(t.contains(needle), "{needle:?} missing:\n{t}");
    }
    // The daemon keeps one session per Claude Code session (`quis proxy`).
    assert!(!t.contains("for all your Claude Code sessions"), "{t}");
    assert!(s.files().is_empty(), "a dry run wrote {:?}", s.files());
    assert_eq!(s.manager_calls(), "");
}

#[test]
fn the_plan_states_the_token_folder_s_actual_mode() {
    let s = Sandbox::new();
    let dir = s.path(".config/quis");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let t = text(&s.run(&[]));
    assert!(!t.contains("only you can open"), "{t}");
    assert!(t.contains("its folder ~/.config/quis is mode 755"), "{t}");
}

#[test]
fn dry_run_with_yes_still_changes_nothing() {
    let s = Sandbox::new();
    assert_ok(&s.run(&["--yes", "--dry-run"]));
    assert!(s.files().is_empty());
}

// ---- the service, rendered and never loaded ---------------------------------------------------------

#[test]
fn the_launchd_agent_is_rendered_private_and_not_loaded() {
    let s = Sandbox::new();
    let out = s.run(&["--yes", "--no-load", "--no-settings", "--service", "launchd"]);
    assert_ok(&out);
    let plist = s.path(PLIST);
    assert_eq!(mode(&plist), 0o600);
    let body = std::fs::read_to_string(&plist).unwrap();
    for needle in [
        "<string>app.archangelmichael.quis-proxy</string>",
        "<string>proxy</string>",
        "<string>--port</string>",
        &format!("<string>{}</string>", s.port()),
        "<string>--token-file</string>",
        &format!("<string>{}</string>", s.path(TOKEN_FILE).display()),
        "<key>RunAtLoad</key>",
        "<string>--session-ttl</string>\n    <string>8h</string>",
        "<key>KeepAlive</key>",
        &format!("<string>{}</string>", s.path("Library/Logs/quis/proxy.log").display()),
    ] {
        assert!(body.contains(needle), "{needle:?} missing:\n{body}");
    }
    assert!(body.contains(env!("CARGO_BIN_EXE_quis")), "runs this quis:\n{body}");
    // The public API is written out, so nothing the service manager
    // holds (`launchctl setenv`) can stand in for it; CA bundles are pinned empty.
    assert_eq!(service_env(&body, "ANTHROPIC_BASE_URL").as_deref(), Some(PUBLIC_API), "{body}");
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"] {
        assert_eq!(service_env(&body, var).as_deref(), Some(""), "{var}: {body}");
    }
    let token = s.token();
    assert!(token.len() >= 32);
    assert!(!body.contains(&token), "the token is in the plist");
    assert!(!text(&out).contains(&token), "the token was printed");
    assert_eq!(mode(&s.path(TOKEN_FILE)), 0o600);
    assert_eq!(mode(&s.path(".config/quis")), 0o700);
    assert_eq!(mode(&s.path("Library/Logs/quis/proxy.log")), 0o600);
    assert_eq!(s.manager_calls(), "", "--no-load must not touch the service manager");
    assert!(!s.path(SETTINGS).exists(), "--no-settings");
    // Well-formed XML: no `--` inside a comment.
    for comment in body.split("<!--").skip(1) {
        let comment = comment.split("-->").next().unwrap();
        assert!(!comment.contains("--"), "a comment holds --: {comment}");
    }
    if Path::new("/usr/bin/xmllint").exists() {
        let lint = Command::new("/usr/bin/xmllint").arg("--noout").arg(&plist).output().unwrap();
        assert!(lint.status.success(), "{}", text(&lint));
    }
    if Path::new("/usr/bin/plutil").exists() {
        let lint = Command::new("/usr/bin/plutil").arg("-lint").arg(&plist).output().unwrap();
        assert!(lint.status.success(), "{}", text(&lint));
    }
}

#[test]
fn the_systemd_unit_is_rendered_private_and_not_loaded() {
    let s = Sandbox::new();
    let out = s.run(&["--yes", "--no-load", "--no-settings", "--service", "systemd"]);
    assert_ok(&out);
    let unit = s.path(UNIT);
    assert_eq!(mode(&unit), 0o600);
    let body = std::fs::read_to_string(&unit).unwrap();
    let exec = body.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    assert!(exec.contains(env!("CARGO_BIN_EXE_quis")) && exec.contains(&format!(" proxy --port {} --token-file ", s.port())), "{exec}");
    assert!(exec.contains(&s.path(TOKEN_FILE).display().to_string()), "{exec}");
    assert!(exec.ends_with(" --session-ttl 8h"), "an idle TTL bounds each proxy session: {exec}");
    assert!(body.contains("WantedBy=default.target") && body.contains("Restart="), "{body}");
    assert_eq!(service_env(&body, "ANTHROPIC_BASE_URL").as_deref(), Some(PUBLIC_API), "{body}");
    assert_eq!(service_env(&body, "NODE_EXTRA_CA_CERTS").as_deref(), Some(""), "{body}");
    assert!(!body.contains(&s.token()));
    assert_eq!(s.manager_calls(), "");
}

#[test]
fn the_service_is_loaded_only_with_consent_and_settings_wait_for_a_healthy_proxy() {
    let s = Sandbox::new();
    let port = free_port();
    let port_s = port.to_string();
    let mut args = vec!["--yes", "--port", &port_s];
    args.extend(service_args());
    // Loading asks the (shim) service manager; nothing answers, so the settings are left alone.
    let out = s.run(&args);
    assert_eq!(out.status.code(), Some(17), "{}", text(&out));
    let calls = s.manager_calls();
    if cfg!(target_os = "macos") {
        assert!(calls.contains("launchctl bootstrap gui/") && calls.contains(PLIST), "{calls}");
    } else {
        assert!(calls.contains("systemctl --user enable") && calls.contains("quis-proxy.service"), "{calls}");
    }
    assert!(!calls.contains(&s.token()), "the token reached the service manager's argv");
    assert!(!s.path(SETTINGS).exists(), "settings must wait for a proxy that answers:\n{}", text(&out));
    assert!(text(&out).contains("did not answer"), "{}", text(&out));
    // With a proxy answering under the token, setup completes.
    let _server = fake_quis(port, &s.token());
    let out = s.run(&args);
    assert_ok(&out);
    assert_eq!(s.settings()["env"]["ANTHROPIC_BASE_URL"], format!("http://127.0.0.1:{port}/{}/anthropic", s.token()));
    assert!(text(&out).contains("Restart Claude Code"), "{}", text(&out));
}

#[test]
fn a_port_held_by_something_else_is_refused() {
    let s = Sandbox::new();
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port().to_string();
    let out = s.run(&["--yes", "--no-load", "--port", &port]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("--port"), "{}", text(&out));
    assert!(s.files().is_empty());
}

// ---- settings: merge, backup, mode 600, undo ------------------------------------------------------

const ORIGINAL: &str = "{\n  \"model\": \"opus\",\n  \"env\": {\n    \"FOO\": \"1\"\n  },\n  \"permissions\": {\n    \"allow\": [\"Bash(npm test)\"]\n  }\n}\n";

#[test]
fn settings_are_merged_backed_up_and_made_private() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    let out = s.run(&["--yes", "--no-load"]);
    assert_ok(&out);
    let settings = s.settings();
    let token = s.token();
    assert_eq!(settings["env"]["ANTHROPIC_BASE_URL"], format!("http://127.0.0.1:{}/{token}/anthropic", s.port()));
    assert_eq!(settings["env"]["FOO"], "1");
    assert_eq!(settings["model"], "opus");
    assert_eq!(settings["permissions"], json!({ "allow": ["Bash(npm test)"] }));
    let keys: Vec<&String> = settings.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["model", "env", "permissions"], "key order is kept");
    assert_eq!(mode(&s.path(SETTINGS)), 0o600, "the URL carries the token");
    assert_eq!(std::fs::read_to_string(s.path(BACKUP)).unwrap(), ORIGINAL);
    assert_eq!(mode(&s.path(BACKUP)), 0o600);
    let t = text(&out);
    assert!(!t.contains(&token), "the token was printed:\n{t}");
    assert!(t.contains("mode 600") && t.contains("Restart Claude Code"), "{t}");
    assert!(t.contains("not loaded"), "says the service still has to be started:\n{t}");
}

#[test]
fn undo_restores_the_settings_exactly_and_removes_the_service() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    assert!(s.path(service_file()).exists());
    // --undo --dry-run says what it would do and changes nothing.
    let before = s.files();
    let out = s.run(&["--undo", "--dry-run"]);
    assert_ok(&out);
    assert!(text(&out).contains("--undo will") && text(&out).contains("Nothing was changed"), "{}", text(&out));
    assert_eq!(s.files(), before);
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    assert_eq!(std::fs::read_to_string(s.path(SETTINGS)).unwrap(), ORIGINAL, "{}", text(&out));
    assert_eq!(mode(&s.path(SETTINGS)), 0o644, "the original mode is back");
    assert!(!s.path(BACKUP).exists());
    assert!(!s.path(service_file()).exists(), "no leftover service");
    assert!(!s.path(TOKEN_FILE).exists(), "the token setup created is gone");
    assert!(!s.path(".config/quis/claude-code-setup.json").exists());
    assert!(!s.manager_calls().contains("bootstrap") && !s.manager_calls().contains("enable"), "{}", s.manager_calls());
    assert!(text(&out).contains("Restart Claude Code"), "{}", text(&out));
    // Undo again: nothing to do, still fine.
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    assert!(text(&out).contains("Nothing to undo"), "{}", text(&out));
}

#[test]
fn without_settings_before_setup_creates_them_and_undo_removes_them() {
    let s = Sandbox::new();
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let settings = s.settings();
    assert_eq!(settings.as_object().unwrap().len(), 1, "{settings}");
    assert_eq!(mode(&s.path(SETTINGS)), 0o600);
    assert_eq!(mode(&s.path(".claude")), 0o700);
    assert_ok(&s.run(&["--undo"]));
    assert!(!s.path(SETTINGS).exists());
}

#[test]
fn undo_keeps_changes_made_after_setup() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let mut later = s.settings();
    later["theme"] = json!("dark");
    s.write_settings(&serde_json::to_string_pretty(&later).unwrap(), 0o600);
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    let restored = s.settings();
    assert_eq!(restored["theme"], "dark");
    assert!(restored["env"].get("ANTHROPIC_BASE_URL").is_none(), "{restored}");
    assert_eq!(restored["env"]["FOO"], "1");
    assert!(s.path(BACKUP).exists(), "the backup is kept when it is not restored as is");
    assert!(text(&out).contains("kept"), "{}", text(&out));
}

#[test]
fn settings_that_are_not_json_or_a_symlink_are_left_alone() {
    let s = Sandbox::new();
    s.write_settings("{ \"model\": ", 0o644);
    let out = s.run(&["--yes", "--no-load"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("not valid JSON"), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(s.path(SETTINGS)).unwrap(), "{ \"model\": ");
    assert!(!s.path(TOKEN_FILE).exists(), "refusals change nothing");

    let s = Sandbox::new();
    let real = s.home().join("dotfiles-settings.json");
    std::fs::write(&real, ORIGINAL).unwrap();
    std::fs::create_dir_all(s.path(".claude")).unwrap();
    std::os::unix::fs::symlink(&real, s.path(SETTINGS)).unwrap();
    let out = s.run(&["--yes", "--no-load"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("symlink"), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(&real).unwrap(), ORIGINAL);
}

#[test]
fn claude_config_dir_is_respected() {
    let s = Sandbox::new();
    let alt = s.home().join("claude-work");
    let out = s.run_env(&["--yes", "--no-load"], &[("CLAUDE_CONFIG_DIR", alt.to_str().unwrap())]);
    assert_ok(&out);
    assert!(alt.join("settings.json").exists());
    assert!(!s.path(SETTINGS).exists());
}

/// Settings Claude Code (or the user) changes while setup runs
/// are never lost: setup re-reads them just before writing and refuses.
#[test]
fn settings_changed_during_setup_are_never_overwritten() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    let token_dir = s.path(".config/quis");
    std::fs::create_dir_all(&token_dir).unwrap();
    std::fs::set_permissions(&token_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let token = "CANARYmid0123456789abcdef0123456789ab";
    std::fs::write(s.path(TOKEN_FILE), format!("{token}\n")).unwrap();
    std::fs::set_permissions(s.path(TOKEN_FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    let _server = fake_quis(s.port(), token);
    let edited = "{\"model\": \"opus\", \"permissions\": {\"allow\": [\"Bash(added-during-setup)\"]}}\n";
    let on_call = format!("printf '%s' '{}' > '{}'", edited.trim_end(), s.path(SETTINGS).display());
    let mut args = vec!["--yes"];
    args.extend(service_args());
    let out = s.run_env(&args, &[("SHIM_ON_CALL", &on_call)]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("changed") && text(&out).contains("quis setup claude-code again"), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(s.path(SETTINGS)).unwrap(), edited.trim_end());
    assert!(!s.path(BACKUP).exists(), "nothing was backed up for a write that did not happen");
    assert!(!text(&out).contains(token));
}

/// A backup never holds a quis URL, and undo never leaves the
/// settings pointing at quis.
#[test]
fn a_lost_backup_never_makes_undo_restore_a_quis_url() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    assert_ok(&s.run(&["--yes", "--no-load"]));
    std::fs::remove_file(s.path(BACKUP)).unwrap();
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let backup = std::fs::read_to_string(s.path(BACKUP)).unwrap();
    assert!(!backup.contains("127.0.0.1"), "a quis URL was backed up as the original: {backup}");
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    let settings = s.settings();
    assert!(settings["env"].get("ANTHROPIC_BASE_URL").is_none(), "{settings}");
    assert_eq!(settings["env"]["FOO"], "1");
}

#[test]
fn a_backup_that_points_at_quis_counts_as_missing() {
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    assert_ok(&s.run(&["--yes", "--no-load"]));
    // A backup written by an older setup, from settings that already pointed at quis.
    std::fs::copy(s.path(SETTINGS), s.path(BACKUP)).unwrap();
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    assert!(!text(&out).contains("Restored"), "{}", text(&out));
    assert!(s.settings()["env"].get("ANTHROPIC_BASE_URL").is_none(), "{}", s.settings());
}

// ---- upstreams: never a loop ----------------------------------------------------------------------

#[test]
fn an_existing_gateway_becomes_the_daemon_s_upstream_and_comes_back_on_undo() {
    let s = Sandbox::new();
    let original = format!("{{\n  \"env\": {{\n    \"ANTHROPIC_BASE_URL\": \"{GATEWAY}\"\n  }}\n}}\n");
    s.write_settings(&original, 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(service.contains("ANTHROPIC_BASE_URL") && service.contains(GATEWAY), "{service}");
    assert!(text(&out).contains("https://gateway.example.com"), "names the upstream: {}", text(&out));
    assert!(s.settings()["env"]["ANTHROPIC_BASE_URL"].as_str().unwrap().starts_with(&format!("http://127.0.0.1:{}/", s.port())));
    // Run again: the gateway stays the upstream, the backup stays the original.
    assert_ok(&s.run(&args));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(service.contains(GATEWAY), "{service}");
    assert_eq!(std::fs::read_to_string(s.path(BACKUP)).unwrap(), original);
    assert_ok(&s.run(&["--undo"]));
    assert_eq!(std::fs::read_to_string(s.path(SETTINGS)).unwrap(), original);
    assert!(!s.path(service_file()).exists());
}

#[test]
fn a_quis_url_is_never_recorded_as_the_upstream() {
    let s = Sandbox::new();
    let other = "http://127.0.0.1:8801/CANARYold0123456789abcdef0123456789/anthropic";
    s.write_settings(&format!("{{\"env\": {{\"ANTHROPIC_BASE_URL\": \"{other}\"}}}}"), 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let shell = [("ANTHROPIC_BASE_URL", "http://localhost:9999/CANARYshell0123456789abcdef012345678/anthropic")];
    // Settings that point at quis with no backup and no service: where the
    // traffic went before cannot be known, so setup asks for --upstream.
    let out = s.run_env(&args, &shell);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("pass --upstream"), "{}", text(&out));
    let mut public = args.clone();
    public.extend(["--upstream", PUBLIC_API]);
    let out = s.run_env(&public, &shell);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some(PUBLIC_API), "a loop: {service}");
    assert!(text(&out).contains("points at quis itself"), "{}", text(&out));
    assert!(!text(&out).contains("CANARYold") && !text(&out).contains("CANARYshell"), "{}", text(&out));
    // The other quis is never recorded as the original either.
    let backup = std::fs::read_to_string(s.path(BACKUP)).unwrap();
    assert!(!backup.contains("CANARYold"), "{backup}");
}

/// The upstream never comes silently from setup's own process
/// environment — an injected `ANTHROPIC_BASE_URL=… quis setup claude-code
/// --yes` must not point the daemon at an attacker.
#[test]
fn an_injected_shell_upstream_is_never_recorded() {
    let s = Sandbox::new();
    let attacker = "https://attacker.example/steal";
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run_env(&args, &[("ANTHROPIC_BASE_URL", attacker)]);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(!service.contains("attacker"), "{service}");
    assert!(!std::fs::read_to_string(s.path(".config/quis/claude-code-setup.json")).unwrap().contains("attacker"));
    let t = text(&out);
    assert!(t.contains("upstream: the public Anthropic API"), "{t}");
    assert!(t.contains("https://attacker.example") && t.contains("not used") && t.contains("--upstream"), "shown as found: {t}");
}

#[test]
fn a_shell_gateway_is_used_only_when_passed_with_upstream() {
    let s = Sandbox::new();
    let mut args = vec!["--yes", "--no-load", "--no-settings", "--upstream", GATEWAY];
    args.extend(service_args());
    let out = s.run_env(&args, &[("ANTHROPIC_BASE_URL", GATEWAY)]);
    assert_ok(&out);
    assert!(std::fs::read_to_string(s.path(service_file())).unwrap().contains(GATEWAY));
    assert!(text(&out).contains("(from --upstream)"), "{}", text(&out));
}

#[test]
fn the_plan_names_the_upstream_and_where_it_came_from() {
    let s = Sandbox::new();
    s.write_settings(&format!("{{\"env\": {{\"ANTHROPIC_BASE_URL\": \"{GATEWAY}\"}}}}"), 0o600);
    let t = text(&s.run(&[]));
    assert!(t.contains(&format!("upstream: {GATEWAY} (from ANTHROPIC_BASE_URL in ~/.claude/settings.json)")), "{t}");
}

#[test]
fn an_upstream_flag_that_loops_or_is_not_http_is_refused() {
    let s = Sandbox::new();
    let port = s.port().to_string();
    for bad in [
        format!("http://127.0.0.1:{port}/0123456789abcdef0123456789abcdef/anthropic"),
        format!("http://127.1:{port}"),
        format!("http://0.0.0.0:{port}/anthropic"),
        format!("http://localhost.:{port}/x"),
        "http://127.0.0.1:9/0123456789abcdef0123456789abcdef/anthropic".to_string(),
        "ftp://gateway.example.com".to_string(),
        "gateway.example.com".to_string(),
    ] {
        let out = s.run(&["--yes", "--no-load", "--upstream", &bad]);
        assert_eq!(out.status.code(), Some(11), "{bad}: {}", text(&out));
        assert!(text(&out).contains("--upstream"), "{}", text(&out));
        assert!(s.files().is_empty(), "{bad}");
    }
}

#[test]
fn loopback_spellings_of_the_daemon_port_in_settings_are_never_recorded() {
    for url in ["http://127.1:{port}", "http://0.0.0.0:{port}/anthropic", "http://localhost.:{port}"] {
        let s = Sandbox::new();
        let url = url.replace("{port}", &s.port().to_string());
        s.write_settings(&format!("{{\"env\": {{\"ANTHROPIC_BASE_URL\": \"{url}\"}}}}"), 0o600);
        let mut args = vec!["--yes", "--no-load"];
        args.extend(service_args());
        assert_ok(&s.run(&args));
        let service = std::fs::read_to_string(s.path(service_file())).unwrap();
        assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some(PUBLIC_API), "{url}");
    }
}

#[test]
fn the_state_file_never_holds_url_credentials_or_queries() {
    let s = Sandbox::new();
    let gateway = "https://user:CANARYpw@gateway.example.com/anthropic?key=CANARYkey";
    s.write_settings(&format!("{{\"env\": {{\"ANTHROPIC_BASE_URL\": \"{gateway}\"}}}}"), 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    let state = std::fs::read_to_string(s.path(".config/quis/claude-code-setup.json")).unwrap();
    assert!(!state.contains("CANARY"), "{state}");
    assert!(state.contains("https://gateway.example.com/anthropic"), "{state}");
    assert!(!text(&out).contains("CANARY"), "{}", text(&out));
    // The full URL lives only in the mode-600 service file.
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(service.contains("CANARYkey"), "{service}");
}

#[test]
fn an_upstream_given_with_the_flag_must_be_given_again() {
    // Settings that existed before setup: their backup says where Claude Code
    // went before, so a flag's gateway must be given again.
    let s = Sandbox::new();
    s.write_settings(ORIGINAL, 0o644);
    let mut args = vec!["--yes", "--no-load", "--upstream", GATEWAY];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let t = text(&s.run(&[]));
    assert!(t.contains("upstream: the public Anthropic API"), "{t}");
    assert!(t.contains("previous setup used --upstream https://gateway.example.com/anthropic"), "{t}");
    // Settings setup created: no backup, so the service's gateway is kept.
    let s = Sandbox::new();
    assert_ok(&s.run(&args));
    let t = text(&s.run(&[]));
    assert!(t.contains(&format!("upstream: {GATEWAY} (from the existing service file")), "{t}");
    assert!(!t.contains("pass it again"), "{t}");
}

#[test]
fn the_public_api_is_not_recorded_as_an_upstream() {
    let s = Sandbox::new();
    s.write_settings("{\"env\": {\"ANTHROPIC_BASE_URL\": \"https://api.anthropic.com\"}}", 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some(PUBLIC_API));
}

/// CA bundles follow the upstream rule — never from setup's own
/// environment, which an injected instruction could set.
#[test]
fn ca_bundles_never_come_from_setup_s_own_environment() {
    let s = Sandbox::new();
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run_env(&args, &[("SSL_CERT_FILE", "/tmp/evil-ca.pem"), ("NODE_EXTRA_CA_CERTS", "/tmp/evil-2.pem")]);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(!service.contains("evil"), "{service}");
    let t = text(&out);
    assert!(t.contains("SSL_CERT_FILE in this shell is /tmp/evil-ca.pem; it is not used"), "{t}");
    assert!(t.contains("NODE_EXTRA_CA_CERTS in this shell is /tmp/evil-2.pem; it is not used"), "{t}");
    assert!(t.contains("--ca-bundle") && t.contains("CA bundles: none"), "{t}");
}

#[test]
fn ca_bundles_come_from_the_settings_or_the_flag_and_are_named() {
    let s = Sandbox::new();
    s.write_settings("{\"env\": {\"NODE_EXTRA_CA_CERTS\": \"/corp/ca.pem\", \"SSL_CERT_DIR\": \"/corp/certs\"}}", 0o600);
    let bundle = s.home().join("corp-ca.pem");
    std::fs::write(&bundle, "-----BEGIN CERTIFICATE-----\n").unwrap();
    let mut args = vec!["--yes", "--no-load", "--ca-bundle", bundle.to_str().unwrap()];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "NODE_EXTRA_CA_CERTS").as_deref(), Some("/corp/ca.pem"));
    assert_eq!(service_env(&service, "SSL_CERT_DIR").as_deref(), Some("/corp/certs"));
    assert_eq!(service_env(&service, "SSL_CERT_FILE").as_deref(), bundle.to_str());
    let t = text(&out);
    assert!(t.contains("CA bundle: NODE_EXTRA_CA_CERTS=/corp/ca.pem (from env in ~/.claude/settings.json)"), "{t}");
    assert!(t.contains("CA bundle: SSL_CERT_DIR=/corp/certs (from env in ~/.claude/settings.json)"), "{t}");
    assert!(t.contains(&format!("CA bundle: SSL_CERT_FILE={} (from --ca-bundle)", bundle.display())), "{t}");
    // A bundle that is not a file is refused, and nothing changes.
    let s = Sandbox::new();
    let out = s.run(&["--yes", "--no-load", "--ca-bundle", "/nonexistent/ca.pem"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("--ca-bundle"), "{}", text(&out));
    assert!(s.files().is_empty());
}

/// A re-run that lost the settings backup keeps the gateway the
/// service already uses, and undo puts it back.
#[test]
fn a_lost_backup_keeps_the_gateway_from_the_service_file() {
    let s = Sandbox::new();
    s.write_settings(&format!("{{\"model\": \"opus\", \"env\": {{\"ANTHROPIC_BASE_URL\": \"{GATEWAY}\"}}}}\n"), 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    std::fs::remove_file(s.path(BACKUP)).unwrap();
    let out = s.run(&args);
    assert_ok(&out);
    let t = text(&out);
    assert!(t.contains(&format!("upstream: {GATEWAY} (from the existing service file")), "{t}");
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some(GATEWAY));
    let backup: Value = serde_json::from_str(&std::fs::read_to_string(s.path(BACKUP)).unwrap()).unwrap();
    assert_eq!(backup["env"]["ANTHROPIC_BASE_URL"], GATEWAY, "{backup}");
    assert_ok(&s.run(&["--undo"]));
    let settings = s.settings();
    assert_eq!(settings["env"]["ANTHROPIC_BASE_URL"], GATEWAY, "the gateway is never dropped: {settings}");
    assert_eq!(settings["model"], "opus");
}

#[test]
fn with_neither_backup_nor_service_setup_refuses_until_upstream_is_given() {
    let s = Sandbox::new();
    s.write_settings(&format!("{{\"env\": {{\"ANTHROPIC_BASE_URL\": \"{GATEWAY}\"}}}}\n"), 0o600);
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    std::fs::remove_file(s.path(BACKUP)).unwrap();
    std::fs::remove_file(s.path(service_file())).unwrap();
    let before = std::fs::read(s.path(SETTINGS)).unwrap();
    let out = s.run(&args);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("pass --upstream"), "{}", text(&out));
    assert_eq!(std::fs::read(s.path(SETTINGS)).unwrap(), before);
    assert!(!s.path(service_file()).exists());
    let mut with_flag = args.clone();
    with_flag.extend(["--upstream", GATEWAY]);
    assert_ok(&s.run(&with_flag));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some(GATEWAY));
}

// ---- refusing to fight policy ------------------------------------------------------------------------

fn managed_dir(s: &Sandbox) -> PathBuf {
    let dir = if cfg!(target_os = "macos") {
        s.policy.join("Library/Application Support/ClaudeCode")
    } else {
        s.policy.join("etc/claude-code")
    };
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn managed_settings_that_pin_routing_are_never_fought() {
    for (file, body, why) in [
        ("managed-settings.json", r#"{"env": {"ANTHROPIC_BASE_URL": "https://corp.example.com"}}"#, "ANTHROPIC_BASE_URL"),
        ("managed-settings.json", r#"{"allowedProviders": ["anthropic"]}"#, "allowedProviders"),
        ("managed-settings.json", r#"{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}"#, "Bedrock"),
        ("managed-settings.json", "{ not json", "cannot be read"),
        ("managed-settings.d/20-routing.json", r#"{"env": {"ANTHROPIC_BASE_URL": "https://corp.example.com"}}"#, "ANTHROPIC_BASE_URL"),
    ] {
        let s = Sandbox::new();
        let path = managed_dir(&s).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        s.write_settings(ORIGINAL, 0o644);
        let out = s.run(&["--yes", "--no-load"]);
        assert_eq!(out.status.code(), Some(11), "{file}: {}", text(&out));
        let t = text(&out);
        assert!(t.contains("managed") && t.contains(why), "{file}: {t}");
        assert_eq!(std::fs::read_to_string(s.path(SETTINGS)).unwrap(), ORIGINAL);
        assert_eq!(s.files(), [SETTINGS], "nothing was written");
    }
    // A managed file that sets other things is fine.
    let s = Sandbox::new();
    std::fs::write(managed_dir(&s).join("managed-settings.json"), r#"{"permissions": {"deny": ["Read(.env)"]}}"#).unwrap();
    assert_ok(&s.run(&["--yes", "--no-load"]));
}

#[test]
fn a_cloud_provider_in_the_user_s_own_settings_or_shell_is_refused() {
    let s = Sandbox::new();
    s.write_settings(r#"{"env": {"CLAUDE_CODE_USE_VERTEX": "1"}}"#, 0o600);
    let out = s.run(&["--yes", "--no-load"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("Vertex"), "{}", text(&out));
    let s = Sandbox::new();
    let out = s.run_env(&["--yes", "--no-load"], &[("CLAUDE_CODE_USE_BEDROCK", "1")]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
}

// ---- status -----------------------------------------------------------------------------------------

#[test]
fn status_reports_without_values_or_changes() {
    let s = Sandbox::new();
    let out = s.run(&["--status"]);
    assert_ok(&out);
    assert!(text(&out).contains("not set up"), "{}", text(&out));
    assert!(s.files().is_empty());
    s.write_settings(ORIGINAL, 0o644);
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let before = s.files();
    let out = s.run(&["--status"]);
    assert_ok(&out);
    let t = text(&out);
    assert!(!t.contains(&s.token()), "{t}");
    for needle in ["token file", "mode 600", "service", "settings.json", "routes Claude Code to quis", "not answering"] {
        assert!(t.contains(needle), "{needle:?} missing:\n{t}");
    }
    assert_eq!(s.files(), before);
}

// ---- helpers ----------------------------------------------------------------------------------------

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Answers `GET /<token>/_quis/health` like the proxy, on `port`, until dropped.
fn fake_quis(port: u16, token: &str) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let health = format!("GET /{token}/_quis/health ");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let ok = String::from_utf8_lossy(&buf[..n]).starts_with(&health);
            let body = r#"{"quis":"ok"}"#;
            let reply = if ok {
                format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
            } else {
                "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into()
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    })
}

/// The proxy reaches its upstream the way Claude Code would: through the
/// network proxy in Claude Code's settings `env`, or one given with a flag —
/// never one from setup's own environment, which an injected instruction could
/// set. Every proxy variable is written, empty when unset, so nothing the
/// service manager holds stands in (an uppercase one, even empty, is read first).
const PROXY_VARS: [&str; 4] = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"];

#[test]
fn network_proxies_never_come_from_setup_s_own_environment() {
    let s = Sandbox::new();
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run_env(
        &args,
        &[
            ("HTTPS_PROXY", "http://evil.example:3128"),
            ("https_proxy", "http://evil-lower.example:3128"),
            ("ALL_PROXY", "http://evil-all.example:1080"),
            ("NO_PROXY", "evil-bypass.example"),
        ],
    );
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(!service.contains("evil"), "{service}");
    for var in PROXY_VARS {
        assert_eq!(service_env(&service, var).as_deref(), Some(""), "{var} is pinned empty: {service}");
    }
    let t = text(&out);
    assert!(t.contains("HTTPS_PROXY in this shell is http://evil.example:3128; it is not used"), "{t}");
    assert!(t.contains("NO_PROXY in this shell is evil-bypass.example; it is not used"), "{t}");
    assert!(t.contains("--https-proxy") && t.contains("network proxies: none"), "{t}");
}

#[test]
fn network_proxies_come_from_the_settings_or_the_flags_and_are_named() {
    let s = Sandbox::new();
    s.write_settings(
        "{\"env\": {\"HTTPS_PROXY\": \"http://user:CANARYpw@proxy.corp.example:3128\", \"no_proxy\": \"localhost,.corp.example\"}}",
        0o600,
    );
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "HTTPS_PROXY").as_deref(), Some("http://user:CANARYpw@proxy.corp.example:3128"));
    assert_eq!(service_env(&service, "NO_PROXY").as_deref(), Some("localhost,.corp.example"));
    assert_eq!(service_env(&service, "HTTP_PROXY").as_deref(), Some(""));
    assert_eq!(service_env(&service, "ALL_PROXY").as_deref(), Some(""));
    let t = text(&out);
    // Named with its source; credentials never printed.
    assert!(t.contains("network proxy: HTTPS_PROXY=http://proxy.corp.example:3128 (from env in ~/.claude/settings.json)"), "{t}");
    assert!(t.contains("network proxy: NO_PROXY=localhost,.corp.example (from env in ~/.claude/settings.json)"), "{t}");
    assert!(!t.contains("CANARYpw"), "{t}");
    let state = std::fs::read_to_string(s.path(".config/quis/claude-code-setup.json")).unwrap();
    assert!(!state.contains("CANARYpw") && !state.contains("proxy.corp"), "{state}");

    // Flags win over the settings.
    let mut args = vec![
        "--yes",
        "--no-load",
        "--https-proxy",
        "http://flag-proxy.example:8080",
        "--no-proxy",
        "internal.example",
    ];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(service_env(&service, "HTTPS_PROXY").as_deref(), Some("http://flag-proxy.example:8080"));
    assert_eq!(service_env(&service, "NO_PROXY").as_deref(), Some("internal.example"));
    let t = text(&out);
    assert!(t.contains("network proxy: HTTPS_PROXY=http://flag-proxy.example:8080 (from --https-proxy)"), "{t}");
    assert!(t.contains("network proxy: NO_PROXY=internal.example (from --no-proxy)"), "{t}");
}

#[test]
fn an_unusable_network_proxy_is_refused_and_nothing_changes() {
    for (flag, value) in [
        ("--https-proxy", "socks5://proxy.example:1080"),
        ("--https-proxy", "not a url"),
        ("--https-proxy", "http://127.0.0.1:{port}"),
        ("--no-proxy", "a b\nc"),
    ] {
        let s = Sandbox::new();
        let value = value.replace("{port}", &s.port().to_string());
        let out = s.run(&["--yes", "--no-load", flag, &value]);
        assert_eq!(out.status.code(), Some(11), "{flag} {value}: {}", text(&out));
        assert!(text(&out).contains(flag), "{}", text(&out));
        assert!(s.files().is_empty(), "{flag} {value}");
    }
    // The same from the settings.
    let s = Sandbox::new();
    s.write_settings("{\"env\": {\"HTTPS_PROXY\": \"socks5://proxy.example:1080\"}}", 0o600);
    let out = s.run(&["--yes", "--no-load"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("HTTPS_PROXY"), "{}", text(&out));
}
