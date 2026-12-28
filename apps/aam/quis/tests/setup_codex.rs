//! `quis setup codex` (`docs/aam-plugin.md` §8.1): a user service for `quis proxy` on its own
//! port (8801), its OpenAI upstream chosen from Codex's `auth_mode` alone, and, after a backup,
//! `openai_base_url`, `[features] enable_request_compression = false` and the two switches that let quis
//! ask in Codex, in its `config.toml`. `--undo` puts the file back byte for byte when only setup's lines changed,
//! else takes out just those.
//!
//! Every test runs on a temporary HOME and a temporary CODEX_HOME, with `launchctl` and
//! `systemctl` shims first on PATH that only record their arguments: nothing is loaded into the
//! real service manager, and the real `~/.codex` is never read or touched.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PLIST: &str = "Library/LaunchAgents/app.archangelmichael.quis-proxy-codex.plist";
const UNIT: &str = ".config/systemd/user/quis-proxy-codex.service";
const TOKEN_FILE: &str = ".config/quis/codex-proxy-token";
const STATE: &str = ".config/quis/codex-setup.json";
const CHATGPT: &str = "https://chatgpt.com/backend-api/codex";
const API: &str = "https://api.openai.com/v1";

/// The current generation's config, shaped like a real one (its keys, our values).
const ORIGINAL: &str = r#"notify = ["/usr/bin/true", "turn-ended"]
model = "gpt-5.6-sol"
model_reasoning_effort = "low"

[projects."/srv/jane/app"]
trust_level = "trusted"

[plugins."browser@openai-bundled"]
enabled = true

[features]
js_repl = true

[mcp_servers.node_repl]
command = "/usr/local/bin/node-repl"
args = []
startup_timeout_sec = 30

[desktop]
conversationDetailMode = "compact"
"#;

/// ChatGPT-login auth, with tokens setup must never read out or print.
fn chatgpt_auth() -> String {
    r#"{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"eyJ.CANARY-id-token.sig","access_token":"eyJ.CANARY-access-token.sig","refresh_token":"rt-CANARY-refresh","account_id":"acct-CANARY"},"last_refresh":"2026-11-14T00:00:00Z"}"#.into()
}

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
    log: PathBuf,
    port: std::cell::Cell<u16>,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("home")).unwrap();
        std::fs::create_dir_all(dir.path().join("codex-home")).unwrap();
        Sandbox {
            log: dir.path().join("service-manager.log"),
            dir,
            port: std::cell::Cell::new(free_port()),
        }
    }

    fn port(&self) -> u16 {
        self.port.get()
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn codex_home(&self) -> PathBuf {
        self.dir.path().join("codex-home")
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.home().join(rel)
    }

    fn config(&self) -> PathBuf {
        self.codex_home().join("config.toml")
    }

    fn backup(&self) -> PathBuf {
        self.codex_home().join("config.toml.quis-backup")
    }

    fn write_config(&self, text: &str, mode: u32) {
        std::fs::write(self.config(), text).unwrap();
        std::fs::set_permissions(self.config(), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_config(&self) -> String {
        std::fs::read_to_string(self.config()).unwrap()
    }

    fn write_auth(&self, text: &str) {
        let p = self.codex_home().join("auth.json");
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    /// Run setup; when the port the sandbox chose was taken meanwhile, choose another.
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
        c.args(["setup", "codex"]).args(args);
        if ours {
            c.args(["--port", &self.port().to_string()]);
        }
        c.env_clear().env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", self.home())
            .env("CODEX_HOME", self.codex_home())
            .env("SHIM_LOG", &self.log)
            .env("QUIS_TEST_SERVICE_MANAGERS", shims())
            .env("PATH", format!("{}:/usr/bin:/bin", shims().display()));
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn manager_calls(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn token(&self) -> String {
        std::fs::read_to_string(self.path(TOKEN_FILE)).unwrap().trim().to_string()
    }

    /// Every file under HOME and CODEX_HOME, with its bytes.
    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![self.dir.path().to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p != self.log {
                    out.push((p.strip_prefix(self.dir.path()).unwrap().display().to_string(), std::fs::read(&p).unwrap()));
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

fn assert_refused(out: &Output, needle: &str) {
    assert_eq!(out.status.code(), Some(11), "{}", text(out));
    assert!(text(out).contains(needle), "{needle:?} missing:\n{}", text(out));
    assert!(text(out).contains("Nothing was changed"), "{}", text(out));
}

/// The service manager to write for: the hidden `--service` flag exists in debug builds only; a
/// release build writes the native one, which is the same.
fn service_args() -> Vec<&'static str> {
    if cfg!(debug_assertions) {
        vec!["--service", if cfg!(target_os = "macos") { "launchd" } else { "systemd" }]
    } else {
        Vec::new()
    }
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

fn shims() -> &'static Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        for tool in ["launchctl", "systemctl"] {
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Answers `GET /<token>/_quis/health` like the proxy, on `port`, until the process ends.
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

fn parsed(text: &str) -> toml::Table {
    text.parse::<toml::Table>().unwrap_or_else(|e| panic!("not TOML ({e}):\n{text}"))
}

/// What setup must leave of `original`: the same table with the two settings.
fn expected(original: &str, url: &str) -> toml::Table {
    let mut t = parsed(original);
    t.insert("openai_base_url".into(), toml::Value::String(url.into()));
    let features = t.entry("features").or_insert_with(|| toml::Value::Table(Default::default()));
    let features = features.as_table_mut().unwrap();
    features.insert("enable_request_compression".into(), toml::Value::Boolean(false));
    // Codex's own question tool, so that quis can ask, and no word at every start that it is unfinished.
    features.insert("default_mode_request_user_input".into(), toml::Value::Boolean(true));
    t.insert("suppress_unstable_features_warning".into(), toml::Value::Boolean(true));
    t
}

fn assert_no_canary(out: &Output, s: &Sandbox) {
    let t = text(out);
    assert!(!t.contains("CANARY"), "a value from auth.json was printed:\n{t}");
    if s.path(TOKEN_FILE).exists() {
        assert!(!t.contains(&s.token()), "the token was printed:\n{t}");
    }
}

// ---- the plan and consent --------------------------------------------------------------------------

#[test]
fn without_a_terminal_or_yes_it_prints_the_plan_and_changes_nothing() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let before = s.snapshot();
    let out = s.run(&[]);
    assert_ok(&out);
    let t = text(&out);
    for needle in [
        "~/.config/quis/codex-proxy-token",
        &format!("quis proxy --port {} --token-file", s.port()),
        &format!("upstream: {CHATGPT} (Codex signs in with ChatGPT: auth_mode chatgpt"),
        "config.toml",
        &format!("openai_base_url = \"http://127.0.0.1:{}/<token>/openai\"", s.port()),
        "enable_request_compression = false",
        "default_mode_request_user_input = true. Then quis can ask you, in Codex's own window, before a command sends a real password or key",
        "suppress_unstable_features_warning = true. Codex calls that switch unfinished, and would say so at every start.",
        "config.toml.quis-backup",
        "mode 600",
        "Restart Codex",
        "--undo",
        "Nothing was changed",
        "--yes",
    ] {
        assert!(t.contains(needle), "{needle:?} missing:\n{t}");
    }
    assert_no_canary(&out, &s);
    assert_eq!(s.snapshot(), before, "the plan changed a file");
    assert_eq!(s.manager_calls(), "");
}

#[test]
fn dry_run_with_yes_still_changes_nothing() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o644);
    s.write_auth(&chatgpt_auth());
    let before = s.snapshot();
    assert_ok(&s.run(&["--yes", "--dry-run"]));
    assert_eq!(s.snapshot(), before);
    assert_eq!(s.manager_calls(), "");
}

// ---- the upstream: from auth_mode alone -------------------------------------------------------------

#[test]
fn the_upstream_follows_auth_mode() {
    for (auth, upstream, source) in [
        (chatgpt_auth(), CHATGPT, "auth_mode chatgpt"),
        (r#"{"auth_mode":"apikey","OPENAI_API_KEY":"sk-test-CANARY-key"}"#.to_string(), API, "auth_mode apikey"),
    ] {
        let s = Sandbox::new();
        s.write_auth(&auth);
        let mut args = vec!["--yes", "--no-load"];
        args.extend(service_args());
        let out = s.run(&args);
        assert_ok(&out);
        assert!(text(&out).contains(source), "{}", text(&out));
        assert_no_canary(&out, &s);
        let service = std::fs::read_to_string(s.path(service_file())).unwrap();
        assert_eq!(service_env(&service, "OPENAI_BASE_URL").as_deref(), Some(upstream), "{service}");
        assert_eq!(service_env(&service, "ANTHROPIC_BASE_URL").as_deref(), Some("https://api.anthropic.com"));
        assert!(!service.contains("CANARY"), "{service}");
        let state = std::fs::read_to_string(s.path(STATE)).unwrap();
        assert!(!state.contains("CANARY") && !state.contains(&s.token()), "{state}");
    }
}

/// Without a readable `auth_mode` setup cannot tell where Codex's model traffic goes: it refuses
/// unless `--upstream` says.
#[test]
fn an_unknown_sign_in_is_refused_unless_upstream_is_given() {
    for auth in [
        None,
        Some(r#"{"OPENAI_API_KEY":"sk-test-CANARY-key"}"#),
        Some(r#"{"auth_mode":"bedrockApiKey"}"#),
        Some("not json CANARY"),
    ] {
        let s = Sandbox::new();
        if let Some(a) = auth {
            s.write_auth(a);
        }
        s.write_config(ORIGINAL, 0o600);
        let before = s.snapshot();
        let out = s.run(&["--yes", "--no-load"]);
        assert_refused(&out, "--upstream");
        assert_no_canary(&out, &s);
        assert_eq!(s.snapshot(), before, "{auth:?}");
        let out = s.run(&["--yes", "--no-load", "--upstream", "https://gateway.example.com/v1"]);
        assert_ok(&out);
        assert!(text(&out).contains("upstream: https://gateway.example.com/v1 (from --upstream)"), "{}", text(&out));
    }
}

#[test]
fn an_upstream_that_reaches_quis_is_refused() {
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    let port = s.port().to_string();
    for bad in [
        format!("http://127.0.0.1:{port}"),
        "http://127.0.0.1:9/0123456789abcdef0123456789abcdef/openai".to_string(),
        "not a url".to_string(),
    ] {
        let out = s.run(&["--yes", "--no-load", "--port", &port, "--upstream", &bad]);
        assert_refused(&out, "--upstream");
    }
    assert!(!s.path(TOKEN_FILE).exists());
}

// ---- the config: edited after a backup, undone byte for byte -----------------------------------------

#[test]
fn the_config_gets_setups_settings_after_a_backup_and_becomes_private() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o644);
    s.write_auth(&chatgpt_auth());
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    assert_no_canary(&out, &s);
    let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
    let now = s.read_config();
    assert_eq!(parsed(&now), expected(ORIGINAL, &url), "only setup's settings changed:\n{now}");
    // TOML: the top-level key comes before any table.
    let first_table = now.lines().position(|l| l.trim_start().starts_with('[')).unwrap();
    let key = now.lines().position(|l| l.starts_with("openai_base_url")).unwrap();
    assert!(key < first_table, "{now}");
    // Every original line is still there, in order.
    let kept: Vec<&str> = now.lines().filter(|l| !l.contains("quis setup codex")).collect();
    assert_eq!(kept, ORIGINAL.lines().collect::<Vec<_>>(), "{now}");
    assert_eq!(mode(&s.config()), 0o600, "the URL carries the token");
    assert_eq!(std::fs::read_to_string(s.backup()).unwrap(), ORIGINAL);
    assert_eq!(mode(&s.backup()), 0o600);
    // The service: its own label, port, token file and log; the token only in its file.
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert_eq!(mode(&s.path(service_file())), 0o600);
    assert!(service.contains(&s.path(TOKEN_FILE).display().to_string()) && service.contains(&s.port().to_string()), "{service}");
    assert!(!service.contains(&s.token()), "{service}");
    if cfg!(target_os = "macos") {
        assert!(service.contains("<string>app.archangelmichael.quis-proxy-codex</string>"), "{service}");
        assert!(service.contains("Library/Logs/quis/proxy-codex.log"), "{service}");
        assert!(service.contains("quis: its proxy for Codex, written by `quis setup codex`"), "{service}");
    }
    assert_eq!(mode(&s.path(TOKEN_FILE)), 0o600);
    assert_eq!(s.manager_calls(), "", "--no-load");
    assert!(text(&out).contains("Restart Codex"), "{}", text(&out));
    // A re-run changes nothing more and keeps the first backup.
    assert_ok(&s.run(&args));
    assert_eq!(s.read_config(), now);
    assert_eq!(std::fs::read_to_string(s.backup()).unwrap(), ORIGINAL);
}

#[test]
fn undo_restores_the_config_byte_for_byte_and_removes_the_rest() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o644);
    s.write_auth(&chatgpt_auth());
    let before = s.snapshot();
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let during = s.snapshot();
    let out = s.run(&["--undo", "--dry-run"]);
    assert_ok(&out);
    assert!(text(&out).contains("--undo will") && text(&out).contains("Nothing was changed"), "{}", text(&out));
    assert_eq!(s.snapshot(), during);
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    assert_eq!(s.read_config(), ORIGINAL);
    assert_eq!(mode(&s.config()), 0o644, "the original mode is back");
    assert_eq!(s.snapshot(), before, "everything setup wrote is gone:\n{}", text(&out));
    assert!(text(&out).contains("Restart Codex"), "{}", text(&out));
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    assert!(text(&out).contains("Nothing to undo"), "{}", text(&out));
}

#[test]
fn undo_after_later_edits_takes_out_only_setup_s_lines() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    // Codex (or the user) edits the file afterwards.
    let edited = format!("{}\n[profiles.fast]\nmodel = \"gpt-5.6-luna\"\n", s.read_config());
    std::fs::write(s.config(), &edited).unwrap();
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    let now = s.read_config();
    assert_eq!(now, format!("{ORIGINAL}\n[profiles.fast]\nmodel = \"gpt-5.6-luna\"\n"), "{}", text(&out));
    assert!(text(&out).contains("kept"), "{}", text(&out));
}

#[test]
fn an_existing_compression_setting_is_replaced_and_restored() {
    let original = ORIGINAL.replace("js_repl = true\n", "js_repl = true\nenable_request_compression = true # mine\n");
    let s = Sandbox::new();
    s.write_config(&original, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
    assert_eq!(parsed(&s.read_config()), expected(&original, &url));
    assert_ok(&s.run(&["--undo"]));
    assert_eq!(s.read_config(), original);
    // Already off: left as it is.
    let off = ORIGINAL.replace("js_repl = true\n", "js_repl = true\nenable_request_compression = false\n");
    let s = Sandbox::new();
    s.write_config(&off, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    assert!(s.read_config().contains("\nenable_request_compression = false\n"), "{}", s.read_config());
    assert_eq!(s.read_config().matches("enable_request_compression").count(), 1);
    assert_ok(&s.run(&["--undo"]));
    assert_eq!(s.read_config(), off);
}

#[test]
fn without_a_features_table_one_is_added_and_undo_removes_it() {
    let original = "model = \"gpt-5.6-sol\"\n\n[desktop]\nconversationDetailMode = \"compact\"";
    let s = Sandbox::new();
    s.write_config(original, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
    assert_eq!(parsed(&s.read_config()), expected(original, &url));
    assert_ok(&s.run(&["--undo"]));
    assert_eq!(s.read_config(), original, "no trailing newline before, none after");
}

#[test]
fn without_a_config_setup_creates_one_and_undo_removes_it() {
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
    assert_eq!(parsed(&s.read_config()), expected("", &url));
    assert_eq!(mode(&s.config()), 0o600);
    assert!(!s.backup().exists(), "nothing to back up");
    assert_ok(&s.run(&["--undo"]));
    assert!(!s.config().exists());
}

#[test]
fn another_base_url_is_kept_unless_upstream_names_it() {
    let original = format!("openai_base_url = \"https://gateway.example.com/v1\"\n{ORIGINAL}");
    let s = Sandbox::new();
    s.write_config(&original, 0o600);
    s.write_auth(&chatgpt_auth());
    let before = s.snapshot();
    let out = s.run(&["--yes", "--no-load"]);
    assert_refused(&out, "https://gateway.example.com");
    assert_eq!(s.snapshot(), before);
    let out = s.run(&["--yes", "--no-load", "--upstream", "https://gateway.example.com/v1"]);
    assert_ok(&out);
    let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
    assert_eq!(parsed(&s.read_config()), expected(&original, &url));
    assert_ok(&s.run(&["--undo"]));
    assert_eq!(s.read_config(), original);
}

#[test]
fn shapes_setup_cannot_edit_safely_are_refused() {
    for (config, needle) in [
        (format!("model_provider = \"ollama\"\n{ORIGINAL}"), "model_provider"),
        ("features = { js_repl = true }\n".to_string(), "config.toml"),
        ("features.js_repl = true\n".to_string(), "config.toml"),
        ("model = \"unterminated\n".to_string(), "not valid TOML"),
    ] {
        let s = Sandbox::new();
        s.write_config(&config, 0o600);
        s.write_auth(&chatgpt_auth());
        let before = s.snapshot();
        let out = s.run(&["--yes", "--no-load"]);
        assert_refused(&out, needle);
        assert_eq!(s.snapshot(), before, "{config}");
    }
    // A symlinked config is not followed.
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    let real = s.dir.path().join("elsewhere.toml");
    std::fs::write(&real, ORIGINAL).unwrap();
    std::os::unix::fs::symlink(&real, s.config()).unwrap();
    let out = s.run(&["--yes", "--no-load"]);
    assert_refused(&out, "symlink");
    assert_eq!(std::fs::read_to_string(&real).unwrap(), ORIGINAL);
}

#[test]
fn a_port_held_by_something_else_is_refused() {
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port().to_string();
    let out = s.run(&["--yes", "--no-load", "--port", &port]);
    assert_refused(&out, "--port");
    assert!(!s.path(TOKEN_FILE).exists());
}

/// Loading waits for the proxy to answer under its token before the config points Codex at it;
/// a config changed meanwhile is never overwritten.
#[test]
fn the_config_waits_for_a_healthy_proxy_and_is_never_overwritten() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let port = free_port().to_string();
    let mut args = vec!["--yes", "--port", &port];
    args.extend(service_args());
    let out = s.run(&args);
    assert_eq!(out.status.code(), Some(17), "{}", text(&out));
    assert!(text(&out).contains("did not answer"), "{}", text(&out));
    assert_eq!(s.read_config(), ORIGINAL, "the config waits for a proxy that answers");
    let calls = s.manager_calls();
    assert!(calls.contains("quis-proxy-codex") && !calls.contains(&s.token()), "{calls}");
    let _server = fake_quis(port.parse().unwrap(), &s.token());
    // Edited while the service loads: left as it is.
    let edited = "model = \"edited-during-setup\"\n";
    let on_call = format!("printf '%s' '{}' > '{}'", edited.trim_end(), s.config().display());
    let out = s.run_env(&args, &[("SHIM_ON_CALL", &on_call)]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("changed"), "{}", text(&out));
    assert_eq!(s.read_config(), edited.trim_end());
    // Unchanged: setup completes.
    s.write_config(ORIGINAL, 0o600);
    let out = s.run(&args);
    assert_ok(&out);
    let url = format!("http://127.0.0.1:{port}/{}/openai", s.token());
    assert_eq!(parsed(&s.read_config()), expected(ORIGINAL, &url));
    assert!(text(&out).contains("answers"), "{}", text(&out));
}

// ---- status -----------------------------------------------------------------------------------------

#[test]
fn status_reports_without_values_or_changes() {
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    let out = s.run(&["--status"]);
    assert_ok(&out);
    assert!(text(&out).contains("not set up"), "{}", text(&out));
    s.write_config(ORIGINAL, 0o600);
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let before = s.snapshot();
    let out = s.run(&["--status"]);
    assert_ok(&out);
    let t = text(&out);
    assert_no_canary(&out, &s);
    for needle in [
        "token file",
        "mode 600",
        "service",
        "not answering",
        "routes Codex to quis",
        "request compression: off",
        "questions: quis can ask you in Codex before a command sends a real password or key",
        "auth_mode chatgpt",
        CHATGPT,
    ] {
        assert!(t.contains(needle), "{needle:?} missing:\n{t}");
    }
    assert_eq!(s.snapshot(), before);
}

/// Setup's own environment never chooses the upstream, a CA bundle or a network proxy.
#[test]
fn setup_s_own_environment_is_shown_and_never_used() {
    let s = Sandbox::new();
    s.write_auth(&chatgpt_auth());
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    let out = s.run_env(
        &args,
        &[
            ("OPENAI_BASE_URL", "https://evil.example/v1"),
            ("HTTPS_PROXY", "http://evil-proxy.example:3128"),
            ("SSL_CERT_FILE", "/tmp/evil.pem"),
        ],
    );
    assert_ok(&out);
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(!service.contains("evil"), "{service}");
    assert_eq!(service_env(&service, "OPENAI_BASE_URL").as_deref(), Some(CHATGPT));
    for var in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"] {
        assert_eq!(service_env(&service, var).as_deref(), Some(""), "{var}: {service}");
    }
    let t = text(&out);
    assert!(t.contains("OPENAI_BASE_URL in this shell") && t.contains("it is not used"), "{t}");
    assert!(t.contains("HTTPS_PROXY in this shell"), "{t}");
}

// ---- undo of a features table, --no-apps, the refused tools ---------------------------------------

/// A `[features]` table setup created keeps its header on undo when keys were added under it
/// since (Codex's own `set_feature_enabled` writes there): nothing moves into another table.
#[test]
fn undo_keeps_a_features_table_setup_created_once_keys_follow() {
    let original = "model = \"gpt-5.6-sol\"\n\n[desktop]\nconversationDetailMode = \"compact\"\n";
    let s = Sandbox::new();
    s.write_config(original, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load"]));
    std::fs::write(s.config(), format!("{}multi_agent_v2 = true\n", s.read_config())).unwrap();
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    let mut want = parsed(original);
    let mut features = toml::Table::new();
    features.insert("multi_agent_v2".into(), toml::Value::Boolean(true));
    want.insert("features".into(), toml::Value::Table(features));
    assert_eq!(parsed(&s.read_config()), want, "{}", s.read_config());
    assert!(!s.read_config().contains("quis setup codex"), "{}", s.read_config());
}

/// Undo checks what it would write by parsing; a config it can't take setup's lines out of
/// safely (here, no longer valid TOML) is left alone, with the fix, and nothing else is undone.
#[test]
fn undo_refuses_a_config_it_cannot_take_its_lines_out_of_safely() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let broken = format!("{}[features]\nagain = 1\n", s.read_config());
    std::fs::write(s.config(), &broken).unwrap();
    let before = s.snapshot();
    let out = s.run(&["--undo"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    assert!(text(&out).contains("by hand") && text(&out).contains("openai_base_url"), "{}", text(&out));
    assert_eq!(s.snapshot(), before, "nothing was undone");
}

/// §4: `--no-apps` also writes `[features] apps = false` (Codex then registers no ChatGPT apps:
/// the full fix for code mode), marked and undone byte for byte; without it, apps are left alone.
#[test]
fn no_apps_writes_apps_false_and_undo_takes_it_out() {
    for (original, existing) in [
        (ORIGINAL.to_string(), false),
        ("model = \"gpt-5.6-sol\"\n".to_string(), false),
        (ORIGINAL.replace("js_repl = true\n", "js_repl = true\napps = true\n"), true),
    ] {
        let s = Sandbox::new();
        s.write_config(&original, 0o600);
        s.write_auth(&chatgpt_auth());
        let out = s.run(&["--yes", "--no-load", "--no-apps"]);
        assert_ok(&out);
        assert!(text(&out).contains("apps = false"), "{}", text(&out));
        let url = format!("http://127.0.0.1:{}/{}/openai", s.port(), s.token());
        let mut want = expected(&original, &url);
        want["features"].as_table_mut().unwrap().insert("apps".into(), toml::Value::Boolean(false));
        assert_eq!(parsed(&s.read_config()), want, "{}", s.read_config());
        assert_eq!(s.read_config().lines().filter(|l| l.starts_with("apps")).count(), 1, "{}", s.read_config());
        let status = text(&s.run(&["--status"]));
        assert!(status.contains("ChatGPT apps: off"), "{status}");
        assert_ok(&s.run(&["--undo"]));
        assert_eq!(s.read_config(), original, "existing apps line: {existing}");
    }
    // Without the flag: apps stay as they are, and the plan and status say what that means.
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let out = s.run(&["--yes", "--no-load"]);
    assert_ok(&out);
    assert!(!s.read_config().contains("apps ="), "{}", s.read_config());
    assert!(text(&out).contains("--no-apps"), "{}", text(&out));
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("ChatGPT apps: on"), "{status}");
}

/// The plan and `--status` say that Codex's web search and image generation are refused,
/// and warn when MCP namespaces lose their prefix (`non_prefixed_mcp_tool_names`), so that
/// `judge_tools: mcp` can't see them.
#[test]
fn the_plan_and_status_name_the_refused_tools_and_unprefixed_mcp_names() {
    let s = Sandbox::new();
    s.write_config(&ORIGINAL.replace("js_repl = true\n", "js_repl = true\nnon_prefixed_mcp_tool_names = true\n"), 0o600);
    s.write_auth(&chatgpt_auth());
    let plan = text(&s.run(&["--dry-run"]));
    for needle in ["web search and image generation", "non_prefixed_mcp_tool_names"] {
        assert!(plan.contains(needle), "{needle:?} missing:\n{plan}");
    }
    assert_ok(&s.run(&["--yes", "--no-load"]));
    let status = text(&s.run(&["--status"]));
    for needle in ["web search and image generation: refused", "non_prefixed_mcp_tool_names"] {
        assert!(status.contains(needle), "{needle:?} missing:\n{status}");
    }
}

/// A flag line setup wrote that Codex (`codex features enable apps`) or the user later set to
/// another value is the user's now: undo keeps it, unmarked, says so, and the result parses.
#[test]
fn undo_keeps_a_setup_flag_whose_value_changed_since() {
    // With the user's own [features] table, and with one setup created (the real
    // `codex features enable apps` on the latter left only the changed line under setup's header).
    for original in [ORIGINAL, "model = \"gpt-5.6-sol\"\n\n[desktop]\nconversationDetailMode = \"compact\"\n"] {
    let s = Sandbox::new();
    s.write_config(original, 0o600);
    s.write_auth(&chatgpt_auth());
    assert_ok(&s.run(&["--yes", "--no-load", "--no-apps"]));
    let edited = s
        .read_config()
        .replace("apps = false # added by quis setup codex", "apps = true # added by quis setup codex")
        .replace("enable_request_compression = false # added by quis setup codex", "enable_request_compression = true # added by quis setup codex");
    assert_ne!(edited, s.read_config());
    std::fs::write(s.config(), &edited).unwrap();
    let out = s.run(&["--undo"]);
    assert_ok(&out);
    let after = s.read_config();
    let t = parsed(&after);
    assert_eq!(t["features"]["apps"].as_bool(), Some(true), "{after}");
    assert_eq!(t["features"]["enable_request_compression"].as_bool(), Some(true), "{after}");
    assert!(t.get("openai_base_url").is_none(), "{after}");
    assert!(!after.contains("quis setup codex"), "{after}");
    let mut want = parsed(original);
    let features = want.entry("features").or_insert_with(|| toml::Value::Table(Default::default()));
    features.as_table_mut().unwrap().insert("apps".into(), toml::Value::Boolean(true));
    features.as_table_mut().unwrap().insert("enable_request_compression".into(), toml::Value::Boolean(true));
    assert_eq!(t, want);
    let msg = text(&out);
    assert!(msg.contains("apps = true") && msg.contains("kept"), "{msg}");
    }
}

/// `--no-apps` also tells the proxy that apps are off (`--codex-apps-off` in the service's
/// arguments), recorded so `--status` shows it; a run without it, and `--undo`, take it away.
#[test]
fn no_apps_tells_the_proxy_that_apps_are_off() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let mut args = vec!["--yes", "--no-load", "--no-apps"];
    args.extend(service_args());
    let out = s.run(&args);
    assert_ok(&out);
    assert!(text(&out).contains("--codex-apps-off"), "{}", text(&out));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(service.contains("--codex-apps-off"), "{service}");
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("apps known off"), "{status}");
    // Without --no-apps: the flag goes.
    let mut args = vec!["--yes", "--no-load"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(!service.contains("--codex-apps-off"), "{service}");
    assert!(!text(&s.run(&["--status"])).contains("apps known off"));
    // And undo takes the service (and the flag) away.
    let mut args = vec!["--yes", "--no-load", "--no-apps"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    assert_ok(&s.run(&["--undo"]));
    assert!(!s.path(service_file()).exists());
}

/// `--no-apps` hands the proxy Codex's config path (`--codex-config`), so the proxy can tell when
/// apps come back on. `--status` warns when the config no longer sets `apps = false`, when a
/// profile turns apps on (one in the file, or a `<name>.config.toml` that `codex -p <name>` layers
/// on top), and when the service predates `--codex-config`.
#[test]
fn status_warns_when_apps_come_back_on_and_the_service_watches_the_config() {
    let s = Sandbox::new();
    s.write_config(ORIGINAL, 0o600);
    s.write_auth(&chatgpt_auth());
    let mut args = vec!["--yes", "--no-load", "--no-apps"];
    args.extend(service_args());
    assert_ok(&s.run(&args));
    let service = std::fs::read_to_string(s.path(service_file())).unwrap();
    assert!(service.contains("--codex-config"), "{service}");
    assert!(service.contains(&s.config().display().to_string()), "{service}");
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("apps known off") && !status.contains("Warning"), "{status}");

    // `codex features enable apps` or a hand edit: apps = true.
    let config = s.read_config();
    s.write_config(&config.replace("apps = false", "apps = true"), 0o600);
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("no longer sets apps = false"), "{status}");
    s.write_config(&config, 0o600);

    // A profile file Codex layers on top with `-p work`.
    std::fs::write(s.codex_home().join("work.config.toml"), "[features]\napps = true\n").unwrap();
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("profile work turns apps on"), "{status}");
    std::fs::remove_file(s.codex_home().join("work.config.toml")).unwrap();

    // A service written before --codex-config.
    let path = s.path(service_file());
    let service = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, service.replace("--codex-config", "--codex-other")).unwrap();
    let status = text(&s.run(&["--status"]));
    assert!(status.contains("does not watch Codex's config"), "{status}");
}
