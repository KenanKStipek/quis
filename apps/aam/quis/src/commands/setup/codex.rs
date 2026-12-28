//! `quis setup codex` (`docs/aam-plugin.md` §8.1): route current Codex (the Rust `codex`, 0.148)
//! through a `quis proxy` user service of its own, in the user's own files only.
//!
//! 1. A session token in `~/.config/quis/codex-proxy-token` (folder 700, file 600).
//! 2. A user service running `quis proxy --port <n> --token-file <file>` (default port 8801, so it
//!    sits beside `quis setup claude-code`'s on 8800), loaded only with consent. Its OpenAI upstream
//!    comes from Codex's `auth_mode` alone (`$CODEX_HOME/auth.json`, read for that one field):
//!    ChatGPT's Codex backend for a ChatGPT login, the public API for an API key; or from an
//!    explicit `--upstream`. Never from setup's own environment, which an injected instruction
//!    could set.
//! 3. Once the proxy answers under its token, and with consent: in `$CODEX_HOME/config.toml`
//!    (default `~/.codex`), after a backup, a top-level `openai_base_url` pointing at the proxy and
//!    `[features] enable_request_compression = false` (quis cannot check a compressed body); and
//!    `[features] default_mode_request_user_input = true`, so that quis can have Codex ask the person
//!    before a real password or key leaves in a command (`aam_core::asking`), with a top-level
//!    `suppress_unstable_features_warning = true`, since Codex calls that switch unfinished at every start. The
//!    file becomes mode 600, since the URL carries the token. Each line setup writes is marked, so
//!    `--undo` can put the file back byte for byte when nothing else changed, and otherwise take out
//!    just those lines.
//!
//! The token is never printed, put in an argument, or written anywhere but its file and the
//! config the user agreed to.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{ask, create_token, origin, service, settings, shown_proxy, touch_private, unusable_upstream, write_private, Kind};
use super::{CA_VARS, PROXY_VARS, VERIFY};
use crate::routing;

pub const DEFAULT_PORT: u16 = 8801;
/// The `quis proxy` flag `--no-apps` puts in the service: Codex's ChatGPT apps are known off.
const APPS_OFF_FLAG: &str = "--codex-apps-off";
/// With it, Codex's config path: the proxy keeps apps known off only while the file says so.
const CONFIG_FLAG: &str = "--codex-config";
/// What turns apps on for one run without changing the config: quis can't see these.
const PER_RUN: &str = "Codex can still turn apps on for one run without changing the config (codex --enable apps, \
    -c features.apps=true, or -p <profile> with a <profile>.config.toml that enables them); quis can't see that, and \
    then trusts the setup: the codex_apps mention guard has not been verified with real connectors";
/// Codex's `[features] non_prefixed_mcp_tool_names`, as the plan and `--status` name it.
const NON_PREFIXED: &str = "non_prefixed_mcp_tool_names is on in Codex's config: MCP servers' tools come without the \
                            mcp__ prefix, so judge_tools: mcp can't tell them from Codex's own and checks none of their \
                            descriptions (ChatGPT apps' still count). Turn it off, or set judge_tools: all.";
/// What quis refuses of Codex's traffic besides the model calls.
const REFUSED_TOOLS: &str = "Codex's web search and image generation go to /alpha/search and the images API through \
                             the same base URL; quis refuses them (403), so those tools don't work.";

/// Whether Codex's config turns `non_prefixed_mcp_tool_names` on.
fn non_prefixed_mcp(t: &toml::Table) -> bool {
    t.get("features").and_then(|f| f.get("non_prefixed_mcp_tool_names")).and_then(|v| v.as_bool()) == Some(true)
}
/// The OpenAI upstream for a ChatGPT login: ChatGPT's Codex backend, where Codex sends its model
/// traffic (`openai_base_url` replaces it; Codex appends `/responses`, `/models`).
pub const CHATGPT_BACKEND: &str = "https://chatgpt.com/backend-api/codex";
/// The OpenAI upstream for an API key.
pub const OPENAI_API: &str = "https://api.openai.com/v1";
const ANTHROPIC_API: &str = "https://api.anthropic.com";
/// The end of every line setup adds.
const MARK: &str = "# added by quis setup codex";
/// Between the line setup writes and the line it stands in for.
const REPLACED: &str = "# quis setup codex replaced: ";
const SETUP: &str = "quis setup codex";

#[derive(Debug, clap::Args)]
pub struct CodexArgs {
    /// Loopback port for the proxy.
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,
    /// Where the session token lives (default ~/.config/quis/codex-proxy-token).
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
    /// Agree to the whole plan without being asked.
    #[arg(long)]
    pub yes: bool,
    /// Print the plan and change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Write the service file but do not load it.
    #[arg(long)]
    pub no_load: bool,
    /// Leave Codex's config.toml alone.
    #[arg(long)]
    pub no_config: bool,
    /// Also turn ChatGPT apps off in Codex (`[features] apps = false`): quis never restores real
    /// values into a call to an app, which Codex sends to ChatGPT itself, but it cannot tell
    /// whether a code-mode `exec` call reaches one; with apps off, none can.
    #[arg(long, conflicts_with = "no_config")]
    pub no_apps: bool,
    /// Send the proxy's OpenAI traffic here instead of where Codex's sign-in implies
    /// (ChatGPT's Codex backend for a ChatGPT login, the public API for an API key).
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,
    /// A PEM bundle of extra CA certificates the proxy trusts for its upstream (SSL_CERT_FILE).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The http(s) proxy the proxy reaches its upstream through (HTTPS_PROXY).
    #[arg(long, value_name = "URL")]
    pub https_proxy: Option<String>,
    /// Hosts the proxy reaches without that proxy, comma-separated (NO_PROXY).
    #[arg(long, value_name = "LIST")]
    pub no_proxy: Option<String>,
    /// Put everything back: the config from its backup (or setup's lines taken out), the service
    /// unloaded and removed (with --dry-run: say what that would do).
    #[arg(long, conflicts_with_all = ["yes", "no_load", "no_config", "no_apps", "status", "upstream", "ca_bundle", "https_proxy", "no_proxy"])]
    pub undo: bool,
    /// Report how this machine is set up; change nothing.
    #[arg(long, conflicts_with_all = ["yes", "dry_run", "no_load", "no_config", "no_apps", "upstream", "ca_bundle", "https_proxy", "no_proxy"])]
    pub status: bool,
    /// The service manager to write for (tests; not in release builds).
    #[cfg(debug_assertions)]
    #[arg(long, hide = true, value_enum)]
    pub service: Option<Kind>,
}

impl CodexArgs {
    fn service_kind(&self) -> Kind {
        #[cfg(debug_assertions)]
        return self.service.unwrap_or_else(Kind::native);
        #[cfg(not(debug_assertions))]
        return Kind::native();
    }
}

/// What setup left behind (`~/.config/quis/codex-setup.json`, mode 600): paths, flags and the
/// upstream without credentials; never the token.
#[derive(Debug, Serialize, Deserialize)]
struct State {
    version: u32,
    service: Kind,
    service_path: PathBuf,
    log: Option<PathBuf>,
    port: u16,
    token_file: PathBuf,
    token_created: bool,
    config_path: PathBuf,
    config_written: bool,
    config_existed: bool,
    config_mode: u32,
    config_backup: Option<PathBuf>,
    /// Redacted.
    upstream: String,
    /// `auth_mode chatgpt`, `auth_mode apikey` or `--upstream`.
    upstream_source: String,
    /// `--no-apps`: setup also wrote `apps = false`.
    #[serde(default)]
    no_apps: bool,
}

struct Paths {
    home: PathBuf,
    token_file: PathBuf,
    state: PathBuf,
    config: PathBuf,
    backup: PathBuf,
    auth: PathBuf,
    kind: Kind,
    service: PathBuf,
    log: Option<PathBuf>,
}

impl Paths {
    fn new(token_file: Option<&Path>, kind: Kind) -> Result<Self, String> {
        let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or("HOME is not set")?;
        let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from);
        let quis_dir = xdg.clone().unwrap_or_else(|| home.join(".config")).join("quis");
        let token_file = match token_file {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => std::env::current_dir().map_err(|e| format!("cannot resolve --token-file ({})", e.kind()))?.join(p),
            None => quis_dir.join("codex-proxy-token"),
        };
        let codex = std::env::var_os("CODEX_HOME").filter(|c| !c.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".codex"));
        Ok(Paths {
            service: kind.path_for(&service::CODEX, &home, xdg.as_deref()),
            log: kind.log_path_for(&service::CODEX, &home),
            state: quis_dir.join("codex-setup.json"),
            config: codex.join("config.toml"),
            backup: codex.join("config.toml.quis-backup"),
            auth: codex.join("auth.json"),
            home,
            token_file,
            kind,
        })
    }

    fn show(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
    }
}

pub fn exec(args: CodexArgs) -> i32 {
    if let Err(code) = super::agreed(SETUP, !args.dry_run && !args.status, args.yes, args.undo) {
        return code;
    }
    let paths = match Paths::new(args.token_file.as_deref(), args.service_kind()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("quis: {e}");
            return super::super::EXIT_CONFIG;
        }
    };
    if args.undo {
        let undone = undo(&paths, args.dry_run);
        // The integration's judgment memory goes with it (fingerprints only).
        let forgot = crate::memory::forget_integration(&crate::config::Overrides::default(), crate::memory::CODEX, args.dry_run, undone.is_some());
        let Some(code) = undone else {
            // Setup left nothing here: said after the memory's line, so the two agree.
            println!("{} to undo: {SETUP} has not set up this machine.", if forgot.found { "Nothing else" } else { "Nothing" });
            return if forgot.ok { super::super::EXIT_ALLOW } else { super::super::EXIT_INTERNAL };
        };
        return if forgot.ok || code != super::super::EXIT_ALLOW { code } else { super::super::EXIT_INTERNAL };
    }
    if args.status {
        return status(&paths, &args);
    }
    apply(&paths, &args)
}

fn refuse(why: &str) -> i32 {
    eprintln!("{SETUP}: refusing: {why}");
    eprintln!("Nothing was changed.");
    super::super::EXIT_CONFIG
}

fn read_state(path: &Path) -> Option<State> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

impl State {
    /// The state, unless it names a file that setup never writes: whoever changed it, an undo touches
    /// nothing else on its word.
    fn if_setup_wrote_it(self, paths: &Paths) -> Option<State> {
        let named = |path: &Path, like: &Path| path.file_name() == like.file_name();
        let backup = self.config_backup.as_ref().is_none_or(|b| *b == self.config_path.with_file_name("config.toml.quis-backup"));
        let usual = self.service_path == paths.kind.path_for(&service::CODEX, &paths.home, xdg_config().as_deref()) || self.service != paths.kind;
        let log = self.log.as_ref().is_none_or(|l| l.file_name().is_some_and(|n| n == service::CODEX.log) && l.parent().is_some_and(|d| d.ends_with("Logs/quis")));
        (named(&self.service_path, &self.service.path_for(&service::CODEX, &paths.home, None)) && usual && named(&self.config_path, &paths.config) && backup && log).then_some(self)
    }
}

fn xdg_config() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from)
}

/// The files `--undo` deletes, as far as they are there now (`quis uninstall --plan`).
pub(crate) fn undo_deletes() -> Vec<PathBuf> {
    let Ok(paths) = Paths::new(None, Kind::native()) else { return Vec::new() };
    let state = read_state(&paths.state).and_then(|s| s.if_setup_wrote_it(&paths));
    let config = state.as_ref().map_or_else(|| paths.config.clone(), |s| s.config_path.clone());
    let backup = config.with_file_name("config.toml.quis-backup");
    let mut all = vec![state.as_ref().map_or_else(|| paths.service.clone(), |s| s.service_path.clone())];
    if let Some(s) = &state {
        all.push(paths.state.clone());
        all.extend(s.log.clone());
        all.extend(s.token_created.then(|| s.token_file.clone()).filter(|t| is_a_token(t)));
    }
    let existed = state.as_ref().map_or_else(|| backup.exists(), |s| s.config_existed);
    if inspect_config(&config, "").is_ok_and(|c| c.exists && untouched(&c, existed, &backup)) {
        all.push(if existed { backup } else { config });
    }
    all.retain(|p| p.is_file());
    all
}

/// A token file as setup makes it: whatever a state says, nothing else is deleted as one.
fn is_a_token(path: &Path) -> bool {
    super::super::proxy::token_from_file(path).is_ok()
}

/// Whether the config is exactly what setup would write over its backup, or over nothing.
fn untouched(c: &Config, existed: bool, backup: &Path) -> bool {
    let original = if existed { std::fs::read_to_string(backup).ok() } else { Some(String::new()) };
    let url = top_level_base_url(&c.text).filter(|u| routing::is_quis_url(u));
    match (&original, &url) {
        // With or without `--no-apps`, and as a setup from before quis could ask wrote it.
        (Some(o), Some(u)) => [(false, true), (true, true), (false, false), (true, false)]
            .iter()
            .any(|&(apps, asks)| edit_as(o, u, &lines_of(apps, asks)).ok().as_deref() == Some(c.text.as_str())),
        _ => false,
    }
}

fn save_state(path: &Path, state: &State) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(state).expect("state serializes");
    bytes.push(b'\n');
    write_private(path, &bytes)
}

// ---- Codex's sign-in: `auth_mode` only ------------------------------------------------------------

/// How Codex signs in, as far as setup reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignIn {
    /// `auth.json` is missing (signed out, or credentials in the keyring).
    Missing,
    /// It can't be read as JSON, or has no `auth_mode`.
    Unreadable,
    /// `auth_mode`, when it is one setup doesn't route.
    Other(String),
    Chatgpt,
    ApiKey,
}

/// `auth_mode` from Codex's `auth.json`. Only that field is deserialized; the tokens beside it are
/// skipped by the parser and never kept, printed or logged.
pub(crate) fn sign_in(path: &Path) -> SignIn {
    #[derive(Deserialize)]
    struct OnlyMode {
        auth_mode: Option<String>,
    }
    let Ok(bytes) = std::fs::read(path) else {
        return if path.symlink_metadata().is_err() { SignIn::Missing } else { SignIn::Unreadable };
    };
    match serde_json::from_slice::<OnlyMode>(&bytes) {
        Ok(OnlyMode { auth_mode: Some(m) }) => match m.as_str() {
            "chatgpt" => SignIn::Chatgpt,
            "apikey" => SignIn::ApiKey,
            // Only a short identifier is ever shown.
            other if other.len() <= 32 && other.bytes().all(|b| b.is_ascii_alphanumeric()) => SignIn::Other(other.to_string()),
            _ => SignIn::Other("(unrecognised)".into()),
        },
        _ => SignIn::Unreadable,
    }
}

impl SignIn {
    /// The upstream Codex's model traffic goes to, and how the plan names the reason.
    fn upstream(&self) -> Option<(&'static str, &'static str)> {
        match self {
            SignIn::Chatgpt => Some((CHATGPT_BACKEND, "Codex signs in with ChatGPT: auth_mode chatgpt")),
            SignIn::ApiKey => Some((OPENAI_API, "Codex signs in with an API key: auth_mode apikey")),
            _ => None,
        }
    }

    fn describe(&self, auth: &str) -> String {
        match self {
            SignIn::Missing => format!("{auth} does not exist (Codex is signed out, or keeps its credentials in the keyring)"),
            SignIn::Unreadable => format!("{auth} has no auth_mode setup can read"),
            SignIn::Other(m) => format!("{auth} says auth_mode {m}, which quis setup codex does not route"),
            SignIn::Chatgpt => "auth_mode chatgpt".into(),
            SignIn::ApiKey => "auth_mode apikey".into(),
        }
    }
}

// ---- config.toml: marked line edits, checked by parsing --------------------------------------------

/// The config file as found.
struct Config {
    exists: bool,
    text: String,
    mode: u32,
}

fn inspect_config(path: &Path, shown: &str) -> Result<Config, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Config { exists: false, text: String::new(), mode: 0o600 })
        }
        Err(e) => return Err(format!("{shown} cannot be read ({})", e.kind())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{shown} is a symlink (a dotfiles manager's?); quis will not replace it. Run with --no-config and add the \
             lines yourself, where the link points"
        ));
    }
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{shown} cannot be read ({})", e.kind()))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{shown} is not UTF-8 text"))?;
    Ok(Config { exists: true, text, mode: meta.permissions().mode() & 0o777 })
}

/// A line and its ending.
fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn body(line: &str) -> &str {
    line.trim_end_matches(['\n', '\r'])
}

/// A line's text before any comment, trimmed (good enough for the lines setup looks for, whose
/// keys and values hold no `#`; the result is checked by parsing).
fn code(line: &str) -> &str {
    body(line).split('#').next().unwrap_or("").trim()
}

fn is_header(line: &str) -> bool {
    code(line).starts_with('[')
}

fn key_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let c = code(line);
    let rest = c.strip_prefix(key)?.trim_start();
    rest.strip_prefix('=').map(str::trim)
}

/// The top-level `openai_base_url` value, unquoted, if a line sets it.
fn top_level_base_url(text: &str) -> Option<String> {
    let table = text.parse::<toml::Table>().ok()?;
    table.get("openai_base_url").and_then(|v| v.as_str()).map(str::to_string)
}

/// `text` with setup's lines taken out: marked lines dropped, replaced lines put back, and an
/// unmarked top-level `openai_base_url` that points at quis dropped too (an earlier, hand-made
/// routing: never kept as the user's own).
pub(crate) fn strip(text: &str) -> String {
    let mut out = String::new();
    let mut top = true;
    let all = lines(text);
    for (i, line) in all.iter().enumerate() {
        let line = *line;
        let b = body(line);
        let ending = &line[b.len()..];
        if let Some(head) = b.strip_suffix(MARK) {
            // A flag line setup wrote whose value changed since (`codex features enable apps`
            // rewrites the value and keeps the comment) is the user's now: kept, unmarked.
            if changed_flag(line).is_some() {
                out.push_str(head.trim_end());
                out.push_str(ending);
                continue;
            }
            // A table header setup added stays (unmarked) once keys of the user's follow it: Codex
            // writes its own feature flags under `[features]`, and dropping the header would move
            // them into the table above.
            if is_header(line) && keys_follow(&all[i + 1..]) {
                out.push_str(head.trim_end());
                out.push_str(ending);
                top = false;
            }
            continue;
        }
        if let Some(at) = b.find(REPLACED) {
            out.push_str(&b[at + REPLACED.len()..]);
            out.push_str(ending);
            if is_header(&b[at + REPLACED.len()..]) {
                top = false;
            }
            continue;
        }
        if is_header(line) {
            top = false;
        }
        if top {
            if let Some(v) = key_of(line, "openai_base_url") {
                if routing::is_quis_url(v.trim_matches(['"', '\''])) {
                    continue;
                }
            }
        }
        out.push_str(line);
    }
    out
}

/// A line setup marked whose value is no longer setup's: `key = value`, as written.
fn changed_flag(line: &str) -> Option<String> {
    lines_of(true, true).into_iter().find_map(|l| {
        let v = key_of(line, l.key)?;
        (v != l.value()).then(|| format!("{} = {v}", l.key))
    })
}

/// Every flag line setup marked whose value changed since.
fn changed_flags(text: &str) -> Vec<String> {
    lines(text).into_iter().filter(|l| body(l).ends_with(MARK)).filter_map(changed_flag).collect()
}

/// Whether a key line of the user's comes before the next table header.
fn keys_follow(rest: &[&str]) -> bool {
    for line in rest {
        if is_header(line) {
            return false;
        }
        // A key of the user's: unmarked, or a flag setup wrote whose value changed since (kept).
        if !code(line).is_empty() && (!body(line).ends_with(MARK) || changed_flag(line).is_some()) {
            return true;
        }
    }
    false
}

/// A switch setup sets beside `openai_base_url`: under `[features]`, or at the top.
#[derive(Clone, Copy)]
struct Line {
    key: &'static str,
    on: bool,
    feature: bool,
}

impl Line {
    fn value(self) -> &'static str {
        if self.on { "true" } else { "false" }
    }
}

/// Codex's switch for its question tool in the mode people work in, and the one that keeps it from calling that
/// unfinished at every start.
const ASKS: &str = "default_mode_request_user_input";
const QUIET: &str = "suppress_unstable_features_warning";

/// The switches setup sets. `asks`: those that let quis ask in Codex, which no setup set before it could.
fn lines_of(no_apps: bool, asks: bool) -> Vec<Line> {
    let mut l = vec![Line { key: "enable_request_compression", on: false, feature: true }];
    if asks {
        l.push(Line { key: ASKS, on: true, feature: true });
        l.push(Line { key: QUIET, on: true, feature: false });
    }
    if no_apps {
        l.push(Line { key: "apps", on: false, feature: true });
    }
    l
}

/// Whether Codex's config lets quis ask the person: whether its question tool works in the mode people work in.
pub(crate) fn can_ask(config: &toml::Table) -> bool {
    config.get("features").and_then(|f| f.get(ASKS)).and_then(|v| v.as_bool()) == Some(true)
}

/// Whether Codex's config says so either way: a person who turned it off isn't asked about it again.
pub(crate) fn says_whether_it_can_ask(config: &toml::Table) -> bool {
    config.get("features").and_then(|f| f.get(ASKS)).is_some()
}

/// Set the lines that let quis ask in a config that setup wrote before it could (`quis update`, `quis setup`): whether it
/// changed something. One that setup didn't write, or can't edit safely, stays as it is.
pub(crate) fn let_it_ask(config: &Path) -> Result<bool, String> {
    let c = inspect_config(config, &config.display().to_string())?;
    let Some(url) = top_level_base_url(&c.text).filter(|u| routing::is_quis_url(u) && c.text.contains(MARK)) else { return Ok(false) };
    let no_apps = lines(&c.text).iter().any(|l| key_of(l, "apps").is_some() && (body(l).ends_with(MARK) || body(l).contains(REPLACED)));
    let table = c.text.parse::<toml::Table>().map_err(|_| "Codex's config isn't valid TOML".to_string())?;
    if says_whether_it_can_ask(&table) {
        return Ok(false);
    }
    let edited = edit(&checked_strip(&c.text)?, &url, no_apps)?;
    if edited == c.text {
        return Ok(false);
    }
    settings::write_atomic(config, edited.as_bytes(), 0o600)?;
    Ok(true)
}

/// What the config must hold once setup is done: `original` with `openai_base_url = url` at the
/// top level and each of `set` where it belongs.
fn expected(original: &toml::Table, url: &str, set: &[Line]) -> toml::Table {
    let mut t = original.clone();
    t.insert("openai_base_url".into(), toml::Value::String(url.into()));
    for line in set.iter().filter(|l| !l.feature) {
        t.insert(line.key.into(), toml::Value::Boolean(line.on));
    }
    let features = t.entry("features").or_insert_with(|| toml::Value::Table(Default::default()));
    if let Some(features) = features.as_table_mut() {
        for line in set.iter().filter(|l| l.feature) {
            features.insert(line.key.into(), toml::Value::Boolean(line.on));
        }
    }
    t
}

/// A config without what setup manages: `openai_base_url`, its switches, and a `features`
/// table left empty. What undo's result must agree with, key for key.
fn without_setups_keys(mut t: toml::Table) -> toml::Table {
    t.remove("openai_base_url");
    t.remove(QUIET);
    let empty = match t.get_mut("features").and_then(toml::Value::as_table_mut) {
        Some(features) => {
            for line in lines_of(true, true) {
                features.remove(line.key);
            }
            features.is_empty()
        }
        None => false,
    };
    if empty {
        t.remove("features");
    }
    t
}

/// [`strip`], checked by parsing: every key but setup's is where it was, and no quis URL is left.
/// `Err` says why undo must leave the file alone.
pub(crate) fn checked_strip(text: &str) -> Result<String, String> {
    let stripped = strip(text);
    let now = text.parse::<toml::Table>().map_err(|_| "is no longer valid TOML".to_string())?;
    let after = stripped.parse::<toml::Table>().map_err(|_| "would not be valid TOML without setup's lines".to_string())?;
    if without_setups_keys(after.clone()) != without_setups_keys(now) {
        return Err("would not keep every other setting where it is without setup's lines".into());
    }
    if after.get("openai_base_url").and_then(|v| v.as_str()).is_some_and(routing::is_quis_url) {
        return Err("would still point Codex at quis".into());
    }
    Ok(stripped)
}

/// `original` (without setup's lines) with setup's settings, each line setup writes marked. `Err`
/// when the result would not be exactly the original plus those settings (a shape these line
/// edits can't handle, such as an inline `features` table): setup then refuses.
pub(crate) fn edit(original: &str, url: &str, no_apps: bool) -> Result<String, String> {
    edit_as(original, url, &lines_of(no_apps, true))
}

fn edit_as(original: &str, url: &str, set: &[Line]) -> Result<String, String> {
    if !url.bytes().all(|b| b.is_ascii_alphanumeric() || b":/._-".contains(&b)) {
        return Err("the proxy URL needs no quoting".into());
    }
    let before = original.parse::<toml::Table>().map_err(|_| "is not valid TOML".to_string())?;
    let mut ls: Vec<String> = lines(original).iter().map(|l| l.to_string()).collect();
    for line in set.iter().filter(|l| !l.feature) {
        let first_table = ls.iter().position(|l| is_header(l)).unwrap_or(ls.len());
        switch(&mut ls, 0..first_table, 0, *line);
    }
    let first_table = ls.iter().position(|l| is_header(l)).unwrap_or(ls.len());
    let url_line = format!("openai_base_url = \"{url}\"");
    match (0..first_table).find(|&i| key_of(&ls[i], "openai_base_url").is_some()) {
        Some(i) => {
            let b = body(&ls[i]).to_string();
            let ending = ls[i][b.len()..].to_string();
            ls[i] = format!("{url_line} {REPLACED}{b}{ending}");
        }
        None => ls.insert(0, format!("{url_line} {MARK}\n")),
    }
    let header = ls.iter().position(|l| code(l) == "[features]");
    let h = match header {
        Some(h) => h,
        None => {
            if ls.last().is_some_and(|l| !l.ends_with('\n')) {
                let last = ls.len() - 1;
                ls[last].push('\n');
            }
            ls.push(format!("[features] {MARK}\n"));
            ls.len() - 1
        }
    };
    for line in set.iter().filter(|l| l.feature).rev() {
        let end = (h + 1..ls.len()).find(|&i| is_header(&ls[i])).unwrap_or(ls.len());
        switch(&mut ls, h + 1..end, h + 1, *line);
    }
    let result: String = ls.concat();
    let after = result.parse::<toml::Table>().map_err(|_| "cannot be edited line by line safely".to_string())?;
    if after != expected(&before, url, set) {
        return Err("cannot be edited line by line safely".into());
    }
    Ok(result)
}

/// Set one switch among the lines `within`: in the place of the person's own, or as a new line at `at`.
fn switch(ls: &mut Vec<String>, within: std::ops::Range<usize>, at: usize, line: Line) {
    let set = format!("{} = {}", line.key, line.value());
    match within.clone().find(|&i| key_of(&ls[i], line.key).is_some()) {
        Some(i) if key_of(&ls[i], line.key) == Some(line.value()) => {}
        Some(i) => {
            let b = body(&ls[i]).to_string();
            let ending = ls[i][b.len()..].to_string();
            ls[i] = format!("{set} {REPLACED}{b}{ending}");
        }
        None => ls.insert(at, format!("{set} {MARK}\n")),
    }
}

// ---- apply ---------------------------------------------------------------------------------------

fn apply(paths: &Paths, args: &CodexArgs) -> i32 {
    let shown_config = paths.show(&paths.config);
    let manual = format!(
        "add these settings yourself (openai_base_url = \"http://127.0.0.1:{}/<token>/openai\" and {QUIET} = true before \
         any table, enable_request_compression = false and {ASKS} = true under [features]) and run with --no-config",
        args.port
    );
    let config = if args.no_config {
        None
    } else {
        match inspect_config(&paths.config, &shown_config) {
            Ok(c) => Some(c),
            Err(why) => return refuse(&why),
        }
    };
    // The file as setup would edit it: without any lines of an earlier run.
    let base = config.as_ref().map(|c| strip(&c.text));
    if let Some(base) = &base {
        let table = match base.parse::<toml::Table>() {
            Ok(t) => t,
            Err(_) => return refuse(&format!("{shown_config} is not valid TOML; fix it, or {manual}")),
        };
        if let Some(p) = table.get("model_provider").and_then(|v| v.as_str()).filter(|p| *p != "openai") {
            return refuse(&format!(
                "{shown_config} sets model_provider = \"{}\"; quis setup codex routes Codex's built-in openai provider \
                 only (openai_base_url)",
                if p.len() <= 40 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) { p } else { "…" }
            ));
        }
        if let Some(foreign) = top_level_base_url(base) {
            let named = args.upstream.as_deref().map(|u| u.trim().trim_end_matches('/')) == Some(foreign.trim().trim_end_matches('/'));
            if !named {
                return refuse(&format!(
                    "{shown_config} already sends Codex's openai provider to {} (openai_base_url); to route it through \
                     quis to there, pass --upstream with that URL",
                    origin(&foreign)
                ));
            }
        }
    }
    let sign_in = sign_in(&paths.auth);
    let mut notes = Vec::new();
    let (upstream, source): (String, String) = match &args.upstream {
        Some(u) => {
            let u = u.trim();
            if let Some(why) = unusable_upstream(u, args.port) {
                return refuse(&format!("the --upstream URL {why}"));
            }
            (u.to_string(), "--upstream".into())
        }
        None => match sign_in.upstream() {
            Some((u, why)) => (u.to_string(), why.to_string()),
            None => {
                return refuse(&format!(
                    "{}; so setup cannot tell where Codex's model traffic goes. Sign in to Codex first, or pass \
                     --upstream ({CHATGPT_BACKEND} for a ChatGPT login, {OPENAI_API} for an API key)",
                    sign_in.describe(&paths.show(&paths.auth))
                ))
            }
        },
    };
    if let Some(shell) = std::env::var("OPENAI_BASE_URL").ok().filter(|v| !v.trim().is_empty()) {
        notes.push(format!(
            "OPENAI_BASE_URL in this shell is {}; it is not used (current Codex doesn't read it either).",
            if routing::is_quis_url(&shell) { "a quis URL".to_string() } else { routing::redact(&shell) }
        ));
    }
    // CA bundles and network proxies: the flags only; setup's own environment is shown, unused.
    let mut ca: Vec<(&str, String)> = Vec::new();
    if let Some(bundle) = &args.ca_bundle {
        match std::path::absolute(bundle) {
            Ok(b) if b.is_file() => ca.push(("SSL_CERT_FILE", b.display().to_string())),
            _ => return refuse(&format!("the --ca-bundle file {} is not a readable file", bundle.display())),
        }
    }
    let mut proxies: Vec<(&str, String, &str)> = Vec::new();
    for (var, flag, given) in [("HTTPS_PROXY", "--https-proxy", &args.https_proxy), ("NO_PROXY", "--no-proxy", &args.no_proxy)] {
        if let Some(value) = given {
            let usable = if var == "NO_PROXY" {
                !value.chars().any(char::is_control)
            } else {
                routing::parse_http_url(value).is_some() && !routing::is_quis_url(value) && !routing::points_at_port(value, args.port)
            };
            if !usable {
                return refuse(&format!(
                    "{flag} is not usable by the proxy: {}",
                    if var == "NO_PROXY" { "a comma-separated list of hosts, on one line" } else { "an http or https proxy URL that is not quis itself" }
                ));
            }
            proxies.push((var, value.clone(), flag));
        }
    }
    for var in CA_VARS.iter().chain(PROXY_VARS) {
        for name in [var.to_string(), var.to_ascii_lowercase()] {
            let Some(shell) = std::env::var(&name).ok().filter(|v| !v.trim().is_empty()) else { continue };
            notes.push(format!(
                "{name} in this shell is {}; it is not used. To have the proxy use it, pass {}.",
                shown_proxy(var, &shell),
                match *var {
                    "HTTPS_PROXY" => "--https-proxy with it",
                    "NO_PROXY" => "--no-proxy with it",
                    "SSL_CERT_FILE" => "--ca-bundle with it",
                    _ => "it with a flag (--ca-bundle, --https-proxy, --no-proxy)",
                }
            ));
        }
    }
    let existing_token = if paths.token_file.symlink_metadata().is_ok() {
        match super::super::proxy::token_from_file(&paths.token_file) {
            Ok(t) => Some(t),
            Err(why) => return refuse(&format!("{} ({}); fix or remove it", why, paths.show(&paths.token_file))),
        }
    } else {
        None
    };
    // The edit must work on the file as it is (checked now with a stand-in token of the same shape).
    if let Some(base) = &base {
        let probe = format!("http://127.0.0.1:{}/{}/openai", args.port, "0".repeat(32));
        if let Err(why) = edit(base, &probe, args.no_apps) {
            return refuse(&format!("{shown_config} {why}; {manual}"));
        }
    }
    let port_free = std::net::TcpListener::bind(("127.0.0.1", args.port)).is_ok();
    let ours_running = !port_free
        && existing_token.as_ref().is_some_and(|t| {
            routing::parse_quis_url(&format!("http://127.0.0.1:{}/{t}/openai", args.port)).is_some_and(|u| routing::healthy(&u))
        });
    if !port_free && !ours_running {
        return refuse(&format!("port {} on 127.0.0.1 is in use by another program; choose a free one with --port", args.port));
    }
    let quis = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("quis: cannot find this quis binary's path ({})", e.kind());
            return super::super::EXIT_INTERNAL;
        }
    };

    // ---- the plan ----
    let load = !args.no_load;
    let url_shown = format!("http://127.0.0.1:{}/<token>/openai", args.port);
    let mut plan = format!("{SETUP} will:\n");
    if existing_token.is_some() {
        plan.push_str(&format!("  1. Use the session token in {} (mode 600).\n", paths.show(&paths.token_file)));
    } else {
        plan.push_str(&format!(
            "  1. Create a session token in {} (mode 600, in a folder only you can open). It never appears in \
             arguments, the service file or logs.\n",
            paths.show(&paths.token_file)
        ));
    }
    plan.push_str(&format!(
        "  2. Write a user service that starts at login and keeps the proxy running:\n       {} (mode 600)\n       \
         running: quis proxy --port {} --token-file {} --session-ttl {}{}\n",
        paths.show(&paths.service),
        args.port,
        paths.show(&paths.token_file),
        service::SESSION_TTL,
        if args.no_apps { format!(" {APPS_OFF_FLAG} {CONFIG_FLAG} {}", paths.show(&paths.config)) } else { String::new() }
    ));
    if let Some(log) = &paths.log {
        plan.push_str(&format!("       log: {} (mode 600; counts only, never prompt text)\n", paths.show(log)));
    }
    plan.push_str(&format!(
        "       upstream: {} ({})\n",
        routing::redact(&upstream),
        if args.upstream.is_some() {
            "from --upstream".to_string()
        } else {
            format!("{source} in {}, the one field setup reads there", paths.show(&paths.auth))
        }
    ));
    plan.push_str(if ca.is_empty() { "       CA bundles: none (the built-in roots)\n" } else { "" });
    for (var, value) in &ca {
        plan.push_str(&format!("       CA bundle: {var}={value} (from --ca-bundle)\n"));
    }
    if proxies.is_empty() {
        plan.push_str("       network proxies: none (written empty, so none the service manager holds is used)\n");
    }
    for (var, value, flag) in &proxies {
        plan.push_str(&format!("       network proxy: {var}={} (from {flag})\n", shown_proxy(var, value)));
    }
    plan.push_str(if load { "     and load it now.\n" } else { "     but not load it (--no-load).\n" });
    match &config {
        Some(c) => plan.push_str(&format!(
            "  3. In {shown_config}, set openai_base_url = \"{url_shown}\" (before any table) and, under [features], \
             enable_request_compression = false (quis cannot check a compressed body), keeping everything else. {} The \
             file becomes mode 600 because the URL carries the token.{}\n     \
             Also under [features]: {ASKS} = true. Then quis can ask you, in Codex's own window, before a command sends a \
             real password or key to another computer.\n     \
             And before any table: {QUIET} = true. Codex calls that switch unfinished, and would say so at every start.\n",
            if c.exists { format!("A backup goes to {}.", paths.show(&paths.backup)) } else { "The file is created.".into() },
            if load { " This happens only once the proxy answers." } else { "" }
        )),
        None => plan.push_str(&format!("  3. Leave {shown_config} alone (--no-config).\n")),
    }
    if config.is_some() {
        plan.push_str(if args.no_apps {
            "     Also under [features]: apps = false (--no-apps). Codex then registers no ChatGPT apps, so no call, \
             code mode's included, can send a value quis restored to one. The proxy runs with --codex-apps-off and \
             --codex-config: Codex still defers its local MCP servers' tools in code mode, and that no longer holds \
             back exec while this file sets apps = false and no profile turns apps on (re-read when it changes); a \
             codex_apps mention in a request still does. Codex can still turn apps on for one run without changing \
             the file (codex --enable apps, -c features.apps=true, -p <profile>); quis can't see that and trusts the \
             setup.\n"
        } else {
            "     ChatGPT apps stay as they are. quis never restores real values into a direct call to an app (Codex \
             sends those to ChatGPT itself). It holds back code mode's exec only on signs that apps are reachable \
             from it (an app tool, a tool_search tool or Codex's deferred-tools note, codex_apps named in a \
             message), since exec can call a deferred app tool the request never names. And every app call carries \
             Codex's turn metadata (an agent's name, which can be a restored value) to ChatGPT outside quis. \
             --no-apps also writes apps = false: the full fix for both.\n"
        });
    }
    if base.as_deref().and_then(|b| b.parse::<toml::Table>().ok()).is_some_and(|t| non_prefixed_mcp(&t)) {
        notes.push(NON_PREFIXED.to_string());
    }
    notes.push(REFUSED_TOOLS.to_string());
    for note in &notes {
        plan.push_str(&format!("Note: {note}\n"));
    }
    plan.push_str(
        "Codex reads openai_base_url from your own config.toml only (a project's .codex/config.toml can't set it); a \
         -c override or a profile that sets another model_provider bypasses quis.\n",
    );
    plan.push_str("Restart Codex afterwards: a session that is already running keeps its old routing.\n");
    plan.push_str(&format!("Undo everything with: {SETUP} --undo\n"));
    println!("{plan}");

    // ---- consent ----
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let (do_service, do_config) = if args.dry_run {
        (false, false)
    } else if args.yes {
        (true, config.is_some())
    } else if interactive {
        let svc = ask(if load { "Write and load the service?" } else { "Write the service file?" });
        let cfg = svc && config.is_some() && ask(&format!("Edit {shown_config}?"));
        (svc, cfg)
    } else {
        (false, false)
    };
    if !do_service {
        println!("Nothing was changed. To apply this plan, run: {SETUP} --yes (or run it in a terminal to be asked step by step).");
        return super::super::EXIT_ALLOW;
    }

    // Another home's service of the same name is never stopped or replaced: then nothing here is changed.
    if load {
        if let Err(why) = service::may_load(&service::CODEX, paths.kind, &paths.service) {
            return refuse(&why);
        }
    }

    // ---- apply ----
    let previous = read_state(&paths.state);
    let token_created = existing_token.is_none();
    let token = match existing_token {
        Some(t) => t,
        None => match create_token(&paths.token_file) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("quis: {e}");
                return super::super::EXIT_INTERNAL;
            }
        },
    };
    // Every routing variable is written, so nothing the service manager holds stands in.
    let mut env: Vec<(String, String)> = vec![("OPENAI_BASE_URL".into(), upstream.clone()), ("ANTHROPIC_BASE_URL".into(), ANTHROPIC_API.into())];
    for var in CA_VARS {
        env.push((var.to_string(), ca.iter().find(|(v, _)| v == var).map(|(_, x)| x.clone()).unwrap_or_default()));
    }
    for var in PROXY_VARS {
        env.push((var.to_string(), proxies.iter().find(|(v, _, _)| v == var).map(|(_, x, _)| x.clone()).unwrap_or_default()));
    }
    // With --no-apps, the proxy is told apps are off (so local MCP deferral doesn't hold back
    // code-mode exec); a run without it writes the service without the flag.
    // With it, the config's path, so the proxy notices apps turned back on in the file.
    let extra = if args.no_apps {
        let config = std::path::absolute(&paths.config).unwrap_or_else(|_| paths.config.clone());
        vec![APPS_OFF_FLAG.to_string(), CONFIG_FLAG.to_string(), config.display().to_string()]
    } else {
        Vec::new()
    };
    let spec = service::Spec { unit: &service::CODEX, quis, port: args.port, token_file: paths.token_file.clone(), log: paths.log.clone(), env, extra };
    if let Some(log) = &paths.log {
        if let Err(e) = touch_private(log) {
            eprintln!("quis: {e}");
            return super::super::EXIT_INTERNAL;
        }
    }
    if let Err(e) = write_private(&paths.service, service::render(paths.kind, &spec).as_bytes()) {
        eprintln!("quis: {e}");
        return super::super::EXIT_INTERNAL;
    }
    let mut state = State {
        version: 1,
        service: paths.kind,
        service_path: paths.service.clone(),
        log: paths.log.clone(),
        port: args.port,
        token_file: paths.token_file.clone(),
        token_created: token_created || previous.as_ref().is_some_and(|s| s.token_created && s.token_file == paths.token_file),
        config_path: paths.config.clone(),
        config_written: previous.as_ref().is_some_and(|s| s.config_written),
        config_existed: previous.as_ref().map(|s| s.config_existed).unwrap_or(config.as_ref().is_some_and(|c| c.exists)),
        config_mode: previous.as_ref().map(|s| s.config_mode).unwrap_or(config.as_ref().map(|c| c.mode).unwrap_or(0o600)),
        config_backup: previous.as_ref().and_then(|s| s.config_backup.clone()),
        upstream: routing::redact(&upstream),
        upstream_source: source.clone(),
        no_apps: args.no_apps,
    };
    if let Err(e) = save_state(&paths.state, &state) {
        eprintln!("quis: {e}");
        return super::super::EXIT_INTERNAL;
    }
    println!("Wrote {} (mode 600).", paths.show(&paths.service));
    let url = format!("http://127.0.0.1:{}/{token}/openai", args.port);
    if load {
        if let Err(e) = service::load_unit(&service::CODEX, paths.kind, &paths.service) {
            eprintln!("quis: could not load the service: {e}");
            eprintln!("Codex's config was left alone. Undo with: {SETUP} --undo");
            return super::super::EXIT_INTERNAL;
        }
        let parsed = routing::parse_quis_url(&url).expect("a valid quis URL");
        let started = Instant::now();
        let mut answered = routing::healthy(&parsed);
        while !answered && started.elapsed() < VERIFY {
            std::thread::sleep(Duration::from_millis(100));
            answered = routing::healthy(&parsed);
        }
        if !answered {
            eprintln!("quis: the service was loaded but the proxy did not answer on 127.0.0.1:{} within {} s.", args.port, VERIFY.as_secs());
            if let Some(log) = &paths.log {
                eprintln!("Its log: {}", paths.show(log));
            }
            eprintln!("Codex's config was left alone. Undo with: {SETUP} --undo");
            return super::super::EXIT_INTERNAL;
        }
        println!("The proxy answers on 127.0.0.1:{} under its token.", args.port);
    }
    if do_config {
        let found = config.as_ref().expect("a config was inspected");
        // Re-read just before writing: an edit made meanwhile (Codex's, or the user's) is never lost.
        match inspect_config(&paths.config, &shown_config) {
            Ok(now) if now.exists == found.exists && now.text == found.text => {}
            _ => {
                eprintln!(
                    "quis: {shown_config} changed while setup ran (Codex or you edited it). It was left as it is, so no \
                     edit is lost; the service is in place. Run {SETUP} again to finish."
                );
                return super::super::EXIT_CONFIG;
            }
        }
        let base = base.as_deref().unwrap_or_default();
        let edited = match edit(base, &url, args.no_apps) {
            Ok(e) => e,
            Err(why) => return refuse(&format!("{shown_config} {why}; {manual}")),
        };
        // The backup: the file before setup, never one holding a quis URL; an earlier one is kept.
        if found.exists && !paths.backup.exists() {
            if let Err(e) = settings::write_atomic(&paths.backup, base.as_bytes(), 0o600) {
                eprintln!("quis: {e}");
                return super::super::EXIT_INTERNAL;
            }
            state.config_backup = Some(paths.backup.clone());
        }
        if let Err(e) = settings::write_atomic(&paths.config, edited.as_bytes(), 0o600) {
            eprintln!("quis: {e}");
            return super::super::EXIT_INTERNAL;
        }
        state.config_written = true;
        if let Err(e) = save_state(&paths.state, &state) {
            eprintln!("quis: {e}");
            return super::super::EXIT_INTERNAL;
        }
        println!(
            "Set openai_base_url = \"{url_shown}\", enable_request_compression = false, {ASKS} = true and {QUIET} = true in \
             {shown_config} (now mode 600; the URL carries the token).{}",
            if found.exists { format!(" Backup: {}.", paths.show(&paths.backup)) } else { String::new() }
        );
    }
    if !load {
        println!(
            "The service is written but not loaded: Codex cannot reach the model through quis until it runs (it starts \
             at your next login).{}",
            match paths.kind {
                Kind::Launchd => format!(" To start it now: launchctl bootstrap gui/$(id -u) {}", paths.show(&paths.service)),
                Kind::Systemd => format!(" To start it now: systemctl --user enable --now {}", service::CODEX.unit),
            }
        );
    }
    println!("Done. Restart Codex: a session that is already running keeps its old routing.");
    super::super::EXIT_ALLOW
}

// ---- undo ----------------------------------------------------------------------------------------

/// Undo what setup did; `None` (and nothing said) when it did nothing here.
fn undo(paths: &Paths, dry_run: bool) -> Option<i32> {
    let state = read_state(&paths.state).and_then(|s| s.if_setup_wrote_it(paths));
    let kind = state.as_ref().map(|s| s.service).unwrap_or(paths.kind);
    let service_path = state.as_ref().map(|s| s.service_path.clone()).unwrap_or_else(|| paths.service.clone());
    let config_path = state.as_ref().map(|s| s.config_path.clone()).unwrap_or_else(|| paths.config.clone());
    let backup = state.as_ref().and_then(|s| s.config_backup.clone()).unwrap_or_else(|| config_path.with_file_name("config.toml.quis-backup"));
    let shown = paths.show(&config_path);
    let current = inspect_config(&config_path, &shown);
    let ours = |c: &Config| strip(&c.text) != c.text;
    let config_has_ours = current.as_ref().is_ok_and(|c| c.exists && ours(c));
    if state.is_none() && !service_path.exists() && !backup.exists() && !config_has_ours {
        return None;
    }
    if dry_run {
        println!("{SETUP} --undo will:");
        if config_has_ours {
            println!("  - take setup's lines back out of {shown} (restoring {} when nothing else changed since setup);", paths.show(&backup));
        }
        if service_path.exists() {
            println!("  - unload and remove {};", paths.show(&service_path));
        }
        if let Some(s) = state.as_ref().filter(|s| s.token_created && s.token_file.exists()) {
            println!("  - remove the token file {}.", paths.show(&s.token_file));
        }
        println!("Restart Codex afterwards. Nothing was changed.");
        return Some(super::super::EXIT_ALLOW);
    }
    let mut failed = false;
    // The config first: Codex stops pointing at the proxy before it goes away.
    match &current {
        Ok(c) if c.exists && ours(c) => {
            let existed = state.as_ref().map(|s| s.config_existed).unwrap_or_else(|| backup.exists());
            let mode = state.as_ref().map(|s| s.config_mode).unwrap_or(0o600);
            // What setup wrote is exactly what it would write over the backup (or over nothing):
            // put the original back byte for byte.
            let original = if existed { std::fs::read_to_string(&backup).ok() } else { Some(String::new()) };
            let untouched = untouched(c, existed, &backup);
            // Otherwise only setup's lines go, checked by parsing; a file they can't be taken out of
            // safely is left alone, and so is everything else: the proxy keeps serving the config
            // that still points at it.
            let stripped = if untouched {
                String::new()
            } else {
                for kept in changed_flags(&c.text) {
                    println!(
                        "Note: kept `{kept}` in {shown}: setup wrote that line with another value, and it was changed since \
                         (by Codex or you), so it is yours now."
                    );
                }
                match checked_strip(&c.text) {
                    Ok(s) => s,
                    Err(why) => {
                        eprintln!("{SETUP} --undo: refusing: {shown} {why}.");
                        eprintln!(
                            "Take out by hand the lines ending in `{MARK}` (the openai_base_url line and the \
                             switches), put back each line after `{REPLACED}`, then run {SETUP} --undo again. Nothing was \
                             changed."
                        );
                        return Some(super::super::EXIT_CONFIG);
                    }
                }
            };
            let result = if untouched {
                if existed {
                    settings::write_atomic(&config_path, original.as_deref().unwrap_or_default().as_bytes(), mode)
                        .map(|()| println!("Restored {shown} from its backup."))
                } else {
                    std::fs::remove_file(&config_path)
                        .map(|()| println!("Removed {shown} (it did not exist before setup)."))
                        .map_err(|e| format!("cannot remove {shown} ({})", e.kind()))
                }
            } else {
                // Later edits are kept; only setup's lines go, and the file gets its mode back.
                settings::write_atomic(&config_path, stripped.as_bytes(), mode).map(|()| {
                    println!(
                        "Took setup's lines back out of {shown} and kept the changes made since setup{}.",
                        if backup.exists() { format!("; the backup stays at {}", paths.show(&backup)) } else { String::new() }
                    )
                })
            };
            match result {
                Ok(()) => {
                    if untouched && backup.exists() {
                        let _ = std::fs::remove_file(&backup);
                    }
                }
                Err(e) => {
                    eprintln!("quis: {e}");
                    failed = true;
                }
            }
            if let Ok(after) = inspect_config(&config_path, &shown) {
                if after.exists && top_level_base_url(&after.text).is_some_and(|u| routing::is_quis_url(&u)) {
                    eprintln!("quis: {shown} still points Codex at quis; take openai_base_url out by hand.");
                    failed = true;
                }
            }
        }
        Ok(_) => {
            println!("{shown} does not point Codex at quis; left as it is.");
            if backup.exists() {
                println!("A backup from setup is still at {}.", paths.show(&backup));
            }
        }
        Err(e) => {
            eprintln!("quis: {e}");
            failed = true;
        }
    }
    if service_path.exists() {
        let stopped = service::unload_unit(&service::CODEX, kind, &service_path);
        if let Err(e) = &stopped {
            // Its file goes all the same: it is this home's.
            println!("quis: {e}.");
        }
        match std::fs::remove_file(&service_path) {
            Ok(()) => {
                service::forget(kind);
                println!("{} {}.", if stopped.is_ok() { "Unloaded and removed" } else { "Removed" }, paths.show(&service_path));
            }
            Err(e) => {
                eprintln!("quis: cannot remove {} ({})", paths.show(&service_path), e.kind());
                failed = true;
            }
        }
    }
    if let Some(s) = &state {
        if s.token_created && is_a_token(&s.token_file) {
            match std::fs::remove_file(&s.token_file) {
                Ok(()) => println!("Removed the token file {}.", paths.show(&s.token_file)),
                Err(e) => {
                    eprintln!("quis: cannot remove {} ({})", paths.show(&s.token_file), e.kind());
                    failed = true;
                }
            }
        }
        if let Some(log) = s.log.as_ref().filter(|l| l.exists()) {
            let _ = std::fs::remove_file(log);
        }
    }
    if !failed {
        let _ = std::fs::remove_file(&paths.state);
    }
    println!("Restart Codex so running sessions stop using the proxy.");
    Some(if failed { super::super::EXIT_INTERNAL } else { super::super::EXIT_ALLOW })
}

// ---- status --------------------------------------------------------------------------------------

fn status(paths: &Paths, args: &CodexArgs) -> i32 {
    let state = read_state(&paths.state);
    let port = state.as_ref().map(|s| s.port).unwrap_or(args.port);
    let token_file = state.as_ref().map(|s| s.token_file.clone()).unwrap_or_else(|| paths.token_file.clone());
    let service_path = state.as_ref().map(|s| s.service_path.clone()).unwrap_or_else(|| paths.service.clone());
    let kind = state.as_ref().map(|s| s.service).unwrap_or(paths.kind);
    println!("{SETUP}: status");
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "?".into());
    println!("  quis {} ({exe})", env!("CARGO_PKG_VERSION"));
    match &state {
        Some(_) => println!("  setup: done on this machine (port {port})"),
        None => println!("  setup: not set up (run: {SETUP})"),
    }
    let token = match super::super::proxy::token_from_file(&token_file) {
        Ok(t) => {
            println!("  token file: {}, mode 600", paths.show(&token_file));
            Some(t)
        }
        Err(why) if token_file.symlink_metadata().is_ok() => {
            println!("  token file: {}: {why}", paths.show(&token_file));
            None
        }
        Err(_) => {
            println!("  token file: missing ({})", paths.show(&token_file));
            None
        }
    };
    if service_path.exists() {
        println!(
            "  service: {}, {}",
            paths.show(&service_path),
            if service::loaded_unit(&service::CODEX, kind, &service_path) { "loaded" } else { "written, not loaded" }
        );
        match service::recorded_env(kind, &service_path, "OPENAI_BASE_URL").flatten() {
            Some(u) => println!("  upstream: {}", origin(&u)),
            None => println!("  upstream: not set in the service"),
        }
        let body = std::fs::read_to_string(&service_path).unwrap_or_default();
        let apps_off = body.contains(APPS_OFF_FLAG);
        let watches = body.contains(CONFIG_FLAG);
        let apps = crate::codex_config::read(&paths.config);
        if apps_off {
            let mut warnings = Vec::new();
            if !apps.as_ref().is_some_and(|a| a.off) {
                warnings.push(if watches {
                    "Warning: the config no longer sets apps = false, so the proxy holds code-mode exec back on the deferral \
                     signals again; run quis setup codex --no-apps again"
                        .to_string()
                } else {
                    "Warning: the config no longer sets apps = false; run quis setup codex again".to_string()
                });
            }
            if !watches {
                warnings.push(format!(
                    "Warning: the service does not watch Codex's config (written before {CONFIG_FLAG}), so apps turned back on \
                     there go unseen; run quis setup codex --no-apps again"
                ));
            }
            println!(
                "  proxy mode: Codex's ChatGPT apps known off ({APPS_OFF_FLAG}, from --no-apps){}: local MCP deferral doesn't \
                 hold back code-mode exec; a codex_apps mention in a request still does. {PER_RUN}{}",
                if watches { " while the config sets apps = false and no profile turns them on" } else { "" },
                warnings.iter().map(|w| format!(". {w}")).collect::<String>()
            );
        }
        for name in apps.iter().flat_map(|a| a.profiles_on.iter()) {
            println!(
                "  Warning: profile {name} turns apps on (codex -p {name} runs with ChatGPT apps){}",
                if apps_off { ", so the proxy doesn't treat apps as off while it exists" } else { "" }
            );
        }
    } else {
        println!("  service: missing ({})", paths.show(&service_path));
    }
    let answering = token.as_ref().is_some_and(|t| {
        routing::parse_quis_url(&format!("http://127.0.0.1:{port}/{t}/openai")).is_some_and(|u| routing::healthy(&u))
    });
    println!("  proxy: {} on 127.0.0.1:{port}", if answering { "answering under the token" } else { "not answering" });
    let shown = paths.show(&paths.config);
    match inspect_config(&paths.config, &shown) {
        Ok(c) if !c.exists => println!("  config: {shown} does not exist"),
        Ok(c) => match c.text.parse::<toml::Table>() {
            Ok(t) => {
                match t.get("openai_base_url").and_then(|v| v.as_str()) {
                    Some(u) => match routing::parse_quis_url(u) {
                        Some(q) => println!(
                            "  config: {shown} routes Codex to quis (port {}{}), mode {:o}",
                            q.port,
                            if token.as_ref() == Some(&q.token) { "" } else { ", another token" },
                            c.mode
                        ),
                        None => println!("  config: {shown} sends Codex to {}", origin(u)),
                    },
                    None => println!("  config: {shown} does not set openai_base_url (Codex goes straight to OpenAI)"),
                }
                let apps = t.get("features").and_then(|f| f.get("apps")).and_then(|v| v.as_bool());
                println!(
                    "  ChatGPT apps: {}",
                    match apps {
                        Some(false) => "off (apps = false: no call can send a restored value to one)",
                        _ => "on (Codex's default): quis keeps placeholders in direct calls to apps and holds back \
                              code-mode exec only on signs that apps are reachable; app calls carry Codex's turn \
                              metadata to ChatGPT outside quis. quis setup codex --no-apps turns them off (the full fix)",
                    }
                );
                if non_prefixed_mcp(&t) {
                    println!("  MCP tool names: {NON_PREFIXED}");
                }
                println!(
                    "  questions: {}",
                    if can_ask(&t) {
                        "quis can ask you in Codex before a command sends a real password or key to another computer".to_string()
                    } else {
                        format!("quis can't ask you in Codex ({ASKS} isn't on), so a command that would send a real password or key to another computer isn't run. To have it ask: {SETUP}")
                    }
                );
                let compression = t.get("features").and_then(|f| f.get("enable_request_compression")).and_then(|v| v.as_bool());
                println!(
                    "  request compression: {}",
                    match compression {
                        Some(false) => "off (quis can read the bodies)",
                        Some(true) => "on (quis refuses compressed bodies with 415)",
                        None => "Codex's default, on (quis refuses compressed bodies with 415)",
                    }
                );
            }
            Err(_) => println!("  config: {shown} is not valid TOML"),
        },
        Err(why) => println!("  config: {why}"),
    }
    println!("  web search and image generation: refused by quis (Codex sends them to /alpha/search and the images API, which quis does not check); those tools don't work");
    let sign_in = sign_in(&paths.auth);
    match sign_in.upstream() {
        Some((u, _)) => println!("  Codex signs in with {} ({u})", sign_in.describe("")),
        None => println!("  Codex's sign-in: {}", sign_in.describe(&paths.show(&paths.auth))),
    }
    super::super::EXIT_ALLOW
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://127.0.0.1:8801/0123456789abcdef0123456789abcdef/openai";

    #[test]
    fn the_default_port_is_8801() {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: CodexArgs,
        }
        assert_eq!(Cli::parse_from(["quis"]).args.port, 8801);
    }

    #[test]
    fn edits_are_marked_and_strip_takes_them_out() {
        for original in [
            "",
            "model = \"m\"\n",
            "model = \"m\"",
            "model = \"m\"\n\n[features]\njs_repl = true\n",
            "[features]\nenable_request_compression = true\n",
            "openai_base_url = \"https://gw.example.com/v1\"\n[desktop]\nx = 1\n",
            "# a comment\n\n[features] # mine\njs_repl = true\n[other]\ny = 2\n",
        ] {
            let edited = edit(original, URL, false).unwrap();
            assert_eq!(top_level_base_url(&edited).as_deref(), Some(URL), "{edited}");
            let stripped = strip(&edited);
            let expected = if original.ends_with('\n') || original.is_empty() { original.to_string() } else { format!("{original}\n") };
            assert_eq!(stripped, expected, "{original:?} -> {edited}");
            // Editing again what was stripped gives the same file (a re-run).
            assert_eq!(edit(&stripped, URL, false).unwrap(), edit(&expected, URL, false).unwrap());
        }
    }

    /// A config that a setup from before quis could ask wrote: an update adds the lines, and undo takes all of them out.
    #[test]
    fn an_older_setups_config_learns_to_ask() {
        let dir = tempfile::tempdir().unwrap();
        let (config, backup) = (dir.path().join("config.toml"), dir.path().join("config.toml.quis-backup"));
        for original in ["model = \"m\"\n", "suppress_unstable_features_warning = false\n[features]\njs_repl = true\n[other]\ny = 2\n"] {
            for no_apps in [false, true] {
                let old = edit_as(original, URL, &lines_of(no_apps, false)).unwrap();
                assert!(!old.contains(ASKS) && !old.contains("suppress_unstable_features_warning = true"));
                std::fs::write(&config, &old).unwrap();
                std::fs::write(&backup, original).unwrap();
                let is_whole = |c: &Path| untouched(&inspect_config(c, "").unwrap(), true, &backup);
                assert!(is_whole(&config), "undo puts an older one back whole");
                assert_eq!(let_it_ask(&config), Ok(true));
                let now = std::fs::read_to_string(&config).unwrap();
                assert_eq!(now, edit(original, URL, no_apps).unwrap());
                let table = now.parse::<toml::Table>().unwrap();
                assert!(can_ask(&table) && table[QUIET].as_bool() == Some(true) && is_whole(&config), "{now}");
                assert_eq!(strip(&now), original);
                assert_eq!(let_it_ask(&config), Ok(false), "once");
                // Turned off by the person: theirs, for an update and for an undo.
                std::fs::write(&config, now.replace("default_mode_request_user_input = true", "default_mode_request_user_input = false")).unwrap();
                assert_eq!(let_it_ask(&config), Ok(false));
                assert!(strip(&std::fs::read_to_string(&config).unwrap()).contains("default_mode_request_user_input = false"));
            }
        }
        // One that setup didn't write stays as it is.
        std::fs::write(&config, format!("openai_base_url = \"{URL}\"\n")).unwrap();
        assert_eq!(let_it_ask(&config), Ok(false));
    }

    #[test]
    fn shapes_line_edits_cannot_handle_are_refused() {
        for bad in ["features = { js_repl = true }\n", "features.js_repl = true\n", "x = \"unterminated\n"] {
            assert!(edit(bad, URL, false).is_err(), "{bad}");
        }
        // A table header inside a multi-line string fools the line scan: the parse check catches it.
        let tricky = "notes = \"\"\"\n[features]\n\"\"\"\n";
        if let Ok(e) = edit(tricky, URL, false) {
            assert_eq!(e.parse::<toml::Table>().unwrap()["notes"].as_str(), Some("[features]\n"));
        }
    }

    #[test]
    fn an_unmarked_quis_url_is_never_kept_as_the_users_own() {
        let hand = format!("openai_base_url = \"{URL}\"\nmodel = \"m\"\n");
        assert_eq!(strip(&hand), "model = \"m\"\n");
        let theirs = "openai_base_url = \"https://gw.example.com/v1\"\n";
        assert_eq!(strip(theirs), theirs);
    }

    #[test]
    fn only_auth_mode_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("auth.json");
        for (body, want) in [
            (r#"{"auth_mode":"chatgpt","tokens":{"access_token":"x"}}"#, SignIn::Chatgpt),
            (r#"{"auth_mode":"apikey","OPENAI_API_KEY":"sk"}"#, SignIn::ApiKey),
            (r#"{"OPENAI_API_KEY":"sk"}"#, SignIn::Unreadable),
            ("{", SignIn::Unreadable),
            (r#"{"auth_mode":"agentIdentity"}"#, SignIn::Other("agentIdentity".into())),
            (r#"{"auth_mode":"sk-not an identifier, maybe a secret"}"#, SignIn::Other("(unrecognised)".into())),
        ] {
            std::fs::write(&p, body).unwrap();
            assert_eq!(sign_in(&p), want, "{body}");
        }
        assert_eq!(sign_in(&dir.path().join("none.json")), SignIn::Missing);
    }
}
