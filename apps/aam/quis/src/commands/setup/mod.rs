//! `quis setup claude-code` (`docs/aam-plugin.md` §8.1): route Claude Code
//! through a `quis proxy` user service, in the user's own files only.
//!
//! 1. A session token in `~/.config/quis/proxy-token` (folder 700, file 600).
//! 2. A user service running `quis proxy --port <n> --token-file <file>`
//!    (launchd agent / systemd user unit, mode 600), loaded only with consent.
//!    The daemon's upstream, in the service's environment, comes only from the
//!    user's Claude Code settings (`env.ANTHROPIC_BASE_URL`, or its backup on a
//!    re-run) or an explicit `--upstream`: never silently from setup's own
//!    environment, which an injected instruction could set. A
//!    shell value is shown in the plan, unused. A URL that reaches quis
//!    itself never is one (no loop). None means the public API, written into
//!    the service by name. On a re-run without a usable backup,
//!    the existing service file says which gateway came before; with neither,
//!    setup refuses until `--upstream`. CA bundles follow the same
//!    rule: Claude Code's settings `env` or `--ca-bundle`.
//! 3. Once the proxy answers under its token, and only with explicit consent:
//!    `env.ANTHROPIC_BASE_URL` in Claude Code's user settings, with a backup,
//!    mode 600.
//!
//! Nothing changes without consent: in a terminal it asks; otherwise it
//! prints the plan and stops unless `--yes` was given. It refuses to fight
//! managed policy. The token is never printed, put in an argument, or written
//! anywhere but its file and the settings `env` the user agreed to.
//! `--undo` puts it all back; `--status` reports without changing anything.

pub(crate) mod claude_plugin;
pub(crate) mod codex;
pub(crate) mod policy;
pub(crate) mod service;
mod settings;

use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::routing;
pub use service::Kind;

const DEFAULT_PORT: u16 = 8800;
const PUBLIC_API: &str = "https://api.anthropic.com";
/// How long a freshly loaded service has to answer.
const VERIFY: Duration = Duration::from_secs(5);
/// CA bundles a TLS-inspecting network needs; carried into the service.
/// They come only from Claude Code's settings `env` or `--ca-bundle`, never
/// from setup's own environment, and are always written into the
/// service — empty when unset — so nothing the service manager holds stands in.
const CA_VARS: &[&str] = &["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"];
/// The network proxy the daemon reaches its upstream through, as Claude Code
/// would. Same rule as the CA bundles: Claude Code's settings `env` (either
/// spelling) or `--https-proxy` / `--no-proxy`, never setup's own environment;
/// each written into the service, empty when unset. The proxy's HTTP client
/// reads an uppercase variable that is set, even empty, before the lowercase
/// one, so nothing the service manager holds stands in.
const PROXY_VARS: &[&str] = &["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"];

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
    /// The guided setup, with no tool named: look, show a list, ask, do, test (`super::guided`).
    #[command(flatten)]
    pub guided: super::guided::SetupArgs,
    #[command(subcommand)]
    pub target: Option<Target>,
}

#[derive(Debug, clap::Subcommand)]
pub enum Target {
    /// Send all of Claude Code through a quis program that starts when you log in
    #[command(name = "claude-code")]
    ClaudeCode(ClaudeCodeArgs),
    /// Send Codex (signed in with ChatGPT or an API key) through a quis program of its own
    Codex(codex::CodexArgs),
    /// Add quis's plugin to every Claude Code that reads your settings: the terminal's, the Claude app's,
    /// and those that other programs start
    #[command(name = "claude-code-plugin")]
    ClaudeCodePlugin(claude_plugin::PluginArgs),
}

#[derive(Debug, clap::Args)]
pub struct ClaudeCodeArgs {
    /// Loopback port for the proxy.
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,
    /// Where the session token lives (default ~/.config/quis/proxy-token).
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
    /// Agree to the whole plan without being asked (what /quis:setup passes
    /// once you have agreed in Claude Code).
    #[arg(long)]
    pub yes: bool,
    /// Print the plan and change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Write the service file but do not load it.
    #[arg(long)]
    pub no_load: bool,
    /// Leave Claude Code's settings alone.
    #[arg(long)]
    pub no_settings: bool,
    /// Send the proxy's traffic to this gateway instead of the one in your
    /// Claude Code settings (default: that one, else the public API).
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,
    /// A PEM bundle of extra CA certificates the proxy trusts for its upstream
    /// (written as SSL_CERT_FILE; default: the bundles in your Claude Code
    /// settings `env`).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The http(s) proxy the proxy reaches its upstream through (written as
    /// HTTPS_PROXY; default: the one in your Claude Code settings `env`).
    #[arg(long, value_name = "URL")]
    pub https_proxy: Option<String>,
    /// Hosts the proxy reaches without that proxy, comma-separated (written as
    /// NO_PROXY; default: the list in your Claude Code settings `env`).
    #[arg(long, value_name = "LIST")]
    pub no_proxy: Option<String>,
    /// Put everything back: settings from the backup, the service unloaded and
    /// removed (with --dry-run: say what that would do).
    #[arg(long, conflicts_with_all = ["yes", "no_load", "no_settings", "status", "upstream", "ca_bundle", "https_proxy", "no_proxy"])]
    pub undo: bool,
    /// Report how this machine is set up; change nothing.
    #[arg(long, conflicts_with_all = ["yes", "dry_run", "no_load", "no_settings", "upstream", "ca_bundle", "https_proxy", "no_proxy"])]
    pub status: bool,
    /// Where managed policy is looked for (tests; not in release builds).
    #[cfg(debug_assertions)]
    #[arg(long, hide = true, default_value = "/", value_name = "DIR")]
    pub policy_root: PathBuf,
    /// The service manager to write for (tests; not in release builds).
    #[cfg(debug_assertions)]
    #[arg(long, hide = true, value_enum)]
    pub service: Option<Kind>,
}

impl ClaudeCodeArgs {
    /// `/`, except where a test build points it elsewhere.
    fn policy_root(&self) -> &Path {
        #[cfg(debug_assertions)]
        return &self.policy_root;
        #[cfg(not(debug_assertions))]
        return Path::new("/");
    }

    fn service_kind(&self) -> Kind {
        #[cfg(debug_assertions)]
        return self.service.unwrap_or_else(Kind::native);
        #[cfg(not(debug_assertions))]
        return Kind::native();
    }
}

/// What setup left behind, for `--undo` and `--status`
/// (`~/.config/quis/claude-code-setup.json`, mode 600). Paths, flags and the
/// upstream without credentials or query ([`routing::redact`]); never the
/// token. The full upstream URL lives only in the mode-600 service file.
#[derive(Debug, Serialize, Deserialize)]
struct State {
    version: u32,
    service: Kind,
    service_path: PathBuf,
    port: u16,
    token_file: PathBuf,
    token_created: bool,
    settings_path: PathBuf,
    settings_written: bool,
    settings_existed: bool,
    settings_mode: u32,
    settings_backup: Option<PathBuf>,
    /// Redacted.
    upstream: Option<String>,
    /// Where the upstream came from: "settings", "backup" or "--upstream".
    #[serde(default)]
    upstream_source: Option<String>,
}

struct Paths {
    home: PathBuf,
    token_file: PathBuf,
    state: PathBuf,
    settings: PathBuf,
    backup: PathBuf,
    kind: Kind,
    service: PathBuf,
    log: Option<PathBuf>,
}

impl Paths {
    fn new(token_file: Option<&Path>, kind: Kind) -> Result<Self, String> {
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .ok_or("HOME is not set")?;
        let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from);
        let quis_dir = xdg.clone().unwrap_or_else(|| home.join(".config")).join("quis");
        let token_file = match token_file {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => std::env::current_dir().map_err(|e| format!("cannot resolve --token-file ({})", e.kind()))?.join(p),
            None => quis_dir.join("proxy-token"),
        };
        let claude = std::env::var_os("CLAUDE_CONFIG_DIR")
            .filter(|c| !c.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".claude"));
        Ok(Paths {
            service: kind.path(&home, xdg.as_deref()),
            log: kind.log_path(&home),
            state: quis_dir.join("claude-code-setup.json"),
            settings: claude.join("settings.json"),
            backup: claude.join("settings.json.quis-backup"),
            home,
            token_file,
            kind,
        })
    }

    /// `~/…` for paths under HOME: what the user recognises.
    fn show(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
    }
}

pub fn exec(args: Args) -> i32 {
    match args.target {
        None => super::guided::setup(args.guided),
        Some(Target::ClaudeCode(a)) => claude_code(a),
        Some(Target::Codex(a)) => codex::exec(a),
        Some(Target::ClaudeCodePlugin(a)) => claude_plugin::exec(a),
    }
}

/// Whether what `args` ask for may be done: only to look needs no yes, and an AI agent's isn't a person's.
/// `Err`: the exit code, after it was said.
fn agreed(command: &str, changes: bool, yes: bool, undo: bool) -> Result<(), i32> {
    let asked = || std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let command = format!("{command}{}", if undo { " --undo" } else { "" });
    if changes && (yes || undo || asked()) { super::guided::a_person_agrees(&command, false) } else { Ok(()) }
}

fn claude_code(args: ClaudeCodeArgs) -> i32 {
    if let Err(code) = agreed("quis setup claude-code", !args.dry_run && !args.status, args.yes, args.undo) {
        return code;
    }
    let paths = match Paths::new(args.token_file.as_deref(), args.service_kind()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("quis: {e}");
            return super::EXIT_CONFIG;
        }
    };
    if args.undo {
        let undone = undo(&paths, args.dry_run);
        // The integration's judgment memory goes with it (fingerprints only).
        let forgot = crate::memory::forget_integration(&crate::config::Overrides::default(), crate::memory::CLAUDE_CODE, args.dry_run, undone.is_some());
        let Some(code) = undone else {
            // Setup left nothing here: said after the memory's line, so the two agree.
            println!("{} to undo: quis setup claude-code has not set up this machine.", if forgot.found { "Nothing else" } else { "Nothing" });
            return if forgot.ok { super::EXIT_ALLOW } else { super::EXIT_INTERNAL };
        };
        return if forgot.ok || code != super::EXIT_ALLOW { code } else { super::EXIT_INTERNAL };
    }
    if args.status {
        return status(&paths, &args);
    }
    apply(&paths, &args)
}

fn refuse(why: &str) -> i32 {
    eprintln!("quis setup claude-code: refusing: {why}");
    eprintln!("Nothing was changed.");
    super::EXIT_CONFIG
}

fn read_state(path: &Path) -> Option<State> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

impl State {
    /// The state, unless it names a file that setup never writes: whoever changed it, an undo touches
    /// nothing else on its word.
    fn if_setup_wrote_it(self, paths: &Paths) -> Option<State> {
        let service = self.service.path_for(&service::CLAUDE_CODE, &paths.home, std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from).as_deref());
        let backup = self.settings_backup.as_ref().is_none_or(|b| *b == self.settings_path.with_file_name("settings.json.quis-backup"));
        (self.service_path == service && self.settings_path.file_name() == paths.settings.file_name() && backup).then_some(self)
    }
}

/// The files `--undo` deletes, as far as they are there now (`quis uninstall --plan`).
pub(crate) fn undo_deletes() -> Vec<PathBuf> {
    let Ok(paths) = Paths::new(None, Kind::native()) else { return Vec::new() };
    let Some(s) = read_state(&paths.state).and_then(|s| s.if_setup_wrote_it(&paths)) else { return Vec::new() };
    let mut all = vec![s.service_path.clone(), paths.state.clone()];
    all.extend(s.token_created.then(|| s.token_file.clone()).filter(|t| is_a_token(t)));
    let backup = s.settings_path.with_file_name("settings.json.quis-backup");
    all.extend(settings::undo_deletes(&s.settings_path, &backup, s.settings_existed));
    all.retain(|p| p.is_file());
    all
}

/// A token file as setup makes it: whatever a state says, nothing else is deleted as one.
fn is_a_token(path: &Path) -> bool {
    super::proxy::token_from_file(path).is_ok()
}

/// `scheme://host[:port]` of a URL: enough to name it, never a path or query
/// that might carry a credential.
fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    format!("{scheme}://{host}")
}

/// Where the daemon's upstream came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Flag,
    Settings,
    Backup,
    /// The service an earlier setup wrote.
    Service,
}

impl Source {
    fn key(self) -> &'static str {
        match self {
            Source::Flag => "--upstream",
            Source::Settings => "settings",
            Source::Backup => "backup",
            Source::Service => "service",
        }
    }
}

/// Why a URL cannot be the daemon's upstream, if it cannot.
fn unusable_upstream(url: &str, port: u16) -> Option<&'static str> {
    if routing::parse_http_url(url).is_none() {
        return Some("is not an http(s) URL");
    }
    if routing::is_quis_url(url) {
        return Some("points at quis itself");
    }
    if routing::points_at_port(url, port) {
        return Some("points at the proxy's own port");
    }
    None
}

/// The daemon's upstream: `--upstream` if given, else the
/// gateway in the user's Claude Code settings. When the settings already point
/// at quis (a re-run), the gateway Claude Code used before: the one in a
/// usable settings backup, else the one the existing service forwards to,
/// else none can be known and setup refuses until `--upstream`
/// is given, so a gateway is never dropped silently. Never setup's own
/// environment. A URL that reaches quis itself is never one (a loop); the
/// public API needs none. `Err` is why setup refuses.
fn choose_upstream(
    flag: Option<&str>,
    settings: Option<&str>,
    backup: &settings::Backup,
    service: Option<Option<String>>,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Option<(String, Source)>, String> {
    let public = |v: &str| v.trim_end_matches('/') == PUBLIC_API;
    if let Some(v) = flag.map(str::trim) {
        if let Some(why) = unusable_upstream(v, port) {
            return Err(format!("the --upstream URL {why}"));
        }
        return Ok((!public(v)).then(|| (v.to_string(), Source::Flag)));
    }
    let settings = settings.map(str::trim).filter(|v| !v.is_empty());
    let Some(v) = settings else {
        return Ok(None);
    };
    if !routing::is_quis_url(v) {
        if let Some(why) = unusable_upstream(v, port) {
            notes.push(format!("ANTHROPIC_BASE_URL in your Claude Code settings {why}; it is not used as the upstream."));
            return Ok(None);
        }
        return Ok((!public(v)).then(|| (v.to_string(), Source::Settings)));
    }
    const PASS: &str = "pass --upstream URL with the gateway Claude Code should reach through quis (--upstream \
                        https://api.anthropic.com for the public API)";
    let (before, source, place) = match (backup, service) {
        (settings::Backup::Usable(url), _) => (url.clone(), Source::Backup, "the settings backup"),
        (settings::Backup::Unusable, Some(url)) => (url, Source::Service, "the existing service file"),
        (settings::Backup::Unusable, None) => {
            return Err(format!(
                "Claude Code's settings already point at quis, and neither a settings backup nor a service file says \
                 where its traffic went before; {PASS}"
            ))
        }
    };
    match before.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) if public(v) => Ok(None),
        Some(v) => match unusable_upstream(v, port) {
            Some(why) => Err(format!("ANTHROPIC_BASE_URL in {place} {why}; {PASS}")),
            None => Ok(Some((v.to_string(), source))),
        },
    }
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {} ({})", dir.display(), e.kind()))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    settings::write_atomic(path, bytes, 0o600)
}

/// Ask on the terminal; anything but y/yes is no.
fn ask(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn apply(paths: &Paths, args: &ClaudeCodeArgs) -> i32 {
    // ---- inspect (read-only) ----
    if let Err(why) = policy::check(args.policy_root()) {
        return refuse(&why);
    }
    if let Some(provider) = policy::cloud_provider(|k| std::env::var(k).ok()) {
        return refuse(&format!("this shell sends Claude Code to {provider}; quis routes only the Anthropic API"));
    }
    let current = match settings::inspect(&paths.settings) {
        Ok(c) => Some(c),
        Err(why) if !args.no_settings => return refuse(&why),
        Err(_) => None,
    };
    if let Some(provider) = current.as_ref().and_then(|c| policy::cloud_provider(|k| c.env(k).map(str::to_string))) {
        return refuse(&format!(
            "{} sends Claude Code to {provider}; quis routes only the Anthropic API",
            paths.show(&paths.settings)
        ));
    }
    let existing_token = if paths.token_file.symlink_metadata().is_ok() {
        match super::proxy::token_from_file(&paths.token_file) {
            Ok(t) => Some(t),
            Err(why) => return refuse(&format!("{} ({}); fix or remove it", why, paths.show(&paths.token_file))),
        }
    } else {
        None
    };
    let state = read_state(&paths.state);
    let mut notes = Vec::new();
    let chosen = match choose_upstream(
        args.upstream.as_deref(),
        current.as_ref().and_then(|c| c.base_url()),
        &settings::backup_state(&paths.backup),
        service::recorded_env(paths.kind, &paths.service, "ANTHROPIC_BASE_URL"),
        args.port,
        &mut notes,
    ) {
        Ok(c) => c,
        Err(why) => return refuse(&why),
    };
    let upstream = chosen.as_ref().map(|(u, _)| u.clone());
    // Setup's own environment is never a source: show it, as found.
    if let Some(shell) = std::env::var("ANTHROPIC_BASE_URL").ok().filter(|v| !v.trim().is_empty()) {
        if upstream.as_deref() != Some(shell.trim()) {
            notes.push(if routing::is_quis_url(&shell) {
                "ANTHROPIC_BASE_URL in this shell points at quis itself; it is not used.".to_string()
            } else {
                format!(
                    "ANTHROPIC_BASE_URL in this shell is {}; it is not used. To make it the upstream, pass \
                     --upstream with it.",
                    routing::redact(&shell)
                )
            });
        }
    }
    // CA bundles: Claude Code's settings `env`, then --ca-bundle.
    let mut ca: Vec<(&str, String, String)> = Vec::new();
    for var in CA_VARS {
        if let Some(v) = current.as_ref().and_then(|c| c.env(var)).filter(|v| !v.trim().is_empty()) {
            ca.push((var, v.to_string(), format!("env in {}", paths.show(&paths.settings))));
        }
    }
    if let Some(bundle) = &args.ca_bundle {
        let bundle = match std::path::absolute(bundle) {
            Ok(b) if b.is_file() => b,
            _ => return refuse(&format!("the --ca-bundle file {} is not a readable file", bundle.display())),
        };
        ca.retain(|(var, _, _)| *var != "SSL_CERT_FILE");
        ca.push(("SSL_CERT_FILE", bundle.display().to_string(), "--ca-bundle".into()));
    }
    for var in CA_VARS {
        if let Some(shell) = std::env::var(var).ok().filter(|v| !v.trim().is_empty()) {
            if !ca.iter().any(|(v, value, _)| v == var && *value == shell) {
                notes.push(format!(
                    "{var} in this shell is {shell}; it is not used. To have the proxy trust it, pass --ca-bundle with \
                     it, or set it in the env of {}.",
                    paths.show(&paths.settings)
                ));
            }
        }
    }
    // Network proxies: Claude Code's settings `env`, then the flags.
    let mut proxies: Vec<(&str, String, String)> = Vec::new();
    for var in PROXY_VARS {
        let lower = var.to_ascii_lowercase();
        let found = current.as_ref().and_then(|c| c.env(var).or_else(|| c.env(&lower)));
        if let Some(v) = found.filter(|v| !v.trim().is_empty()) {
            proxies.push((var, v.to_string(), format!("env in {}", paths.show(&paths.settings))));
        }
    }
    for (var, flag, given) in [("HTTPS_PROXY", "--https-proxy", &args.https_proxy), ("NO_PROXY", "--no-proxy", &args.no_proxy)] {
        if let Some(value) = given {
            proxies.retain(|(v, _, _)| *v != var);
            proxies.push((var, value.clone(), flag.into()));
        }
    }
    for (var, value, source) in &proxies {
        let usable = if *var == "NO_PROXY" {
            !value.chars().any(char::is_control)
        } else {
            routing::parse_http_url(value).is_some() && !routing::is_quis_url(value) && !routing::points_at_port(value, args.port)
        };
        if !usable {
            let who = if source.starts_with("--") { source.clone() } else { format!("{var} ({source})") };
            return refuse(&format!(
                "{who} is not usable by the proxy: {}",
                if *var == "NO_PROXY" {
                    "a comma-separated list of hosts, on one line"
                } else {
                    "an http or https proxy URL that is not quis itself"
                }
            ));
        }
    }
    for var in PROXY_VARS {
        for name in [var.to_string(), var.to_ascii_lowercase()] {
            let Some(shell) = std::env::var(&name).ok().filter(|v| !v.trim().is_empty()) else { continue };
            if proxies.iter().any(|(v, value, _)| v == var && *value == shell) {
                continue;
            }
            let how = match *var {
                "HTTPS_PROXY" => "pass --https-proxy with it, or set it",
                "NO_PROXY" => "pass --no-proxy with it, or set it",
                _ => "set it",
            };
            notes.push(format!(
                "{name} in this shell is {}; it is not used. To have the proxy use it, {how} in the env of {}.",
                shown_proxy(var, &shell),
                paths.show(&paths.settings)
            ));
        }
    }
    let from_service = chosen.as_ref().is_some_and(|(_, s)| *s == Source::Service);
    if args.upstream.is_none() && !from_service {
        if let Some(prev) = state.as_ref().filter(|s| s.upstream_source.as_deref() == Some("--upstream")) {
            notes.push(format!(
                "The previous setup used --upstream {}; pass it again to keep it.",
                prev.upstream.as_deref().unwrap_or("(unknown)")
            ));
        }
    }
    let port_free = std::net::TcpListener::bind(("127.0.0.1", args.port)).is_ok();
    let ours_running = !port_free
        && existing_token.as_ref().is_some_and(|t| {
            routing::parse_quis_url(&format!("http://127.0.0.1:{}/{t}/anthropic", args.port)).is_some_and(|u| routing::healthy(&u))
        });
    if !port_free && !ours_running {
        return refuse(&format!(
            "port {} on 127.0.0.1 is in use by another program; choose a free one with --port",
            args.port
        ));
    }
    let quis = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("quis: cannot find this quis binary's path ({})", e.kind());
            return super::EXIT_INTERNAL;
        }
    };

    // ---- the plan ----
    let load = !args.no_load;
    let write_settings = !args.no_settings;
    let url_shown = format!("http://127.0.0.1:{}/<token>/anthropic", args.port);
    let mut plan = String::from("quis setup claude-code will:\n");
    if existing_token.is_some() {
        plan.push_str(&format!("  1. Use the session token in {} (mode 600).\n", paths.show(&paths.token_file)));
    } else {
        // Say what is true of the folder: setup creates it 700, but leaves an existing one as it is.
        let folder = paths.token_file.parent().map(Path::to_path_buf).unwrap_or_default();
        let where_ = match std::fs::metadata(&folder) {
            Ok(m) if m.permissions().mode() & 0o077 != 0 => {
                format!("; its folder {} is mode {:o}", paths.show(&folder), m.permissions().mode() & 0o777)
            }
            Ok(_) => format!(", in {}, which only you can open", paths.show(&folder)),
            Err(_) => ", in a new folder only you can open (mode 700)".to_string(),
        };
        plan.push_str(&format!(
            "  1. Create a session token in {} (mode 600{where_}). It never appears in arguments, the service file \
             or logs.\n",
            paths.show(&paths.token_file)
        ));
    }
    plan.push_str(&format!(
        "  2. Write a user service that starts at login and keeps the proxy running:\n       {} (mode 600)\n       \
         running: quis proxy --port {} --token-file {} --session-ttl {}\n       \
         (one proxy session per Claude Code session, each forgotten after {} idle)\n",
        paths.show(&paths.service),
        args.port,
        paths.show(&paths.token_file),
        service::SESSION_TTL,
        service::SESSION_TTL
    ));
    if let Some(log) = &paths.log {
        plan.push_str(&format!("       log: {} (mode 600; counts only, never prompt text)\n", paths.show(log)));
    }
    match &chosen {
        Some((u, source)) => plan.push_str(&format!(
            "       upstream: {} (from {})\n",
            routing::redact(u),
            match source {
                Source::Flag => "--upstream".to_string(),
                Source::Settings => format!("ANTHROPIC_BASE_URL in {}", paths.show(&paths.settings)),
                Source::Backup => format!("ANTHROPIC_BASE_URL in {}, from before setup", paths.show(&paths.backup)),
                Source::Service => format!("the existing service file {}", paths.show(&paths.service)),
            }
        )),
        None => plan.push_str(&format!(
            "       upstream: the public Anthropic API ({PUBLIC_API}, written into the service)\n"
        )),
    }
    if ca.is_empty() {
        plan.push_str("       CA bundles: none (the built-in roots)\n");
    }
    for (var, value, source) in &ca {
        plan.push_str(&format!("       CA bundle: {var}={value} (from {source})\n"));
    }
    if proxies.is_empty() {
        plan.push_str("       network proxies: none (written empty, so none the service manager holds is used)\n");
    }
    for (var, value, source) in &proxies {
        plan.push_str(&format!("       network proxy: {var}={} (from {source})\n", shown_proxy(var, value)));
    }
    plan.push_str(if load {
        "     and load it now.\n"
    } else {
        "     but not load it (--no-load).\n"
    });
    if write_settings {
        plan.push_str(&format!(
            "  3. Set env.ANTHROPIC_BASE_URL = {url_shown} in {}, keeping your other settings. A backup goes to {}, \
             and the file becomes mode 600 because the URL carries the token.{}\n",
            paths.show(&paths.settings),
            paths.show(&paths.backup),
            if load { " This happens only once the proxy answers." } else { "" }
        ));
    } else {
        plan.push_str(&format!("  3. Leave {} alone (--no-settings).\n", paths.show(&paths.settings)));
    }
    for note in &notes {
        plan.push_str(&format!("Note: {note}\n"));
    }
    plan.push_str(
        "Managed settings from your organisation's console cannot be checked here; if they pin routing, Claude Code \
         keeps theirs.\n",
    );
    plan.push_str("Restart Claude Code afterwards: a session that is already running keeps its old routing.\n");
    plan.push_str("Undo everything with: quis setup claude-code --undo\n");
    println!("{plan}");

    // ---- consent ----
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let (do_service, do_settings) = if args.dry_run {
        (false, false)
    } else if args.yes {
        (true, write_settings)
    } else if interactive {
        let service = ask(if load { "Write and load the service?" } else { "Write the service file?" });
        let settings = service && write_settings && ask(&format!("Set ANTHROPIC_BASE_URL in {}?", paths.show(&paths.settings)));
        (service, settings)
    } else {
        (false, false)
    };
    if !do_service {
        println!(
            "Nothing was changed. To apply this plan, run: quis setup claude-code --yes (or run it in a terminal to \
             be asked step by step)."
        );
        return super::EXIT_ALLOW;
    }

    // Another home's service of the same name is never stopped or replaced: then nothing here is changed.
    if load {
        if let Err(why) = service::may_load(&service::CLAUDE_CODE, paths.kind, &paths.service) {
            return refuse(&why);
        }
    }

    // ---- apply ----
    let token_created = existing_token.is_none();
    let token = match existing_token {
        Some(t) => t,
        None => match create_token(&paths.token_file) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("quis: {e}");
                return super::EXIT_INTERNAL;
            }
        },
    };
    // Every routing variable is written, so nothing the service manager holds
    // (`launchctl setenv`, `systemctl --user set-environment`) stands in for
    // it: the public API by name, unset CA bundles as empty.
    let mut env: Vec<(String, String)> =
        vec![("ANTHROPIC_BASE_URL".into(), upstream.clone().unwrap_or_else(|| PUBLIC_API.into()))];
    for var in CA_VARS {
        let value = ca.iter().find(|(v, _, _)| v == var).map(|(_, value, _)| value.clone()).unwrap_or_default();
        env.push((var.to_string(), value));
    }
    for var in PROXY_VARS {
        let value = proxies.iter().find(|(v, _, _)| v == var).map(|(_, value, _)| value.clone()).unwrap_or_default();
        env.push((var.to_string(), value));
    }
    let spec = service::Spec {
        unit: &service::CLAUDE_CODE,
        quis,
        port: args.port,
        token_file: paths.token_file.clone(),
        log: paths.log.clone(),
        env,
        extra: Vec::new(),
    };
    if let Some(log) = &paths.log {
        if let Err(e) = touch_private(log) {
            eprintln!("quis: {e}");
            return super::EXIT_INTERNAL;
        }
    }
    if let Err(e) = write_private(&paths.service, service::render(paths.kind, &spec).as_bytes()) {
        eprintln!("quis: {e}");
        return super::EXIT_INTERNAL;
    }
    let mut state = State {
        version: 1,
        service: paths.kind,
        service_path: paths.service.clone(),
        port: args.port,
        token_file: paths.token_file.clone(),
        token_created: token_created || state.as_ref().is_some_and(|s| s.token_created && s.token_file == paths.token_file),
        settings_path: paths.settings.clone(),
        settings_written: state.as_ref().is_some_and(|s| s.settings_written),
        settings_existed: state.as_ref().map(|s| s.settings_existed).unwrap_or(current.as_ref().is_some_and(|c| c.exists)),
        settings_mode: state.as_ref().map(|s| s.settings_mode).unwrap_or(current.as_ref().map(|c| c.mode).unwrap_or(0o600)),
        settings_backup: state.as_ref().and_then(|s| s.settings_backup.clone()),
        upstream: upstream.as_deref().map(routing::redact),
        upstream_source: chosen.as_ref().map(|(_, s)| s.key().to_string()),
    };
    if let Err(e) = save_state(&paths.state, &state) {
        eprintln!("quis: {e}");
        return super::EXIT_INTERNAL;
    }
    println!("Wrote {} (mode 600).", paths.show(&paths.service));
    let url = format!("http://127.0.0.1:{}/{token}/anthropic", args.port);
    if load {
        if let Err(e) = service::load(paths.kind, &paths.service) {
            eprintln!("quis: could not load the service: {e}");
            eprintln!("Claude Code's settings were left alone. Undo with: quis setup claude-code --undo");
            return super::EXIT_INTERNAL;
        }
        let parsed = routing::parse_quis_url(&url).expect("a valid quis URL");
        let started = Instant::now();
        let mut answered = routing::healthy(&parsed);
        while !answered && started.elapsed() < VERIFY {
            std::thread::sleep(Duration::from_millis(100));
            answered = routing::healthy(&parsed);
        }
        if !answered {
            eprintln!(
                "quis: the service was loaded but the proxy did not answer on 127.0.0.1:{} within {} s.",
                args.port,
                VERIFY.as_secs()
            );
            if let Some(log) = &paths.log {
                eprintln!("Its log: {}", paths.show(log));
            }
            eprintln!("Claude Code's settings were left alone. Undo with: quis setup claude-code --undo");
            return super::EXIT_INTERNAL;
        }
        println!("The proxy answers on 127.0.0.1:{} under its token.", args.port);
    }
    if do_settings {
        let Some(current) = current else {
            return refuse("Claude Code's settings cannot be read");
        };
        match settings::apply(&paths.settings, &paths.backup, &current, &url, upstream.as_deref()) {
            Ok(applied) => {
                if !state.settings_written {
                    state.settings_existed = applied.existed;
                    state.settings_mode = applied.mode;
                }
                state.settings_written = true;
                state.settings_backup = applied.backup.or(state.settings_backup);
            }
            Err(settings::ApplyError::Changed) => {
                eprintln!(
                    "quis: {} changed while setup ran (Claude Code or you edited it). It was left as it is, so no \
                     edit is lost; the service is in place. Run quis setup claude-code again to finish.",
                    paths.show(&paths.settings)
                );
                return super::EXIT_CONFIG;
            }
            Err(settings::ApplyError::Other(e)) => {
                eprintln!("quis: {e}");
                return super::EXIT_INTERNAL;
            }
        }
        if let Err(e) = save_state(&paths.state, &state) {
            eprintln!("quis: {e}");
            return super::EXIT_INTERNAL;
        }
        println!(
            "Set env.ANTHROPIC_BASE_URL = {url_shown} in {} (now mode 600; the URL carries the token).{}",
            paths.show(&paths.settings),
            if state.settings_existed {
                format!(" Backup: {}.", paths.show(&paths.backup))
            } else {
                String::new()
            }
        );
    } else if write_settings {
        println!("Claude Code's settings were left alone, as you chose.");
    }
    if !load {
        println!(
            "The service is written but not loaded: Claude Code cannot reach the model through quis until it runs \
             (it starts at your next login).{}",
            match paths.kind {
                Kind::Launchd => format!(" To start it now: launchctl bootstrap gui/$(id -u) {}", paths.show(&paths.service)),
                Kind::Systemd => format!(" To start it now: systemctl --user enable --now {}", service::UNIT_NAME),
            }
        );
    }
    println!(
        "Done. Restart Claude Code: a session that is already running keeps its old routing; the next session \
         says at its start if it isn't protected."
    );
    super::EXIT_ALLOW
}

fn create_token(path: &Path) -> Result<String, String> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let token = crate::server::new_token().map_err(|e| format!("cannot generate a token ({})", e.kind()))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {} ({})", path.display(), e.kind()))?;
    f.write_all(format!("{token}\n").as_bytes())
        .map_err(|e| format!("cannot write {} ({})", path.display(), e.kind()))?;
    Ok(token)
}

fn touch_private(path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {} ({})", path.display(), e.kind()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot set the mode of {} ({})", path.display(), e.kind()))
}

fn save_state(path: &Path, state: &State) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(state).expect("state serializes");
    bytes.push(b'\n');
    write_private(path, &bytes)
}

/// Undo what setup did; `None` (and nothing said) when it did nothing here.
fn undo(paths: &Paths, dry_run: bool) -> Option<i32> {
    let state = read_state(&paths.state).and_then(|s| s.if_setup_wrote_it(paths));
    let kind = state.as_ref().map(|s| s.service).unwrap_or(paths.kind);
    let service_path = state.as_ref().map(|s| s.service_path.clone()).unwrap_or_else(|| paths.service.clone());
    let settings_path = state.as_ref().map(|s| s.settings_path.clone()).unwrap_or_else(|| paths.settings.clone());
    let backup = state
        .as_ref()
        .and_then(|s| s.settings_backup.clone())
        .unwrap_or_else(|| settings_path.with_file_name("settings.json.quis-backup"));
    let settings_points_at_quis = settings::inspect(&settings_path)
        .ok()
        .is_some_and(|c| c.base_url().is_some_and(routing::is_quis_url));
    if state.is_none() && !service_path.exists() && !backup.exists() && !settings_points_at_quis {
        return None;
    }
    if dry_run {
        println!("quis setup claude-code --undo will:");
        if settings_points_at_quis {
            println!(
                "  - take ANTHROPIC_BASE_URL back out of {} (restoring {} when nothing else changed since setup);",
                paths.show(&settings_path),
                paths.show(&backup)
            );
        }
        if service_path.exists() {
            println!("  - unload and remove {};", paths.show(&service_path));
        }
        if let Some(s) = state.as_ref().filter(|s| s.token_created && s.token_file.exists()) {
            println!("  - remove the token file {}.", paths.show(&s.token_file));
        }
        println!("Restart Claude Code afterwards. Nothing was changed.");
        return Some(super::EXIT_ALLOW);
    }
    let mut failed = false;
    // Settings first: Claude Code stops pointing at the proxy before it goes away.
    let existed = state.as_ref().map(|s| s.settings_existed).unwrap_or_else(|| backup.exists());
    let mode = state.as_ref().map(|s| s.settings_mode).unwrap_or(0o600);
    let shown = paths.show(&settings_path);
    match settings::undo(&settings_path, &backup, existed, mode) {
        Ok(settings::Undone::Restored) => println!("Restored {shown} from its backup."),
        Ok(settings::Undone::Removed) => println!("Removed {shown} (it did not exist before setup)."),
        Ok(settings::Undone::Edited) => println!(
            "Took ANTHROPIC_BASE_URL back out of {shown} and kept the changes you made since setup; the backup stays \
             at {}.",
            paths.show(&backup)
        ),
        Ok(settings::Undone::Untouched) => {
            println!("{shown} does not point at quis; left as it is.");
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
        let stopped = service::unload(kind, &service_path);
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
    }
    if !failed {
        let _ = std::fs::remove_file(&paths.state);
    }
    println!("Restart Claude Code so running sessions stop using the proxy.");
    Some(if failed { super::EXIT_INTERNAL } else { super::EXIT_ALLOW })
}

fn status(paths: &Paths, args: &ClaudeCodeArgs) -> i32 {
    let state = read_state(&paths.state);
    let port = state.as_ref().map(|s| s.port).unwrap_or(args.port);
    let token_file = state.as_ref().map(|s| s.token_file.clone()).unwrap_or_else(|| paths.token_file.clone());
    let service_path = state.as_ref().map(|s| s.service_path.clone()).unwrap_or_else(|| paths.service.clone());
    let kind = state.as_ref().map(|s| s.service).unwrap_or(paths.kind);
    println!("quis setup claude-code: status");
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "?".into());
    println!("  quis {} ({exe})", env!("CARGO_PKG_VERSION"));
    match crate::config::Config::load(&crate::config::Overrides::default()) {
        Ok(c) if c.source.is_some() => println!("  configuration: valid"),
        Ok(_) => println!("  configuration: none (the defaults)"),
        Err(e) => println!("  configuration: invalid ({} problems: {})", e.0.len(), e.0.join("; ")),
    }
    match &state {
        Some(_) => println!("  setup: done on this machine (port {port})"),
        None => println!("  setup: not set up (run: quis setup claude-code)"),
    }
    let token = match super::proxy::token_from_file(&token_file) {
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
        let loaded = service::loaded(kind, &service_path);
        println!(
            "  service: {}, {}",
            paths.show(&service_path),
            if loaded { "loaded" } else { "written, not loaded" }
        );
    } else {
        println!("  service: missing ({})", paths.show(&service_path));
    }
    let answering = token.as_ref().is_some_and(|t| {
        routing::parse_quis_url(&format!("http://127.0.0.1:{port}/{t}/anthropic")).is_some_and(|u| routing::healthy(&u))
    });
    println!(
        "  proxy: {} on 127.0.0.1:{port}",
        if answering { "answering under the token" } else { "not answering" }
    );
    match settings::inspect(&paths.settings) {
        Ok(c) if !c.exists => println!("  settings: {} does not exist", paths.show(&paths.settings)),
        Ok(c) => match c.base_url() {
            Some(u) => match routing::parse_quis_url(u) {
                Some(q) => println!(
                    "  settings: {} routes Claude Code to quis (port {}{}), mode {:o}",
                    paths.show(&paths.settings),
                    q.port,
                    if token.as_ref() == Some(&q.token) { "" } else { ", another token" },
                    c.mode
                ),
                None => println!("  settings: {} sends Claude Code to {}", paths.show(&paths.settings), origin(u)),
            },
            None => println!("  settings: {} does not set ANTHROPIC_BASE_URL", paths.show(&paths.settings)),
        },
        Err(why) => println!("  settings: {why}"),
    }
    match policy::check(args.policy_root()) {
        Ok(()) => println!("  managed policy: none found that pins routing"),
        Err(why) => println!("  managed policy: {why}"),
    }
    match routing::check_env() {
        Ok(()) => println!("  this environment: routed through quis"),
        Err(why) => println!("  this environment: not routed ({})", why.describe()),
    }
    println!("  the quis plugin, which is installed apart from this: quis setup claude-code-plugin --status");
    super::EXIT_ALLOW
}

/// A proxy variable as the plan shows it: a URL without its credentials, a
/// host list as it is.
fn shown_proxy(var: &str, value: &str) -> String {
    if var == "NO_PROXY" {
        value.to_string()
    } else {
        routing::redact(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_port_is_8800() {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: ClaudeCodeArgs,
        }
        assert_eq!(Cli::parse_from(["quis"]).args.port, 8800);
    }

    #[test]
    fn origins_drop_paths_and_userinfo() {
        assert_eq!(origin("https://gateway.example.com/anthropic?k=v"), "https://gateway.example.com");
        assert_eq!(origin("https://u:p@gateway.example.com:8443/x"), "https://gateway.example.com:8443");
    }

    #[test]
    fn upstream_choice_never_loops() {
        use settings::Backup;
        let mut notes = Vec::new();
        let quis = "http://127.0.0.1:8801/0123456789abcdef0123456789abcdef/anthropic";
        let gw = "https://gw.example.com";
        let none = Backup::Unusable;
        let up = |b: Option<&str>| Backup::Usable(b.map(str::to_string));
        assert_eq!(choose_upstream(None, None, &none, None, 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(None, Some(gw), &none, None, 8800, &mut notes), Ok(Some((gw.into(), Source::Settings))));
        assert_eq!(choose_upstream(None, Some("http://127.1:8800/x"), &none, None, 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(None, Some("https://api.anthropic.com/"), &none, None, 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(None, Some("ftp://x"), &none, None, 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(Some(gw), Some("https://o.example.com"), &none, None, 8800, &mut notes), Ok(Some((gw.into(), Source::Flag))));
        assert!(choose_upstream(Some(quis), None, &none, None, 8800, &mut notes).is_err());
        // A re-run: the backup, else the service, else refuse.
        assert_eq!(choose_upstream(None, Some(quis), &up(Some(gw)), None, 8800, &mut notes), Ok(Some((gw.into(), Source::Backup))));
        assert_eq!(choose_upstream(None, Some(quis), &up(None), None, 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(None, Some(quis), &none, Some(Some(gw.into())), 8800, &mut notes), Ok(Some((gw.into(), Source::Service))));
        assert_eq!(choose_upstream(None, Some(quis), &none, Some(Some(PUBLIC_API.into())), 8800, &mut notes), Ok(None));
        assert_eq!(choose_upstream(None, Some(quis), &none, Some(None), 8800, &mut notes), Ok(None));
        assert!(choose_upstream(None, Some(quis), &none, None, 8800, &mut notes).is_err());
        assert!(choose_upstream(None, Some(quis), &none, Some(Some(quis.into())), 8800, &mut notes).is_err());
    }

}
