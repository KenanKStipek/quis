//! What is on this computer: quis and where it lies, Claude Code with each of its logins, Codex, pi, quis's
//! app, the cloud. Looking changes nothing: files are read, and only a program that a terminal or an app
//! starts is asked its version. Of every other copy the disk has to say it ([`copies`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::super::setup::{claude_plugin, codex, service};
use super::copies::Brought;
use super::record::Record;
use super::{copies, decides, files, pieces, run, shell, system, Ctx};
use crate::routing::{self, Health, QuisUrl};

/// How long a program may take to say its version.
const VERSION_WAIT: Duration = Duration::from_secs(15);
/// The first Claude Code that quis's setup works with: it runs the plugin whole, and its `claude plugin`
/// answers as setup needs.
pub const CLAUDE_SINCE: Version = Version(2, 1, 287);

/// `2.1.356`, `0.148.0-alpha.21`: what counts for "is it new enough".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let core = s.split(['-', '+']).next()?;
        let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
        let version = Version(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// A version as it can be shown: a program's word for it, and nothing a terminal would act on.
pub fn is_a_version(s: &str) -> bool {
    s.len() < 40 && Version::parse(s).is_some() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
}

/// Whose program it is: the one a terminal runs, an app's own, or a further copy that neither starts, and
/// that another program may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Terminal,
    App,
    Elsewhere,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub place: Place,
    pub path: PathBuf,
    pub version: Option<String>,
}

impl Program {
    fn number(&self) -> Option<Version> {
        self.version.as_deref().and_then(Version::parse)
    }
}

/// A settings file of a tool's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settings {
    Missing,
    Fine,
    /// Why setup must leave it alone.
    Broken(String),
}

/// A quis proxy a tool's settings point at.
#[derive(Clone)]
pub struct Route {
    pub url: QuisUrl,
    /// The SHA-256 of the program that answers there; `None`: nothing of quis's answers. An empty one is a
    /// quis from before it said so.
    pub answers: Option<String>,
    /// Somebody listens there and took too long to answer: that is no answer, and no sign that nobody is there.
    pub slow: bool,
    /// The settings it started with ([`decides::quis`]); `None` where it doesn't say.
    pub settings: Option<String>,
}

impl Route {
    fn of(ctx: &Ctx, url: &str) -> Option<Route> {
        let url = routing::parse_quis_url(url)?;
        let health = ctx.health(&url);
        let said = |key: &str| if let Health::Says(h) = &health { h[key].as_str().map(str::to_string) } else { None };
        let answers = matches!(health, Health::Says(_)).then(|| said("build").unwrap_or_default());
        Some(Route { url, answers, slow: health == Health::Slow, settings: said("settings") })
    }
}

/// A Claude Code settings folder: a login.
#[derive(Clone)]
pub struct Login {
    pub id: String,
    pub name: String,
    pub dir: PathBuf,
    /// `~/.claude`, which Claude Code uses when it is told nothing.
    pub default: bool,
    /// The one that a terminal's `claude` uses by itself.
    pub a_terminals: bool,
    pub settings: Settings,
    /// quis's plugin there: its version, and whether it is on.
    pub plugin: Option<(String, bool)>,
    /// The version in the folder the plugin was installed from. A newer Claude Code loads the plugin from
    /// there, whatever version it wrote down.
    pub plugin_folder: Option<String>,
    /// A quis plugin from somewhere else.
    pub other_plugin: Option<String>,
    /// Its settings send it through a quis proxy.
    pub route: Option<Route>,
    /// Its name says that it is a copy, not a login in use.
    pub a_copy: bool,
    /// The cloud provider it sends to instead, past any address: Amazon Bedrock, say.
    pub cloud: Option<&'static str>,
}

pub struct Codex {
    pub dir: PathBuf,
    /// The terminal's, the app's, and further copies.
    pub programs: Vec<Program>,
    pub settings: Settings,
    pub route: Option<Route>,
    /// The model provider it is set to use instead of OpenAI's, past that address.
    pub past: Option<String>,
    /// A log of its own that it sends elsewhere, in words.
    pub export: Option<String>,
    pub sign_in: codex::SignIn,
    /// Its settings say whether quis can ask there: a setup from before quis could didn't write them.
    pub asks: bool,
    /// quis can ask there.
    pub can_ask: bool,
}

/// The extension a pi loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// Its folder.
    pub dir: PathBuf,
    /// Setup's own, that follows quis's updates.
    pub ours: bool,
    /// What loads it: `None`, pi's settings; else the shell file whose `pi` does.
    pub shell_file: Option<PathBuf>,
    /// The person's own entry for it in pi's settings, as it is written, its path made whole: they may
    /// have left a part of it out.
    pub entry: Value,
    /// What their settings leave out of everything pi loads.
    pub left_out: Vec<Value>,
}

impl Extension {
    /// Their settings load the package without its extension.
    pub fn is_off(&self) -> bool {
        self.entry["extensions"].as_array().is_some_and(|only| only.is_empty())
    }
}

pub struct Pi {
    pub dir: PathBuf,
    pub program: Program,
    pub settings: Settings,
    pub extension: Option<Extension>,
}

/// quis itself.
pub struct Quis {
    /// The one the pieces use: where it lies, and its SHA-256.
    pub installed: Option<(PathBuf, String)>,
    /// The first `quis` on the PATH, when the PATH is known.
    pub on_path: Option<Option<PathBuf>>,
    /// Every other quis found, on the PATH or beside it.
    pub others: Vec<PathBuf>,
    /// The one that runs now is another than the installed one.
    pub running_other: bool,
    /// What lies at the installed one's place is another program of the same name.
    pub not_ours: bool,
    /// Another quis, of other bytes, that Claude Code's plugin would find before the installed one: the
    /// plugin and the quis it runs would be of two builds.
    pub first_found: Option<PathBuf>,
}

/// The hosted gate, as this computer is set up for it. Nobody is asked: setup makes no call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cloud {
    NotConnected,
    SetUp { host: String },
    /// It is in the config, and there is no key.
    NoKey { host: String },
    /// quis's config can't be used.
    Config(usize),
}

pub struct Machine {
    pub quis: Quis,
    /// The Claude Code that a terminal runs, the desktop app's own, and further copies.
    pub claude: Vec<Program>,
    pub logins: Vec<Login>,
    /// What editors bring of their own, and the settings those copies read: the login, or logins, that a program
    /// uses when nobody names one, and Codex's, whether the tools themselves were found or not.
    pub copies: Vec<Brought>,
    pub copies_logins: Vec<Login>,
    pub copies_codex: Vec<Codex>,
    pub codex: Option<Codex>,
    pub pi: Option<Pi>,
    pub app: Option<(PathBuf, Option<String>)>,
    pub cloud: Cloud,
    /// quis is paused; `Err`: the marker is something strange, and quis protects.
    pub paused: bool,
    /// Folders where the plugin stands aside.
    pub off_folders: Vec<PathBuf>,
    /// Projects whose own settings keep quis out, for Claude Code sessions there.
    pub projects_off: Vec<PathBuf>,
    /// Projects that weren't looked at: macOS would ask the person whether an app may.
    pub projects_unseen: usize,
    /// The person's own commands that start a tool on a settings folder that isn't looked at.
    pub other_logins: Vec<shell::OtherLogin>,
}

impl Machine {
    pub fn look(ctx: &Ctx, record: &Record) -> Machine {
        ctx.ask_proxies_again(false);
        Machine::seen(ctx, record)
    }

    /// Another look, that waits for a proxy as long as the first one did, though it was slow.
    pub fn look_once_more(ctx: &Ctx, record: &Record) -> Machine {
        ctx.ask_proxies_again(true);
        Machine::seen(ctx, record)
    }

    /// Whether the proxy that a tool is sent through was too slow to say what it is.
    pub fn is_slow(&self, id: &str) -> bool {
        let route = if id == "codex" { self.codex.as_ref().and_then(|c| c.route.as_ref()) } else { self.logins.iter().find(|l| l.id == id).and_then(|l| l.route.as_ref()) };
        route.is_some_and(|r| r.slow)
    }

    /// Whether one of them was.
    pub fn any_slow(&self) -> bool {
        self.is_slow("codex") || self.logins.iter().any(|l| self.is_slow(&l.id))
    }

    fn seen(ctx: &Ctx, record: &Record) -> Machine {
        let config = crate::config::Config::load(&crate::config::Overrides::default());
        let claude = claude_programs(ctx);
        let copies = copies::of_editors(&ctx.home);
        let brings = |tool: &str| copies.iter().any(|c| c.kind.tool() == tool);
        let mut logins = if claude.is_empty() && !brings("claude-code") { Vec::new() } else { logins(ctx, record) };
        let copies_logins = logins.iter().filter(|l| l.default || l.a_terminals).cloned().collect();
        if claude.is_empty() {
            logins.clear();
        }
        let (projects_off, projects_unseen) = projects_off(ctx, &logins);
        let known: Vec<PathBuf> = logins.iter().map(|l| l.dir.clone()).collect();
        let mut other_logins: Vec<shell::OtherLogin> = Vec::new();
        let (codex, pi) = (codex_found(ctx), pi(ctx));
        let known = [("claude", (!claude.is_empty()).then_some(known)), ("codex", codex.as_ref().map(|c| vec![c.dir.clone()])), ("pi", pi.as_ref().map(|p| vec![p.dir.clone()]))];
        for (tool, known) in known.into_iter().filter_map(|(tool, k)| Some((tool, k?))) {
            for l in ctx.ways().iter().flat_map(|w| w.other_logins(&ctx.home, tool, &known)) {
                if !other_logins.contains(&l) {
                    other_logins.push(l);
                }
            }
        }
        Machine {
            quis: quis(ctx, record),
            logins,
            copies_logins,
            copies_codex: if brings("codex") { codex_for_copies(ctx) } else { Vec::new() },
            copies,
            projects_off,
            projects_unseen,
            other_logins,
            claude,
            codex,
            pi,
            app: system::quis_app(&ctx.home),
            cloud: cloud(&config),
            paused: crate::stand_aside::paused(&crate::stand_aside::pause_marker(&ctx.home)).unwrap_or(false),
            off_folders: config.map(|c| c.claude_code_exclude_dirs).unwrap_or_default(),
        }
    }

    /// The Claude Code whose `claude plugin` setup runs: the one a terminal runs. A further copy is never
    /// started, be it newer.
    pub fn claude_cli(&self) -> Option<&Program> {
        self.claude.iter().filter(|p| p.place == Place::Terminal).max_by_key(|p| p.number())
    }

    /// Why the plugin can't be put into this Claude Code, when it can't, and what to do.
    pub fn claude_too_old(&self, ctx: &Ctx) -> Option<String> {
        let version = self.claude_cli()?.number().filter(|v| *v < CLAUDE_SINCE)?;
        let newer = self.claude.iter().filter(|p| p.place == Place::Elsewhere && p.number() >= Some(CLAUDE_SINCE)).max_by_key(|p| p.number());
        Some(match newer {
            Some(p) => {
                let number = p.version.as_deref().unwrap_or_default();
                format!("Claude Code {version}, the one your terminal runs, is too old for quis. There is a newer one, {number}, at {}: have your terminal find that one, or run claude update", ctx.show(&p.path))
            }
            None => format!("Claude Code {version} is too old for quis. Run claude update"),
        })
    }
}

// ---- quis -----------------------------------------------------------------------------------------

fn digest_of(program: &Path) -> Option<String> {
    std::fs::read(program).ok().map(|b| files::sha256(&b))
}

fn quis(ctx: &Ctx, record: &Record) -> Quis {
    let known = record.quis.as_ref().filter(|k| ctx.may_be_quis(&k.path)).and_then(|k| ctx.lasting_place(&k.path));
    // The recorded place, else the running quis where it may stay, else the first found in such a place.
    let running = ctx.lasting_place(&ctx.exe);
    let there = system::lasting_dirs(&ctx.home).into_iter().map(|d| d.join("quis"));
    let installed = known.into_iter().chain(running).chain(there).find(|p| p.is_file()).and_then(|p| digest_of(&p).map(|d| (p, d)));
    let all = ctx.find_all("quis");
    // The plugin looks on the PATH first (a terminal's session), then in these places (the desktop app's,
    // whose PATH is short): `quis-hook.sh` has the same list.
    let hook_dirs = || system::plugin_dirs(&ctx.home).into_iter();
    // Before a setup: this one, at the place where setup would put it.
    let own_digest = || ctx.exe_digest.get_or_init(|| digest_of(&ctx.exe)).clone();
    let (place, digest) = installed.clone().map_or_else(|| (ctx.home.join(".local/bin/quis"), own_digest()), |(p, d)| (p, Some(d)));
    let first = |dirs: Vec<PathBuf>| dirs.into_iter().chain(hook_dirs()).map(|d| d.join("quis")).find(|p| *p == place || super::runs(p));
    // In this terminal, in a new one, and from an app.
    let paths = ctx.path_known.then(|| ctx.path.clone()).into_iter().chain(ctx.ways().iter().map(shell::Way::path)).chain([Vec::new()]);
    let first_found = paths.filter_map(first).find(|p| *p != place && digest_of(p) != digest);
    Quis {
        first_found,
        on_path: ctx.path_known.then(|| ctx.path.iter().map(|d| d.join("quis")).find(|p| super::runs(p))),
        others: all.into_iter().filter(|p| !installed.as_ref().is_some_and(|(i, _)| super::same(p, i))).collect(),
        running_other: installed.as_ref().is_some_and(|(_, d)| own_digest().as_ref() != Some(d)),
        not_ours: installed.as_ref().is_some_and(|(p, d)| own_digest().as_ref() != Some(d) && !is_a_quis(ctx, p, d)),
        installed,
    }
}

/// Whether the program at `path` is a quis, of whatever build: one that setup put there, or one that holds what every quis
/// prints. It isn't started to be asked.
fn is_a_quis(ctx: &Ctx, path: &Path, digest: &str) -> bool {
    super::act::current_build(ctx).is_some_and(|b| b.quis() == digest) || std::fs::read(path).is_ok_and(|b| is_quis(&b))
}

/// The same of a program's bytes.
pub fn is_quis(program: &[u8]) -> bool {
    const EVERY: &[u8] = b"app.archangelmichael.quis-proxy";
    memchr::memmem::find(program, EVERY).is_some()
}

// ---- Claude Code ----------------------------------------------------------------------------------

/// What a program prints for `--version`: its first word that is one. The same program is asked once.
fn version_of(ctx: &Ctx, program: &Path, scratch: &[&str]) -> Option<String> {
    let which = shell::identity(ctx, program);
    if let Some(said) = ctx.versions.borrow().get(&which) {
        return said.clone();
    }
    let said = says_its_version(program, scratch);
    ctx.versions.borrow_mut().insert(which, said.clone());
    said
}

fn says_its_version(program: &Path, scratch: &[&str]) -> Option<String> {
    let dir = scratch.first().and_then(|_| super::scratch_dir().ok());
    let mut c = Command::new(program);
    c.arg("--version");
    if let Some(dir) = &dir {
        // Some write into their settings folder even for this.
        scratch.iter().for_each(|var| {
            c.env(var, dir.path());
        });
    }
    let ran = run::run(c, VERSION_WAIT).ok().filter(run::Ran::ok)?;
    let words = ran.out.split_whitespace().map(|w| w.trim_start_matches('v').to_string());
    words.take(8).find(|w| is_a_version(w))
}

/// Every program of this name: those a terminal starts, then the further copies. One that no terminal finds
/// is what is tested where there is no other; `old` for quis, it is a further copy. Only what a terminal is
/// known to start is asked its version.
fn found(ctx: &Ctx, name: &str, scratch: &[&str], old: fn(&Program) -> bool) -> Vec<Program> {
    let started = ctx.started(name);
    let a_terminals = ctx.started_by_a_terminal(name);
    let version = |p: &Path| if a_terminals.iter().any(|t| t == p) { version_of(ctx, p, scratch) } else { copies::version_on_disk(p) };
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let is_started = |p: &PathBuf| started.iter().any(|s| real(s) == real(p));
    let more = ctx.find_all(name).into_iter().filter(|p| !is_started(p)).map(|p| (Place::Elsewhere, p));
    let all: Vec<_> = started.iter().map(|p| (Place::Terminal, p.clone())).chain(more).collect();
    let mut all: Vec<Program> = all.into_iter().map(|(place, path)| Program { place, version: version(&path), path }).collect();
    if !ctx.a_terminal_finds(name) {
        all.iter_mut().filter(|p| old(p)).for_each(|p| p.place = Place::Elsewhere);
    }
    all
}

fn claude_programs(ctx: &Ctx) -> Vec<Program> {
    let mut all = found(ctx, "claude", &[], claude_too_old);
    if let Some((path, version)) = system::claude_in_app(&ctx.home) {
        all.push(Program { place: Place::App, path, version: Some(version) });
    }
    all
}

/// A folder Claude Code has used as its settings folder: it has written there. Other programs keep a
/// `settings.json` in folders of such names too.
fn is_login(dir: &Path) -> bool {
    dir.is_dir() && (dir.join(".claude.json").is_file() || dir.join("projects").is_dir())
}

/// A copy somebody keeps, by its name: listed, and not set up unless they tick it.
fn is_a_copy(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["backup", "bak", "old", "copy", "orig", "save", "tmp", "archive"].iter().any(|w| name.split(['-', '_', '.']).any(|part| part == *w || part.strip_prefix(w).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))))
}

/// A name of letters, digits, `.`, `_` and `-`: it goes into an id and into words.
fn plain_name(s: &str) -> Option<&str> {
    (!s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))).then_some(s)
}

/// `~/.claude`, the folders beside it that are logins too (`~/.claude-work`), those that a terminal's own
/// variables name, and those setup has been to.
fn logins(ctx: &Ctx, record: &Record) -> Vec<Login> {
    let default = ctx.home.join(".claude");
    let of_a_terminal: Vec<PathBuf> = ctx.ways().iter().map(|w| w.var("CLAUDE_CONFIG_DIR").map_or_else(|| default.clone(), PathBuf::from)).collect();
    let mut dirs = vec![(default.clone(), None)];
    // Those a terminal uses by itself count before Claude Code has written there: a new one, or this very one.
    let own = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|c| !c.is_empty()).map(PathBuf::from).filter(|d| !super::nested() || is_login(d));
    let named = of_a_terminal.iter().cloned().chain(own).filter(|d| d.is_absolute());
    let known = record.items.iter().filter(|(id, _)| id.starts_with("claude-code:")).map(|(_, i)| i.folder.clone());
    let named: Vec<PathBuf> = named.chain(known).map(|d| ctx.by_home(&super::normal(&d))).collect();
    // One beside `~/.claude` has the same name before it is used and afterwards: its first use may be setup's.
    let there = std::fs::read_dir(&ctx.home).into_iter().flatten().flatten().map(|e| e.path()).filter(|d| is_login(d));
    let mut beside: Vec<PathBuf> = there.chain(named.iter().filter(|d| d.parent() == Some(&ctx.home)).cloned()).collect();
    beside.sort();
    beside.dedup();
    for dir in beside {
        let name = dir.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_prefix(".claude-")).and_then(plain_name).map(str::to_string);
        if let Some(name) = name {
            dirs.push((dir, Some(name)));
        }
    }
    for dir in named {
        let name = dir.file_name().and_then(|n| n.to_str()).map(|n| n.trim_start_matches('.')).and_then(plain_name).unwrap_or("other").to_string();
        dirs.push((dir, Some(name)));
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (dir, name) in dirs {
        let real = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if seen.contains(&real) {
            continue;
        }
        seen.push(real);
        let mut id = name.as_ref().map_or("claude-code".to_string(), |n| format!("claude-code:{n}"));
        while ids.contains(&id) {
            id.push('2');
        }
        ids.push(id.clone());
        let title = name.map_or("Claude Code".into(), |n| format!("Claude Code ({n})"));
        let a_terminals = if of_a_terminal.is_empty() { dir == default } else { of_a_terminal.iter().any(|t| super::same(t, &dir)) };
        out.push(Login { a_terminals, ..login(ctx, id, title, dir == default, dir) });
    }
    out
}

fn login(ctx: &Ctx, id: String, name: String, default: bool, dir: PathBuf) -> Login {
    let (settings, json) = json_settings(&dir.join("settings.json"));
    let read = |file: &str| json_settings(&dir.join("plugins").join(file)).1;
    let installed = read("installed_plugins.json");
    let ours_market = |m: &Value| m["source"]["path"].as_str().is_some_and(|p| super::same(Path::new(p), &ctx.data.join("claude-code-plugin")));
    let market = read("known_marketplaces.json").get(claude_plugin::MARKETPLACE).cloned();
    let user = |entries: &Value| entries.as_array().and_then(|e| e.iter().find(|e| e["scope"] == "user")).cloned();
    let on = |id: &str| json["enabledPlugins"][id] == true;
    let mut plugin = installed["plugins"].get(claude_plugin::PLUGIN_ID).and_then(user).map(|e| (e["version"].as_str().unwrap_or_default().to_string(), on(claude_plugin::PLUGIN_ID)));
    let mut other_plugin = installed["plugins"].as_object().and_then(|p| p.keys().find(|k| k.starts_with("quis@") && *k != claude_plugin::PLUGIN_ID && on(k)).cloned());
    if market.is_some_and(|m| !ours_market(&m)) {
        // Another marketplace of that name: whatever it holds isn't setup's to change.
        plugin = None;
        other_plugin = Some(claude_plugin::PLUGIN_ID.into());
    }
    let route = json["env"]["ANTHROPIC_BASE_URL"].as_str().and_then(|url| Route::of(ctx, url));
    let plugin_folder = json_settings(&ctx.data.join("claude-code-plugin/.claude-plugin/plugin.json")).1["version"].as_str().map(str::to_string);
    let cloud = decides::cloud(ctx, &json, &json_settings(&state_file(ctx, &dir)).1);
    let a_copy = id.strip_prefix("claude-code:").is_some_and(is_a_copy);
    Login { a_copy, id, name, dir, default, a_terminals: default, settings, plugin, plugin_folder, other_plugin, route, cloud }
}

/// The most projects looked at.
const PROJECTS: usize = 2000;

/// The projects a login has been used in whose own settings keep quis out there, and how many weren't looked
/// at. A login's state file lists them.
fn projects_off(ctx: &Ctx, logins: &[Login]) -> (Vec<PathBuf>, usize) {
    let (mut off, mut unseen) = (Vec::new(), 0);
    // Claude Code writes down where a folder really is; the home may go by a link's name.
    let homes = [ctx.home.clone(), ctx.home.canonicalize().unwrap_or_else(|_| ctx.home.clone())];
    for l in logins.iter().filter(|l| l.plugin.is_some() || l.route.is_some()) {
        let state = json_settings(&state_file(ctx, &l.dir)).1;
        let known = state["projects"].as_object().into_iter().flat_map(|p| p.keys()).map(PathBuf::from).filter(|p| p.is_absolute() && !homes.contains(p));
        // Sessions that start in the home folder read `~/.claude/settings.local.json` as a project's.
        let all: Vec<PathBuf> = std::iter::once(ctx.home.clone()).chain(known).take(PROJECTS).collect();
        for dir in all {
            if off.contains(&dir) {
                continue;
            }
            if !ctx.path_known && homes.iter().any(|home| asks_first(home, &dir)) {
                unseen += 1;
                continue;
            }
            let files = ["settings.json", "settings.local.json"].into_iter().filter(|f| dir != ctx.home || *f != "settings.json");
            if files.map(|f| json_settings(&dir.join(".claude").join(f)).1).any(|s| keeps_quis_out(l, &s)) {
                off.push(dir);
            }
        }
    }
    (off, unseen)
}

/// Whether a project's settings keep quis out for this login.
fn keeps_quis_out(l: &Login, settings: &Value) -> bool {
    let var = |k: &str| settings["env"][k].as_str().map(str::to_string);
    if l.plugin.is_some() {
        let on = |v: String| !["", "0", "false", "no", "off"].contains(&v.trim().to_ascii_lowercase().as_str());
        return settings["disableAllHooks"] == true || settings["enabledPlugins"][claude_plugin::PLUGIN_ID] == false || var("CLAUDE_CODE_SIMPLE").is_some_and(on);
    }
    let elsewhere = |url: String| l.route.as_ref().is_some_and(|r| routing::parse_quis_url(&url).as_ref() != Some(&r.url));
    routing::cloud_provider(var).is_some() || var("ANTHROPIC_BASE_URL").is_some_and(elsewhere)
}

/// Folders of which macOS asks the person first when an app looks into them.
fn asks_first(home: &Path, dir: &Path) -> bool {
    let theirs = ["Documents", "Desktop", "Downloads", "Library/Mobile Documents", "Library/CloudStorage"].map(|d| home.join(d));
    cfg!(target_os = "macos") && (dir.starts_with("/Volumes") || theirs.iter().any(|d| dir.starts_with(d)))
}

/// A JSON settings file: whether it can be used, and what it says (`null` when it can't).
fn json_settings(path: &Path) -> (Settings, Value) {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match files::read(path) {
        Ok(None) => (Settings::Missing, Value::Null),
        Ok(Some(bytes)) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(v @ Value::Object(_)) => (Settings::Fine, v),
            // Where, never what: the file may hold a key.
            Err(e) => (Settings::Broken(format!("{name} isn't valid JSON (line {})", e.line())), Value::Null),
            Ok(_) => (Settings::Broken(format!("{name} isn't a settings file")), Value::Null),
        },
        Err(e) => (Settings::Broken(e), Value::Null),
    }
}

// ---- Codex ----------------------------------------------------------------------------------------

fn codex_found(ctx: &Ctx) -> Option<Codex> {
    let mut programs = found(ctx, "codex", &["CODEX_HOME"], codex_too_old);
    if let Some(path) = system::codex_in_app(&ctx.home) {
        programs.push(Program { place: Place::App, version: version_of(ctx, &path, &["CODEX_HOME"]), path });
    }
    (!programs.is_empty()).then(|| codex_in(ctx, ctx.codex_home(), programs))
}

/// Codex's settings as a program that an editor starts may read them: the usual folder's, and the shell's.
fn codex_for_copies(ctx: &Ctx) -> Vec<Codex> {
    let mut dirs = vec![ctx.home.join(".codex"), ctx.codex_home()];
    dirs.dedup();
    dirs.into_iter().map(|d| codex_in(ctx, d, Vec::new())).collect()
}

/// Codex by the settings in `dir`.
fn codex_in(ctx: &Ctx, dir: PathBuf, programs: Vec<Program>) -> Codex {
    let config = dir.join("config.toml");
    let text = files::read(&config).map(|b| b.map(|b| String::from_utf8(b).ok()));
    let table = match &text {
        Ok(Some(Some(t))) => t.parse::<toml::Table>().ok(),
        _ => None,
    };
    let settings = match (&text, &table) {
        (Ok(None), _) => Settings::Missing,
        (Ok(Some(_)), Some(_)) => Settings::Fine,
        (Ok(Some(_)), None) => Settings::Broken("config.toml isn't valid TOML".into()),
        (Err(e), _) => Settings::Broken(e.clone()),
    };
    let route = table.as_ref().and_then(|t| t.get("openai_base_url")?.as_str().and_then(|url| Route::of(ctx, url)));
    let past = table.as_ref().and_then(decides::codex_provider);
    let export = table.as_ref().and_then(decides::codex_export);
    let asks = table.as_ref().is_some_and(codex::says_whether_it_can_ask);
    let can_ask = table.as_ref().is_some_and(codex::can_ask);
    Codex { past, export, sign_in: codex::sign_in(&dir.join("auth.json")), dir, programs, settings, route, asks, can_ask }
}

/// A Claude Code that runs quis's hooks and not its mod: what is typed is stopped, and in what it reads
/// nothing is replaced. With `-p`, a prompt that is stopped ends in an empty answer and no error.
pub fn claude_too_old(program: &Program) -> bool {
    program.number().is_some_and(|v| v < CLAUDE_SINCE)
}

/// The old Codex, a Node program: it reads no setting that quis could use, and nothing it sends can be
/// checked. One that doesn't say its version may be anything: a test asks it, and shows what it does.
pub fn codex_too_old(program: &Program) -> bool {
    program.version.as_deref().and_then(Version::parse).is_some_and(|v| v < Version(0, 100, 0))
}

// ---- pi -------------------------------------------------------------------------------------------

fn pi(ctx: &Ctx) -> Option<Pi> {
    let path = ctx.started("pi").into_iter().next()?;
    let dir = ctx.pi_dir();
    // Another program may be called pi: this one keeps its version there, or says one.
    let version = std::fs::read_to_string(dir.join("install/current-version")).ok().map(|v| v.trim().to_string()).filter(|v| is_a_version(v));
    let version = version.or_else(|| if ctx.started_by_a_terminal("pi").contains(&path) { version_of(ctx, &path, &["PI_CODING_AGENT_DIR"]) } else { None });
    if version.is_none() && !dir.join("settings.json").exists() {
        return None;
    }
    let (settings, json) = json_settings(&dir.join("settings.json"));
    let ours = ctx.data.join("current").join(pieces::AAM_PI);
    let packages = ["packages", "extensions"].iter().filter_map(|k| json[*k].as_array()).flatten();
    let leaves_out = |p: &&Value| p.as_str().is_some_and(|p| p.starts_with(['-', '!']));
    let left_out: Vec<Value> = json["extensions"].as_array().into_iter().flatten().filter(leaves_out).cloned().collect();
    let in_settings = packages.filter(|p| !leaves_out(p)).find_map(|p| {
        let dir = extension_source(&dir, p.as_str().or_else(|| p["source"].as_str()).filter(|s| s.contains("aam-pi"))?);
        let mut entry = p.clone();
        match entry.get_mut("source") {
            Some(source) => *source = Value::from(dir.to_string_lossy()),
            None => entry = Value::from(dir.to_string_lossy()),
        }
        // The file itself may be named: its folder is two up.
        let dir = if dir.ends_with(pieces::AAM_PI_ENTRY) { dir.ancestors().nth(2).unwrap_or(&dir).to_path_buf() } else { dir };
        Some(Extension { ours: ctx.by_home(&dir) == ours, dir, shell_file: None, entry, left_out: left_out.clone() })
    });
    let extension = in_settings.or_else(|| in_shell(ctx));
    Some(Pi { dir, program: Program { place: Place::Terminal, path, version }, settings, extension })
}

/// Where a package of pi's settings lies: a path from the settings' folder, or npm's folder.
fn extension_source(dir: &Path, source: &str) -> PathBuf {
    match source.strip_prefix("npm:") {
        Some(name) => {
            let bare = name.rfind('@').filter(|at| *at > 0).map_or(name, |at| &name[..at]);
            dir.join("npm/node_modules").join(bare)
        }
        None => super::normal(&dir.join(source)),
    }
}

/// The extension a person's own `pi`, a function or an alias, loads: what a new terminal has, or what the
/// shell's files say where the shell itself didn't answer.
fn in_shell(ctx: &Ctx) -> Option<Extension> {
    let home = &ctx.home;
    let of = |text: &str| shell::paths(home, text).find(|w| w.ends_with(pieces::AAM_PI_ENTRY) && w.to_string_lossy().contains("aam-pi"));
    let lines = || ctx.shell_files().lines().find_map(|(file, line)| of(line).map(|entry| (entry, file.to_path_buf())));
    let (entry, file) = if ctx.terminal().is_ok() {
        let own: Vec<String> = ctx.ways().iter().filter_map(|w| w.text("pi")).collect();
        if own.is_empty() {
            return None;
        }
        // Its text may name the file by a variable that a line of theirs sets.
        let entry = own.iter().find_map(|t| of(t)).or_else(|| lines().map(|(entry, _)| entry))?;
        // One that no file plainly shows is told as that.
        (entry, ctx.shell_files().place("pi").unwrap_or_else(|| "your shell's files".into()))
    } else {
        lines()?
    };
    // `…/aam-pi/dist/extension.js`: the folder two up.
    let dir = entry.ancestors().nth(2).unwrap_or(&entry).to_path_buf();
    let ours = ctx.by_home(&super::normal(&dir)) == ctx.data.join("current").join(pieces::AAM_PI);
    Some(Extension { dir, ours, shell_file: Some(file), entry: Value::Null, left_out: Vec::new() })
}

// ---- the cloud ------------------------------------------------------------------------------------

fn cloud(config: &Result<crate::config::Config, crate::config::ConfigError>) -> Cloud {
    let config = match config {
        Ok(c) => c,
        Err(e) => return Cloud::Config(e.0.len()),
    };
    let Some(url) = &config.remote_url else { return Cloud::NotConnected };
    let host = routing::parse_http_url(url).map(|u| u.host).unwrap_or_default();
    match crate::hybrid::api_key(config, &|name| std::env::var(name).ok()) {
        Some(_) => Cloud::SetUp { host },
        None => Cloud::NoKey { host },
    }
}

/// What each tool was tested with (`record::Tested::with`): another of any of these, and it is tested again.
pub fn tested_with(ctx: &Ctx, m: &Machine, id: &str) -> Vec<String> {
    let programs = |ps: &[Program]| ps.iter().map(|p| format!("{} {} {}", p.path.display(), p.version.as_deref().unwrap_or("?"), shell::identity(ctx, &p.path))).collect::<Vec<_>>();
    let quis = m.quis.installed.as_ref().map(|(_, d)| format!("quis {d}")).unwrap_or_default();
    let ours = format!("quis's settings {}", decides::quis(None));
    // A proxy that answers is this very quis, by these very settings, or the tool isn't in order at all.
    let mut with = vec![quis, ours.clone()];
    if let Some(login) = m.logins.iter().find(|l| l.id == id) {
        with.push(match (&login.plugin, &login.route) {
            (Some((v, on)), _) => format!("plugin {v} {on} {}", files::digest_of_folder(&ctx.data.join("claude-code-plugin")).unwrap_or_default()),
            (None, Some(r)) => format!("proxy {}", r.url.port),
            (None, None) => "nothing".into(),
        });
        with.push(format!("settings {} {}", decides::claude(&login.dir, &state_file(ctx, &login.dir)), decides::shell(ctx, "claude")));
        with.extend(programs(&for_login(m, login)));
    } else if let (Some(c), "codex") = (&m.codex, id) {
        with.push(c.route.as_ref().map_or("nothing".into(), |r| format!("proxy {}", r.url.port)));
        with.push(format!("settings {} {}", decides::codex(&c.dir), decides::shell(ctx, "codex")));
        with.extend(programs(&for_codex(c)));
    } else if let (Some(p), "pi") = (&m.pi, id) {
        // The extension judges by itself: another quis beside it changes nothing of what was shown.
        with = vec![ours, format!("settings {} {}", decides::pi(&p.dir), decides::shell(ctx, "pi"))];
        let extension = p.extension.as_ref().map(|e| {
            let real = e.dir.canonicalize().unwrap_or_else(|_| e.dir.clone());
            // Its engine lies in the package beside it.
            let all = real.parent().filter(|p| p.ends_with("@archangelmichael")).unwrap_or(&real);
            format!("aam-pi {} {}", real.display(), files::digest_of_folder(all).unwrap_or_default())
        });
        with.push(extension.unwrap_or_else(|| "nothing".into()));
        with.extend(programs(std::slice::from_ref(&p.program)));
    }
    with
}

/// The state file Claude Code keeps for a login.
pub fn state_file(ctx: &Ctx, folder: &Path) -> PathBuf {
    if ctx.by_home(folder) == ctx.home.join(".claude") { ctx.home.join(".claude.json") } else { folder.join(".claude.json") }
}

/// Those that count: what a terminal starts, an app's, and of the further copies those too old for quis,
/// which any program may start and nothing protects.
fn that_count(all: &[Program], old: fn(&Program) -> bool) -> Vec<Program> {
    all.iter().filter(|p| p.place != Place::Elsewhere || old(p)).cloned().collect()
}

pub fn for_codex(c: &Codex) -> Vec<Program> {
    that_count(&c.programs, codex_too_old)
}

/// The Claude Codes that use a login: the ones a terminal runs, for `~/.claude` the desktop app's too, and
/// any that is too old.
pub fn for_login(m: &Machine, login: &Login) -> Vec<Program> {
    that_count(&m.claude, claude_too_old).into_iter().filter(|p| p.place != Place::App || login.default).collect()
}

/// A tool's proxies by the settings that point at them, so an update can start each again.
pub fn services(ctx: &Ctx) -> BTreeMap<&'static str, (&'static service::Unit, PathBuf)> {
    [("codex", &service::CODEX), ("claude-code", &service::CLAUDE_CODE)]
        .into_iter()
        .map(|(id, unit)| (id, (unit, system::service_file(unit, &ctx.home))))
        .filter(|(_, (_, file))| file.is_file())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert_eq!(Version::parse("2.1.356"), Some(Version(2, 1, 356)));
        assert_eq!(Version::parse("0.148.0-alpha.21"), Some(Version(0, 148, 0)));
        assert_eq!(Version::parse("0.1.2504172351"), Some(Version(0, 1, 2504172351)));
        for bad in ["2.1", "2.1.3.4", "", "x.y.z"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert!(Version(2, 1, 286) < CLAUDE_SINCE && Version(2, 2, 0) > CLAUDE_SINCE);
        assert!(is_a_version("0.148.0-alpha.21") && !is_a_version("1.11.0-\u{1b}[31m"));
        let p = |v: Option<&str>| Program { place: Place::Terminal, path: "/x".into(), version: v.map(Into::into) };
        assert!(codex_too_old(&p(Some("0.1.2504172351"))) && !codex_too_old(&p(None)));
        assert!(!codex_too_old(&p(Some("0.148.0-alpha.21"))));
    }

    #[test]
    fn a_package_of_pis_settings() {
        let dir = Path::new("/srv/jane/.pi/agent");
        assert_eq!(extension_source(dir, "../../.local/share/quis/current/x"), Path::new("/srv/jane/.local/share/quis/current/x"));
        assert_eq!(extension_source(dir, "/abs/x"), Path::new("/abs/x"));
        for s in ["npm:@example/aam-pi", "npm:@example/aam-pi@1.0.0"] {
            assert_eq!(extension_source(dir, s), Path::new("/srv/jane/.pi/agent/npm/node_modules/@example/aam-pi"));
        }
    }

    #[test]
    fn a_copy_by_its_name() {
        for yes in ["backup", "work-backup", "old", "work.bak", "old2", "Backup-20261201"] {
            assert!(is_a_copy(yes), "{yes}");
        }
        for no in ["work", "older-project", "gold", "mem", "copywriting"] {
            assert!(!is_a_copy(no), "{no}");
        }
    }

    #[test]
    fn only_plain_names_become_ids() {
        assert_eq!(plain_name("work"), Some("work"));
        for bad in ["", "a b", "a;b", "é", "a/b"] {
            assert_eq!(plain_name(bad), None, "{bad}");
        }
    }
}
