//! `quis status`, `quis setup` with nothing after it, `quis update` and `quis uninstall`: one guided setup
//! for every tool on this computer, for a terminal and for quis's app alike.
//!
//! - **Look, show, ask, do, test.** Nothing changes before a yes. Every file setup replaces is kept as it
//!   was ([`files`]), and what was done is written in one record ([`record`]).
//! - **"Protected" is what a test showed** ([`check`]): the tool itself, with the person's settings, sends
//!   a made-up key, and a stand-in for its model notes whether the key came. A tool that was never tested,
//!   or changed since, is "not tested yet".
//! - **All pieces come from one build** ([`pieces`]): `quis update` changes quis, the Claude Code plugin of
//!   every login, the proxies and pi's extension together, tests them, and goes back when a test fails.
//! - **A person's own work is left alone:** a tool that is protected another way (their own `pi` function,
//!   say) is tested and never given a second layer.
//!
//! Each tool is set up by the commands that exist for it (`quis setup claude-code-plugin`, `quis setup
//! codex`); these stay as they are. What differs by system is in [`system`].

/// Print a line, or a line of errors, for a person. `println!` panics where the terminal or the pipe is gone,
/// and quis may be in the middle of putting something back.
macro_rules! tell {
    ($($text:tt)*) => { $crate::commands::guided::out::line(&mut std::io::stdout().lock(), &format!($($text)*)) };
}
macro_rules! tell_error {
    ($($text:tt)*) => { $crate::commands::guided::out::line(&mut std::io::stderr().lock(), &format!($($text)*)) };
}

mod act;
mod app;
mod check;
mod copies;
pub(crate) mod decides;
mod files;
mod look;
mod made;
mod options;
mod out;
mod pieces;
mod plan;
mod record;
mod run;
mod sets;
mod shell;
mod simple;
mod stand_in;
mod standing;
mod system;
mod uninstall;
mod update;

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::routing::{Health, QuisUrl};

pub(crate) use files::replace;
pub(crate) use simple::packages;
pub(crate) use out::{agreed, ask, at_a_terminal, line as say_line};

/// Delete the files of the plugin's folder in quis's `data`, by name. Whether nothing is left of it.
pub(crate) fn remove_plugin_folder(data: &Path) -> Result<bool, String> {
    made::plugin_folder(data).remove()
}

/// The same for the copies Claude Code keeps of the plugin in a login's folder.
pub(crate) fn remove_plugin_copies(login: &Path) -> Result<bool, String> {
    made::plugin_copies(login).iter().map(made::Tree::remove).try_fold(true, |all, one| Ok(all & one?))
}

pub use plan::SetupArgs;
pub use standing::StatusArgs;
pub use uninstall::UninstallArgs;
pub use update::UpdateArgs;

/// How long a look waits for quis's proxies to say what they are, and the least that each of them gets.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);
const A_MOMENT: std::time::Duration = std::time::Duration::from_secs(1);

/// What every command needs to know of the person and their computer.
pub struct Ctx {
    pub home: PathBuf,
    /// quis's own folder: `$XDG_DATA_HOME/quis`, else `~/.local/share/quis`.
    pub data: PathBuf,
    /// Its settings: `$XDG_CONFIG_HOME/quis`, else `~/.config/quis`.
    pub config: PathBuf,
    /// The PATH this process has, and whether that is a terminal's: an app has a short one of its own.
    pub path: Vec<PathBuf>,
    pub path_known: bool,
    /// This program.
    pub exe: PathBuf,
    /// The digest of this program as it was at the first look: an update puts another file in its place.
    exe_digest: std::cell::OnceCell<Option<String>>,
    shells: std::cell::OnceCell<Vec<String>>,
    terminal: std::cell::OnceCell<Result<Vec<shell::Way>, NoAnswer>>,
    shell_files: std::cell::OnceCell<shell::Files>,
    /// The same by shell, for what each of them sets.
    files_by_shell: std::cell::OnceCell<Vec<(String, shell::Files)>>,
    /// The versions programs said, by which program it was: a look at everything asks each only once.
    versions: std::cell::RefCell<std::collections::BTreeMap<String, Option<String>>>,
    /// What each of quis's proxies said in this look: one that several settings name is asked once, so a look says the
    /// same of all of them.
    proxies: std::cell::RefCell<Vec<(QuisUrl, Health)>>,
    /// How long this look may still wait for them.
    patience: std::cell::Cell<std::time::Duration>,
}

/// A shell of the person's that didn't answer, and why.
pub struct NoAnswer {
    shell: String,
    why: String,
}

fn var(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

impl Ctx {
    pub fn new() -> Result<Ctx, String> {
        let home = var("HOME").filter(|h| h.is_absolute()).ok_or("HOME isn't set, so quis can't know whose tools to look at")?;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 && var("SUDO_USER").is_some() {
            return Err("this needs no administrator: run it as yourself, without sudo".into());
        }
        Ok(Ctx {
            data: var("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share")).join("quis"),
            config: var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")).join("quis"),
            path: var("PATH").map(|p| std::env::split_paths(&p).filter(|d| d.is_absolute()).collect()).unwrap_or_default(),
            path_known: var("TERM").is_some(),
            exe: std::env::current_exe().map_err(|e| format!("can't find this program ({})", e.kind()))?,
            home,
            exe_digest: std::cell::OnceCell::new(),
            shells: std::cell::OnceCell::new(),
            terminal: std::cell::OnceCell::new(),
            shell_files: std::cell::OnceCell::new(),
            files_by_shell: std::cell::OnceCell::new(),
            versions: Default::default(),
            proxies: Default::default(),
            patience: std::cell::Cell::new(PATIENCE),
        })
    }

    /// What the proxy at `url` says of itself. On a busy computer that may take a while; a look waits for all of them
    /// together, and one that hangs takes no other's chance to answer.
    fn health(&self, url: &QuisUrl) -> Health {
        if let Some((_, said)) = self.proxies.borrow().iter().find(|(u, _)| u == url) {
            return said.clone();
        }
        let started = std::time::Instant::now();
        let said = crate::routing::ask_health(url, self.patience.get().max(A_MOMENT));
        self.patience.set(self.patience.get().saturating_sub(started.elapsed()));
        self.proxies.borrow_mut().push((url.clone(), said.clone()));
        said
    }

    /// For the next look. One that was slow in the last is known to be: only `once_more` waits for it as long again.
    fn ask_proxies_again(&self, once_more: bool) {
        let slow = self.proxies.take().iter().any(|(_, said)| *said == Health::Slow);
        self.patience.set(if slow && !once_more { A_MOMENT } else { PATIENCE });
    }

    /// The shells a person's terminals run: the login one, the one that started this quis, and those that did
    /// before.
    pub fn shells(&self) -> &[String] {
        self.shells.get_or_init(|| {
            let mut all = vec![self.shell()];
            // The record gives a name only: which program that is, this computer says.
            let dirs = || self.path.iter().cloned().chain([PathBuf::from("/bin")]).chain(system::program_dirs(&self.home));
            let path = |name: String| if name.starts_with('/') { Some(PathBuf::from(name)) } else { dirs().map(|d| d.join(&name)).find(|p| runs(p)) };
            let this = Some(()).filter(|()| self.in_a_terminal()).and_then(|()| system::started_by_a_shell());
            let earlier = self.book().read().map(|r| r.shells).unwrap_or_default().into_iter().filter(|s| !s.contains('/'));
            for other in earlier.chain(this).filter(|s| shell::can_ask(s)).filter_map(path).filter(|p| runs(p)) {
                let other = other.to_string_lossy().into_owned();
                // One of each kind reads the same files.
                if !all.iter().any(|s| shell::name(s) == shell::name(&other)) {
                    all.push(other);
                }
            }
            all
        })
    }

    /// The names of those that aren't the login one, for the record.
    pub fn other_shells(&self) -> Vec<String> {
        self.shells().iter().skip(1).map(|s| shell::name(s).to_string()).collect()
    }

    /// "in your terminal", with the shells' names where there is more than one.
    pub fn in_your_terminal(&self) -> String {
        match self.shells() {
            [_] => "in your terminal".into(),
            all => format!("in your terminal ({})", all.iter().map(|s| shell::name(s)).collect::<Vec<_>>().join(" and ")),
        }
    }

    /// How a new terminal starts things, as the person's shells themselves say; asked once. `Err`: which of them
    /// said nothing, and why.
    pub fn terminal(&self) -> Result<&[shell::Way], &NoAnswer> {
        let answer = self.terminal.get_or_init(|| {
            let one = |shell: &String| shell::ask(self, shell).map_err(|why| NoAnswer { shell: shell.clone(), why });
            let answer = self.shells().iter().map(one).collect::<Result<Vec<_>, _>>().map(|all| all.concat());
            if !self.path_known {
                // Started by an app, whose PATH is short: a tool that is a script finds its Node all the same.
                let theirs = answer.iter().flatten().flat_map(shell::Way::path);
                let all: Vec<PathBuf> = theirs.chain(self.path.iter().cloned()).chain(system::program_dirs(&self.home).into_iter().filter(|d| d.is_dir())).collect();
                run::with_path(std::env::join_paths(all).unwrap_or_default());
            }
            answer
        });
        answer.as_deref()
    }

    /// The ways a terminal starts things; none where the shell didn't say.
    pub fn ways(&self) -> &[shell::Way] {
        self.terminal().unwrap_or_default()
    }

    /// The programs that a terminal starts by `name`: a new one, and this very one where it differs. Where
    /// none does, the first copy found, which is then the only one that anybody can start.
    pub fn started(&self, name: &str) -> Vec<PathBuf> {
        let all = self.started_by_a_terminal(name);
        if all.is_empty() { self.find_all(name).into_iter().take(1).collect() } else { all }
    }

    /// The same, without that one.
    fn started_by_a_terminal(&self, name: &str) -> Vec<PathBuf> {
        let new = self.ways().iter().filter_map(|w| w.starts(&self.home, name));
        let this = self.path.iter().map(|d| d.join(name)).find(|p| self.in_a_terminal() && runs(p));
        once_each(new.chain(this))
    }

    /// Whether a terminal finds `name` at all, as far as anybody can say.
    pub fn a_terminal_finds(&self, name: &str) -> bool {
        self.terminal().is_err() || !self.started_by_a_terminal(name).is_empty()
    }

    /// Whether this process's own variables are a terminal's that the person sits at.
    fn in_a_terminal(&self) -> bool {
        self.path_known && !nested()
    }

    /// Why nobody can say how a terminal starts `name`, when nobody can: nothing is called protected then.
    pub fn unknown_start(&self, name: &str) -> Option<String> {
        let ways = match self.terminal() {
            Ok(ways) => ways,
            Err(NoAnswer { shell, why }) => return Some(format!("quis asked your shell, {shell}, how a new terminal starts {name}, and got no answer: {}", out::sentence(why))),
        };
        // What this terminal sets, against what a new one does: neither speaks for the other.
        let mut here = std::env::vars_os().filter(|_| !nested()).filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)));
        let other = here.find(|(k, v)| shell::decides(name, k) && !v.is_empty() && ways.iter().any(|w| w.var(k) != Some(v)));
        if let Some((var, _)) = other {
            return Some(format!("{var} is set in one way here, and in another in a new terminal. Ask again in a new one"));
        }
        if let Some(why) = self.unknown_folder(name) {
            return Some(why);
        }
        // quis's own settings: those a terminal's quis reads aren't the ones this quis knows.
        let env = |k: &str| var(k);
        let config = |of: &dyn Fn(&str) -> Option<PathBuf>| of("QUIS_CONFIG").unwrap_or_else(|| of("XDG_CONFIG_HOME").unwrap_or_else(|| self.home.join(".config")).join("quis/config.yaml"));
        let other = ways.iter().find(|w| !same(&config(&|k| w.var(k).map(PathBuf::from)), &config(&env)));
        other.map(|w| &w.shell).map(|shell| format!("{shell} sets another place for quis's settings (QUIS_CONFIG or XDG_CONFIG_HOME) than this quis was started with. Ask again in a new terminal"))
    }

    /// The settings folder of `tool`, which has one row and one folder: this terminal's, else what the
    /// person's shell names. An agent's own variables aren't the person's.
    fn folder(&self, tool: &str) -> PathBuf {
        let name = shell::folder_var(tool);
        let own = var(name).filter(|_| !nested() || self.terminal().is_err());
        let named = own.or_else(|| self.ways().iter().find_map(|w| w.var(name)).map(PathBuf::from));
        named.map_or_else(|| self.home.join(shell::usual_folder(tool)), |d| self.by_home(&d))
    }

    /// Why nobody can say which settings folder a terminal's `tool` uses, when nobody can.
    fn unknown_folder(&self, tool: &str) -> Option<String> {
        let name = shell::folder_var(tool);
        let named: Vec<Option<&str>> = self.ways().iter().map(|w| w.var(name)).collect();
        if let Some((shell, odd)) = self.ways().iter().filter_map(|w| Some((&w.shell, w.var(name)?))).find(|(_, f)| !Path::new(f).is_absolute()) {
            return Some(format!("{shell} sets {name} to {odd}, which is no whole path"));
        }
        // Each login of Claude Code's has a row of its own; Codex and pi have one.
        if tool == "claude" {
            return None;
        }
        let differ = |a: Option<&Path>, b: Option<&Path>| a != b && !a.zip(b).is_some_and(|(a, b)| same(a, b));
        if named.iter().any(|f| differ(f.map(Path::new), named[0].map(Path::new))) {
            return Some(format!("your new terminals don't all set {name} the same way"));
        }
        let new = named.first()?.map(Path::new);
        let here = var(name);
        let other = !nested() && (self.path_known || here.is_some()) && differ(here.as_deref(), new);
        other.then(|| format!("{name} is set in one way here, and in another in a new terminal. Ask again in a new one"))
    }

    /// Every program of this name, a terminal's first, each file once.
    pub fn find_all(&self, name: &str) -> Vec<PathBuf> {
        let theirs = self.ways().iter().filter_map(|w| w.starts(&self.home, name));
        let dirs = self.ways().iter().flat_map(shell::Way::path).chain(self.path.iter().cloned()).chain(system::program_dirs(&self.home));
        once_each(theirs.chain(dirs.map(|d| d.join(name)).filter(|p| runs(p))))
    }

    /// The files the person's shell reads at its start; read once.
    pub fn shell_files(&self) -> &shell::Files {
        self.shell_files.get_or_init(|| shell::Files::read(self))
    }

    /// The files that each shell which answered reads.
    pub fn files_by_shell(&self) -> &[(String, shell::Files)] {
        self.files_by_shell.get_or_init(|| self.shells().iter().filter(|s| self.ways().iter().any(|w| w.shell == **s)).map(|s| (s.clone(), shell::Files::of(self, s))).collect())
    }

    /// The files that `shell` reads by itself, in its order: where they are, the shell said (`ZDOTDIR`), or this
    /// process's own surroundings do.
    pub fn first_files(&self, shell: &str) -> Vec<PathBuf> {
        let said = self.ways().iter().filter(|w| w.shell == shell).find_map(|w| w.var("ZDOTDIR")).map(PathBuf::from);
        system::shell_files(&self.home, shell, said.or_else(|| var("ZDOTDIR").filter(|_| self.ways().is_empty())).as_deref())
    }

    /// Where the person's own `name`, an alias or a function, stands, for them to read. `None`: a new
    /// terminal runs the program as it is.
    pub fn own_place(&self, name: &str) -> Option<String> {
        let own = self.ways().iter().any(|w| w.is_own(name));
        own.then(|| self.shell_files().place(name).map_or_else(|| "your shell's files".to_string(), |f| self.show(&f)))
    }

    pub fn show(&self, path: &Path) -> String {
        files::show(&self.home, path)
    }

    /// `path` by the home's own name, where another path to the home begins it, such as a link's: one folder has one name here.
    pub fn by_home(&self, path: &Path) -> PathBuf {
        if path.starts_with(&self.home) {
            return path.to_path_buf();
        }
        let way = path.ancestors().skip(1).find(|a| same(a, &self.home));
        way.and_then(|way| path.strip_prefix(way).ok()).map_or_else(|| path.to_path_buf(), |rest| self.home.join(rest))
    }

    /// `program` as somebody types it.
    pub fn typed(&self, program: &Path) -> String {
        let shown = self.show(program);
        if act::quoted(&shown) == shown { shown } else { act::quoted(&program.display().to_string()) }
    }

    /// Whether every new terminal finds what lies in `dir`, by what the person's shells say.
    pub fn a_new_one_finds(&self, dir: &Path) -> bool {
        !self.ways().is_empty() && self.ways().iter().all(|w| w.path().iter().any(|d| same(d, dir)))
    }

    pub fn codex_home(&self) -> PathBuf {
        self.folder("codex")
    }

    pub fn pi_dir(&self) -> PathBuf {
        self.folder("pi")
    }

    pub fn shell(&self) -> String {
        std::env::var("SHELL").ok().filter(|s| s.starts_with('/')).or_else(system::login_shell).unwrap_or_else(|| if cfg!(target_os = "macos") { "/bin/zsh" } else { "/bin/bash" }.into())
    }

    /// Whether a program there stays put, so that a tool's settings may name it.
    pub fn lasting(&self, program: &Path) -> bool {
        self.lasting_place(program).is_some()
    }

    /// The same, by the name that quis has for that place.
    pub fn lasting_place(&self, program: &Path) -> Option<PathBuf> {
        let (dir, name) = (program.parent()?, program.file_name()?);
        system::lasting_dirs(&self.home).into_iter().find(|d| same(d, dir)).map(|d| d.join(name))
    }

    /// A place where setup may have put quis: a record that names another isn't believed.
    pub fn may_be_quis(&self, path: &Path) -> bool {
        path.file_name().is_some_and(|n| n == "quis") && self.lasting(path)
    }

    pub fn book(&self) -> record::Book {
        record::Book::new(&self.data)
    }
}

/// Another program's surroundings, in which what is set isn't what the person's terminal has: an AI
/// agent's ([`agent`]), or a Claude Code's.
fn nested() -> bool {
    agent().is_some() || var("CLAUDE_CODE_ENTRYPOINT").is_some()
}

/// What AI agents set for the commands they start.
const AGENTS: &[(&str, &str)] = &[
    ("CLAUDECODE", CLAUDE_CODE),
    ("CODEX_SANDBOX", "Codex"),
    ("CODEX_SANDBOX_NETWORK_DISABLED", "Codex"),
    ("CODEX_THREAD_ID", "Codex"),
    ("CODEX_CI", "Codex"),
    ("PI_CODING_AGENT", PI),
    ("CURSOR_AGENT", "Cursor"),
    ("GEMINI_CLI", "Gemini"),
    ("AI_AGENT", "an AI agent"),
];
const CLAUDE_CODE: &str = "Claude Code";
const PI: &str = "pi";

fn agents() -> impl Iterator<Item = &'static str> {
    AGENTS.iter().filter(|(name, _)| var(name).is_some()).map(|(name, who)| if *name == "AI_AGENT" && var(name).is_some_and(|v| v.to_string_lossy().starts_with("claude")) { CLAUDE_CODE } else { who })
}

/// The AI agent that runs this quis.
pub fn agent() -> Option<&'static str> {
    agents().next()
}

/// For a quis that quis itself starts: the person has agreed already, or nobody runs it for an agent.
fn without_agents(c: &mut std::process::Command) {
    AGENTS.iter().for_each(|(name, _)| {
        c.env_remove(name);
    });
}

/// The agent whose surroundings these are, but for Claude Code, whose own hooks and commands have them too.
pub(crate) fn another_agent() -> Option<&'static str> {
    agents().find(|who| *who != CLAUDE_CODE)
}

/// The same, but for pi: aam-pi says there what its person has read.
pub(crate) fn an_agent_says(command: &str) -> Option<String> {
    agents().find(|who| ![CLAUDE_CODE, PI].contains(who)).map(|agent| only_a_person(agent, command))
}

/// Whether a person agrees to `command`, one of the older ones, where an agent runs it. In Claude Code the
/// plugin's hook has asked them ([`crate::commands::hook`]); the others have none. `Err`: the exit code,
/// after it was said.
pub(crate) fn a_person_agrees(command: &str, json: bool) -> Result<(), i32> {
    match another_agent() {
        None => Ok(()),
        Some(agent) => out::agent_asks(agent, command, json),
    }
}

/// Why an older command that answers in a JSON of its own isn't done for the agent that runs it.
pub(crate) fn an_agent_runs(command: &str) -> Option<String> {
    another_agent().map(|agent| only_a_person(agent, command))
}

/// Why an agent's command isn't done, and what the person does. Run from an archive, as the one line does it, quis is gone in a
/// moment: then that line is what they run.
pub(crate) fn only_a_person(agent: &str, command: &str) -> String {
    let why = format!("{agent} runs this, and only a person can agree to it");
    let ctx = Ctx::new().ok();
    let place = ctx.as_ref().and_then(|ctx| ctx.lasting_place(&ctx.exe).map(|p| (ctx, p)));
    if ["quis setup", "quis update"].contains(&command) && place.is_none() && ctx.is_some() {
        return format!("{why}. In a terminal of your own: {}", update::THE_LINE);
    }
    // The agent has its PATH from a terminal, mostly. Where quis isn't on it, the person's shell knows.
    let finds = |ctx: &Ctx, dir: &Path| ctx.path.iter().any(|d| same(d, dir)) || ctx.a_new_one_finds(dir);
    let hidden = place.filter(|(ctx, p)| p.parent().is_some_and(|dir| !finds(ctx, dir)));
    let command = match (hidden, command.strip_prefix("quis ")) {
        (Some((ctx, p)), Some(rest)) => format!("{} {rest}", ctx.typed(&p)),
        _ => command.to_string(),
    };
    format!("{why}. Run {command} in a terminal of your own")
}

/// Each file once, by where it really is; the first name stands.
fn once_each(paths: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let new = |p: &PathBuf| {
        let real = p.canonicalize().unwrap_or_else(|_| p.clone());
        let new = !seen.contains(&real);
        seen.push(real);
        new
    };
    paths.filter(new).collect()
}

/// A file that can be run.
fn runs(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Whether two paths lead to one place, by a link or without. One that isn't there yet is compared by where it would be.
fn same(a: &Path, b: &Path) -> bool {
    let real = |path: &Path| path.ancestors().find_map(|dir| Some(dir.canonicalize().ok()?.join(path.strip_prefix(dir).ok()?)));
    a == b || real(a).is_some_and(|a| real(b).is_some_and(|b| a == b))
}

/// `path` without `.` and `..`, as it is written, links left as they are.
fn normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => drop(out.pop()),
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// A folder of its own for something that passes, removed when it is dropped.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch_dir() -> Result<Scratch, String> {
    scratch_in(std::env::temp_dir())
}

/// The folders in which a test may run, the first one first: the one for temporary files, quis's own, its cache,
/// and the one that everybody has.
fn places_for_a_test(ctx: &Ctx) -> Vec<PathBuf> {
    let cache = crate::stand_aside::Records::new().ok().and_then(|r| r.dir().parent().map(Path::to_path_buf));
    let shared = PathBuf::from(if cfg!(target_os = "macos") { "/private/tmp" } else { "/tmp" });
    [Some(std::env::temp_dir()), Some(ctx.data.clone()), cache, Some(shared)].into_iter().flatten().collect()
}

/// The same for a test of Claude Code's: in a folder where the person turned quis off, its plugin stands aside, as it
/// should, and a test there would show nothing. `env`: what the login's own settings set, another config for quis among it.
fn scratch_where_quis_is_on(ctx: &Ctx, env: HashMap<String, String>) -> Result<Scratch, String> {
    use crate::config::{passwd_home, Config, Overrides};
    let all: HashMap<String, String> = std::env::vars().chain(env).collect();
    let theirs = Config::resolve_with(&Overrides::default(), &all, &passwd_home);
    // Where the config can't be read, the plugin stands aside nowhere.
    let (off, file) = theirs.map(|c| (c.claude_code_exclude_dirs, c.source)).unwrap_or_default();
    // `quis folder list` knows this quis's list, and no other.
    let listed = Config::load(&Overrides::default()).ok().is_none_or(|c| c.source == file);
    let by = if listed { "your settings. quis folder list shows them".to_string() } else { format!("{}, which this login names (QUIS_CONFIG)", file.map(|f| ctx.show(&f)).unwrap_or_default()) };
    let mut why = format!("quis is off in every folder where it could run the test, by {by}");
    for place in places_for_a_test(ctx).into_iter().filter(|p| p.is_dir()) {
        if crate::stand_aside::excluded(&place, &off) == Ok(true) {
            continue;
        }
        match scratch_in(place) {
            Ok(dir) => return Ok(dir),
            Err(e) => why = e,
        }
    }
    Err(why)
}

fn scratch_in(base: PathBuf) -> Result<Scratch, String> {
    use std::os::unix::fs::DirBuilderExt;
    let cannot = |e: std::io::Error| format!("can't make a folder for the test ({})", e.kind());
    let token = crate::server::new_token().map_err(cannot)?;
    let dir = base.canonicalize().unwrap_or(base).join(format!("quis-{}-{}", std::process::id(), &token[..12]));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(cannot)?;
    Ok(Scratch(dir))
}

/// Whether a process of this id runs.
fn runs_still(pid: &str) -> bool {
    // SAFETY: signal 0 only asks.
    pid.parse::<libc::pid_t>().is_ok_and(|pid| unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// Remove the folders of tests that were cut off: this user's, named by the quis that made them, which
/// doesn't run any more.
fn sweep_scratch(ctx: &Ctx) {
    use std::os::unix::fs::MetadataExt;
    for entry in places_for_a_test(ctx).into_iter().filter_map(|p| std::fs::read_dir(p).ok()).flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((pid, token)) = name.strip_prefix("quis-").and_then(|n| n.split_once('-')) else { continue };
        let named = pid.bytes().all(|b| b.is_ascii_digit()) && token.len() == 12 && token.bytes().all(|b| b.is_ascii_hexdigit());
        // SAFETY: geteuid has no preconditions.
        let own = || entry.path().symlink_metadata().is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::geteuid() });
        if named && !runs_still(pid) && own() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Where every one of these commands starts: the person's computer, and an exit code when that is unknown. What a test
/// that was killed left goes first, whichever command comes: a copy of a login's state is in it.
fn begin(command: &str) -> Result<Ctx, i32> {
    let ctx = Ctx::new().map_err(|why| {
        tell_error!("{command}: {why}");
        super::EXIT_CONFIG
    })?;
    sweep_scratch(&ctx);
    Ok(ctx)
}

pub fn status(args: StatusArgs) -> i32 {
    begin("quis status").map_or_else(|code| code, |ctx| standing::exec(&ctx, &args))
}

pub fn setup(args: SetupArgs) -> i32 {
    begin("quis setup").map_or_else(|code| code, |ctx| plan::exec(&ctx, &args))
}

pub fn update(args: UpdateArgs) -> i32 {
    begin("quis update").map_or_else(|code| code, |ctx| update::exec(&ctx, &args))
}

pub fn uninstall(args: UninstallArgs) -> i32 {
    begin("quis uninstall").map_or_else(|code| code, |ctx| uninstall::exec(&ctx, &args))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_without_dots() {
        assert_eq!(normal(Path::new("/a/b/../../c/./d")), Path::new("/c/d"));
        assert_eq!(normal(Path::new("/../x")), Path::new("/x"));
    }

    #[test]
    fn a_link_leads_to_the_same_place() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (home, link) = (root.join("home"), root.join("link"));
        std::fs::create_dir_all(home.join("there")).unwrap();
        std::fs::create_dir_all(root.join("other")).unwrap();
        std::os::unix::fs::symlink(&home, &link).unwrap();
        for below in ["", "there", "not/there"] {
            assert!(same(&home.join(below), &link.join(below)), "{below:?}");
        }
        assert!(!same(&home.join("there"), &link) && !same(&home.join("x"), &link.join("y")) && !same(&home, &root.join("other")));
        // A folder in the home has one name, whichever path the variable takes; what lies elsewhere keeps its own.
        let ctx = Ctx { home: home.clone(), ..Ctx::new().unwrap() };
        assert_eq!(ctx.by_home(&link.join(".claude-new")), home.join(".claude-new"));
        assert_eq!(ctx.by_home(&link.join("a/b")), home.join("a/b"));
        assert_eq!(ctx.by_home(&home.join("x")), home.join("x"));
        assert_eq!(ctx.by_home(&root.join("other/x")), root.join("other/x"));
        // What is typed is one word to a shell.
        assert_eq!(ctx.typed(&home.join(".local/bin/quis")), "~/.local/bin/quis");
        assert_eq!(ctx.typed(Path::new("/a b/quis")), "'/a b/quis'");
        assert_eq!(ctx.typed(&home.join("a b/quis")), format!("'{}'", home.join("a b/quis").display()));
    }

    #[test]
    fn a_passing_folder_is_private_and_goes() {
        use std::os::unix::fs::MetadataExt;
        let s = scratch_dir().unwrap();
        let path = s.path().to_path_buf();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
        std::fs::write(path.join("x"), "x").unwrap();
        drop(s);
        assert!(!path.exists());
    }
}
