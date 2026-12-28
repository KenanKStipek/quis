//! What a new terminal starts when a tool's name is typed: the person's own shell is asked, once, as a login
//! and interactive shell. It says what `claude`, `codex` and `pi` are there (an alias, a function, a file),
//! what those stand on in turn, and what it sets for every program. Its answer is what is tested, and what a
//! test holds for; an app gets the same one as a terminal, since the shell starts from the same few
//! variables each time.
//!
//! Asking runs the person's own files, as any new terminal does, for at most [`WAIT`] and with no terminal to
//! ask on. A shell that doesn't answer, or says something that can't be followed, is a reason: nothing is
//! called protected then.
//!
//! bash reads its login files or its `.bashrc`, never both by itself: it is asked as a login shell, and as one
//! started inside that. Where the two differ, both count.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::sets::{self, Sets, What};
use super::simple::{self, Of};
use super::{files, options, run, Ctx};

/// How long a shell may take to start and answer.
const WAIT: Duration = Duration::from_secs(10);
/// Why there is no answer, where it doesn't come to the end of one.
const CUT_OFF: &str = "it ended before it answered";
/// The names it is asked for.
const NAMES: [&str; 3] = ["claude", "codex", "pi"];

/// The variable that names a tool's settings folder.
pub fn folder_var(name: &str) -> &'static str {
    match name {
        "claude" => "CLAUDE_CONFIG_DIR",
        "codex" => "CODEX_HOME",
        _ => "PI_CODING_AGENT_DIR",
    }
}
/// That folder where nobody names one, from the home folder.
pub fn usual_folder(name: &str) -> &'static str {
    match name {
        "claude" => ".claude",
        "codex" => ".codex",
        _ => ".pi/agent",
    }
}
/// The most commands followed, one after another, from a name to its program.
const STEPS: usize = 16;
/// The words before a command that are programs of the system's ([`simple::STARTS`]), and what a title is cleared with.
const PROGRAMS: &[&str] = &["nohup", "nice", "caffeinate", "env", "clear"];
/// How many scripts deep one that a script starts is looked for.
const DEEP: usize = 3;
/// The most files followed to find where a name stands, and the largest one read.
const MOST_FILES: usize = 64;
const MOST_BYTES: usize = 1 << 20;
/// How many of the files that zsh names itself are read: a framework's are many.
const MOST_TRACED: usize = 1000;

/// What a name is in a shell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Name {
    alias: Option<String>,
    function: Option<String>,
    /// The program the PATH finds.
    file: Option<PathBuf>,
}

impl Name {
    fn texts(&self) -> impl Iterator<Item = &String> {
        self.alias.iter().chain(&self.function)
    }
}

/// A text that decides how a tool starts: what a person calls it, what it says, and for a script, where it lies.
type Source = (String, String, Option<PathBuf>);

/// One way a terminal starts this shell, and what it answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Way {
    /// The shell, by its path.
    pub shell: String,
    /// Started inside a login shell, so without its aliases and functions (bash).
    inner: bool,
    names: BTreeMap<String, Name>,
    /// Names that are the person's own, in a shell that can't show how.
    unshown: BTreeSet<String>,
    /// Those of zsh's global aliases that the names above hold.
    global: BTreeSet<String>,
    /// The person's own commands that name one of the tools, or a settings folder of one, with their text.
    logins: Vec<(String, String)>,
    /// What every program gets.
    env: BTreeMap<String, String>,
    /// Variables that the names above stand on and that hold an option (`$OPTS`), exported or not.
    options: BTreeMap<String, String>,
    /// The files it said it reads (zsh).
    traced: Vec<PathBuf>,
}

/// A person's own command that starts a tool on another settings folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherLogin {
    pub name: String,
    /// `claude`, `codex` or `pi`.
    pub tool: &'static str,
    /// `None`: how its folder is written can't be followed.
    pub folder: Option<PathBuf>,
    /// It is there because the command sets another home folder, and more than the settings is another there.
    pub by_home: bool,
}

/// The kinds of shell that are asked, each its own way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zsh,
    Bash,
    Fish,
    Plain,
}

impl Kind {
    fn of(shell: &str) -> Option<Kind> {
        match shell.rsplit('/').next().unwrap_or_default() {
            "zsh" => Some(Kind::Zsh),
            "bash" => Some(Kind::Bash),
            "fish" => Some(Kind::Fish),
            "sh" | "dash" | "ksh" | "ash" | "mksh" => Some(Kind::Plain),
            _ => None,
        }
    }

    fn script(self) -> &'static str {
        match self {
            Kind::Zsh => include_str!("ask/zsh.zsh"),
            Kind::Bash => include_str!("ask/bash.bash"),
            Kind::Fish => include_str!("ask/fish.fish"),
            Kind::Plain => include_str!("ask/sh.sh"),
        }
    }

    /// Reads that script where no alias of the person's can change a word of it.
    fn reader(self) -> &'static str {
        match self {
            Kind::Zsh => r#"\builtin unsetopt aliases; \builtin eval "$1""#,
            Kind::Bash => r#"\builtin shopt -u expand_aliases; \builtin eval "$1""#,
            Kind::Fish => "eval $argv[1]",
            Kind::Plain => r#"eval "$1""#,
        }
    }
}

/// `$HOME/x`, `${HOME}/x` and `~/x` as the path they are.
fn expand(home: &Path, word: &str) -> PathBuf {
    let whole = ["$HOME", "${HOME}", "~"].contains(&word).then(|| home.to_path_buf());
    whole.unwrap_or_else(|| ["$HOME/", "${HOME}/", "~/"].iter().find_map(|p| word.strip_prefix(p)).map_or_else(|| PathBuf::from(word), |rest| home.join(rest)))
}

/// The words of a text as far as names and paths go: those in quotes whole, then all of them.
pub fn paths<'a>(home: &'a Path, text: &'a str) -> impl Iterator<Item = PathBuf> + 'a {
    let quoted = text.lines().flat_map(|l| ['"', '\''].into_iter().flat_map(move |q| l.split(q).skip(1).step_by(2)));
    let plain = text.split(|c: char| c.is_whitespace() || ";=\"'()[]{}&|<>`".contains(c));
    // `${HOME}` is cut at its braces: it is one word all the same.
    let braced = text.split(|c: char| c.is_whitespace() || ";=\"'()&|".contains(c));
    quoted.chain(plain).chain(braced).map(|w| expand(home, w)).filter(|p| p.is_absolute())
}

// ---- asking ---------------------------------------------------------------------------------------

/// What the shell starts from, wherever it is asked from: who the person is and where they sit, and what
/// decides for a tool and stands in this very terminal. Never an agent's own variables.
fn start_with(ctx: &Ctx) -> Vec<(OsString, OsString)> {
    const KEPT: &[&str] = &["HOME", "USER", "LOGNAME", "SHELL", "LANG", "TMPDIR", "DISPLAY", "WAYLAND_DISPLAY", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "__CF_USER_TEXT_ENCODING"];
    let kept = |k: &str| KEPT.contains(&k) || k.starts_with("LC_") || k.starts_with("XDG_") || (cfg!(debug_assertions) && (k.starts_with("FAKE_") || k.starts_with("QUIS_TEST_")));
    let here = |k: &str| !super::nested() && NAMES.iter().any(|n| decides(n, k));
    let path = if cfg!(target_os = "macos") { "/usr/bin:/bin:/usr/sbin:/sbin" } else { "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin" };
    let mut all: Vec<(OsString, OsString)> = std::env::vars_os().filter(|(k, _)| k.to_str().is_some_and(|k| kept(k) || here(k))).collect();
    all.push(("SHELL".into(), ctx.shell().into()));
    all.extend([("PATH", path), ("TERM", "xterm-256color")].map(|(k, v)| (k.into(), v.into())));
    all
}

/// A new terminal's shell that runs `script` with `args`, from [`start_with`].
fn started(ctx: &Ctx, shell: &str, script: &str, args: &[&str]) -> Command {
    started_with(ctx, shell, &[], script, args)
}

fn started_with(ctx: &Ctx, shell: &str, options: &[&str], script: &str, args: &[&str]) -> Command {
    let mut c = Command::new(shell);
    c.env_clear().envs(start_with(ctx)).args(options).args(["-l", "-i", "-c", script]);
    if Kind::of(shell) != Some(Kind::Fish) {
        c.arg("quis");
    }
    c.args(args);
    c
}

/// Whether quis can ask this shell in full, so that a person may well type into it.
pub fn can_ask(shell: &str) -> bool {
    Kind::of(shell).is_some_and(|k| k != Kind::Plain)
}

/// The name of a shell, of its path.
pub fn name(shell: &str) -> &str {
    shell.rsplit('/').next().unwrap_or(shell)
}

/// Ask a shell of the person's. `Err`: why there is no answer.
pub fn ask(ctx: &Ctx, shell: &str) -> Result<Vec<Way>, String> {
    let kind = Kind::of(shell).ok_or_else(|| "quis doesn't know how to ask it. It can ask zsh, bash, fish and sh".to_string())?;
    let mark = crate::server::new_token().map_err(|e| format!("no random numbers ({})", e.kind()))?;
    let mark = format!("quis-{}", &mark[..24]);
    let mut c = started(ctx, shell, kind.reader(), &[kind.script(), &mark, shell]);
    if kind == Kind::Zsh {
        // It names each file it reads, wherever that one lies and whatever finds it.
        c = started_with(ctx, shell, &["-o", "sourcetrace"], kind.reader(), &[kind.script(), &mark, shell]);
        c.env("PS4", sets::TRACE);
    }
    c.current_dir(&ctx.home);
    let ran = run::run(c, WAIT).map_err(|e| format!("it can't be started ({})", e.kind()))?;
    if ran.too_long {
        return Err(format!("it took longer than {} seconds to start. Something in the files it reads takes that long, or waits for an answer", WAIT.as_secs()));
    }
    let test = if kind == Kind::Fish { "isatty stdin; and" } else { "[ -t 0 ] &&" };
    // It runs something else instead, as a rule: only its files can change that.
    let ways = read(&ran.out, &mark).map(|ways| ways.into_iter().map(|w| Way { shell: shell.to_string(), traced: if kind == Kind::Zsh { sets::traced(&ran.err) } else { Vec::new() }, ..w }).collect());
    ways.map_err(|why| if why == CUT_OFF { format!("{why}. If one of its files starts tmux or another shell, put {test} before that line: it still starts in a terminal, and quis gets its answer") } else { why })
}

/// What it printed. Whatever the person's own files print comes before the first mark, or is a part of no
/// answer.
fn read(text: &str, mark: &str) -> Result<Vec<Way>, String> {
    let mut ways = vec![Way::default()];
    let mut part: Option<(&str, &str, Vec<&str>)> = None;
    let mut ended = false;
    for line in text.lines().chain([mark]) {
        let Some(head) = line.strip_prefix(mark) else {
            part.iter_mut().for_each(|(.., lines)| lines.push(line));
            continue;
        };
        let way = ways.last_mut().ok_or("it answered with nothing")?;
        if let Some((what, name, lines)) = part.take() {
            let text = lines.join("\n");
            let entry = |way: &mut Way, set: &dyn Fn(&mut Name)| set(way.names.entry(name.to_string()).or_default());
            match what {
                "alias" => entry(way, &|n| n.alias = Some(text.clone())),
                "function" => entry(way, &|n| n.function = Some(text.clone())),
                "file" => entry(way, &|n| n.file = Some(PathBuf::from(&text)).filter(|p| p.is_absolute())),
                "own" => drop(way.unshown.insert(name.to_string())),
                "global" => drop(way.global.insert(name.to_string())),
                "login" => way.logins.push((name.to_string(), text)),
                "env" => way.env = variables(&lines),
                "var" if text.split_whitespace().any(|w| w.trim_start_matches(['"', '\'']).starts_with('-')) => drop(way.options.insert(name.to_string(), text)),
                _ => {}
            }
        }
        let mut words = head.split_whitespace();
        match (words.next(), words.next()) {
            (Some("more"), _) => return Err("your own commands there stand on more others than quis follows".into()),
            (Some("inner"), _) => ways.push(Way { inner: true, ..Way::default() }),
            (Some("end"), _) => ended = true,
            (Some(what), name) => part = Some((what, name.unwrap_or_default(), Vec::new())),
            (None, _) => {}
        }
    }
    if !ended || ways.iter().any(|w| w.env.is_empty()) {
        return Err(CUT_OFF.into());
    }
    ways.dedup_by(|b, a| (&a.names, &a.logins, &a.options, a.decisive()) == (&b.names, &b.logins, &b.options, b.decisive()));
    Ok(ways)
}

/// `NAME=value` lines as `env` prints them; a value may go on over the next lines.
fn variables(lines: &[&str]) -> BTreeMap<String, String> {
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    let mut last: Option<String> = None;
    for line in lines {
        let named = line.split_once('=').filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        match (named, &last) {
            (Some((k, v)), _) => {
                all.insert(k.to_string(), v.to_string());
                last = Some(k.to_string());
            }
            (None, Some(k)) => all.entry(k.clone()).or_default().push_str(&format!("\n{line}")),
            (None, None) => {}
        }
    }
    all
}

/// Whether a variable may decide how `name` runs or whether quis is used: those with its prefixes, but for
/// those known to say nothing about it. Which settings folder it uses is asked apart.
pub fn decides(name: &str, var: &str) -> bool {
    const ELSE: &[&str] = &[
        // Signing in, and which model.
        "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "CODEX_API_KEY", "QUIS_API_KEY", "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_SUBAGENT_MODEL",
        // Another in every window of an editor.
        "CLAUDE_CODE_SSE_PORT",
        // Settings folders.
        "CLAUDE_CONFIG_DIR", "CODEX_HOME", "PI_CODING_AGENT_DIR",
        // quis's memory and counts.
        "QUIS_JUDGMENT_MEMORY", "QUIS_ACTIVITY", "QUIS_LOG", "QUIS_TEST_",
    ];
    let prefixes: &[&str] = match name {
        "claude" => &["CLAUDE", "ANTHROPIC_", "QUIS_", "AAM_PROTECTED_BY"],
        "codex" => &["CODEX_", "OPENAI_", "QUIS_"],
        _ => &["PI_", "QUIS_", "AAM_PROTECTED_BY"],
    };
    prefixes.iter().any(|p| var.starts_with(p)) && !ELSE.iter().any(|e| var.starts_with(e))
}

impl Way {
    fn decisive(&self) -> BTreeMap<&String, &String> {
        self.env.iter().filter(|(k, _)| *k == "PATH" || NAMES.iter().any(|n| decides(n, k))).collect()
    }

    pub fn var(&self, name: &str) -> Option<&str> {
        self.env.get(name).map(String::as_str).filter(|v| !v.is_empty())
    }

    pub fn path(&self) -> Vec<PathBuf> {
        self.var("PATH").map(|p| std::env::split_paths(p).filter(|d| d.is_absolute()).collect()).unwrap_or_default()
    }

    /// The program that `name` comes to: the PATH's, else the one its own text names.
    pub fn starts(&self, home: &Path, name: &str) -> Option<PathBuf> {
        let file = self.names.get(name).and_then(|n| n.file.clone());
        file.or_else(|| self.text(name).and_then(|t| paths(home, &t).find(|p| p.ends_with(name) && super::runs(p))))
    }

    /// Whether `name` is an alias or a function there, whether the shell can show it or not.
    pub fn is_own(&self, name: &str) -> bool {
        self.unshown.contains(name) || self.names.get(name).is_some_and(|n| n.texts().next().is_some())
    }

    /// The person's own `name`, with every other alias and function it may use.
    pub fn text(&self, name: &str) -> Option<String> {
        self.names.get(name).is_some_and(|n| n.texts().next().is_some()).then(|| {
            let mut parts = Vec::new();
            for name in self.uses(name) {
                parts.extend(self.names[&name].texts().map(|t| format!("{name}: {t}")));
            }
            parts.join("\n")
        })
    }

    /// `name`, and the names its text holds, and theirs.
    fn uses(&self, name: &str) -> Vec<String> {
        let mut all = vec![name.to_string()];
        let mut at = 0;
        while let Some(of) = all.get(at).and_then(|n| self.names.get(n)) {
            at += 1;
            let words: Vec<String> = of.texts().flat_map(|t| words_of(t)).map(str::to_string).collect();
            for word in words {
                if self.names.contains_key(&word) && !all.contains(&word) {
                    all.push(word);
                }
            }
        }
        all
    }

    /// Everything of this answer that `name` stands on: texts, programs and variables. For a digest, never
    /// to be shown: a variable may hold a key.
    pub fn stands_on(&self, ctx: &Ctx, name: &str) -> Vec<String> {
        let mut all: Vec<String> = self.text(name).into_iter().collect();
        all.extend(self.unshown.contains(name).then(|| format!("a command of their own: {name}")));
        all.extend(all.first().into_iter().flat_map(|t| self.options_in(t)).collect::<Vec<_>>());
        if self.is_own(name) {
            // quis itself is counted with every tool already.
            let named = self.uses(name).into_iter().filter(|n| n != "quis").filter_map(|n| self.names.get(&n)?.file.clone());
            let written = all.iter().flat_map(|t| paths(&ctx.home, t)).filter(|p| super::runs(p)).collect::<Vec<_>>();
            all.extend(named.chain(written).filter(|p| !is_the_systems(p)).map(|p| identity(ctx, &p)));
        }
        if let Some(program) = self.starts(&ctx.home, name) {
            let scripts = self.sources(ctx, name, &program, self.is_own(name)).into_iter().filter_map(|(.., script)| script);
            all.extend(scripts.map(|p| identity(ctx, &p)));
        }
        all.extend(self.env.iter().filter(|(k, _)| decides(name, k)).map(|(k, v)| format!("{k}={v}")));
        all
    }

    /// The variables of `text` that hold an option.
    fn options_in(&self, text: &str) -> Vec<String> {
        let names = text.split('$').skip(1).map(|t| t.trim_start_matches('{').split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default());
        names.filter_map(|n| self.options.get(n)).cloned().collect()
    }

    /// What decides how this way starts `name`: the text of the person's own command (with the variables it stands
    /// on), then every script on the way to the program: at its place, named by a path, or by a name that the
    /// PATH finds. Each with what a person calls it. `named`: it is started by that command.
    fn sources(&self, ctx: &Ctx, name: &str, program: &Path, named: bool) -> Vec<Source> {
        let mut all = Vec::new();
        let mut next: Vec<(PathBuf, usize)> = vec![(program.to_path_buf(), 0)];
        if let Some(text) = self.text(name).filter(|_| named) {
            next.extend(self.uses(name).iter().filter_map(|n| self.names[n].file.clone()).chain(paths(&ctx.home, &text)).map(|p| (p, 0)));
            let whole = [vec![text.clone()], self.options_in(&text)].concat().join("\n");
            all.push((format!("your own {name} in {}", ctx.own_place(name).unwrap_or_default()), whole, None));
        }
        let path = self.path();
        let mut seen: Vec<PathBuf> = Vec::new();
        while let Some((at, depth)) = (seen.len() < MOST_FILES).then(|| next.pop()).flatten() {
            let Ok(real) = at.canonicalize() else { continue };
            // A tool's own script knows its options, of course.
            if seen.contains(&real) || is_the_systems(&real) || real.components().any(|c| c.as_os_str() == "node_modules") {
                continue;
            }
            seen.push(real.clone());
            let Some(script) = script(&real) else { continue };
            if depth < DEEP {
                let named = options::words(&script).into_iter().filter_map(|w| path.iter().map(|d| d.join(&w)).find(|p| super::runs(p)));
                next.extend(paths(&ctx.home, &script).chain(named).map(|p| (p, depth + 1)));
            }
            all.push((ctx.show(&at), script, Some(real)));
        }
        all
    }

    /// What may start `name` so that quis isn't there, on a way that a test which came out well didn't take: the
    /// option or variable, and where it stands. `by_proxy`: quis is there by an address, and not by a plugin.
    pub fn may_go_without(&self, ctx: &Ctx, name: &str, program: &Path, named: bool, by_proxy: bool) -> Option<String> {
        // Through a simple one there is no other way.
        if self.is_simple(ctx, name, program, named) {
            return None;
        }
        let own = self.uses(name);
        let sources = self.sources(ctx, name, program, named);
        let off = sources.iter().find_map(|(who, text, _)| options::switched_off(name, &own, by_proxy, text).map(|word| format!("{who} can start it with {word}, and then quis isn't there. A test shows one way only")));
        off.or_else(|| self.another_program(ctx, name, program, named, &sources).map(|(who, other)| format!("{who} can start another {}, {other}. A test shows one way only", title(name))))
    }

    /// A second program of the tool on the ways through `sources`: a path that ends in its name, beside the one that
    /// the PATH finds or another such path; or its npm package. Who starts it, and what it is.
    fn another_program(&self, ctx: &Ctx, name: &str, program: &Path, named: bool, sources: &[Source]) -> Option<(String, String)> {
        let real = |p: &Path| p.canonicalize().ok();
        // What each names itself; a script of theirs under the tool's name isn't one, where it goes on to one.
        let names = |text: &str| {
            let by_path = paths(&ctx.home, text).filter(|p| p.ends_with(name) && super::runs(p));
            let by_name = options::starts_by_name(name, text).then(|| self.names.get(name).and_then(|n| n.file.clone()).unwrap_or_else(|| program.to_path_buf()));
            by_path.chain(by_name).filter_map(|p| Some((real(&p)?, p))).collect::<Vec<_>>()
        };
        let all: Vec<(&String, Vec<(PathBuf, PathBuf)>)> = sources.iter().map(|(who, text, script)| (who, names(text).into_iter().filter(|(to, _)| script.as_ref() != Some(to)).collect())).collect();
        let goes_on = |to: &PathBuf| sources.iter().zip(&all).any(|((.., script), (_, its))| script.as_ref() == Some(to) && !its.is_empty());
        let mut found: Vec<(&String, &PathBuf, &PathBuf)> = Vec::new();
        for (who, to, path) in all.iter().flat_map(|(who, its)| its.iter().map(move |(to, path)| (*who, to, path))) {
            if !goes_on(to) && !found.iter().any(|(_, t, _)| *t == to) {
                found.push((who, to, path));
            }
        }
        // Where nothing names one, it is the program itself.
        if let Some((who, package)) = sources.iter().find_map(|(who, text, _)| Some((who, options::fetches(name, text)?))).filter(|_| !found.is_empty() || !named) {
            return Some((who.clone(), package));
        }
        let usual = real(program);
        let other = found.iter().find(|(_, to, _)| usual.as_ref() != Some(*to)).filter(|_| found.len() > 1)?;
        Some((other.0.clone(), ctx.show(other.2)))
    }

    /// Whether this way starts `name` by one simple command after another ([`simple`]), from the name that is typed to
    /// the tool's own program: then there is one way, and a test took it. `named`: it is started by the person's own.
    pub fn is_simple(&self, ctx: &Ctx, name: &str, program: &Path, named: bool) -> bool {
        enum At {
            Name { name: String, alias: bool, function: bool },
            File(PathBuf),
        }
        let kind = Kind::of(&self.shell);
        let typed = match kind {
            Some(Kind::Zsh) => Of::Zsh,
            Some(Kind::Fish) => Of::Fish,
            _ => Of::Shell,
        };
        let mut at = if named { At::Name { name: name.to_string(), alias: true, function: true } } else { At::File(program.to_path_buf()) };
        // No alias is taken twice, and no file.
        let (mut expanded, mut seen): (Vec<String>, Vec<PathBuf>) = (Vec::new(), Vec::new());
        let in_the_path = |n: &str| if self.names.is_empty() { ctx.path.clone() } else { self.path() }.iter().map(|d| d.join(n)).find(|p| super::runs(p));
        // The script that is read is zsh's: it has the functions of a file that every zsh reads.
        let mut zshs = false;
        for _ in 0..STEPS {
            let (text, of, by_alias) = match &at {
                At::Name { name, .. } if self.unshown.contains(name) => return false,
                At::Name { name, alias, function } => {
                    let entry = self.names.get(name).cloned().unwrap_or_default();
                    if let Some(text) = entry.alias.filter(|_| *alias && !expanded.contains(name)) {
                        let text = if kind == Some(Kind::Bash) { simple::bashs_alias(&text) } else { Some(text) };
                        // Another alias may stand in the middle of it: a global one, or after a blank at an alias's end.
                        let another = words_of(text.as_deref().unwrap_or_default()).any(|w| self.global.contains(w)) || (!expanded.is_empty() && text.as_ref().is_some_and(|t| t.ends_with([' ', '\t'])));
                        expanded.push(name.clone());
                        (text.filter(|_| !another), typed, true)
                    } else if let Some(text) = entry.function.filter(|_| *function) {
                        let text = match kind {
                            Some(Kind::Bash) => simple::bashs_function(&text).map(str::to_string),
                            Some(Kind::Fish) => simple::fishs_function(&text).map(str::to_string),
                            _ => Some(text),
                        };
                        (text, typed, false)
                    } else if let Some(file) = entry.file.or_else(|| in_the_path(name)) {
                        at = At::File(file);
                        continue;
                    } else {
                        return false;
                    }
                }
                At::File(file) => {
                    let Ok(real) = file.canonicalize() else { return false };
                    if simple::is_the_tools(name, &real) {
                        return true;
                    }
                    let Some(text) = self::script(&real).filter(|_| !seen.contains(&real)) else { return false };
                    if simple::is_a_known_launcher(name, &text) {
                        return true;
                    }
                    seen.push(real);
                    // A file that every bash script reads first.
                    if self.var("BASH_ENV").is_some() {
                        return false;
                    }
                    zshs = text.lines().next().is_some_and(|l| l.contains("zsh") && !l.ends_with(" -f"));
                    (simple::shells_script(&text).map(str::to_string), Of::Script, false)
                }
            };
            let Some(start) = text.and_then(|t| simple::read(&t, &ctx.home, of)) else { return false };
            let is_theirs = |n: &str| of != Of::Script && self.names.get(n).is_some_and(|n| n.texts().next().is_some());
            // The words beside it are the shell's and the system's, and not a command of the person's under that name.
            let the_systems = |n: &&String| !is_theirs(n) && (!PROGRAMS.contains(&n.as_str()) || self.names.get(*n).and_then(|n| n.file.clone()).or_else(|| in_the_path(n)).is_some_and(|p| is_the_systems(&p)));
            if !start.before.iter().chain(&start.beside).all(|n| the_systems(&n)) {
                return false;
            }
            let by = |words: &[&str]| start.before.iter().any(|b| words.contains(&b.as_str()));
            at = if start.program.contains('/') {
                if !start.program.starts_with('/') {
                    return false;
                }
                At::File(PathBuf::from(start.program))
            } else {
                let file_only = of == Of::Script || by(PROGRAMS) || by(&["command"]);
                let entry = self.names.get(&start.program).cloned().unwrap_or_default();
                let another_alias = by_alias && !start.escaped && entry.alias.is_some() && !expanded.contains(&start.program);
                // Which of two these words take, the shells don't agree on.
                if (another_alias && !start.before.is_empty()) || (entry.function.is_some() && ((!file_only && by(&["exec"])) || (of == Of::Script && zshs))) {
                    return false;
                }
                At::Name { name: start.program, alias: another_alias, function: !file_only }
            };
        }
        false
    }

    /// Why a test can't ask `name` as this way starts it: what the person's own command, or a script at `program`
    /// or named there, decides by itself. `named`: it is started by that command.
    pub fn takes_its_own(&self, ctx: &Ctx, name: &str, program: &Path, named: bool) -> Option<String> {
        let var = folder_var(name);
        let own = self.uses(name);
        self.sources(ctx, name, program, named).iter().find_map(|(who, text, script)| {
            // A script may only read it.
            if text.contains(&format!("{var}=")) || (script.is_none() && text.contains(var)) {
                return Some(format!("{who} chooses a settings folder itself ({var})"));
            }
            // The test sets the folder, so it wouldn't see that another home has another one. A script that never names
            // the tool (`brew`, say) has a home for something else.
            if options::sets_home(text) && (script.is_none() || text.contains(name)) {
                return Some(format!("{who} chooses a settings folder itself (HOME)"));
            }
            let own = if script.is_none() { own.as_slice() } else { &[] };
            options::of_its_own(name, own, text).map(|option| its_own(who, name, &option))
        }).or_else(|| self.conversation(ctx, name, program, named).filter(|_| self.is_simple(ctx, name, program, named)))
    }

    /// Why quis's test can't go by one of the ways through the person's own `claude`: it goes on with a conversation there.
    /// Where that is its only way, a test can't ask it at all.
    pub fn conversation(&self, ctx: &Ctx, name: &str, program: &Path, named: bool) -> Option<String> {
        let own = self.uses(name);
        let sources = if name == "claude" { self.sources(ctx, name, program, named) } else { Vec::new() };
        sources.iter().find_map(|(who, text, script)| {
            let option = options::of_a_conversation(if script.is_none() { own.as_slice() } else { &[] }, text)?;
            Some(format!("{who} chooses its conversation itself ({option}), and quis's test needs one of its own"))
        })
    }

    /// What it sets that decides for `name`.
    pub fn settings(&self, name: &str) -> impl Iterator<Item = (&String, &String)> {
        let name = name.to_string();
        self.env.iter().filter(move |(k, _)| decides(&name, k))
    }

    /// The run of `name` with `args` as this way starts it, with `env` set after the person's own files, so
    /// that none of them can change it.
    pub fn command(&self, ctx: &Ctx, name: &str, env: &[(String, String)], args: &[&str]) -> Command {
        let shell = self.shell.as_str();
        let values: Vec<&str> = env.iter().map(|(_, v)| v.as_str()).chain(args.iter().copied()).collect();
        let n = env.len();
        if Kind::of(shell) == Some(Kind::Fish) {
            let set: String = env.iter().enumerate().map(|(i, (k, _))| format!("set -gx {k} $argv[{}]; ", i + 1)).collect();
            return started(ctx, shell, &format!("{set}{name} $argv[{}..-1]", n + 1), &values);
        }
        let set: String = env.iter().enumerate().map(|(i, (k, _))| format!("\\export {k}=\"${{{}}}\"; ", i + 1)).collect();
        // The name stands on a line of its own, bare: only so does the shell take it for an alias.
        let script = format!("{set}\\shift {n}\n{name} \"$@\"");
        if self.inner {
            let args: Vec<&str> = [shell, script.as_str()].into_iter().chain(values).collect();
            return started(ctx, shell, r#"\exec "$1" -i -c "$2" quis "${@:3}""#, &args);
        }
        started(ctx, shell, &script, &values)
    }

    /// The person's own commands of another name that start `tool` in a way quis didn't test: the name, the
    /// option, and whether quis isn't there with it. (`_name`: a shell's completion.)
    pub fn other_commands(&self, tool: &'static str) -> Vec<(String, String, bool)> {
        let of_the_tool = if self.is_own(tool) { self.uses(tool) } else { Vec::new() };
        let theirs = self.logins.iter().filter(|(n, _)| !n.starts_with('_') && !NAMES.contains(&n.as_str()) && !of_the_tool.contains(n));
        theirs.filter_map(|(n, text)| options::of_another_name(tool, text).map(|(option, off)| (n.clone(), option, off))).collect()
    }

    /// The person's own commands that start `tool` on another folder than those in `known`.
    pub fn other_logins(&self, home: &Path, tool: &'static str, known: &[PathBuf]) -> Vec<OtherLogin> {
        let of = |(name, text): &(String, String)| {
            // By another home it is the usual folder there: `HOME=…`, and no `JAVA_HOME=…`.
            let home_set = || text.match_indices("HOME").find(|(at, _)| !text[..*at].ends_with(|c: char| c.is_ascii_alphanumeric() || "_$".contains(c)) && text[at + 4..].starts_with(['=', ' '])).map(|(at, _)| &text[at + 4..]);
            let by_home = || home_set().filter(|_| options::sets_home(text) && options::runs(tool, text));
            let (after, below) = text.split(folder_var(tool)).nth(1).map(|t| (t, None)).or_else(|| by_home().map(|t| (t, Some(usual_folder(tool)))))?;
            let word = after.trim_start_matches(['=', ' ', '"', '\'']).split(|c: char| c.is_whitespace() || ";\"'&|".contains(c)).next().unwrap_or_default();
            let folder = Some(super::normal(&expand(home, word))).filter(|p| p.is_absolute() && !p.to_string_lossy().contains(['$', '*', '`']));
            Some(OtherLogin { name: name.clone(), tool, folder: folder.map(|f| below.map_or(f.clone(), |b| f.join(b))), by_home: below.is_some() })
        };
        self.logins.iter().filter_map(of).filter(|l| !l.folder.as_ref().is_some_and(|f| known.contains(f))).collect()
    }
}

/// The words of a text that may be names: a path is one word.
fn words_of(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "_.-/~$".contains(c))).filter(|w| !w.is_empty())
}

/// The tool's name for a person.
pub fn title(name: &str) -> &'static str {
    match name {
        "claude" => "Claude Code",
        "codex" => "Codex",
        _ => "pi",
    }
}

fn its_own(who: &str, name: &str, option: &str) -> String {
    if name == "claude" {
        format!("{who} gives it settings of its own ({option}). quis's test brings its own too, and only one of the two counts")
    } else {
        format!("{who} gives it settings of its own ({option}), so a question of quis's could go to another model. Nothing was asked")
    }
}

/// A program of the system's: another only with another system.
fn is_the_systems(path: &Path) -> bool {
    ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"].iter().any(|d| path.starts_with(d))
}

/// Which program lies at `path` now: where it really is, and its size and time, or what it says when it is a
/// script, with those it names in turn.
pub fn identity(ctx: &Ctx, path: &Path) -> String {
    let stamp = |p: &Path| {
        use std::os::unix::fs::MetadataExt;
        p.metadata().map_or("gone".to_string(), |m| format!("{} {}.{}", m.size(), m.mtime(), m.mtime_nsec()))
    };
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let script = || script(&real);
    match script() {
        Some(text) => {
            let named = paths(&ctx.home, &text).filter(|p| p.is_file() && !is_the_systems(p)).map(|p| format!("{} {}", p.display(), stamp(&p)));
            let named: BTreeSet<String> = named.collect();
            format!("{} {} {}", real.display(), files::sha256(text.as_bytes()), named.into_iter().collect::<Vec<_>>().join(" "))
        }
        None => format!("{} {}", real.display(), stamp(&real)),
    }
}

/// The text of a small script.
fn script(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 2];
    file.read_exact(&mut head).ok().filter(|()| head == *b"#!")?;
    let mut text = head.to_vec();
    file.take(MOST_BYTES as u64).read_to_end(&mut text).ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

// ---- where it stands --------------------------------------------------------------------------------

/// A file that a shell reads, with what it sets.
#[derive(Debug, Clone)]
struct File {
    path: PathBuf,
    text: String,
    sets: Sets,
    /// The files it reads, as far as its words tell.
    reads: Vec<PathBuf>,
    /// The shell reads it by itself.
    first: bool,
}

impl File {
    /// Whether it says something of a tool: its name, a command that starts it, a variable that decides, or, from the line
    /// `behind` on, the folders where it is found.
    fn is_about_a_tool(&self, behind: usize) -> bool {
        let says = |name: &str, s: &sets::Setting| match &s.what {
            What::Variable(_) => decides(name, &s.name) || s.name == folder_var(name),
            What::Alias(text) => s.name == name || options::runs(name, text),
            _ => s.name == name,
        };
        self.sets.sets_path_behind(behind) || NAMES.iter().any(|name| self.sets.a_function_starts(name) || self.sets.all.iter().any(|s| says(name, s)))
    }
}

/// The files a new terminal's shell reads: those that zsh names itself, and those that they read in turn, as far as
/// their words tell. They tell a person where a name of theirs stands, and quis what another window may get.
#[derive(Debug, Clone, Default)]
pub struct Files {
    files: Vec<File>,
}

/// One of the system's files that every zsh reads by itself, before the person's of the same name: no file of theirs
/// brought it in. (Debian keeps them in `/etc/zsh`, and its `zshenv` sets `PATH`.)
fn zsh_reads_it_itself(path: &Path) -> bool {
    let dir = path.parent().is_some_and(|d| d == Path::new("/etc") || d == Path::new("/etc/zsh"));
    dir && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| ["zshenv", "zprofile", "zshrc", "zlogin"].contains(&n))
}

/// A line without what surrounds it, and nothing where it is a comment.
fn code(line: &str) -> &str {
    Some(line.trim()).filter(|l| !l.starts_with('#')).unwrap_or_default()
}

impl Files {
    pub fn read(ctx: &Ctx) -> Files {
        let mut all = Files::default();
        for shell in ctx.shells() {
            let more = ctx.files_by_shell().iter().find(|(s, _)| s == shell).map(|(_, f)| f.clone()).unwrap_or_else(|| Files::of(ctx, shell));
            for file in more.files {
                if !all.files.iter().any(|f| f.path == file.path) {
                    all.files.push(file);
                }
            }
        }
        all
    }

    /// Those that this one shell reads.
    pub fn of(ctx: &Ctx, shell: &str) -> Files {
        let first = ctx.first_files(shell);
        let kind = Kind::of(shell);
        let first: Vec<PathBuf> = match kind {
            // The one that says where the others are is read where they usually are.
            Some(Kind::Zsh) => std::iter::once(ctx.home.join(".zshenv")).chain(first).collect(),
            // Of bash's login files the first that is there, and .bashrc; a plain shell knows .profile alone.
            Some(Kind::Bash) if !ctx.ways().is_empty() => first.iter().take(3).find(|f| f.exists()).into_iter().chain(first.last()).cloned().collect(),
            Some(Kind::Plain) => first.into_iter().filter(|f| f.ends_with(".profile")).collect(),
            _ => first,
        };
        let ways = || ctx.ways().iter().filter(|w| w.shell == shell);
        // What it exports is known; what it only keeps, its files say.
        let mut vars: BTreeMap<String, String> = ways().flat_map(|w| w.env.clone()).collect();
        vars.entry("HOME".into()).or_insert_with(|| ctx.home.to_string_lossy().into());
        let mut next: Vec<PathBuf> = first.iter().cloned().chain(ways().flat_map(|w| w.traced.clone())).collect();
        let mut most = MOST_FILES + next.len().min(MOST_TRACED);
        let mut all = Files::default();
        let mut seen: Vec<PathBuf> = Vec::new();
        while !next.is_empty() && most > 0 {
            let path = next.remove(0);
            if seen.contains(&path) {
                continue;
            }
            seen.push(path.clone());
            most -= 1;
            let Some(text) = files::read(&path).ok().flatten().filter(|b| b.len() < MOST_BYTES).and_then(|b| String::from_utf8(b).ok()) else { continue };
            let sets = sets::read(&text, kind == Some(Kind::Fish), &mut vars);
            // What it reads comes next, as in the shell.
            let more: Vec<PathBuf> = sets.reads.iter().flat_map(|r| sets::files_of(r, MOST_FILES)).collect();
            next.splice(0..0, more.iter().cloned());
            all.files.push(File { first: first.contains(&path), path, text, sets, reads: more });
        }
        all
    }

    /// Every line that isn't a comment, with its file.
    pub fn lines(&self) -> impl Iterator<Item = (&Path, &str)> {
        self.files.iter().flat_map(|f| f.text.lines().map(code).filter(|l| !l.is_empty()).map(move |l| (f.path.as_path(), l)))
    }

    /// The first file with a line that looks for a terminal, where what follows may be a terminal's alone, and may be
    /// about a tool: that file says something of one, or a file that it reads. nvm's looks for one too, and says nothing
    /// to somebody: it sets `PATH` in functions alone. (To write a terminal's name down for gpg is no look.)
    pub fn asks_for_a_terminal(&self) -> Option<&Path> {
        let asks = |line: &str| {
            let words: Vec<&str> = line.split(|c: char| c.is_whitespace() || "\"'()[]{};&|=".contains(c)).filter(|w| !w.is_empty()).collect();
            let tests = words.windows(2).any(|w| w[0] == "-t" && ["0", "1"].contains(&w[1]));
            tests || words.iter().any(|w| ["TERM_PROGRAM", "TERMINAL_EMULATOR", "TMUX"].contains(&w.trim_matches(['$', ':', '-']))) || words.contains(&"isatty") || (words.contains(&"tty") && !line.contains("GPG_TTY"))
        };
        let looks = |f: &File| f.text.lines().map(code).position(asks);
        // Where in it the others are read isn't known, so all of them may stand behind the look.
        let says = |f: &File, line: usize| self.with_what_it_reads(f).iter().any(|g| g.is_about_a_tool(if g.path == f.path { line } else { 0 }));
        self.files.iter().find(|f| looks(f).is_some_and(|line| says(f, line))).map(|f| f.path.as_path())
    }

    /// A file and those it reads, in turn. What zsh read and no file's words name counts for the ones it reads by itself.
    fn with_what_it_reads<'a>(&'a self, file: &'a File) -> Vec<&'a File> {
        let mut all = vec![file];
        if file.first {
            all.extend(self.files.iter().filter(|f| !f.first && !zsh_reads_it_itself(&f.path) && !self.files.iter().any(|g| g.reads.contains(&f.path))));
        }
        let mut at = 0;
        while let Some(f) = all.get(at).copied() {
            let more: Vec<&File> = self.files.iter().filter(|g| f.reads.contains(&g.path) && !all.iter().any(|a| a.path == g.path)).collect();
            all.extend(more);
            at += 1;
        }
        all
    }

    /// The file where the person's own `name` stands; the last one counts.
    pub fn place(&self, name: &str) -> Option<PathBuf> {
        self.files.iter().rfind(|f| f.sets.all.iter().any(|s| s.name == name && !matches!(s.what, What::Variable(_)))).map(|f| f.path.clone())
    }
}

/// What the shell's files set for `name` that isn't what the shell showed: another window may have it, by a branch that
/// this one didn't take. That is the name itself, one that it stands on, or a variable that leaves quis out (`by_proxy`:
/// where quis is there by an address) or names another settings folder. The words that go before "may start in more than
/// one way".
pub fn only_sometimes(ctx: &Ctx, name: &str, by_proxy: bool) -> Option<String> {
    ctx.files_by_shell().iter().find_map(|(shell, files)| {
        let ways = || ctx.ways().iter().filter(|w| w.shell == *shell);
        let own: BTreeSet<&str> = std::iter::once(name).chain(ways().filter(|w| w.is_own(name)).flat_map(|w| w.uses(name).into_iter().filter_map(|n| w.names.get(&n)).flat_map(Name::texts).flat_map(|t| words_of(t)).collect::<Vec<_>>())).collect();
        let shown = |n: &str, is: &dyn Fn(&Name) -> bool| ways().any(|w| w.names.get(n).is_some_and(is));
        let all = || files.files.iter().flat_map(|f| f.sets.all.iter().map(move |s| (f, s)));
        let count = |n: &str, is: &dyn Fn(&What) -> bool| all().filter(|(_, s)| s.name == n && is(&s.what)).count();
        let another = |f: &File, s: &sets::Setting| match &s.what {
            What::Variable(value) => {
                let folder = s.name == folder_var(name) && s.within.is_none();
                (folder || (options::leaves_out(name, by_proxy, &s.name) && !options::is_off(value) && !f.sets.is_for(s, name))) && !ways().any(|w| w.env.get(&s.name) == Some(value))
            }
            _ if !own.contains(s.name.as_str()) => false,
            What::Alias(text) if text.contains(sets::UNKNOWN) => !shown(&s.name, &|n| n.alias.is_some()) || count(&s.name, &|w| matches!(w, What::Alias(_))) > 1,
            What::Alias(text) => !shown(&s.name, &|n| n.alias.as_ref().is_some_and(|a| a == text || simple::bashs_alias(a).as_ref() == Some(text)) || (n.function.is_some() && Kind::of(shell) == Some(Kind::Fish))),
            // What it does isn't compared: one, and the shell has it.
            What::Function => !shown(&s.name, &|n| n.function.is_some()) || count(&s.name, &|w| *w == What::Function) > 1,
            What::Abbreviation => true,
            What::Program(path) => !shown(&s.name, &|n| n.file.as_deref() == Some(Path::new(path))),
        };
        let (file, setting) = all().find(|(f, s)| another(f, s))?;
        Some(match setting.what {
            What::Variable(_) => format!("With what {} sets, {name}", ctx.show(&file.path)),
            // It stands where the person finds it: the name itself, or what that stands on.
            _ => format!("Your own {name} in {}", if setting.name == name { ctx.show(&file.path) } else { ctx.own_place(name).unwrap_or_else(|| ctx.show(&file.path)) }),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Debian's own file for every zsh sets PATH, and zsh names it among those it reads: a look for a terminal in the
    /// person's file has nothing to do with it. What nobody knows how it came in still counts.
    #[test]
    fn zshs_own_files_are_none_that_the_persons_file_read() {
        let file = |path: &str, text: &str, first: bool| File { path: path.into(), text: text.into(), sets: sets::read(text, false, &mut BTreeMap::new()), reads: Vec::new(), first };
        let with = |path: &str| Files { files: vec![file("/h/.zshrc", "[[ -t 0 ]] && x=1\n", true), file(path, "export PATH=/usr/bin:/bin\n", false)] };
        for own in ["/etc/zsh/zshenv", "/etc/zshenv", "/etc/zprofile", "/etc/zsh/zlogin"] {
            assert_eq!(with(own).asks_for_a_terminal(), None, "{own}");
        }
        for other in ["/h/.more", "/etc/profile", "/etc/zsh/zshrc.d/tools", "/h/zshenv"] {
            assert_eq!(with(other).asks_for_a_terminal(), Some(Path::new("/h/.zshrc")), "{other}");
        }
    }

    const ANSWER: &str = "a banner\nM alias claude\ncw2 --x\nM file claude\n/b/claude\nM function cw2\n\tcommand claude --bare \"$@\" /x/unrelated\nM file unrelated\n/b/u\nM login cw\nCLAUDE_CONFIG_DIR=$HOME/work/claude claude\nM env\nPATH=/b:/c\nCLAUDE_CODE_SIMPLE=1\nTWO=a\nb\nEDITOR=vi\nM end\n";

    #[test]
    fn what_a_shell_answers() {
        let ways = read(ANSWER, "M").unwrap();
        assert_eq!(ways.len(), 1);
        let w = &ways[0];
        assert_eq!(w.text("claude").unwrap(), "claude: cw2 --x\ncw2: \tcommand claude --bare \"$@\" /x/unrelated");
        assert_eq!((w.text("codex"), w.is_own("claude"), w.is_own("pi")), (None, true, false));
        assert_eq!(w.uses("claude"), ["claude", "cw2"], "a part of a path is no name");
        assert_eq!(w.starts(Path::new("/h"), "claude"), Some("/b/claude".into()));
        assert_eq!(w.path(), [PathBuf::from("/b"), "/c".into()]);
        assert_eq!((w.var("CLAUDE_CODE_SIMPLE"), w.var("TWO"), w.settings("claude").count(), w.settings("codex").count()), (Some("1"), Some("a\nb"), 1, 0));
        let home = Path::new("/h");
        assert_eq!(w.other_logins(home, "claude", &[]), [OtherLogin { name: "cw".into(), tool: "claude", folder: Some("/h/work/claude".into()), by_home: false }]);
        assert!(w.other_logins(home, "claude", &["/h/work/claude".into()]).is_empty() && w.other_logins(home, "codex", &[]).is_empty());
        let odd = Way { logins: vec![("cx".into(), "CLAUDE_CONFIG_DIR=$WORK/x claude".into())], ..Way::default() };
        assert_eq!(odd.other_logins(home, "claude", &[])[0].folder, None);
    }

    #[test]
    fn an_answer_that_is_cut_off_is_none() {
        for bad in ["", "a banner\n", "M env\nPATH=/b\n", "M end\n", "M more\nM env\nPATH=/b\nM end\n", &ANSWER.replace("M end\n", "")] {
            assert!(read(bad, "M").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bash_inside_a_bash_counts_where_it_differs() {
        let outer = "M file claude\n/b/claude\nM env\nPATH=/b\nSHLVL=1\n";
        let same = format!("{outer}M inner\n{}M end\nM end\n", outer.replace("SHLVL=1", "SHLVL=2"));
        assert_eq!(read(&same, "M").unwrap().len(), 1);
        let other = format!("{outer}M inner\nM alias claude\nalias claude='x'\n{outer}M end\nM end\n");
        let ways = read(&other, "M").unwrap();
        assert_eq!((ways.len(), ways[0].is_own("claude"), ways[1].is_own("claude"), ways[1].inner), (2, false, true, true));
    }

    #[test]
    fn which_variables_decide() {
        for (name, yes) in [("claude", "CLAUDE_CODE_SIMPLE"), ("claude", "ANTHROPIC_BASE_URL"), ("claude", "CLAUDE_SOMETHING_NEW"), ("codex", "CODEX_X"), ("pi", "PI_X"), ("pi", "QUIS_CONFIG")] {
            assert!(decides(name, yes), "{yes}");
        }
        for (name, no) in [("claude", "ANTHROPIC_API_KEY"), ("claude", "CLAUDE_CONFIG_DIR"), ("claude", "CLAUDE_CODE_SSE_PORT"), ("codex", "CLAUDE_CODE_SIMPLE"), ("pi", "PATH"), ("claude", "QUIS_ACTIVITY_DIR")] {
            assert!(!decides(name, no), "{no}");
        }
    }

    #[test]
    fn the_paths_in_a_text() {
        let home = Path::new("/h");
        let of = |t: &str| paths(home, t).collect::<Vec<_>>();
        assert!(of("command pi -e \"/a b/x.js\" \"$@\"").contains(&"/a b/x.js".into()));
        assert!(of("local aam=$HOME/x/y.js").contains(&"/h/x/y.js".into()));
        assert!(of("[ -f ${HOME}/z ] && ~/bin/w").iter().filter(|p| **p == *"/h/z" || **p == *"/h/bin/w").count() >= 2);
    }
}
