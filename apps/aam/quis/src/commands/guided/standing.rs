//! How each tool stands: protected or not, and why; and `quis status`, which says it.

use serde_json::{json, Value};

use super::super::setup::{claude_plugin, policy};
use super::copies::{self, Brought, Kind};
use super::look::{self, Cloud, Machine, Place, Program, Route, Settings};
use super::record::{Record, Tested};
use super::{act, app, check, decides, out, pieces, run, shell, system, Ctx};
use crate::config::Overrides;
use crate::team;

/// `quis status --json`'s format.
const FORMAT: u32 = 1;

#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    /// Print it as JSON, for a program.
    #[arg(long)]
    pub json: bool,
    /// Test every tool that is set up, with a made-up key: no model is asked and it costs nothing.
    #[arg(long)]
    pub test: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A test showed it, and nothing changed since.
    Protected,
    /// quis is in place; no test has shown it yet, or something changed since.
    NotTested,
    /// Only a secret that is typed is stopped; one in a file that the tool reads goes out.
    TypedOnly,
    /// quis is in place and doesn't protect, or its last test failed.
    NotWorking,
    /// quis is paused: new sessions aren't protected.
    Paused,
    NotSetUp,
    /// quis can't be set up for it as it is.
    CantSetUp,
}

impl State {
    pub fn code(self) -> &'static str {
        match self {
            State::Protected => "protected",
            State::NotTested => "not_tested",
            State::TypedOnly => "typed_only",
            State::NotWorking => "not_working",
            State::Paused => "paused",
            State::NotSetUp => "not_set_up",
            State::CantSetUp => "cant_set_up",
        }
    }

    fn words(self) -> &'static str {
        match self {
            State::Protected => "protected",
            State::NotTested => "not tested yet",
            State::TypedOnly => "typing only",
            State::NotWorking => "not protected",
            State::Paused => "paused",
            State::NotSetUp => "not protected",
            State::CantSetUp => "not protected",
        }
    }
}

/// How quis is there for a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// The Claude Code plugin.
    Plugin,
    /// A quis proxy that the tool's settings point at.
    Proxy,
    /// pi's extension, setup's own.
    Extension,
    /// Something the person put there themselves, that setup leaves alone.
    Own,
}

impl By {
    fn code(self) -> &'static str {
        match self {
            By::Plugin => "plugin",
            By::Proxy => "proxy",
            By::Extension => "extension",
            By::Own => "own",
        }
    }
}

/// One tool, as status shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub id: String,
    pub name: String,
    pub programs: Vec<Program>,
    pub by: Option<By>,
    /// The version of quis's piece there, and whether it is of the installed quis's build (`None`: it can't
    /// be told).
    pub piece: Option<(String, Option<bool>)>,
    pub state: State,
    /// Why, as a stable word and as a sentence.
    pub code: &'static str,
    pub why: String,
    pub tested: Option<u64>,
    /// What that test showed (`check::Outcome::code`).
    pub outcome: Option<String>,
    /// Where that test holds, as words that go on after "protected"; `None` where no test counts.
    pub covers: Option<String>,
    /// Something a person has to know of it whatever a test showed, as a sentence.
    pub note: Option<String>,
    /// Further copies of its program that a new terminal doesn't start: they aren't tested. (One that is too
    /// old counts, and is among `programs`.)
    pub others: Vec<std::path::PathBuf>,
}

impl Standing {
    fn new(id: &str, name: &str, programs: Vec<Program>) -> Standing {
        Standing { id: id.into(), name: name.into(), programs, by: None, piece: None, state: State::NotSetUp, code: "not_set_up", why: "quis isn't set up for it.".into(), tested: None, outcome: None, covers: None, note: None, others: Vec::new() }
    }

    fn is(mut self, state: State, code: &'static str, why: impl Into<String>) -> Standing {
        (self.state, self.code, self.why) = (state, code, why.into());
        self
    }

    fn by(mut self, by: By, piece: Option<(String, Option<bool>)>) -> Standing {
        (self.by, self.piece) = (Some(by), piece);
        self
    }

    /// quis is in place: what its last test showed decides, as long as nothing changed since.
    fn tested(self, tested: Option<&Tested>, with: &[String]) -> Standing {
        let Some(t) = tested else { return self.is(State::NotTested, "never_tested", "quis is in place, and no test has shown yet that it works.") };
        if t.with != with {
            return self.is(State::NotTested, "changed", "quis is in place. Something changed since its last test: a new version, or a setting.");
        }
        let when = system::moment(t.at);
        let mut s = match (t.protected, t.code.as_str()) {
            (true, "replaced") => self.is(State::Protected, "tested", format!("Tested {when} with a made-up key.")),
            (_, "refused") => self.is(
                State::TypedOnly,
                "typed_only",
                format!("Tested {when}: a prompt with a secret isn't sent, and in what it reads nothing is replaced. The plugin's option mod is off, or this Claude Code is too old for it."),
            ),
            (_, "not_covered") => self.is(State::NotWorking, "not_covered", format!("Tested {when}: not every program of it can be protected.")),
            (_, "did_not_ask") => {
                let what = t.asked_for.as_ref().map_or(": it ended early, or it asked its model past quis".to_string(), |to| format!(", and it asked for {to}"));
                self.is(State::NotTested, "did_not_ask", format!("quis is in place. Nothing of its last test, {when}, came through quis{what}. Don't give it anything secret until a test shows ✓."))
            }
            (_, act::CUT_OFF) => self.is(State::NotTested, act::CUT_OFF, format!("quis is in place. A test that began {when} was cut off, or still runs, so nobody knows what it showed.")),
            (_, "went_out") => self.is(State::NotWorking, "test_failed", format!("In its last test, {when}, a made-up key went out: don't give it anything secret.")),
            (_, "went_past") => self.is(State::NotWorking, "test_failed", format!("In its last test, {when}, it went to a model past quis: don't give it anything secret.")),
            (_, "stood_aside") => self.is(State::NotWorking, "stood_aside", format!("In its last test, {when}, quis stood aside (a pause, or a folder where you turned it off), and a made-up key went out: don't give it anything secret.")),
            _ => self.is(State::NotWorking, "test_failed", format!("Its last test, {when}, didn't show that it works.")),
        };
        s.tested = Some(t.at);
        s.outcome = Some(t.code.clone());
        s
    }

    fn is_too_old(&self, p: &Program) -> bool {
        match check::command_name(&self.id) {
            "claude" => look::claude_too_old(p),
            "codex" => look::codex_too_old(p),
            _ => false,
        }
    }

    /// What of it quis can't protect, and what to do.
    pub fn uncovered(&self, ctx: &Ctx, m: &Machine) -> Option<String> {
        let old: Vec<&Program> = self.programs.iter().filter(|p| self.is_too_old(p)).collect();
        let more = m.codex.as_ref().filter(|_| self.id == "codex").and_then(|c| c.export.as_deref());
        check::uncovered(ctx, check::command_name(&self.id), &old, more)
    }

    /// A line of its own, for a person. "Protected" never stands alone: a test speaks for the places it was made for.
    fn words(&self, ctx: &Ctx) -> String {
        let mark = match self.state {
            State::Protected => "✓",
            State::NotWorking => "✗",
            _ => "–",
        };
        let places = self.covers.as_ref().filter(|_| matches!(self.state, State::Protected | State::TypedOnly)).map(|c| format!(" {c}")).unwrap_or_default();
        let others = self.others.iter().map(|p| ctx.show(p)).collect::<Vec<_>>().join(", ");
        let others = if others.is_empty() { others } else { format!("\n  Not tested, since a new terminal doesn't start it: {others}.") };
        // A login's name ends with one in brackets already.
        let name = self.name.strip_suffix(')').map_or_else(|| format!("{} (", self.name), |n| format!("{n}, "));
        format!("{mark} {name}{}): {}{places}. {}{others}", versions(&self.programs), self.state.words(), self.why.replace('\n', "\n  "))
    }

    pub fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tool": self.id.split(':').next(),
            "name": self.name,
            "programs": self.programs.iter().map(|p| {
                let mut v = program_json(p);
                v["too_old"] = self.is_too_old(p).into();
                v
            }).collect::<Vec<_>>(),
            "by": self.by.map(By::code),
            "piece": self.piece.as_ref().map(|(version, current)| json!({"version": version, "current": current})),
            "state": self.state.code(),
            "protected": self.state == State::Protected,
            "code": self.code,
            "why": self.why,
            "tested_at": self.tested,
            "outcome": self.outcome,
            "covers": self.covers,
            "note": self.note,
            "others": self.others,
        })
    }
}

pub fn program_json(p: &Program) -> Value {
    let place = match p.place {
        Place::Terminal => "terminal",
        Place::App => "app",
        Place::Elsewhere => "elsewhere",
    };
    json!({"place": place, "path": p.path, "version": p.version})
}

/// A proxy that nobody answers at, that was too slow to say what it is, or that still runs another quis than the
/// installed one.
fn proxy_trouble(route: &Route, m: &Machine) -> Option<(&'static str, String)> {
    let installed = m.quis.installed.as_ref().map(|(_, d)| d.as_str());
    match route.answers.as_deref() {
        None if route.slow => Some((SLOW, "Something listens at quis's address for it, and didn't say in time that it is quis. On a very busy computer that passes. If it doesn't, quis setup starts quis's program again.".into())),
        None => Some(("not_running", "Its settings send it through quis, and quis's program for it isn't running: it can't reach its model.".into())),
        Some(_) if !m.quis.running_other && route.settings.as_ref().is_some_and(|s| *s != decides::quis(None)) => {
            Some(("old_settings", "quis's program for it started before quis's settings changed. quis setup starts it again.".into()))
        }
        // A quis from before it said which build it is: a newer one that only looks can't tell.
        Some("") if m.quis.running_other => None,
        Some(build) if installed.is_some_and(|i| i != build) => {
            Some(("old_program", "Another build of quis runs for it than the one installed. Run quis update.".into()))
        }
        _ => None,
    }
}

/// Its code: it is no failure, and nothing is known now.
const SLOW: &str = "slow";

/// How a tool stands whose proxy has such a trouble.
fn troubled(code: &str) -> State {
    if code == SLOW { State::NotTested } else { State::NotWorking }
}

impl Standing {
    /// A tool is as well protected as the worst of its programs, whatever the others showed: `what` isn't.
    fn is_not_all(&mut self, what: &str) {
        self.why = match self.code {
            "not_covered" => {
                let when = self.tested.map(system::moment).unwrap_or_default();
                let tool = if self.id == "codex" { "Codex" } else { "Claude Code" };
                format!("{}{what}", self.covers.as_ref().map(|places| format!("What {tool} sends its model {places} is protected, tested {when}. ")).unwrap_or_default())
            }
            _ => format!("{} And {what}", self.why),
        };
        if !matches!(self.state, State::NotWorking | State::TypedOnly | State::Paused) {
            self.state = State::NotTested;
        }
    }
}

/// Every tool on this computer, each Claude Code login by itself.
pub fn all(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<Standing> {
    let mut list: Vec<Standing> = m.logins.iter().map(|l| login(ctx, m, record, l)).collect();
    list.extend(m.codex.as_ref().map(|c| codex(ctx, m, record, c)));
    list.extend(m.pi.as_ref().map(|p| pi(ctx, m, record, p)));
    for s in &mut list {
        let name = check::command_name(&s.id);
        let copies: Vec<std::path::PathBuf> = match name {
            "claude" => m.claude.iter().filter(|p| p.place == Place::Elsewhere).map(|p| p.path.clone()).collect(),
            "codex" => m.codex.iter().flat_map(|c| &c.programs).filter(|p| p.place == Place::Elsewhere).map(|p| p.path.clone()).collect(),
            _ => ctx.find_all(name).into_iter().filter(|p| !s.programs.iter().any(|q| q.path == *p)).collect(),
        };
        s.others = copies.into_iter().filter(|p| !s.programs.iter().any(|q| q.path == *p)).collect();
        let by_a_terminal = s.programs.iter().any(|p| p.place == Place::Terminal);
        // Whatever a test showed: nobody can say that it is what a terminal starts.
        if by_a_terminal && s.by.is_some() && matches!(s.state, State::Protected | State::NotTested | State::TypedOnly) {
            if let Some(why) = ctx.unknown_start(name) {
                (s.state, s.code, s.why) = (State::NotTested, "shell", format!("quis is in place, and what your terminal starts isn't known: {}", out::sentence(&why)));
            } else if let Some(why) = check::takes_its_own(ctx, name, &s.programs) {
                (s.state, s.code, s.why) = (State::NotTested, "own_settings", format!("quis is in place, and it can't be tested: {}", out::sentence(&why)));
            } else if let Some(why) = check::may_go_without(ctx, m, &s.id, &s.programs) {
                (s.state, s.code, s.why) = (State::NotTested, "own_ways", format!("quis is in place. But {}", out::sentence(&why)));
            }
        }
        s.covers = covers(ctx, m, s);
        // Where a test counts, and showed one way of more.
        if s.covers.is_some() && s.note.is_none() {
            s.note = check::more_ways(ctx, m, &s.id, &s.programs);
        }
        if s.by.is_some() {
            if let Some(what) = s.uncovered(ctx, m) {
                s.is_not_all(&what);
            }
        }
        // A person's own name for a tool is what was tested: they should know, since the program alone may
        // do something else.
        if s.outcome.is_some() && s.id != "pi" && by_a_terminal {
            if let Some(place) = ctx.own_place(name) {
                let how = s.note.clone().unwrap_or_else(|| format!("It was tested as your own {name} in {place} starts it."));
                // One that isn't covered ends with a command.
                s.why = if s.code == "not_covered" { format!("{how} {}", s.why) } else { format!("{} {how}", s.why) };
                continue;
            }
        }
        // A script at the program's place, or a pi of theirs; one that loads the extension says it already.
        if let Some(note) = s.note.as_ref().filter(|n| !s.why.contains(*n)) {
            s.why = if s.code == "not_covered" { format!("{note} {}", s.why) } else { format!("{} {note}", s.why) };
        }
    }
    if let Cloud::Config(mistakes) = m.cloud {
        // Whatever a test showed before: with settings it can't read, quis lets nothing through.
        let why = format!("quis's settings ({}) have {}, so quis stops everything. quis judge hello names what is wrong.", ctx.show(&ctx.config.join("config.yaml")), out::count(mistakes, "mistake"));
        return list.into_iter().map(|s| if matches!(s.state, State::Protected | State::NotTested) { Standing { covers: None, ..s.is(State::NotWorking, "config", why.clone()) } } else { s }).collect();
    }
    if let Some(why) = team().and_then(|t| if let team::store::Standing::Refuses(why, _) = t.standing() { Some(team::says::refusal(why)) } else { None }) {
        // Whatever a test showed before: without the team's guardrails quis lets nothing through.
        return list.into_iter().map(|s| if matches!(s.state, State::Protected | State::NotTested) { Standing { covers: None, ..s.is(State::NotWorking, "team", format!("quis stops everything. {why}")) } } else { s }).collect();
    }
    list
}

/// What quis keeps of the person's team.
fn team() -> Option<team::Folder> {
    team::Folder::of_this_user()
}

/// How this computer stands to that team; `None`: it is in none.
fn in_a_team() -> Option<team::view::View> {
    let view = team::view::View::read(&team()?, &Overrides::default());
    view.standing.is_in_a_team().then_some(view)
}

/// The places that a tool's last test speaks for: where each program that was tested is started from.
fn covers(ctx: &Ctx, m: &Machine, s: &Standing) -> Option<String> {
    let name = check::command_name(&s.id);
    let counts = (matches!(s.state, State::Protected | State::TypedOnly) || s.code == "not_covered") && ctx.unknown_start(name).is_none();
    let asked = || s.programs.iter().filter(|p| !s.is_too_old(p));
    // One name, and the terminal's own program is another than the one that was tested.
    let anothers = !ctx.a_terminal_finds(name) || s.programs.iter().any(|p| p.place == Place::Terminal && s.is_too_old(p));
    let another_login = m.logins.iter().find(|l| l.id == s.id && l.default && !l.a_terminals);
    let place = |p: &Program| match p.place {
        Place::App if name == "claude" => "in the Claude app".to_string(),
        Place::App => format!("in the {} app", if p.path.components().any(|c| c.as_os_str() == "Codex.app") { "Codex" } else { "ChatGPT" }),
        _ if anothers => format!("when it is started from {}", ctx.show(&p.path)),
        _ => another_login.map_or(ctx.in_your_terminal(), |l| format!("{} when it uses {}", ctx.in_your_terminal(), ctx.show(&l.dir))),
    };
    let mut places: Vec<String> = Vec::new();
    for one in asked().filter(|_| counts).map(place) {
        if !places.contains(&one) {
            places.push(one);
        }
    }
    (!places.is_empty()).then(|| places.join(" and "))
}

// ---- what editors bring -----------------------------------------------------------------------------

/// How an editor's own copy stands. Nobody tested one, so there is no "protected" among these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untested {
    /// Only a secret that is typed is stopped.
    TypedOnly,
    /// quis's piece is there for it too.
    NotTested,
    NotProtected,
}

impl Untested {
    fn code(self) -> &'static str {
        match self {
            Untested::TypedOnly => "typed_only",
            Untested::NotTested => "not_tested",
            Untested::NotProtected => "not_protected",
        }
    }
}

/// A copy that an editor brings, as status shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyStanding {
    pub copy: Brought,
    pub state: Untested,
    pub why: String,
}

impl CopyStanding {
    pub fn name(&self) -> String {
        format!("{} in {}", self.copy.kind.tool_name(), self.copy.editor.1)
    }

    /// A line of its own, for a person.
    fn words(&self) -> String {
        let version = self.copy.version.as_ref().map(|v| format!(" ({v})")).unwrap_or_default();
        let mut why = self.why.chars();
        let first = why.next().map(|c| c.to_lowercase().to_string()).unwrap_or_default();
        format!("– {}{version}: {first}{}", self.name(), why.as_str())
    }

    pub fn json(&self) -> Value {
        let c = &self.copy;
        json!({
            "id": format!("{}/{}", c.editor.0, c.kind.tool()),
            "editor": c.editor.1,
            "tool": c.kind.tool(),
            "name": self.name(),
            "path": c.path,
            "version": c.version,
            "state": self.state.code(),
            "why": self.why,
        })
    }
}

/// What a person reads of those copies; none where there is none. They are no part of what quis sets up.
pub fn of_editors(brought: &[CopyStanding]) -> Option<String> {
    const TITLE: &str = "Your editors bring copies of their own. If you don't use these, there is nothing to do:";
    let all: Vec<String> = brought.iter().map(CopyStanding::words).collect();
    (!all.is_empty()).then(|| format!("{TITLE}\n{}", all.join("\n")))
}

/// Whether what quis has in place for a tool is there for a copy too that reads the same settings. `Err`: why not, as a
/// sentence without its end. Only what is known counts: a proxy that is slow or of an older build checks what comes through it,
/// and so does a plugin of one; a tool that ended before it asked says nothing of a copy.
fn for_a_copy(s: &Standing) -> Result<By, String> {
    let there = match s.by {
        None => return Err(format!("quis isn't set up for {}", s.name)),
        Some(by) => by,
    };
    let went_out = || s.outcome.as_deref().is_some_and(|o| ["went_out", "unreadable"].contains(&o));
    match (s.state, s.code) {
        (State::Paused, _) => Err("quis is paused".into()),
        (_, "plugin_off") => Err("quis's plugin is turned off".into()),
        (_, "not_running") => Err(format!("quis's program for {} isn't running", s.name)),
        (_, "goes_past") => Err(format!("{}'s settings send it past quis", s.name)),
        (_, "test_failed") if went_out() => Err(format!("quis doesn't work for {} as it is", s.name)),
        _ => Ok(there),
    }
}

/// Every copy that an editor brings, by the settings it reads.
pub fn brought(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<CopyStanding> {
    // What holds for all the settings a copy may read: the worst of them.
    let worst = |all: Vec<Standing>, tool: Kind| all.iter().map(for_a_copy).reduce(|a, b| a.and(b)).unwrap_or_else(|| Err(format!("quis isn't set up for {}", tool.tool_name())));
    let claude = worst(m.copies_logins.iter().map(|l| login(ctx, m, record, l)).collect(), Kind::ClaudeCode);
    let codex = worst(m.copies_codex.iter().map(|c| codex(ctx, m, record, c)).collect(), Kind::CodexExtension);
    let log = m.copies_codex.iter().find_map(|c| c.export.as_deref());
    m.copies.iter().map(|c| one_copy(c, if c.kind == Kind::ClaudeCode { &claude } else { &codex }, log)).collect()
}

/// What is known of a copy, and what a person can do where that is known too. `log`: what Codex sends elsewhere, by the
/// settings that the copy reads.
fn one_copy(copy: &Brought, theirs: &Result<By, String>, log: Option<&str>) -> CopyStanding {
    let editor = copy.editor.1;
    let since = look::CLAUDE_SINCE;
    let (state, why) = match (copy.kind, theirs) {
        // It goes straight to OpenAI, whatever Codex's settings say. A later one starts a real Codex.
        (Kind::CodexAcp, theirs) => {
            let later = if theirs.is_ok() { format!(" From {} on it reads Codex's settings, which point at quis: update it in {editor}.", copies::STARTS_CODEX) } else { String::new() };
            (Untested::NotProtected, format!("Not checked. It goes straight to OpenAI, past quis.{later}"))
        }
        (_, Err(why)) => (Untested::NotProtected, format!("Not checked: {why}.")),
        (Kind::CodexByAcp | Kind::CodexExtension, Ok(_)) => {
            let log = log.map(|l| format!(" {l}")).unwrap_or_default();
            (Untested::NotTested, format!("Not tested. It reads Codex's settings, which point at quis; whether it keeps to them isn't known, so don't count on quis there.{log}"))
        }
        (Kind::ClaudeCode, Ok(By::Proxy)) => (Untested::NotTested, "Not tested. It reads Claude Code's settings, which point at quis; whether it keeps to them isn't known, so don't count on quis there.".into()),
        (Kind::ClaudeCode, Ok(_)) => match copy.number() {
            Some(v) if v < since => (Untested::TypedOnly, format!("Only what you type is checked, not what it reads. Claude Code works with quis from {since} on, though nobody tested that in {editor}: update it in {editor}.")),
            Some(_) => (Untested::NotTested, "Not tested. It reads Claude Code's settings, and quis's plugin is in them; whether it loads it isn't known, so don't count on quis there.".into()),
            None => (Untested::NotTested, format!("Not tested. It reads Claude Code's settings, and quis's plugin is in them; before {since} it checks only what you type, so don't count on quis there.")),
        },
    };
    CopyStanding { copy: copy.clone(), state, why }
}

fn login(ctx: &Ctx, m: &Machine, record: &Record, l: &look::Login) -> Standing {
    let s = Standing::new(&l.id, &l.name, look::for_login(m, l));
    let test = |s: Standing| match managed() {
        Some(why) => s.is(State::NotTested, "managed", why),
        None => s.tested(record.tests.get(&l.id), &look::tested_with(ctx, m, &l.id)),
    };
    let paused = |s: Standing| s.is(State::Paused, "paused", "quis is paused: new sessions aren't protected until you turn it on again.");
    if let (Some(other), true) = (&m.quis.first_found, l.plugin.is_some() || l.route.is_none() && l.other_plugin.is_none()) {
        // Before the plugin's own state: with two builds in play nothing a test shows would hold.
        let s = if l.plugin.is_some() { s.by(By::Plugin, l.plugin.as_ref().map(|(v, _)| (v.clone(), None))) } else { s };
        let state = if l.plugin.is_some() { State::NotWorking } else { State::CantSetUp };
        return s.is(state, "two_quis", format!("There is another quis, {}, and Claude Code would use that one. Remove one of the two, then run quis setup.", ctx.show(other)));
    }
    if let Some((version, on)) = &l.plugin {
        // The version names the plugin's files, and each quis carries its own.
        let current = (!m.quis.running_other).then(|| [Some(version), l.plugin_folder.as_ref()].into_iter().all(|v| v.is_some_and(|v| *v == claude_plugin::local_version())));
        let s = s.by(By::Plugin, Some((version.clone(), current)));
        return match (on, current) {
            (false, _) => s.is(State::NotWorking, "plugin_off", "quis's plugin is there, and turned off in Claude Code."),
            _ if m.paused => paused(s),
            (true, Some(false)) => s.is(State::NotWorking, "old_piece", "Its quis plugin is from another build than the installed quis. Run quis update."),
            _ => test(s),
        };
    }
    if let (Some(_), Some(cloud)) = (&l.route, l.cloud) {
        let why = format!("It is sent through quis, and set to use {cloud}: what it sends goes there, past quis.");
        return s.by(By::Proxy, Some(("proxy".into(), None))).is(State::NotWorking, "goes_past", why);
    }
    if let Some(route) = &l.route {
        let s = s.by(By::Proxy, Some(("proxy".into(), Some(proxy_trouble(route, m).is_none()))));
        return match proxy_trouble(route, m) {
            Some((code, why)) => s.is(troubled(code), code, why),
            None => test(s),
        };
    }
    if let Some(other) = &l.other_plugin {
        let s = s.by(By::Own, Some((other.clone(), None)));
        return if m.paused { paused(s) } else { test(s) };
    }
    if let Settings::Broken(why) = &l.settings {
        return s.is(State::CantSetUp, "settings", format!("{why}. Mend it, then run quis setup."));
    }
    if let Some(why) = m.claude_too_old(ctx) {
        return s.is(State::CantSetUp, "too_old", format!("{why}, then quis setup."));
    }
    s
}

/// Where an organisation decides where Claude Code sends, no test can show what it does: why not.
fn managed() -> Option<String> {
    let why = policy::check(&system::policy_root()).err()?;
    Some(format!("quis is in place, and it can't be tested: {}", out::sentence(&why)))
}

/// Without Codex's switch for its question tool.
const CANT_ASK: &str = "quis can't ask you in Codex: a command that would send a real password or key to another computer isn't run there.";

fn codex(ctx: &Ctx, m: &Machine, record: &Record, c: &look::Codex) -> Standing {
    let s = Standing::new("codex", "Codex", look::for_codex(c));
    if let (Some(_), Some(provider)) = (&c.route, &c.past) {
        let why = format!("It is sent through quis, and set to use the model provider {provider}: what it sends goes there, past quis.");
        return s.by(By::Proxy, Some(("proxy".into(), None))).is(State::NotWorking, "goes_past", why);
    }
    if let Some(route) = &c.route {
        let trouble = proxy_trouble(route, m);
        let s = s.by(By::Proxy, Some(("proxy".into(), Some(trouble.is_none()))));
        let mut s = match trouble {
            Some((code, why)) => s.is(troubled(code), code, why),
            None => s.tested(record.tests.get("codex"), &look::tested_with(ctx, m, "codex")),
        };
        if !c.can_ask {
            s.why = format!("{} {CANT_ASK}{}", s.why, if c.asks { "" } else { " To have it ask, run quis setup." });
        }
        return s;
    }
    if c.programs.iter().all(look::codex_too_old) {
        return s.is(State::CantSetUp, "too_old", "This Codex is too old for quis: it can't be sent through it. Update Codex, then run quis setup.");
    }
    if let Settings::Broken(why) = &c.settings {
        return s.is(State::CantSetUp, "settings", format!("{why}. Mend it, then run quis setup."));
    }
    if matches!(c.sign_in, super::super::setup::codex::SignIn::Missing) {
        return s.is(State::CantSetUp, "signed_out", "Codex isn't signed in, so quis can't know where its questions go. Sign in, then run quis setup.");
    }
    s
}

fn pi(ctx: &Ctx, m: &Machine, record: &Record, p: &look::Pi) -> Standing {
    let s = Standing::new("pi", "pi", vec![p.program.clone()]);
    if let Some(e) = &p.extension {
        let build = act::current_build(ctx);
        let current = build.as_ref().and_then(|b| b.same_pi(&e.dir));
        // Setup's own is a part of the build in use; whether quis is that build's too tells the rest.
        let whole = build.as_ref().zip(m.quis.installed.as_ref()).map(|(b, (_, digest))| b.quis() == digest);
        let current = if e.ours { whole } else { current };
        let piece = Some((e.dir.join("package.json"), current)).map(|(p, c)| (package_version(&p), c));
        let s = s.by(if e.ours && e.shell_file.is_none() { By::Extension } else { By::Own }, piece);
        if e.is_off() {
            let why = format!("quis's extension is there, and turned off in {}. Turn it on with pi config.", ctx.show(&p.dir.join("settings.json")));
            return s.is(State::NotWorking, "extension_off", why);
        }
        if !e.dir.join(pieces::AAM_PI_ENTRY).is_file() {
            let why = format!("The extension that pi is told to load, {}, isn't there: pi runs without it.", ctx.show(&e.dir));
            return s.is(State::NotWorking, "extension_gone", why);
        }
        if e.ours && current == Some(false) {
            return s.is(State::NotWorking, "old_piece", "Its quis extension is from another build than the installed quis. Run quis update.");
        }
        // Whether their own command starts it with quis then, only they know.
        if m.paused && e.shell_file.is_some() {
            return s.is(State::Paused, "paused", "quis is paused, and your own pi may start without it.");
        }
        let mut s = s.tested(record.tests.get("pi"), &look::tested_with(ctx, m, "pi"));
        if let Some(file) = &e.shell_file {
            let note = format!("Your own pi in {} loads quis's extension itself. Where it doesn't, quis isn't there.", ctx.show(file));
            s.why = format!("{note} {}", s.why);
            s.note = Some(note);
        }
        return s;
    }
    if let Settings::Broken(why) = &p.settings {
        return s.is(State::CantSetUp, "settings", format!("{why}. Mend it, then run quis setup."));
    }
    s
}

fn package_version(path: &std::path::Path) -> String {
    let v: Value = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    v["version"].as_str().unwrap_or("unknown").to_string()
}

// ---- quis status ------------------------------------------------------------------------------------

pub fn exec(ctx: &Ctx, args: &StatusArgs) -> i32 {
    // What the team says now is here by the time it is told, if its gate is quick.
    team::sync::start_detached(&Overrides::default(), if args.json { team::sync::By::Itself } else { team::sync::By::Person });
    let book = ctx.book();
    let mut record = match book.read() {
        Ok(r) => r,
        Err(why) => return out::fail("quis status", args.json, "record", &why),
    };
    // What was seen before the tests, for one that is stopped: from then on whatever a look starts is cut off at once.
    let mut before = None;
    if args.test {
        let _lock = match book.lock() {
            Ok(l) => l,
            Err(why) => return out::fail("quis status", args.json, "busy", &why),
        };
        // A stop is heard between two tools, and ends the one under test: what was seen until then is said.
        run::stop_between_steps();
        let m = Machine::look(ctx, &record);
        if run::stopped() {
            const TEXT: &str = "Stopped. Nothing was tested. quis status says how things stand.";
            if args.json {
                out::refused("quis status", "stopped", TEXT);
            } else {
                tell!("{TEXT}");
            }
            return super::super::EXIT_INTERNAL;
        }
        for s in all(ctx, &m, &record).iter().filter(|s| s.by.is_some() && s.state != State::Paused) {
            if run::stopped() {
                break;
            }
            if !args.json {
                out::step(&format!("Testing {} …", s.name));
            }
            act::test(ctx, &book, &m, &mut record, &s.id);
        }
        if let Err(why) = book.write(&record) {
            return out::fail("quis status", args.json, "record", &why);
        }
        before = Some(m);
    }
    let mut m = Machine::look(ctx, &record);
    let stopped = run::stopped();
    if let Some(before) = before.filter(|_| stopped) {
        m = before;
    }
    if stopped && !args.json {
        tell!("Stopped. This is what is known until now:\n");
    }
    let tools = all(ctx, &m, &record);
    if args.json {
        tell!("{}", report(ctx, &m, &record, &tools));
    } else {
        tell!("{}", words(ctx, &m, &record, &tools).trim_end());
        team().iter().for_each(|t| super::super::team::tell_of_the_team(t, |_| true));
    }
    if stopped { super::super::EXIT_INTERNAL } else { super::super::EXIT_ALLOW }
}

/// The whole of it, for a program.
pub fn report(ctx: &Ctx, m: &Machine, record: &Record, tools: &[Standing]) -> Value {
    let q = &m.quis;
    let build = act::current_build(ctx);
    let cloud = match &m.cloud {
        Cloud::NotConnected => json!({"state": "not_connected"}),
        Cloud::SetUp { host } => json!({"state": "set_up", "host": host}),
        Cloud::NoKey { host } => json!({"state": "no_key", "host": host}),
        Cloud::Config(problems) => json!({"state": "config", "problems": problems}),
    };
    json!({
        "v": FORMAT,
        "quis": {
            "version": env!("CARGO_PKG_VERSION"),
            "path": q.installed.as_ref().map(|(p, _)| p),
            "sha256": q.installed.as_ref().map(|(_, d)| d),
            "build": build.as_ref().map(|b| json!({"id": b.id, "commit": b.commit, "version": b.version})),
            "on_path": q.on_path.as_ref().map(|found| on_path(m, found)),
            "others": q.others,
            "running_other": q.running_other,
            "paused": m.paused,
            "off_folders": m.off_folders.len(),
            "folders_off": m.off_folders,
            "projects_off": m.projects_off,
            "projects_unseen": m.projects_unseen,
            "other_logins": other_logins(m),
            "other_commands": other_commands(ctx, m),
            "shell_note": shell_note(ctx),
            "can_go_back": record.before.is_some(),
            "unfinished": unfinished(record),
        },
        "tools": tools.iter().map(Standing::json).collect::<Vec<_>>(),
        "copies": brought(ctx, m, record).iter().map(CopyStanding::json).collect::<Vec<_>>(),
        "app": m.app.as_ref().map(|(path, version)| json!({
            "path": path,
            "version": version,
            // Put there by setup, which changes it with quis; `current`: of the build in use.
            "by_setup": app::of_the_person(ctx, m, record).is_none(),
            "current": app::is_current(ctx, record, build.as_ref()),
        })),
        "cloud": cloud,
        // As `quis team --json` says it.
        "team": in_a_team().map(|t| t.json()),
    })
}

/// The person's own commands that start a tool on a folder that isn't looked at.
pub fn other_logins(m: &Machine) -> Vec<Value> {
    let tool = |name: &str| if name == "claude" { "claude-code".to_string() } else { name.to_string() };
    m.other_logins.iter().map(|l| json!({"name": l.name, "folder": l.folder, "tool": tool(l.tool)})).collect()
}

/// The person's own commands that start a tool another way than quis tested it, each with its sentence.
pub fn other_commands(ctx: &Ctx, m: &Machine) -> Vec<Value> {
    let mut all: Vec<Value> = Vec::new();
    for (tool, id, there) in [("claude", "claude-code", !m.logins.is_empty()), ("codex", "codex", m.codex.is_some())] {
        for (name, option, off) in ctx.ways().iter().filter(|_| there).flat_map(|w| w.other_commands(tool)) {
            let title = shell::title(tool);
            let text = if off { format!("Your own {name} starts {title} with {option}, and quis isn't there then.") } else { format!("Your own {name} starts {title} with {option}, and quis doesn't look at that: don't count on it there.") };
            let one = json!({"name": name, "tool": id, "option": option, "text": text});
            if !all.contains(&one) {
                all.push(one);
            }
        }
    }
    all
}

/// What the person's shell keeps from quis, which asks it without a terminal.
pub fn shell_note(ctx: &Ctx) -> Option<String> {
    let file = ctx.shell_files().asks_for_a_terminal().filter(|_| ctx.terminal().is_ok())?;
    Some(format!("{} looks whether it runs in a terminal. quis asks your shell without one, so a command of your own that only a terminal gets may be missing here.", ctx.show(file)))
}

/// Whether the `quis` a terminal finds is the one in use.
fn on_path(m: &Machine, found: &Option<std::path::PathBuf>) -> &'static str {
    match (found, &m.quis.installed) {
        (None, _) => "no",
        (Some(f), Some((i, _))) if super::same(f, i) => "yes",
        _ => "another",
    }
}

/// Whether a new terminal finds the quis in use, by what the person's shell says.
fn a_new_one_finds_it(ctx: &Ctx, m: &Machine) -> bool {
    m.quis.installed.as_ref().and_then(|(p, _)| p.parent()).is_some_and(|dir| ctx.a_new_one_finds(dir))
}

/// What a person types to start the quis in place: its name where this terminal finds that one (for an app: where a new one
/// does), and else its whole path. Right after an installation no terminal finds it by its name. Before one, it is the quis
/// that runs.
pub fn typed(ctx: &Ctx, m: &Machine) -> String {
    let Some((place, _)) = &m.quis.installed else { return ctx.typed(&ctx.exe) };
    let finds = m.quis.on_path.as_ref().map_or_else(|| m.quis.first_found.is_none() && a_new_one_finds_it(ctx, m), |found| on_path(m, found) == "yes");
    if finds { "quis".into() } else { ctx.typed(place) }
}

/// The most folders named.
const NAMED: usize = 8;

/// Where what is said of Claude Code above doesn't hold, or wasn't looked at: folders where quis stands aside,
/// projects that keep it out, and settings folders that only a command of the person's names.
pub fn exceptions(ctx: &Ctx, m: &Machine) -> Vec<String> {
    let list = |dirs: &[std::path::PathBuf], more_in: &str| {
        let mut lines: Vec<String> = dirs.iter().take(NAMED).map(|d| ctx.show(d)).collect();
        if dirs.len() > NAMED {
            lines.push(format!("and {} more{more_in}", dirs.len() - NAMED));
        }
        lines.join("\n  ")
    };
    // A setup shows this before quis is in place, and somebody reads it afterwards.
    let quis = if m.quis.installed.is_some() { typed(ctx, m) } else { ctx.typed(&ctx.home.join(".local/bin/quis")) };
    let mut all = Vec::new();
    if !m.off_folders.is_empty() {
        all.push(format!("quis is off for Claude Code in these folders (quis folder on <folder> turns it on):\n  {}", list(&m.off_folders, ": quis folder list")));
    }
    if !m.projects_off.is_empty() {
        all.push(format!("A project's own settings (.claude/settings.json or settings.local.json) keep quis out of Claude Code in:\n  {}", list(&m.projects_off, "")));
    }
    if m.projects_unseen > 0 {
        all.push(format!("{} not looked at, in folders that macOS asks you about first. quis status in a terminal does.", if m.projects_unseen == 1 { "1 project was".to_string() } else { format!("{} projects were", m.projects_unseen) }));
    }
    for l in &m.other_logins {
        all.push(match &l.folder {
            Some(f) if l.tool != "claude" || l.by_home => format!("Your own {} starts {} with the settings in {}, and quis doesn't look at those: don't count on it there.", l.name, shell::title(l.tool), ctx.show(f)),
            Some(f) => format!("Your own {} starts Claude Code with the settings in {}, and quis doesn't look at those. To set them up: CLAUDE_CONFIG_DIR={} {quis} setup", l.name, ctx.show(f), act::quoted(&f.display().to_string())),
            None => format!("Your own {} starts {} with other settings, in a folder that quis can't tell. It isn't looked at.", l.name, shell::title(l.tool)),
        });
    }
    all.extend(other_commands(ctx, m).iter().filter_map(|c| c["text"].as_str().map(str::to_string)));
    all.extend(shell_note(ctx));
    all
}

/// What was cut off, if something was.
pub fn unfinished(record: &Record) -> Option<&'static str> {
    if record.updating.is_some() {
        Some("update")
    } else {
        record.items.values().any(|i| i.doing).then_some("setup")
    }
}

/// `2.1.356`, `2.1.356, in the app 2.1.355`.
pub fn versions(programs: &[Program]) -> String {
    let one = |p: &Program| p.version.clone().unwrap_or_else(|| "version unknown".into());
    let all = programs.iter().map(|p| if p.place == Place::App && programs.len() > 1 { format!("in the app {}", one(p)) } else { one(p) });
    all.collect::<Vec<_>>().join(", ")
}

fn words(ctx: &Ctx, m: &Machine, record: &Record, tools: &[Standing]) -> String {
    let mut o = String::new();
    let mut line = |s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    let build = act::current_build(ctx).map(|b| b.name()).unwrap_or_else(|| env!("CARGO_PKG_VERSION").into());
    let quis = typed(ctx, m);
    match &m.quis.installed {
        Some((path, _)) if m.quis.not_ours => line(format!("At {} there is {}.", ctx.show(path), pieces::ANOTHER_PROGRAM)),
        Some((path, _)) => line(format!("quis {build}, {}", ctx.show(path))),
        None => line(format!("quis {build} isn't installed yet: this one runs from {}. Run {quis} setup.", ctx.show(&ctx.exe))),
    }
    if m.quis.running_other {
        let this = if m.quis.not_ours { "This is quis" } else { "This is another quis" };
        line(format!("  {this}: {}. To put it in place, run {} update.", ctx.show(&ctx.exe), ctx.typed(&ctx.exe)));
    }
    if let Some(found) = &m.quis.on_path {
        match on_path(m, found) {
            "no" if record.items.contains_key("path") || a_new_one_finds_it(ctx, m) => line("  A new terminal window finds it; this one was opened before setup.".into()),
            "no" if m.quis.installed.is_some() => line(format!("  Your terminal doesn't find it: its folder isn't on your PATH. {quis} setup can add it.")),
            "another" => line(format!("  Your terminal finds another one first: {}.", found.as_deref().map(|p| ctx.show(p)).unwrap_or_default())),
            _ => {}
        }
    }
    for other in &m.quis.others {
        line(format!("  There is a second quis on this computer: {}. Nothing here uses it.", ctx.show(other)));
    }
    match unfinished(record) {
        Some("update") => line(format!("  An update was cut off. Run {quis} update: it finishes it, or goes back.")),
        Some(_) => line(format!("  A setup was cut off. Run {quis} setup: it puts back what was half done first.")),
        None => {}
    }
    if m.paused {
        line("  quis is paused: new Claude Code sessions aren't protected.".into());
    }
    line(String::new());
    if tools.is_empty() {
        line("No tool that quis can protect was found: no Claude Code, no Codex, no pi.".into());
    }
    tools.iter().for_each(|t| line(t.words(ctx)));
    if let Some(text) = of_editors(&brought(ctx, m, record)) {
        line(format!("\n{text}"));
    }
    line(format!("\n{}", copies::KNOWN));
    for but in exceptions(ctx, m) {
        line(format!("\n{but}"));
    }
    line(String::new());
    if let Some((path, version)) = &m.app {
        let old = if app::is_current(ctx, record, act::current_build(ctx).as_ref()) == Some(false) { ". It isn't of the same build as quis." } else { "" };
        line(format!("Quis app  {}, {}{old}", version.as_deref().unwrap_or("version unknown"), ctx.show(path)));
    }
    line(match &m.cloud {
        Cloud::NotConnected => "Cloud     not connected: quis checks on this computer only.".into(),
        Cloud::SetUp { host } => format!("Cloud     set up, {host}. Whether it answers isn't checked here."),
        Cloud::NoKey { host } => format!("Cloud     set up, {host}, and there is no key for it. Run quis login."),
        Cloud::Config(n) => format!("Cloud     unknown: quis's settings have {}, so quis refuses every prompt. quis judge hello names them.", out::count(*n, "mistake")),
    });
    if let Some(team) = in_a_team() {
        line(format!("\n{}", team.words()));
    }
    if tools.iter().any(|t| matches!(t.state, State::NotSetUp)) {
        line(format!("\nTo protect what isn't: {quis} setup"));
    } else if tools.iter().any(|t| matches!(t.state, State::NotTested)) {
        line(format!("\nTo test them: {quis} status --test"));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_needs_a_test_of_exactly_what_is_there_now() {
        let s = || Standing::new("codex", "Codex", vec![]).by(By::Proxy, None);
        let with = vec!["quis abc".to_string(), "proxy 8801 abc".into()];
        let t = |protected| Tested { protected, code: "replaced".into(), at: 1_766_000_000, with: with.clone(), asked_for: None };
        assert_eq!(s().tested(None, &with).state, State::NotTested);
        assert_eq!(s().tested(Some(&t(true)), &with).state, State::Protected);
        assert_eq!(s().tested(Some(&t(false)), &with).state, State::NotWorking);
        for changed in [vec![], vec!["quis def".to_string(), "proxy 8801 abc".into()], vec!["quis abc".to_string()]] {
            let now = s().tested(Some(&t(true)), &changed);
            assert_eq!((now.state, now.code, now.tested), (State::NotTested, "changed", None));
        }
    }

    #[test]
    fn only_protected_is_called_protected() {
        for state in [State::NotTested, State::TypedOnly, State::NotWorking, State::Paused, State::NotSetUp, State::CantSetUp] {
            assert_ne!(state.words(), "protected");
            assert_ne!(state.code(), "protected");
            assert_eq!(Standing::new("x", "X", vec![]).is(state, "c", "w").json()["protected"], false);
        }
    }
}
