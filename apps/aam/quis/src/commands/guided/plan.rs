//! `quis setup` with nothing after it: look, show a list to tick, ask, do, test.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::act::{self, quis_setup, Acts, On};
use super::app;
use super::check::Outcome;
use super::look::{self, Machine};
use super::out::{self, Ended, Out};
use super::record::{How, Record};
use super::standing::{self, By, CopyStanding, Standing, State};
use super::{copies, files, pieces, run, system, Ctx};

const COMMAND: &str = "quis setup";
/// The format of `--plan --json`.
const FORMAT: u32 = 1;

#[derive(Debug, clap::Args)]
pub struct SetupArgs {
    /// Agree to everything on the list that is ticked.
    #[arg(long, conflicts_with_all = ["plan", "apply"])]
    pub yes: bool,
    /// Show the list and change nothing.
    #[arg(long)]
    pub plan: bool,
    /// Do these items of the list and no others: their ids, with commas between them.
    #[arg(long, value_name = "IDS", value_delimiter = ',', conflicts_with = "plan")]
    pub apply: Vec<String>,
    /// With --plan or --apply: print JSON, for a program.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Put quis in place for it.
    Add,
    /// quis is there and needs mending: an older piece, a proxy that stands still.
    Mend,
    /// Only test it.
    Test,
    /// It is as it should be.
    Nothing,
}

impl Act {
    fn code(self) -> &'static str {
        match self {
            Act::Add => "add",
            Act::Mend => "mend",
            Act::Test => "test",
            Act::Nothing => "nothing",
        }
    }
}

/// A line of the list.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub act: Act,
    pub ticked: bool,
    /// It goes with any other: quis itself.
    pub required: bool,
    /// `Err`: why it can't be done.
    pub possible: Result<(), String>,
    /// What changes, in one line.
    pub line: String,
    /// The files and folders it touches.
    pub changes: Vec<String>,
    pub standing: Option<Standing>,
}

impl Entry {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "act": self.act.code(),
            "ticked": self.ticked,
            "required": self.required,
            "possible": self.possible.is_ok(),
            "why_not": self.possible.as_ref().err(),
            "text": self.line,
            "changes": self.changes,
            "standing": self.standing.as_ref().map(Standing::json),
        })
    }
}

/// The list.
pub fn plan(ctx: &Ctx, m: &Machine, record: &Record) -> Vec<Entry> {
    let mut list = Vec::new();
    let place = ctx.home.join(".local/bin/quis");
    if m.quis.installed.is_none() {
        list.push(Entry {
            id: "quis".into(),
            name: "quis".into(),
            act: Act::Add,
            ticked: true,
            required: true,
            possible: Ok(()),
            line: format!("Copies quis to {}, where your tools find it.", ctx.show(&place)),
            changes: vec![ctx.show(&place), ctx.show(&ctx.data)],
            standing: None,
        });
    }
    list.extend(standing::all(ctx, m, record).into_iter().map(|s| entry(ctx, m, s)));
    list.extend(path_entry(ctx, m, record, &place));
    list.extend(act::own_build(ctx).map(|build| app::entries(ctx, m, record, &build)).unwrap_or_default());
    list
}

/// What setup and update change in Codex's settings beside its way through quis.
pub const TURNS_ON: &str = "Turns on Codex's own question window, so that quis can ask you there. Codex calls it unfinished, and its warning about that is turned off.";

/// Whether starting quis's program for Codex again adds that too: an older setup didn't, and nobody turned it off.
pub fn learns_to_ask(codex: &look::Codex) -> bool {
    codex.route.is_some() && !codex.asks
}

fn turns_on(codex: &look::Codex) -> String {
    if learns_to_ask(codex) { format!(" {TURNS_ON}") } else { String::new() }
}

fn entry(ctx: &Ctx, m: &Machine, s: Standing) -> Entry {
    let login = m.logins.iter().find(|l| l.id == s.id);
    let codex = m.codex.as_ref().filter(|_| s.id == "codex");
    let pi = m.pi.as_ref().filter(|_| s.id == "pi");
    let (act, line) = match (s.state, s.code) {
        // Set up before quis could ask there.
        (State::Protected, _) if codex.is_some_and(|c| !c.asks) => (Act::Mend, format!("{TURNS_ON} ({})", ctx.show(&codex.expect("it is there").dir.join("config.toml")))),
        (State::Protected, _) => (Act::Nothing, "Nothing to do.".to_string()),
        (State::TypedOnly, _) => (Act::Nothing, "Nothing to do as it is.".to_string()),
        (State::Paused, _) => (Act::Nothing, "Nothing to do while quis is paused.".to_string()),
        (State::NotTested, "own_settings" | "own_ways") => (Act::Nothing, "Nothing to do as it is.".to_string()),
        // It didn't answer in two looks: one that hangs is mended by nothing else.
        (State::NotTested, "slow") | (State::NotWorking, "old_program" | "old_settings") => (Act::Mend, format!("Starts quis's program for it again. An answer that {} is giving right now stops.{}", s.name, codex.map(turns_on).unwrap_or_default())),
        (State::NotTested, _) | (State::NotWorking, "test_failed" | "stood_aside") => (Act::Test, "Tests it.".to_string()),
        (State::NotWorking, "two_quis" | "config" | "extension_off" | "extension_gone" | "goes_past" | "not_covered") => (Act::Nothing, "Nothing to do as it is.".to_string()),
        (State::NotWorking, "plugin_off") => (Act::Mend, "Turns quis's plugin on again.".to_string()),
        (State::NotWorking, "not_running") => (Act::Mend, format!("Starts quis's program for it again.{}", codex.map(turns_on).unwrap_or_default())),
        (State::NotWorking, _) => (Act::Mend, "Puts this quis's plugin in place of the older one.".to_string()),
        (State::NotSetUp | State::CantSetUp, _) => match (login, codex, pi) {
            (Some(l), ..) => (Act::Add, format!("Adds quis's plugin to {}.", ctx.show(&l.dir))),
            (_, Some(c), _) => (Act::Add, format!("Starts a small quis program when you log in, and sends Codex through it ({}). {TURNS_ON}", ctx.show(&c.dir.join("config.toml")))),
            (.., Some(p)) => (Act::Add, format!("Adds quis's extension to {}.", ctx.show(&p.dir.join("settings.json")))),
            _ => (Act::Nothing, String::new()),
        },
    };
    let mut changes = Vec::new();
    if matches!(act, Act::Add | Act::Mend) {
        if let Some(l) = login {
            changes = ["settings.json", "plugins"].map(|f| ctx.show(&l.dir.join(f))).into();
            changes.push(ctx.show(&ctx.data));
        } else if let Some(c) = codex {
            let service = system::service_file(&super::super::setup::service::CODEX, &ctx.home);
            changes = vec![ctx.show(&c.dir.join("config.toml")), ctx.show(&service), ctx.show(&ctx.config.join("codex-proxy-token"))];
        } else if let Some(p) = pi {
            changes = vec![ctx.show(&p.dir.join("settings.json")), ctx.show(&ctx.data)];
        }
    }
    let possible = match (s.state, act) {
        (State::CantSetUp, _) => Err(s.why.clone()),
        (_, Act::Add) if pi.is_some() && !act::own_build(ctx).is_ok_and(|b| b.has_pi()) => {
            Err("This quis came without its extension for pi. The one from https://github.com/KenanKStipek/quis has it.".into())
        }
        // Codex's own setup knows what it can't work with: it is asked, and changes nothing.
        (_, Act::Add) if codex.is_some() => quis_setup(&ctx.exe, &["codex", "--dry-run", "--port", &act::codex_port()], On::Codex(&ctx.codex_home())).map_err(|why| out::sentence(&why)),
        _ => Ok(()),
    };
    Entry {
        id: s.id.clone(),
        name: s.name.clone(),
        act,
        // What a person turned off themselves is offered, not taken for granted.
        ticked: act != Act::Nothing && possible.is_ok() && s.code != "plugin_off" && !login.is_some_and(|l| l.a_copy),
        required: false,
        possible,
        line,
        changes,
        standing: Some(s),
    }
}

/// Another quis that a new terminal finds before the one in place.
fn finds_first(ctx: &Ctx, m: &Machine) -> Option<PathBuf> {
    m.quis.first_found.clone().filter(|p| p.parent().is_some_and(|dir| ctx.ways().iter().any(|w| w.path().iter().any(|d| super::same(d, dir)))))
}

/// The files for a line that puts `dir` in the PATH: those of the shells that lack it, by what a new terminal has, or
/// else by what this one has.
pub fn path_files(ctx: &Ctx, dir: &Path) -> Vec<PathBuf> {
    let lacks = |path: &[PathBuf]| !path.iter().any(|d| super::same(d, dir));
    let shells: Vec<String> = match ctx.ways() {
        [] => (ctx.path_known && lacks(&ctx.path)).then(|| ctx.shell()).into_iter().collect(),
        ways => ways.iter().filter(|w| lacks(&w.path())).map(|w| w.shell.clone()).collect(),
    };
    let mut files: Vec<PathBuf> = shells.iter().filter_map(|s| system::path_file(&ctx.home, s, ctx.first_files(s))).collect();
    files.dedup();
    files
}

/// Whether setup leaves a shell's file alone: a link, to where somebody keeps such files.
pub fn is_a_link(file: &Path) -> bool {
    file.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}

/// A line for the shell's file, where the terminal doesn't find quis.
fn path_entry(ctx: &Ctx, m: &Machine, record: &Record, place: &Path) -> Option<Entry> {
    if record.items.contains_key("path") {
        return None;
    }
    let path = m.quis.installed.as_ref().map_or_else(|| place.to_path_buf(), |(p, _)| p.clone());
    let dir = path.parent()?;
    if !super::same(dir, &ctx.home.join(".local/bin")) {
        return None;
    }
    let (links, files): (Vec<PathBuf>, Vec<PathBuf>) = path_files(ctx, dir).into_iter().partition(|f| is_a_link(f));
    let theirs = |f: &PathBuf| format!("{} is a link, so quis leaves it to you: add {} to your PATH there.", ctx.show(f), ctx.show(dir));
    let shown: Vec<String> = files.iter().map(|f| ctx.show(f)).collect();
    if links.is_empty() && files.is_empty() {
        return None;
    }
    let first = finds_first(ctx, m).map(|p| format!(" It finds another quis first: {}.", ctx.show(&p))).unwrap_or_default();
    let line = format!("Adds one line to {}, so that your terminal finds quis.{first}", if files.is_empty() { ctx.show(&links[0]) } else { shown.join(" and to ") });
    Some(Entry {
        id: "path".into(),
        name: "Your terminal".into(),
        act: Act::Add,
        ticked: !files.is_empty(),
        required: false,
        possible: if files.is_empty() { Err(theirs(&links[0])) } else { Ok(()) },
        line: links.iter().filter(|_| !files.is_empty()).fold(line, |line, l| format!("{line} {}", theirs(l))),
        changes: if files.is_empty() { links.iter().map(|f| ctx.show(f)).collect() } else { shown },
        standing: None,
    })
}

// ---- quis setup -------------------------------------------------------------------------------------

pub fn exec(ctx: &Ctx, args: &SetupArgs) -> i32 {
    let json = args.json;
    if json && !args.plan && args.apply.is_empty() {
        return out::fail(COMMAND, true, "usage", "--json goes with --plan or --apply");
    }
    if args.yes || !args.apply.is_empty() {
        if let Err(code) = out::agreed(COMMAND, json) {
            return code;
        }
    }
    let record = match ctx.book().read() {
        Ok(r) => r,
        Err(why) => return out::fail(COMMAND, json, "record", &why),
    };
    let mut m = Machine::look(ctx, &record);
    if m.any_slow() {
        m = Machine::look_once_more(ctx, &record);
    }
    let list = plan(ctx, &m, &record);
    if args.plan {
        if json {
            tell!("{}", plan_json(ctx, &m, &record, &list));
        } else {
            show(ctx, &m, &record, &list, &chosen(&list), true);
            tell!("Nothing was changed.");
        }
        return super::super::EXIT_ALLOW;
    }
    if m.quis.running_other {
        let installed = m.quis.installed.as_ref().map(|(p, _)| ctx.show(p)).unwrap_or_default();
        let update = format!("Run {} update to put this one in its place", ctx.typed(&ctx.exe));
        let why = match m.quis.not_ours {
            true => format!("{} is at {installed}, where quis belongs. {update}: that one is kept, and an uninstall brings it back.", pieces::ANOTHER_PROGRAM),
            false => format!("another quis is in place, {installed}, and its pieces are of its build. {update}, or set up with that one."),
        };
        return out::fail(COMMAND, json, "another_quis", &why);
    }
    if record.updating.is_some() {
        return out::fail(COMMAND, json, "unfinished_update", &format!("an update was cut off. Run {} update first: it finishes it, or goes back", standing::typed(ctx, &m)));
    }
    if !args.apply.is_empty() {
        for id in &args.apply {
            match list.iter().find(|e| e.id == *id) {
                None => return out::fail(COMMAND, json, "unknown_item", &format!("there is no {id:?} on the list. quis setup --plan shows it")),
                Some(Entry { possible: Err(why), name, .. }) => return out::fail(COMMAND, json, "cant", &format!("{name}: {why}")),
                Some(_) => {}
            }
        }
        return apply(ctx, Out::new(json), &args.apply);
    }
    let mut ticked = chosen(&list);
    let nothing = ticked.is_empty() && !list.iter().any(can_be_done) && standing::unfinished(&record).is_none();
    // A setup that goes on says at its end how the editors' copies stand.
    show(ctx, &m, &record, &list, &ticked, nothing || !args.yes && !out::at_a_terminal());
    if nothing {
        tell!("There is nothing to do.");
        return super::super::EXIT_ALLOW;
    }
    if !args.yes {
        if !out::at_a_terminal() {
            tell!("Nothing was changed. Run it in a terminal to be asked, or with --yes to agree to what is ticked.");
            return super::super::EXIT_ALLOW;
        }
        if let Err(code) = out::agreed(COMMAND, json) {
            return code;
        }
        match choose(ctx, &m, &record, &list, ticked) {
            Some(t) => ticked = t,
            None => {
                tell!("Nothing was changed.");
                return super::super::EXIT_ALLOW;
            }
        }
        tell!("");
    }
    apply(ctx, Out { listed: true, ..Out::new(false) }, &ticked)
}

fn plan_json(ctx: &Ctx, m: &Machine, record: &Record, list: &[Entry]) -> Value {
    json!({
        "v": FORMAT,
        "items": list.iter().map(Entry::json).collect::<Vec<_>>(),
        "needs_update": m.quis.running_other,
        "unfinished": standing::unfinished(record),
        "copies": standing::brought(ctx, m, record).iter().map(CopyStanding::json).collect::<Vec<_>>(),
        "paused": m.paused,
        // Where Claude Code isn't protected, whatever the list says.
        "folders_off": m.off_folders.iter().map(|d| ctx.show(d)).collect::<Vec<_>>(),
        "projects_off": m.projects_off.iter().map(|d| ctx.show(d)).collect::<Vec<_>>(),
        "projects_unseen": m.projects_unseen,
        "other_logins": standing::other_logins(m),
        "other_commands": standing::other_commands(ctx, m),
        "shell_note": standing::shell_note(ctx),
        // Each test then also has the cloud check what the tool sends, without the key: Claude Code adds its own texts, with the names of skills.
        "asks_the_cloud": matches!(m.cloud, look::Cloud::SetUp { .. }),
    })
}

/// What is ticked at first.
fn chosen(list: &[Entry]) -> Vec<String> {
    let any = list.iter().any(|e| e.ticked && !e.required);
    list.iter().filter(|e| e.ticked && (any || !e.required || list.len() == 1)).map(|e| e.id.clone()).collect()
}

fn can_be_done(e: &Entry) -> bool {
    e.act != Act::Nothing && e.possible.is_ok()
}

/// The numbered list, with what changes for each. `whole`: nothing comes after it, so all is said here.
fn show(ctx: &Ctx, m: &Machine, record: &Record, list: &[Entry], ticked: &[String], whole: bool) {
    tell!("Tools on this computer, and what setup does:\n");
    let width = list.iter().map(|e| e.name.chars().count()).max().unwrap_or(0);
    let mut number = 0;
    for e in list {
        let box_ = if e.possible.is_err() || e.act == Act::Nothing {
            "      ".to_string()
        } else {
            number += 1;
            format!("{number:>2} [{}]", if ticked.contains(&e.id) { "x" } else { " " })
        };
        let text = match (&e.possible, e.act, &e.standing) {
            (Err(why), ..) => format!("Can't be done. {why}"),
            (_, Act::Nothing, Some(s)) if s.state == State::Protected => format!("Protected{}. {}", s.covers.as_ref().map(|c| format!(" {c}")).unwrap_or_default(), s.why),
            (_, Act::Nothing, Some(s)) => s.why.clone(),
            (_, Act::Test, Some(s)) if ["test_failed", "stood_aside"].contains(&s.code) => format!("{} {}", e.line, s.why),
            (_, Act::Test, Some(s)) if s.by == Some(By::Own) => [Some(&e.line), s.note.as_ref()].into_iter().flatten().cloned().collect::<Vec<_>>().join(" "),
            (_, Act::Mend, Some(s)) if s.by == Some(By::Own) => format!("{} {}", s.why, e.line),
            _ => e.line.clone(),
        };
        tell!("{box_} {:width$}  {text}", e.name);
        // What will not be protected all the same is said before the yes.
        if let Some(what) = e.standing.as_ref().filter(|s| s.by.is_none()).and_then(|s| s.uncovered(ctx, m)) {
            tell!("{box_:6} {:width$}  But {}", "", what.replace('\n', &format!("\n{:6} {:width$}  ", "", "")), box_ = "");
        }
    }
    if list.iter().all(|e| e.standing.is_none()) {
        tell!("\nNo tool that quis can protect was found: no Claude Code, no Codex, no pi.");
    }
    let brought = standing::brought(ctx, m, record);
    if whole {
        for text in standing::of_editors(&brought).into_iter().chain([copies::KNOWN.to_string()]) {
            tell!("\n{text}");
        }
    } else if !brought.is_empty() {
        let names: Vec<String> = brought.iter().map(CopyStanding::name).collect();
        tell!("\nThe copies that your editors bring ({}) aren't tested. quis status says how they stand.", names.join(", "));
    }
    for but in standing::exceptions(ctx, m) {
        tell!("\n{but}");
    }
    if !list.iter().any(can_be_done) {
        return tell!("");
    }
    let cloud = match m.cloud {
        look::Cloud::SetUp { .. } => " The cloud sees one sentence of the test, without the key, and what the tool adds by itself, such as your CLAUDE.md and the names of your skills.",
        _ => "",
    };
    tell!("\nEach tool is then tested with a made-up key: no model is asked, and no sign-in is used.{cloud}\nquis uninstall puts back every file that setup changes.\n");
}

/// Let a person tick and untick, until they say yes or stop.
fn choose(ctx: &Ctx, m: &Machine, record: &Record, list: &[Entry], mut ticked: Vec<String>) -> Option<Vec<String>> {
    let numbered: Vec<&Entry> = list.iter().filter(|e| can_be_done(e)).collect();
    loop {
        let answer = out::ask("Go ahead? y for yes, a number to tick or untick it, q to stop:")?;
        match answer.as_str() {
            "y" | "yes" if ticked.is_empty() => tell!("Nothing is ticked."),
            "y" | "yes" => return Some(ticked),
            "q" | "quit" | "n" | "no" => return None,
            other => match other.parse::<usize>().ok().and_then(|n| numbered.get(n.checked_sub(1)?)) {
                Some(e) if e.required => tell!("quis itself is needed for the others."),
                Some(e) => {
                    match ticked.iter().position(|t| *t == e.id) {
                        Some(at) => drop(ticked.remove(at)),
                        None => ticked.push(e.id.clone()),
                    }
                    tell!("");
                    show(ctx, m, record, list, &ticked, false);
                }
                None => tell!("That isn't on the list."),
            },
        }
    }
}

// ---- doing it ---------------------------------------------------------------------------------------

/// Do the items `ids`, each to its end: added, tested, and put back when the test shows it doesn't work.
fn apply(ctx: &Ctx, mut out: Out, ids: &[String]) -> i32 {
    let json = out.json;
    let book = ctx.book();
    let memory = super::uninstall::memory_dir();
    let missing = files::missing_dirs([Some(book.dir()), Some(ctx.config.as_path()), memory.as_deref()].into_iter().flatten());
    let _lock = match book.lock() {
        Ok(l) => l,
        Err(why) => return out::fail(COMMAND, json, "busy", &why),
    };
    let record = match book.read() {
        Ok(r) => r,
        Err(why) => return out::fail(COMMAND, json, "record", &why),
    };
    // The same person and computer, with a shell that is asked anew.
    let asked_again = std::cell::OnceCell::new();
    let mut ctx = ctx;
    let mut acts = Acts { ctx, book, record };
    acts.record.dirs.extend(missing);
    run::stop_between_steps();
    // The line for the shell first: what a new terminal starts with it is what is tested.
    let (first, others): (Vec<&String>, Vec<&String>) = ids.iter().partition(|id| *id == "path");
    let ids: Vec<&str> = first.into_iter().chain(others).map(String::as_str).collect();
    out.start(COMMAND, &ids);
    // Written at once: a setup that is cut off from here on is known to the next one.
    if let Err(why) = acts.save() {
        out.result("setup", "Setup", Ended::Failed, "record", &out::sentence(&why), &[]);
        return out.end(&[], "Nothing was changed.");
    }
    let mut m = Machine::look(ctx, &acts.record);
    acts.sweep(&m);
    match run::to_its_end(|| acts.recover(&m)) {
        Ok(half) if !half.is_empty() => {
            out.note("recovered", "An earlier setup was cut off. What it had half done is as it was again.");
            m = Machine::look(ctx, &acts.record);
        }
        Ok(_) => {}
        Err(why) => {
            out.result("setup", "Setup", Ended::Failed, "recover", &format!("an earlier setup was cut off, and couldn't be put back: {}", out::sentence(&why)), &[]);
            return out.end(&[], "");
        }
    }
    if m.quis.installed.is_none() {
        out.step("quis", "quis", "quis", "copying it to ~/.local/bin");
        match acts.place_quis() {
            Ok(to) => out.result("quis", "quis", Ended::Done, "placed", &format!("in place, {}.", ctx.show(&to)), &[]),
            Err(why) => {
                let end = match acts.take_out_quis(&m, &[]) {
                    Ok(_) => (Ended::PutBack, "Nothing was changed.".to_string()),
                    Err(why) => (Ended::Failed, format!("It couldn't be put back whole: {}", out::sentence(&why))),
                };
                out.result("quis", "quis", end.0, "quis", &format!("couldn't be put in place: {} {}", out::sentence(&why), end.1), &[]);
                return out.end(&[], "");
            }
        }
        m = Machine::look(ctx, &acts.record);
    }
    let mut restart = Restart::default();
    for id in ids.into_iter().filter(|id| *id != "quis") {
        if run::stopped() {
            out.bad = true;
            out.note("stopped", "Stopped. What was done before stays, and what wasn't begun is as it was.");
            break;
        }
        one(ctx, &mut out, &mut acts, &mut m, id, &mut restart);
        if let Some(new) = (id == "path").then(Ctx::new).and_then(Result::ok) {
            ctx = asked_again.get_or_init(|| new);
            acts.ctx = ctx;
            m = Machine::look(ctx, &acts.record);
        }
    }
    let _ = acts.save();
    acts.book.sweep(&acts.record);
    if let Some(advice) = super::update::own_pi(ctx, &m, &acts.record) {
        out.note("own_pi", &advice);
    }
    let text = restart.text();
    out.end_with(&restart.all(), &text, &standing::brought(ctx, &m, &acts.record))
}

/// One item of the list, from its first change to its test.
fn one(ctx: &Ctx, out: &mut Out, acts: &mut Acts, m: &mut Machine, id: &str, restart: &mut Restart) {
    // One that was only slow isn't started again.
    if m.is_slow(id) {
        *m = Machine::look_once_more(ctx, &acts.record);
    }
    let Some(e) = plan(ctx, m, &acts.record).into_iter().find(|e| e.id == id).or_else(|| app::after_the_app(ctx, id)) else {
        return out.result(id, id, Ended::Failed, "gone", "it isn't there any more.", &[]);
    };
    if let Err(why) = &e.possible {
        return out.result(id, &e.name, Ended::Failed, "cant", why, &[]);
    }
    let added = e.act == Act::Add;
    let older = app::place(ctx).is_some_and(|to| app::is_older(&to));
    let mut changed = false;
    if matches!(e.act, Act::Add | Act::Mend) {
        out.step(id, &e.name, e.act.code(), doing(&e));
        let done = if added { acts.add(m, id) } else { mend(ctx, acts, m, &e) };
        *m = Machine::look(ctx, &acts.record);
        let done = done.and_then(|()| match (id, plan(ctx, m, &acts.record).iter().find(|e| e.id == id)) {
            ("path", _) => Ok(()),
            (id, _) if app::is_one(id) => Ok(()),
            // It answered as it was started, and is slow again.
            (_, Some(e)) if e.standing.as_ref().is_some_and(|s| s.code == "slow") => Ok(()),
            // In place means: seen there afterwards, by looking again.
            (_, Some(e)) if matches!(e.act, Act::Add | Act::Mend) => Err("it was done, and isn't there".to_string()),
            _ => Ok(()),
        });
        if let Err(why) = done {
            return undo(out, acts, m, &e, added, "step", &format!("it didn't work: {}", out::sentence(&why)));
        }
        changed = true;
    } else if e.standing.as_ref().is_some_and(|s| s.by.is_some_and(|b| b != By::Own)) && !acts.record.items.contains_key(id) {
        // Put there earlier, by one of quis's own commands: an uninstall takes it out too.
        if let Err(why) = acts.found(m, id) {
            tracing::debug!(why, "not written down");
        }
    }
    if id == "path" {
        let text = finds_first(ctx, m).map_or("finds quis from its next window on.".to_string(), |p| format!("the line is there. Your terminal still finds another quis first: {}.", ctx.show(&p)));
        return out.result(id, &e.name, Ended::Done, "path", &text, &[]);
    }
    if app::is_one(id) {
        let text = match (id == app::APP, older) {
            (true, false) => "in place. Open Quis from ~/Applications.",
            (true, true) => "in place. Quit the older one from its icon, then open Quis from ~/Applications.",
            (false, _) => "the app opens when you log in.",
        };
        return out.result(id, &e.name, Ended::Done, id, text, &[]);
    }
    // As it stands now: paused, it lets everything through, and that is no fault of its.
    if standing::all(ctx, m, &acts.record).iter().any(|s| s.id == id && s.state == State::Paused) {
        return out.result(id, &e.name, Ended::NotTested, "paused", &format!("not tested while quis is paused. Turn it on again, then run {} status --test.", standing::typed(ctx, m)), &[]);
    }
    out.step(id, &e.name, "test", "testing it with a made-up key");
    let (outcome, parts) = act::test(ctx, &acts.book, m, &mut acts.record, id);
    let row = standing::all(ctx, m, &acts.record).into_iter().find(|s| s.id == id);
    let row = row.as_ref();
    // What the list has just said of their own command isn't said twice.
    let said = |note: &&str| out.listed && !changed && e.standing.as_ref().is_some_and(|s| s.by == Some(By::Own) && s.note.as_deref() == Some(*note));
    let note = row.and_then(|r| r.note.as_deref()).filter(|n| !said(n));
    let text = out::outcome(&e.name, &standing::typed(ctx, m), &outcome, row.and_then(|r| r.covers.as_deref()), note);
    if changed && !run::stopped() {
        if let Some(n) = running(id) {
            let what = What::of(id).filter(|_| !added).unwrap_or(What::New);
            restart.0.push((format!("{} ({})", e.name, out::count(n, "session")), what));
        }
    }
    match &outcome {
        o if o.protected() => out.shown(id, &e.name, Ended::Protected, o.code(), &text, &parts, row),
        // It doesn't protect, or nothing works with it: a tool is better off as it was.
        Outcome::WentOut | Outcome::LetOut(_) | Outcome::Unreadable | Outcome::GoesPast(_) | Outcome::WentPast(_) | Outcome::NothingPasses(_) if added => {
            restart.0.retain(|(r, _)| !r.starts_with(&e.name));
            undo(out, acts, m, &e, true, outcome.code(), &text);
        }
        // It ran before, and doesn't with quis's piece: nobody is left with a tool that doesn't start.
        Outcome::DidNotAsk(said, _) if added && super::check::works_without(ctx, m, id) => {
            restart.0.retain(|(r, _)| !r.starts_with(&e.name));
            undo(out, acts, m, &e, true, outcome.code(), &format!("{} runs without quis's piece and not with it: {}", e.name, out::sentence(said)));
        }
        Outcome::DidNotAsk(..) | Outcome::CantTest(_) => out.result(id, &e.name, Ended::NotTested, outcome.code(), &text, &parts),
        _ => out.shown(id, &e.name, Ended::NotProtected, outcome.code(), &text, &parts, row),
    }
    // The words above name them already; a program has always been told apart by this.
    for old in parts.iter().filter(|_| out.json).filter(|p| p.outcome.is_none()) {
        out.note("too_old", &format!("{} {} is too old for quis, so what it sends isn't checked. Update it or remove it.", ctx.show(&old.program.path), old.program.version.as_deref().unwrap_or("")));
    }
}

fn doing(e: &Entry) -> &'static str {
    match (e.act, e.id.as_str()) {
        (Act::Mend, _) => "mending it",
        (_, "codex") => "starting quis's program for it, sending it through, and turning on its question window",
        (_, "pi") => "adding quis's extension",
        (_, "path") => "adding a line to your shell's file",
        (_, app::APP) => "putting it in place",
        (_, app::AT_LOGIN) => "turning it on",
        _ => "adding quis's plugin",
    }
}

/// Put an item back after something didn't work, and say so.
fn undo(out: &mut Out, acts: &mut Acts, m: &mut Machine, e: &Entry, added: bool, code: &str, text: &str) {
    if !added {
        return out.result(&e.id, &e.name, Ended::Failed, code, text, &[]);
    }
    out.step(&e.id, &e.name, "put_back", "putting everything back as it was");
    match run::to_its_end(|| acts.take_out(m, &e.id)) {
        Ok(left) => out.result(&e.id, &e.name, Ended::PutBack, code, &[text.to_string(), "Everything of it is as it was before.".into()].into_iter().chain(left).collect::<Vec<_>>().join(" "), &[]),
        Err(why) => out.result(&e.id, &e.name, Ended::Failed, code, &format!("{text} It couldn't be put back whole: {} Run {} setup again.", out::sentence(&why), standing::typed(acts.ctx, m)), &[]),
    }
    *m = Machine::look(acts.ctx, &acts.record);
}

/// quis is there and needs mending.
fn mend(ctx: &Ctx, acts: &mut Acts, m: &Machine, e: &Entry) -> Result<(), String> {
    if !acts.record.items.contains_key(&e.id) {
        acts.found(m, &e.id)?;
    }
    match e.standing.as_ref().and_then(|s| s.by) {
        Some(By::Proxy) => restart_service(ctx, m, &e.id),
        Some(By::Plugin) => put_plugin(acts, m, &e.id),
        _ => Err("setup can't mend it. Run quis update".into()),
    }
}

/// This quis's plugin in a login, whatever version was there.
pub fn put_plugin(acts: &Acts, m: &Machine, id: &str) -> Result<(), String> {
    let login = m.logins.iter().find(|l| l.id == id).ok_or("it isn't there any more")?;
    let cli = m.claude_cli().ok_or("Claude Code isn't there any more")?.path.display().to_string();
    quis_setup(&acts.quis(m)?, &["claude-code-plugin", "--yes", "--claude", &cli], On::Login(login))
}

/// Start a tool's proxy again, and wait until it answers.
pub fn restart_service(ctx: &Ctx, m: &Machine, id: &str) -> Result<(), String> {
    let which = if id == "codex" { "codex" } else { "claude-code" };
    if let Some(c) = m.codex.as_ref().filter(|c| id == "codex" && c.route.is_some()) {
        // What an older setup didn't write yet. Without it quis protects Codex as well, and can't ask there.
        if let Err(why) = super::super::setup::codex::let_it_ask(&c.dir.join("config.toml")) {
            tracing::warn!(why, "quis can't ask in Codex: its config was left as it is");
        }
    }
    let services = look::services(ctx);
    let (unit, file) = services.get(which).ok_or("the file that starts quis's program for it is gone. Run quis setup codex")?;
    // It starts the quis that is in place, wherever the one that wrote it was.
    if let Some((quis, _)) = &m.quis.installed {
        super::super::setup::service::set_program(system::Kind::native(), file, quis)?;
    }
    system::restart(unit, file)?;
    let route = if id == "codex" { m.codex.as_ref().and_then(|c| c.route.clone()) } else { m.logins.iter().find(|l| l.id == id).and_then(|l| l.route.clone()) };
    let Some(route) = route else { return Ok(()) };
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if crate::routing::healthy(&route.url) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("quis's program for it was started, and doesn't answer".into())
}

/// How many sessions of a tool run now: they keep what they started with.
pub fn running(id: &str) -> Option<usize> {
    let name = id.split(':').next().map(|t| if t == "claude-code" { "claude" } else { t })?;
    let n = system::processes().iter().filter(|p| is_program(&p.command, name)).count();
    (n > 0).then_some(n)
}

/// Whether a command line runs the program `name`: `/srv/jane/Application Support/x/claude --resume`,
/// never `vim /x/claude`.
pub fn is_program(command: &str, name: &str) -> bool {
    let command = command.strip_prefix("node ").unwrap_or(command);
    command.match_indices(name).any(|(at, _)| {
        let (before, after) = (&command[..at], &command[at + name.len()..]);
        (before.is_empty() || before.ends_with('/')) && !before.contains(" /") && !before.contains(" -") && (after.is_empty() || after.starts_with(' '))
    })
}

/// What to close and start again, each with what is so until then.
#[derive(Default)]
pub struct Restart(pub Vec<(String, What)>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// Set up just now: what runs knows nothing of quis.
    New,
    /// Its hooks are the new quis's at once, and what holds the session's values is the one it began with.
    ClaudeCode,
    /// It reads its settings as it starts.
    Codex,
    /// It keeps what it started with, whole.
    Keeps,
}

impl What {
    /// Of a tool that quis was in before.
    fn of(id: &str) -> Option<What> {
        match id.split(':').next()? {
            "claude-code" => Some(What::ClaudeCode),
            "codex" => Some(What::Codex),
            _ => Some(What::Keeps),
        }
    }
}

impl Restart {
    pub fn all(&self) -> Vec<String> {
        self.0.iter().map(|(name, _)| name.clone()).collect()
    }

    pub fn text(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let has = |what: What| self.0.iter().any(|(_, w)| *w == what);
        let mut said = vec![format!("Close and start again: {}.", self.all().join(", "))];
        said.extend(has(What::New).then(|| "Until then quis doesn't check what was running before this setup.".to_string()));
        said.extend(has(What::ClaudeCode).then(|| "Until then quis may not ask in Claude Code about every password and key.".to_string()));
        said.extend(has(What::Codex).then(|| "Until then quis can't ask in Codex, and a command that would send a real password or key to another computer isn't run there.".to_string()));
        let keep: Vec<&str> = self.0.iter().filter(|(_, w)| *w == What::Keeps).map(|(name, _)| name.split(" (").next().unwrap_or(name)).collect();
        if !keep.is_empty() {
            said.push(format!("Until then {} {} the build {} started with.", keep.join(" and "), if keep.len() == 1 { "keeps" } else { "keep" }, if keep.len() == 1 { "it" } else { "they" }));
        }
        said.join(" ")
    }
}

/// Whether an item was put there by setup, for the words of an uninstall.
pub fn was_added(record: &Record, id: &str) -> bool {
    record.items.get(id).is_some_and(|i| i.how == How::Added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_program_by_its_command_line() {
        for yes in ["claude", "claude --resume", "/srv/j/.local/bin/claude -p x", "/srv/j/Library/Application Support/Claude/claude-code/2.1.355/claude.app/Contents/MacOS/claude --x", "node /opt/homebrew/bin/claude"] {
            assert!(is_program(yes, "claude"), "{yes}");
        }
        for no in ["vim /x/claude", "/x/claude-code-aside", "/bin/sh -c /x/claude", "/x/myclaude", "grep claude"] {
            assert!(!is_program(no, "claude"), "{no}");
        }
        assert!(is_program("pi", "pi") && !is_program("/usr/bin/pip", "pi"));
    }

    fn entry(id: &str, ticked: bool, required: bool) -> Entry {
        Entry { id: id.into(), name: id.into(), act: Act::Add, ticked, required, possible: Ok(()), line: String::new(), changes: vec![], standing: None }
    }

    #[test]
    fn quis_itself_goes_with_the_others() {
        assert_eq!(chosen(&[entry("quis", true, true), entry("codex", true, false)]), ["quis", "codex"]);
        assert!(chosen(&[entry("quis", true, true), entry("codex", false, false)]).is_empty());
        assert_eq!(chosen(&[entry("quis", true, true)]), ["quis"]);
    }
}
