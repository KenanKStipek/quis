//! `quis team`: this computer in its person's team ([`crate::team`]). It shows what holds and who set it, and adds this
//! computer to a team or takes it out. The team can only make quis stricter here.
//!
//! **Only a person's yes counts:** joining shows what the team asks for and sees, and wants it; an AI agent's is nobody's
//! (as for `quis setup`), and in Claude Code the plugin's hook asks before `join`, `leave`, `off` and `numbers`.
//!
//! With `--json`, one line for a program (`conformance/aam/team.json`, `commands`).

use std::time::Duration;

use aam_core::team::PiiKind;
use serde_json::{json, Value};

use super::guided::{a_person_agrees, agent, agreed, an_agent_runs, an_agent_says, ask, at_a_terminal, say_line};
use crate::config::{Config, Overrides};
use crate::team::gate::{Answer, Gate};
use crate::team::says::{self, Say};
use crate::team::store::{by_sudo, key_ok, Folder, Joined, NotWritten, Standing, State, NOT_TOLD};
use crate::team::view::{self, View, ENGINE_PROTOCOL};
use crate::team::{code_or_command, document, keys, sync, typed_name};

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
    /// One line of JSON, for programs.
    #[arg(long)]
    pub json: bool,
    #[command(subcommand)]
    pub action: Option<Action>,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Action {
    /// Add this computer to your team, with a code from the console. Shows what the team asks for and sees, and asks you.
    Join {
        /// The code, as the console shows it. Left out, quis asks for it.
        code: Option<String>,
        /// What your team's admin sees this computer as. Left out, quis asks for it.
        #[arg(long, value_name = "NAME", value_parser = name)]
        name: Option<String>,
        /// Show what the team asks for, and join nothing.
        #[arg(long, conflicts_with_all = ["yes", "name"])]
        plan: bool,
        /// Agree without being asked.
        #[arg(long)]
        yes: bool,
        /// One line of JSON, for programs (with --plan or --yes).
        #[arg(long)]
        json: bool,
    },
    /// Take this computer out of your team. Its guardrails and words are deleted here.
    Leave {
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// Stop masking one kind here, where your team leaves it to you: emails, phones, cards, social_security, birth_dates,
    /// passports_licenses, medical_tax or bank_accounts.
    Off {
        #[arg(value_parser = kind)]
        kind: PiiKind,
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// Mask it again.
    On {
        #[arg(value_parser = kind)]
        kind: PiiKind,
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// Whether your team may have numbers from here: how many texts quis checked and how many things it
    /// caught, by kind, never the text itself.
    Numbers {
        #[arg(value_enum)]
        may: Switch,
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// For programs: the person has read what `say` holds under this id.
    #[command(hide = true)]
    Told { id: String },
    /// For programs that check prompts themselves (aam-pi): what they have to keep, in the versioned protocol.
    #[command(hide = true)]
    Engine {
        #[arg(long)]
        protocol: String,
    },
    /// Ask the team's gate now, if it is time to. A hook starts it.
    #[command(hide = true)]
    Sync {
        /// A person wants it.
        #[arg(long)]
        now: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Switch {
    On,
    Off,
}

fn kind(text: &str) -> Result<PiiKind, String> {
    PiiKind::parse(text).ok_or_else(|| format!("one of {}", PiiKind::ALL.map(PiiKind::id).join(", ")))
}

fn name(text: &str) -> Result<String, String> {
    typed_name(text).ok_or_else(|| "a name is one line of 1 to 64 characters, with a letter or a digit".into())
}

/// Why nothing was changed: a word for programs (`refused_codes`), and the reason for a person.
#[derive(Debug)]
pub struct Refused {
    code: &'static str,
    pub reason: String,
}

fn refused<T>(code: &'static str, reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused { code, reason: reason.into() })
}

/// Why the folder couldn't be changed: with what puts it right, where that is known.
fn cant(folder: &Folder) -> impl Fn(NotWritten) -> Refused + '_ {
    |why| {
        let reason = match folder.in_the_way() {
            Some(way) => format!("quis can't change what it keeps of your team. {}", way.says()),
            None => format!("quis can't change its folder for your team, {} ({}).", folder.path().display(), why.0),
        };
        Refused { code: "not_written", reason: reason.trim_end().into() }
    }
}

/// How long the status waits for news from the gate before it says what is here.
const NEWS: Duration = Duration::from_millis(2500);

pub fn exec(args: Args, overrides: &Overrides) -> i32 {
    let Some(folder) = Folder::of_this_user() else {
        eprintln!("quis: there is no folder for a team's guardrails (HOME is not set)");
        return super::EXIT_USAGE;
    };
    let Some(action) = args.action else { return status(&folder, args.json, overrides) };
    match action {
        Action::Join { code, name, plan, yes, json } => join(&folder, code, name, plan, yes, json),
        Action::Leave { json } => {
            if let Err(code) = person("quis team leave", json) {
                return code;
            }
            left(json, leave(&folder))
        }
        Action::Off { kind, json } => {
            if let Err(code) = person("quis team off", json) {
                return code;
            }
            let said = format!("{} go to the AI as you type them now. To mask them again: quis team on {}", says::capital(kind.name()), kind.id());
            end(json, turn_off(&folder, kind, overrides).map(|changed| (changed, said.as_str())))
        }
        Action::On { kind, json } => {
            let said = format!("{} are masked here again.", says::capital(kind.name()));
            end(json, turn(&folder, |joined, _| Ok(retain(&mut joined.off, |k| k != kind.id()))).map(|changed| (changed, said.as_str())))
        }
        Action::Numbers { may, json } => {
            if let Err(code) = person("quis team numbers", json) {
                return code;
            }
            let on = may == Switch::On;
            let done = numbers(&folder, on);
            let said = if on { "Your team may have numbers from here, from tomorrow on." } else { "Your team gets no numbers from here any more. Nobody there is told that you said no." };
            let changed = matches!(done, Ok(true));
            let code = end(json, done.map(|changed| (changed, said)));
            if changed && on && !json {
                // The sentence is what it is about: now it was read.
                tell_of_the_team(&folder, |s| s.id == says::NUMBERS_ID);
            }
            code
        }
        Action::Told { id } => {
            if let Some(why) = an_agent_says("quis team") {
                return end(true, refused("agent", why));
            }
            let changed = folder.change_state(|state, standing| state.told(&id, sync::now(), standing.joined(), standing.document()));
            end(true, changed.map(|c| (c.unwrap_or(false), "")).map_err(cant(&folder)))
        }
        Action::Engine { protocol } => {
            if protocol != ENGINE_PROTOCOL {
                eprintln!("quis: team engine speaks {ENGINE_PROTOCOL} only");
                return super::EXIT_USAGE;
            }
            sync::start_and_wait(overrides, sync::By::Itself, NEWS);
            folder.sweep();
            print(&View::read(&folder, overrides).engine_json().to_string())
        }
        Action::Sync { now } => {
            sync::round(&folder, overrides, if now { sync::By::Person } else { sync::By::Itself });
            super::EXIT_ALLOW
        }
    }
}

/// Where an AI agent runs this, a person has to agree: `Err` is the exit code, once that was said.
fn person(command: &str, json: bool) -> Result<(), i32> {
    if !json {
        return a_person_agrees(command, false);
    }
    an_agent_runs(command).map_or(Ok(()), |why| Err(end(true, refused("agent", why))))
}

fn print(text: &str) -> i32 {
    use std::io::Write;
    match writeln!(std::io::stdout().lock(), "{text}") {
        Ok(()) => super::EXIT_ALLOW,
        Err(_) => super::EXIT_OUTPUT,
    }
}

fn tell(text: &str) {
    say_line(&mut std::io::stdout().lock(), text);
}

/// Say that this computer is in no team any more, and what the person has to know of what is left of it.
fn left(json: bool, done: Result<Vec<String>, Refused>) -> i32 {
    match done {
        Ok(notes) if json && !notes.is_empty() => print(&json!({"v": 1, "ok": true, "changed": true, "note": notes.join(" ")}).to_string()),
        Ok(notes) => {
            let said = ["This computer is in no team any more. The team's guardrails and words are deleted here, and quis goes on with your own settings.".to_string()];
            end(json, Ok((true, &said.into_iter().chain(notes).collect::<Vec<_>>().join("\n"))))
        }
        Err(why) => end(json, Err(why)),
    }
}

/// Say how a command came out, and its exit code. `Ok`: whether something was changed, and that in words.
fn end(json: bool, done: Result<(bool, &str), Refused>) -> i32 {
    match (done, json) {
        (Ok((changed, _)), true) => print(&json!({"v": 1, "ok": true, "changed": changed}).to_string()),
        (Ok((true, said)), false) => print(said),
        (Ok((false, _)), false) => print("It was like that already. Nothing was changed."),
        (Err(why), json) => {
            if json {
                print(&json!({"v": 1, "ok": false, "code": why.code, "reason": why.reason}).to_string());
            } else {
                eprintln!("quis: {}", why.reason);
            }
            match why.code {
                "not_written" => super::EXIT_INTERNAL,
                "unreachable" => i32::from(quis_cli::exit::NETWORK),
                _ => super::EXIT_USAGE,
            }
        }
    }
}

// ---- how it stands ------------------------------------------------------------------------------------

fn status(folder: &Folder, json: bool, overrides: &Overrides) -> i32 {
    sync::start_and_wait(overrides, if json { sync::By::Itself } else { sync::By::Person }, NEWS);
    folder.sweep();
    let view = View::read(folder, overrides);
    if json {
        return print(&view.json().to_string());
    }
    let code = print(&view.words());
    tell_of_the_team(folder, |_| true);
    code
}

/// Say what the person hasn't read yet, and note that they have: where they sit at the terminal themselves. What an AI agent
/// or a file gets, nobody has read.
pub fn tell_of_the_team(folder: &Folder, which: impl Fn(&Say) -> bool) {
    folder.sweep();
    let standing = folder.standing();
    let say: Vec<Say> = folder.state().to_say(standing.joined(), standing.document()).into_iter().filter(which).collect();
    say.iter().for_each(|s| tell(&format!("\n{}", s.text)));
    if agent().is_none() && at_a_terminal() {
        view::told(&say.into_iter().map(|s| s.id).collect::<Vec<_>>());
    }
}

// ---- joining and leaving ------------------------------------------------------------------------------

const JOIN: &str = "quis team join";

fn join(folder: &Folder, code: Option<String>, name: Option<String>, plan: bool, yes: bool, json: bool) -> i32 {
    if json && !plan && !yes {
        eprintln!("quis: --json goes with --plan or --yes");
        return super::EXIT_USAGE;
    }
    // Before anything is asked of anybody: a yes that doesn't count.
    if !plan {
        if json {
            if let Some(agent) = agent() {
                return end(true, refused("agent", super::guided::only_a_person(agent, JOIN)));
            }
        } else if let Err(code) = agreed(JOIN, false) {
            return code;
        }
    }
    match joining(folder, code, name, plan, yes, json) {
        Ok(code) => code,
        Err(why) => end(json, Err(why)),
    }
}

/// The gate that `quis login` or `QUIS_API_URL` name, else ours.
fn gate_url() -> Result<String, Refused> {
    let env = |name: &str| std::env::var(name).ok();
    let flags = quis_cli::config::Flags { api_url: None, policy: None };
    let url = quis_cli::config::load(&flags, &env).map(|r| r.api_url).map_err(|_| Refused { code: "unreachable", reason: "quis can't read which cloud to ask (~/.config/quis/credentials).".into() })?;
    if crate::config::remote_url_ok(&url) { Ok(url) } else { refused("unreachable", "The address of the cloud must be https:// (QUIS_API_URL, or the one of quis login).") }
}

fn joining(folder: &Folder, code: Option<String>, name: Option<String>, plan: bool, yes: bool, json: bool) -> Result<i32, Refused> {
    if !matches!(folder.standing(), Standing::NoTeam) {
        return refused("already_joined", "This computer is in a team already. To change to another, run quis team leave first.");
    }
    if !folder.is_everybodys() {
        return refused(
            "cant_join",
            "Your shell keeps settings in another folder than ~/.config (XDG_CONFIG_HOME), and programs that start without that, such as Codex's service, wouldn't follow your team. \
             Take XDG_CONFIG_HOME out of your shell's settings, open a new terminal, and try again.",
        );
    }
    if !keys::any() {
        return refused("cant_join", says::NONE_TO_JOIN);
    }
    if by_sudo() && !plan {
        return refused("cant_join", "This needs no administrator: run quis team join as yourself, without sudo.");
    }
    let asks = !json && !yes && at_a_terminal();
    let typed = match code {
        Some(code) => code,
        None if asks => ask("The code from the console:").unwrap_or_default(),
        None => return refused("invalid_code", "Give the code from the console: quis team join CODE"),
    };
    let Some(code) = code_or_command(&typed) else {
        return refused("invalid_code", "That isn't a code: it has ten letters and digits, like 7K3QX-9MZ2T.");
    };
    let url = gate_url()?;
    let gate = Gate::new(&url);
    let answer = gate.preview(&code);
    let Some(asked) = Asked::read(&answer) else { return Err(why_not(&answer)) };
    let elsewhere = (!quis_cli::config::same_url(&url, quis_cli::config::DEFAULT_API_URL)).then_some(url.as_str());
    if plan && json {
        return Ok(print(&asked.json(elsewhere).to_string()));
    }
    if !json {
        if let Some(url) = elsewhere {
            tell(&format!("Asked at {url}, not at our cloud. If you don't know that address, don't join.\n"));
        }
        tell(&asked.words());
    }
    if plan {
        tell("\nNothing was changed.");
        return Ok(super::EXIT_ALLOW);
    }
    let name = match name {
        Some(name) => name,
        None if asks => {
            tell("\nYour admin sees this computer by a name that you give it. quis sends nothing else about the machine itself.");
            match typed_name(&asked_as_typed("Its name:")) {
                Some(name) => name,
                None => {
                    tell("A name is one line of 1 to 64 characters, with a letter or a digit. Nothing was changed.");
                    return Ok(super::EXIT_USAGE);
                }
            }
        }
        None => {
            eprintln!("quis: --name is missing: what your team's admin sees this computer as");
            return Ok(super::EXIT_USAGE);
        }
    };
    if !yes {
        if !at_a_terminal() {
            tell("\nNothing was changed. Run it in a terminal to be asked, or with --yes.");
            return Ok(super::EXIT_ALLOW);
        }
        if !matches!(ask("\nAdd this computer to the team? y for yes:").as_deref(), Some("y" | "yes")) {
            tell("Nothing was changed.");
            return Ok(super::EXIT_ALLOW);
        }
    }
    // Whether it can be kept is known before the code is used up.
    let notes = folder.put_right().map_err(cant(folder))?;
    folder.make().and_then(|held| held.takes_a_file()).map_err(cant(folder)).inspect_err(|_| drop(std::fs::remove_dir(folder.path())))?;
    let answer = gate.join(&code, &name);
    if answer.status != Some(201) {
        let _ = std::fs::remove_dir(folder.path());
        return Err(why_not(&answer));
    }
    // The person has read that the team sees numbers, if that was asked for then.
    let done = keep(folder, &answer, &name, &url, asked.numbers && !yes, yes);
    if let (Err(_), Some(key)) = (&done, answer.body["key"].as_str().filter(|k| key_ok(k))) {
        // It isn't in the team, so the team shouldn't have it.
        gate.leave(key);
    }
    if done.is_err() {
        // Only an empty folder goes.
        let _ = std::fs::remove_dir(folder.path());
    }
    done?;
    if json {
        return Ok(end(true, Ok((true, ""))));
    }
    notes.iter().for_each(|note| tell(note));
    tell("This computer is in your team now. What runs already follows within five minutes. quis team shows what holds.");
    Ok(super::EXIT_ALLOW)
}

/// A line as it was typed.
fn asked_as_typed(question: &str) -> String {
    use std::io::Write;
    print!("{question} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    line
}

/// Keep what the gate gave: the key, and guardrails that verify.
fn keep(folder: &Folder, answer: &Answer, name: &str, url: &str, read_of_numbers: bool, unasked: bool) -> Result<(), Refused> {
    let body = &answer.body;
    let odd = || Refused { code: "unreachable", reason: "The cloud's answer isn't one quis can use, so this computer isn't in the team. Try again with a new code.".into() };
    let id = body["computer_id"].as_str().filter(|id| (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).ok_or_else(odd)?;
    let key = body["key"].as_str().filter(|k| key_ok(k)).ok_or_else(odd)?;
    let now = sync::now();
    let gate_now = answer.date.unwrap_or(now);
    let guardrails = document::open(&body["guardrails"]).and_then(|d| document::in_time(&d, gate_now.saturating_mul(1000)).map(|()| d)).map_err(|why| match why.needs_an_update() {
        true => Refused { code: "cant_join", reason: "Your team's guardrails need a newer quis. Update quis, then join with a new code.".into() },
        false => odd(),
    })?;
    let today = aam_activity::time::day(gate_now);
    let mut joined = Joined::new(id, &guardrails.team, name, url, &today);
    joined.numbers = true;
    let state = State { unasked, heard_at: Some(aam_activity::time::text(now)), told_on: (read_of_numbers && guardrails.numbers).then(|| today.clone()), ..State::default() };
    let held = folder.make().map_err(cant(folder))?;
    if !matches!(held.standing(), Standing::NoTeam) {
        return refused("already_joined", "This computer was added to a team meanwhile.");
    }
    if let Err(why) = held.write_all(key, &document::copy_of(&body["guardrails"]), &state, &joined) {
        let _ = held.clear(None);
        return Err(cant(folder)(why));
    }
    Ok(())
}

/// What the team behind a code asks for.
struct Asked {
    kinds: Vec<PiiKind>,
    hold: bool,
    words: u64,
    numbers: bool,
}

impl Asked {
    fn read(answer: &Answer) -> Option<Asked> {
        let body = (answer.status == Some(200)).then_some(&answer.body)?;
        let ids: Vec<String> = body["pii"].as_array()?.iter().map(|k| k.as_str().map(str::to_string)).collect::<Option<_>>()?;
        Some(Asked { kinds: says::kinds(&ids), hold: body["hold_when_failing"].as_bool()?, words: body["words"].as_u64()?, numbers: body["numbers"].as_bool()? })
    }

    /// `elsewhere`: the address that was asked, where it isn't our cloud's.
    fn json(&self, elsewhere: Option<&str>) -> Value {
        json!({"v": 1, "ok": true, "pii": says::ids(&self.kinds), "hold_when_failing": self.hold, "words": self.words, "numbers": self.numbers, "say": self.numbers.then_some(says::NUMBERS), "cloud": elsewhere})
    }

    fn words(&self) -> String {
        let mut lines = vec!["Your team's guardrails can only make quis stricter on this computer. They ask for this:".to_string()];
        lines.push("  API keys, secrets and known attack phrases are always caught.".into());
        let free: Vec<PiiKind> = PiiKind::ALL.into_iter().filter(|k| !self.kinds.contains(k)).collect();
        if !self.kinds.is_empty() {
            lines.push(format!("  Always masked: {}.", says::listed(&self.kinds)));
        }
        if !free.is_empty() {
            let one = free.iter().find(|k| k.id() == "phones").unwrap_or(&free[0]);
            lines.push(format!("  Yours to decide, and masked until you turn them off: {}.", says::listed(&free)));
            lines.push(format!("    To let one of them through: quis team off {}", one.id()));
        }
        if self.hold {
            lines.push("  When a check fails, nothing is sent.".into());
        }
        if self.words > 0 {
            lines.push(format!("  {} of the team's own {} masked. They are kept on this computer.", self.words, if self.words == 1 { "words is" } else { "words are" }));
        }
        lines.push("\nYour admin sees of this computer:".into());
        lines.push("  that it is yours, its name, the day it joined, and quis's version;".into());
        lines.push("  whether it follows the newest guardrails;".into());
        lines.push("  whether quis is on, off in some folders (never which), paused, or can't check;".into());
        lines.push("  whether it was used lately or longer ago.".into());
        lines.push("  That it joins or leaves, your admin sees at once, with the time. All the rest they see as it was when the last day ended (midnight UTC), never live.".into());
        lines.push("  Somebody who looks every day can still find out in which weeks you used quis, and on some of the days. What you type, they never see.".into());
        lines.push(if self.numbers { format!("  {}", says::NUMBERS) } else { "  No numbers: your team hasn't turned them on. If it does, quis tells you first.".into() });
        lines.push("\nYou can leave at any time: quis team leave.".into());
        lines.join("\n")
    }
}

/// Why the gate didn't let this computer in.
fn why_not(answer: &Answer) -> Refused {
    let (code, reason) = match (answer.status, answer.code()) {
        (Some(404), Some("invalid_code")) => ("invalid_code", "That code doesn't work: it was used, or it is more than 10 minutes old. Get a new one in the console.".to_string()),
        (Some(402), Some("plan_required" | "hosted_paused")) => ("no_plan", "Your team has no plan, so no computer can join it.".into()),
        (Some(409), Some("too_many_computers")) => ("too_many_computers", answer.body["error"].as_str().map(plain).filter(|t| !t.is_empty()).unwrap_or_else(|| "Your team has as many computers as it can have.".into())),
        (Some(429 | 503), _) => {
            let wait = answer.retry_after.map_or("in a minute".to_string(), |s| if s > 90 { format!("in {} minutes", s.div_ceil(60)) } else { format!("in {s} seconds") });
            ("unreachable", format!("Our cloud is busy. Try again {wait}."))
        }
        _ => ("unreachable", "Our cloud didn't answer as it should. Check your network, then try again.".into()),
    };
    Refused { code, reason }
}

/// A sentence of the gate's own, as far as a terminal should have it.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Delete what quis has of the team, then tell the gate. Whether the call gets through changes nothing here. What the person
/// has to know all the same.
pub fn leave(folder: &Folder) -> Result<Vec<String>, Refused> {
    if matches!(folder.standing(), Standing::NoTeam) {
        return not_joined();
    }
    let mut notes = folder.put_right().map_err(cant(folder))?;
    let mut to = None;
    if folder.path().exists() {
        let held = folder.hold().map_err(cant(folder))?;
        // Neither is there where others could have written it.
        to = held.standing().joined().map(|j| j.url.clone()).zip(held.key());
        held.clear(None).map_err(cant(folder))?;
    } else {
        folder.remove();
    }
    match to {
        None => notes.push(NOT_TOLD.into()),
        Some((url, key)) => {
            if !Gate::new(&url).leave(&key) {
                notes.push("Our cloud didn't answer, so your admin still sees this computer until they remove it.".into());
            }
        }
    }
    Ok(notes)
}

// ---- what is a person's to choose ---------------------------------------------------------------------

fn not_joined<T>() -> Result<T, Refused> {
    refused("not_joined", "This computer is in no team.")
}

/// Whether `keep` let something go.
fn retain(all: &mut Vec<String>, keep: impl Fn(&str) -> bool) -> bool {
    let before = all.len();
    all.retain(|k| keep(k));
    all.len() < before
}

/// Change what the person chose here. `change` says whether it did.
fn turn(folder: &Folder, change: impl FnOnce(&mut Joined, &Standing) -> Result<bool, Refused>) -> Result<bool, Refused> {
    if matches!(folder.standing(), Standing::NoTeam) {
        return not_joined();
    }
    let held = folder.hold().map_err(cant(folder))?;
    let standing = held.standing();
    let Some(mut joined) = standing.joined().cloned() else { return refused("not_written", "quis can't read what it has of your team here. quis team says what to do.") };
    let changed = change(&mut joined, &standing)?;
    if changed {
        held.write_joined(&joined).map_err(cant(folder))?;
    }
    Ok(changed)
}

fn turn_off(folder: &Folder, kind: PiiKind, overrides: &Overrides) -> Result<bool, Refused> {
    let hybrid = Config::load(overrides).is_ok_and(|c| c.remote_url.is_some());
    turn(folder, |joined, standing| {
        let Some(document) = standing.document() else { return refused("not_written", "quis can't read your team's guardrails here. quis team says what to do.") };
        if document.rules.pii.contains(&kind) {
            return refused("yours_no_more", format!("Your team has {} on for everyone.", kind.name()));
        }
        if hybrid {
            return refused("hybrid", format!("quis sends its checks to our cloud too (remote.url), and then all personal data stays masked: {} too.", kind.name()));
        }
        if joined.off.iter().any(|k| k == kind.id()) {
            return Ok(false);
        }
        let mut off = joined.off();
        off.push(kind);
        joined.off = says::ids(&PiiKind::ALL.into_iter().filter(|k| off.contains(k)).collect::<Vec<_>>());
        Ok(true)
    })
}

/// Whether numbers may go from here. What was counted while they might not never does: the person is told anew, and only the
/// days after that count.
fn numbers(folder: &Folder, on: bool) -> Result<bool, Refused> {
    let standing = folder.standing();
    if matches!(standing, Standing::NoTeam) {
        return not_joined();
    }
    if on && standing.joined().is_some_and(|j| !j.numbers) {
        folder.change_state(|state, _| state.told_on = None).map_err(cant(folder))?;
    }
    turn(folder, |joined, _| Ok(std::mem::replace(&mut joined.numbers, on) != on))
}
