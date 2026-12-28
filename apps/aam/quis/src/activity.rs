//! What quis counts about its own work on this machine (`aam_activity`): the sidecar, the hooks and
//! the proxy tell it what they did, by count and type, and `quis activity` and the desktop app show
//! it. Never text, a value, a name or a path; deleted after 30 days.
//!
//! - **On by default** for Claude Code (the sidecar, the hooks), and for Codex and Claude Code through
//!   `quis proxy` and `quis run`. The gateway never records, nor do `quis judge` and `quis pipe`.
//! - **Off:** `activity.local: false` in the config: what is there then goes. `QUIS_ACTIVITY=0` speaks for one
//!   process, which counts nothing; the counts of the others stay.
//! - **Kept 30 days:** every start of a sidecar, a hook, the proxy or `quis run` deletes the days that
//!   are over ([`tidy`]), whether this process records or not, and when quis is paused.
//! - **Where:** `aam_activity::sys::dir` (`QUIS_ACTIVITY_DIR` moves it).
//! - Recording never slows, blocks or fails a judgment: a note is a short lock, and every disk error
//!   is silent.
//! - **Test seam (debug builds only):** as judgment memory's: with `HOME` the user database's home and
//!   no directory set, nothing is recorded.

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aam_activity::format::{Blocked, Call, Cut, Failing, HeldBack, Kind, Place, Prompts, Stopped, Tool};
use aam_activity::sys::Files;
use aam_activity::{record, sys, time, Lasting, Note, Recorder};
use aam_core::tally::{self, Tally, TallySink};
use aam_core::SessionKey;

use crate::config::{Config, Overrides};

/// Whether quis records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Setting {
    On,
    /// The config says so.
    Off,
    /// `QUIS_ACTIVITY` turns it off for this process alone: what others counted isn't its to delete.
    NotHere,
    /// The configuration can't be used, and may say so: nothing is recorded, and what is there stays
    /// until its days are over.
    Unsure,
}

/// What this process's configuration says, set when it is loaded.
static CONFIGURED: OnceLock<Setting> = OnceLock::new();
/// Whether prompts pass that the hosted gate doesn't check, as this process is set now: a team's guardrails can change it
/// while it runs. 0: no configuration was read.
static WITHOUT_GATE: AtomicU8 = AtomicU8::new(0);
/// This process's recorder, started at most once.
static RECORDER: OnceLock<Option<Recorder>> = OnceLock::new();
/// Tells this process's conversations apart, in memory only.
static CONVERSATIONS: AtomicU64 = AtomicU64::new(1);

/// The longest a hook stays after its answer to write what it did, and a start waits for old days to go
/// (both take well under a millisecond; what a stuck disk doesn't let finish, the next start does).
const WITHIN: Duration = Duration::from_millis(250);

/// Note the configuration's setting (the first configuration a process loads).
pub fn note_config(config: &Config) {
    let _ = CONFIGURED.set(if config.activity_local { Setting::On } else { Setting::Off });
    prompts_without_gate(config.fail_mode);
}

/// `fail_mode` as it is in force now.
pub fn prompts_without_gate(fail_mode: aam_core::pipeline::FailMode) {
    WITHOUT_GATE.store(if fail_mode == aam_core::pipeline::FailMode::Open { 2 } else { 1 }, Ordering::Relaxed);
}

fn without_gate() -> Option<Prompts> {
    match WITHOUT_GATE.load(Ordering::Relaxed) {
        0 => None,
        1 => Some(Prompts::Refused),
        _ => Some(Prompts::Pass),
    }
}

/// Whether this process said that it can check nothing: it can again once the team's guardrails are back ([`crate::team`]).
static CHECKS_NOTHING: AtomicBool = AtomicBool::new(false);

/// The counts on this computer, for a team's report ([`crate::team::sync`]).
pub fn counts() -> Option<aam_activity::Folder> {
    place(&env).map(aam_activity::Folder::new)
}

/// Where this process may record; `None` when `QUIS_ACTIVITY` turns it off or there is no place for it.
pub fn dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if sys::switched_off(env) { None } else { place(env) }
}

/// Where the counts are, on or off.
fn place(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if cfg!(debug_assertions) && env(sys::DIR_ENV).is_none_or(|d| d.is_empty()) {
        let home = env("HOME").map(PathBuf::from);
        if home.is_none() || crate::config::passwd_home() == home {
            return None;
        }
    }
    sys::dir(env)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Whether quis counts on this machine now, for `quis activity`.
pub fn is_on(overrides: &Overrides) -> bool {
    setting(overrides) == Setting::On && dir(&env).is_some()
}

/// Whether quis records, by the environment and the configuration.
fn setting(overrides: &Overrides) -> Setting {
    let configured = *CONFIGURED.get_or_init(|| match Config::load(overrides) {
        Ok(config) if config.activity_local => Setting::On,
        Ok(_) => Setting::Off,
        Err(_) => match crate::config::file_path(overrides).map(std::fs::read) {
            None => Setting::On,
            Some(Ok(raw)) if says_off(&String::from_utf8_lossy(&raw)) => Setting::Unsure,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Setting::Unsure,
            Some(_) => Setting::On,
        },
    });
    if configured != Setting::Off && sys::switched_off(&env) { Setting::NotHere } else { configured }
}

/// Delete what is over: the days past their 30, and with counting off in the config all of it. At every start, before
/// anything is counted; it waits [`WITHIN`] at most, and every failure is silent.
pub fn tidy(overrides: &Overrides) {
    let Some(files) = place(&env).map(|dir| Files::new(&dir)) else { return };
    let setting = setting(overrides);
    record::within(WITHIN, move || delete(&files, setting));
}

fn delete(files: &Files, setting: Setting) {
    match setting {
        Setting::Off => files.forget(),
        Setting::On | Setting::NotHere | Setting::Unsure => files.sweep(time::now()),
    }
}

/// Whether the text of a config quis can't read turns recording off.
fn says_off(text: &str) -> bool {
    text.split("local").skip(1).any(|rest| {
        let rest = rest.trim_start_matches(['"', '\'', ' ', '\t']);
        rest.strip_prefix(':').is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("false"))
    })
}

/// Start this process's recorder, unless recording is off.
pub fn start(overrides: &Overrides, tool: Tool, lasting: Lasting) {
    RECORDER.get_or_init(|| if setting(overrides) == Setting::On { Recorder::start(&dir(&env)?, tool, lasting) } else { None });
}

fn recorder() -> Option<&'static Recorder> {
    RECORDER.get()?.as_ref()
}

/// Note what this process did in `conversation` of `tool`; nothing when it doesn't record.
pub fn note(conversation: u64, tool: Tool, notes: impl IntoIterator<Item = Note>) {
    if let Some(r) = recorder() {
        r.note(conversation, tool, notes);
    }
}

/// The process ends: the last lines, and its live file goes.
pub fn end() {
    if let Some(r) = recorder() {
        r.end(record::END_WITHIN);
    }
}

std::thread_local! {
    /// What the documents this thread judges now are.
    static DOCUMENTS: Cell<Place> = const { Cell::new(Place::ToolResult) };
}

/// While it lives, the documents this thread judges are `place`'s.
pub struct Documents(Place);

pub fn documents_are(place: Place) -> Documents {
    Documents(DOCUMENTS.with(|d| d.replace(place)))
}

impl Drop for Documents {
    fn drop(&mut self) {
        DOCUMENTS.with(|d| d.set(self.0));
    }
}

/// A session's sink for `tool`, which notes each of its requests; `None` when this process doesn't
/// record.
pub fn sink(tool: Tool, conversation: u64) -> Option<TallySink> {
    recorder()?;
    Some(Arc::new(move |t: Tally| {
        let mut notes = notes(&t, DOCUMENTS.with(Cell::get));
        if t.judged > 0 && CHECKS_NOTHING.swap(false, Ordering::Relaxed) {
            notes.insert(0, Note::Recovered);
        }
        if !notes.is_empty() {
            note(conversation, tool, notes);
        }
    }))
}

/// Which tool a proxy session's client is, by its key: none for one without a conversation id.
pub fn tool_of(key: &SessionKey) -> Option<Tool> {
    match key.session_id() {
        crate::server::DEFAULT_SESSION => None,
        id if id.starts_with("codex ") => Some(Tool::Codex),
        _ => Some(Tool::ClaudeCodeProxy),
    }
}

/// The proxy's sessions' sinks.
pub fn for_session(key: &SessionKey) -> Option<TallySink> {
    sink(tool_of(key)?, CONVERSATIONS.fetch_add(1, Ordering::Relaxed))
}

/// Judging fails with `signal`; `None` when only the one text did.
pub fn failing(signal: &str) -> Option<Note> {
    if signal == aam_core::pipeline::CONFIG_INVALID_SIGNAL {
        CHECKS_NOTHING.store(true, Ordering::Relaxed);
    }
    let why = Failing::of_signal(signal)?;
    let why = if why == Failing::Config && crate::team::refusing().is_some() { Failing::Team } else { why };
    Some(Note::Failing(why, fate(signal, without_gate())))
}

/// What becomes of prompts: under `fail_mode: open` (`without_gate`) some failures let them pass; with a config quis
/// can't use, or where a text may be the cause, every one is refused, whatever it says.
fn fate(signal: &str, without_gate: Option<Prompts>) -> Prompts {
    without_gate.filter(|_| Prompts::under_open(signal) == Prompts::Pass).unwrap_or(Prompts::Refused)
}

/// The proxy could not judge a request of `key`'s: `failing`, the signal when it can judge none.
pub fn not_judged(key: &SessionKey, failing: Option<&str>) {
    if let Some(tool) = tool_of(key) {
        note(0, tool, failing.and_then(self::failing).into_iter().chain([Note::Blocked(Blocked::NotJudged)]));
    }
}

/// A request's counts as notes.
fn notes(t: &Tally, documents: Place) -> Vec<Note> {
    let place = |p: tally::Place| match p {
        tally::Place::Prompt => Place::Prompt,
        tally::Place::Document => documents,
        tally::Place::Context => Place::Context,
        tally::Place::System => Place::System,
    };
    let mut out = Vec::new();
    if t.expired {
        out.push(Note::NewConversation);
    }
    if t.judged > 0 {
        out.push(Note::Judged { n: t.judged, hosted: t.hosted });
    }
    for ((p, category), n) in &t.masked {
        out.extend(Kind::of_category(category).map(|kind| Note::Masked { place: place(*p), kind, n: *n }));
    }
    for (p, signals) in &t.cut {
        out.extend(Cut::of_signals(signals).map(|kind| Note::Cut { place: place(*p), kind, n: 1 }));
    }
    if let Some(signals) = &t.tainted {
        out.push(Note::HeldBack(HeldBack::of_signals(signals).unwrap_or(HeldBack::Other)));
    }
    if t.literals {
        out.push(Note::HeldBack(HeldBack::PlaceholderWords));
    }
    for _ in 0..t.stopped {
        out.push(Note::Stopped { call: Call::Command, why: Stopped::Secret });
    }
    for _ in 0..t.kept_back {
        out.push(Note::Stopped { call: Call::Command, why: Stopped::KeptBack });
    }
    match t.hosted_failed {
        Some(signal) => out.extend(failing(signal)),
        None if t.hosted > 0 => out.push(Note::Recovered),
        None => {}
    }
    if let Some(signals) = &t.rejected {
        out.push(Note::Blocked(Blocked::of_signals(signals)));
    }
    out
}

/// What a shell hook did, written once its answer is given: as lines of the Claude Code process it
/// works for (its own process is gone in a moment). And what is over goes, as at every start ([`tidy`]).
pub fn hook_did(overrides: &Overrides, notes: Vec<Note>) {
    let Some(dir) = place(&env) else { return };
    let setting = setting(overrides);
    record::within(WITHIN, move || {
        if setting == Setting::On && !notes.is_empty() {
            let host = crate::stand_aside::claude_code_for_hook().unwrap_or_else(|| unsafe { libc::getppid() } as u32);
            if let Some(of) = sys::started(host).map(|start| (host, start)).or_else(sys::this_process) {
                record::once(&dir, of, Tool::ClaudeCode, notes);
            }
        }
        delete(&Files::new(&dir), setting);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn what_becomes_of_prompts_while_judging_fails() {
        for (signal, open) in [("config.invalid", Prompts::Refused), ("hosted.invalid", Prompts::Refused), ("hosted.timeout", Prompts::Pass)] {
            assert_eq!(fate(signal, Some(Prompts::Pass)), open, "{signal}");
            assert_eq!([fate(signal, Some(Prompts::Refused)), fate(signal, None)], [Prompts::Refused; 2]);
        }
        // Both lists of what open passes after are one: the pipeline's and what the counts say.
        for e in aam_core::hosted::HostedError::ALL {
            assert_eq!(Prompts::under_open(e.signal()) == Prompts::Pass, e.open_passes(), "{e:?}");
        }
    }

    #[test]
    fn a_requests_counts_as_notes() {
        let t = Tally {
            judged: 5,
            hosted: 2,
            masked: BTreeMap::from([
                ((tally::Place::Prompt, "SECRET".into()), 1),
                ((tally::Place::Document, "CODENAME".into()), 2),
                ((tally::Place::Document, "FLAGGED".into()), 9),
                ((tally::Place::Context, "EMAIL".into()), 3),
                ((tally::Place::System, "IBAN".into()), 4),
            ]),
            cut: vec![(tally::Place::Document, vec!["pattern.role_swap".into()])],
            tainted: Some(vec!["structural.comment_smuggling".into()]),
            literals: true,
            stopped: 1,
            kept_back: 1,
            expired: true,
            rejected: Some(vec!["pattern.role_swap".into()]),
            hosted_failed: None,
        };
        let masked = |place, kind, n| Note::Masked { place, kind, n };
        assert_eq!(
            notes(&t, Place::ToolResult),
            [
                Note::NewConversation,
                Note::Judged { n: 5, hosted: 2 },
                masked(Place::Prompt, Kind::Secret, 1),
                masked(Place::ToolResult, Kind::Custom, 2),
                masked(Place::Context, Kind::Email, 3),
                masked(Place::System, Kind::Iban, 4),
                Note::Cut { place: Place::ToolResult, kind: Cut::Pattern, n: 1 },
                Note::HeldBack(HeldBack::HiddenComment),
                Note::HeldBack(HeldBack::PlaceholderWords),
                Note::Stopped { call: Call::Command, why: Stopped::Secret },
                Note::Stopped { call: Call::Command, why: Stopped::KeptBack },
                Note::Recovered,
                Note::Blocked(Blocked::Attack),
            ]
        );
        assert_eq!(notes(&Tally::default(), Place::ToolResult), []);
        let failed = |signal| notes(&Tally { judged: 1, hosted_failed: Some(signal), ..Tally::default() }, Place::Context);
        assert_eq!(failed("hosted.paused"), [Note::Judged { n: 1, hosted: 0 }, Note::Failing(Failing::NoPlan, Prompts::Refused)]);
        assert_eq!(failed("hosted.too_large"), [Note::Judged { n: 1, hosted: 0 }], "one text, not judging");
    }

    #[test]
    fn documents_are_what_the_op_says_and_only_meanwhile() {
        let now = || DOCUMENTS.with(Cell::get);
        {
            let _outer = documents_are(Place::Context);
            {
                let _inner = documents_are(Place::ToolResult);
                assert_eq!(now(), Place::ToolResult);
            }
            assert_eq!(now(), Place::Context);
        }
        assert_eq!(now(), Place::ToolResult);
    }

    #[test]
    fn a_config_that_can_not_be_read_may_still_turn_it_off() {
        for off in ["activity:\n  local: false\nx: [", "activity: {local: false}", "activity: { \"local\" :  False }", "local:\tfalse"] {
            assert!(says_off(off), "{off}");
        }
        for on in ["", "activity:\n  local: true\n", "fail_mode: false", "locale: false", "# local, not false"] {
            assert!(!says_off(on), "{on}");
        }
    }

    #[test]
    fn whose_session_a_key_is() {
        let of = |id: &str| tool_of(&SessionKey::new("local", id));
        assert_eq!(of("codex 0198-aa"), Some(Tool::Codex));
        assert_eq!(of("3b1c-ff"), Some(Tool::ClaudeCodeProxy));
        assert_eq!(of(crate::server::DEFAULT_SESSION), None);
    }

    #[test]
    fn where_and_when_it_is_off() {
        let env = |pairs: &'static [(&'static str, &'static str)]| move |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string());
        assert_eq!(dir(&env(&[("HOME", "/tmp/h"), ("QUIS_ACTIVITY_DIR", "/tmp/a")])), Some("/tmp/a".into()));
        assert_eq!(dir(&env(&[("HOME", "/tmp/h"), ("QUIS_ACTIVITY_DIR", "/tmp/a"), ("QUIS_ACTIVITY", "0")])), None);
        assert!(dir(&env(&[("HOME", "/tmp/h")])).is_some());
        // A debug build never records in the real home unless told where.
        let home = crate::config::passwd_home().unwrap().display().to_string();
        assert_eq!(dir(&move |name: &str| (name == "HOME").then(|| home.clone())), if cfg!(debug_assertions) { None } else { sys::dir(&env_home) });
        fn env_home(name: &str) -> Option<String> {
            (name == "HOME").then(|| crate::config::passwd_home().unwrap().display().to_string())
        }
    }
}
