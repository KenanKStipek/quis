//! What these commands print: words for a person, or one JSON object a line for a program, which never has
//! to read words. The two say the same things at the same moments.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};

use super::check::{Outcome, Part};
use super::standing::{program_json, CopyStanding, Standing};

/// The format of the JSON lines.
const FORMAT: u32 = 1;

/// A line for a person, whoever still reads it: nobody there is no reason to stop. What a tool or a file says
/// is in it too, so nothing that a terminal would act on is passed on.
pub fn line(to: &mut dyn Write, text: &str) {
    step_goes();
    let _ = writeln!(to, "{}", plain(text)).and_then(|()| to.flush());
}

/// A step stands on the terminal's last line, and goes when anything else is written.
static STEP: AtomicBool = AtomicBool::new(false);
/// Back to the start of the line, and what stands there goes.
const GOES: &str = "\r\x1b[K";

fn step_goes() {
    if STEP.swap(false, Ordering::SeqCst) {
        let _ = write!(std::io::stdout(), "{GOES}").and_then(|()| std::io::stdout().flush());
    }
}

/// What quis does right now. On a terminal it is there only for as long as it takes; elsewhere it is a line like
/// any other.
pub fn step(text: &str) {
    use std::io::IsTerminal;
    let knows = std::env::var("TERM").is_ok_and(|t| !t.is_empty() && t != "dumb");
    if !knows || !std::io::stdout().is_terminal() || text.chars().count() >= columns() {
        return line(&mut std::io::stdout().lock(), text);
    }
    let _ = write!(std::io::stdout(), "{GOES}{}", plain(text)).and_then(|()| std::io::stdout().flush());
    STEP.store(true, Ordering::SeqCst);
}

/// How wide the terminal is. One that doesn't say it is as wide as they mostly are.
fn columns() -> usize {
    // SAFETY: a zeroed winsize is one, and the call writes it or fails.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0).then_some(size.ws_col)
    };
    size.filter(|c| *c > 0).map_or(80, usize::from)
}

/// `text` without control characters, line ends apart.
pub fn plain(text: &str) -> String {
    text.chars().filter(|c| *c == '\n' || !c.is_control()).collect()
}

/// How a tool came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// A test showed it.
    Protected,
    /// quis is in place, and the test couldn't show whether it works.
    NotTested,
    /// quis doesn't protect it, and was in place before.
    NotProtected,
    /// It didn't work, and everything of it is as it was.
    PutBack,
    /// It didn't work, and couldn't be put back whole.
    Failed,
    /// Done; there is nothing to test.
    Done,
    /// Taken out.
    Removed,
}

impl Ended {
    pub fn code(self) -> &'static str {
        match self {
            Ended::Protected => "protected",
            Ended::NotTested => "not_tested",
            Ended::NotProtected => "not_protected",
            Ended::PutBack => "put_back",
            Ended::Failed => "failed",
            Ended::Done => "done",
            Ended::Removed => "removed",
        }
    }

    pub fn good(self) -> bool {
        matches!(self, Ended::Protected | Ended::Done | Ended::Removed)
    }
}

pub struct Out {
    pub json: bool,
    /// Something didn't go well.
    pub bad: bool,
    /// The person has just read the list: what it said isn't said again.
    pub listed: bool,
}

impl Out {
    pub fn new(json: bool) -> Out {
        Out { json, bad: false, listed: false }
    }

    fn event(&self, name: &str, fields: Value) {
        let mut v = json!({"v": FORMAT, "event": name});
        if let (Some(v), Value::Object(fields)) = (v.as_object_mut(), fields) {
            v.extend(fields);
        }
        let mut stdout = std::io::stdout().lock();
        // An app reads each line as it comes; one that has gone away is not a reason to stop half way.
        let _ = writeln!(stdout, "{v}").and_then(|()| stdout.flush());
    }

    pub fn start(&self, command: &str, items: &[&str]) {
        if self.json {
            self.event("start", json!({"command": command, "items": items}));
        }
    }

    /// Something begins. `step` is a stable word: `quis`, `add`, `test`, `put_back`, `keep`, `swap`,
    /// `plugin`, `restart`, `remove`.
    pub fn step(&self, id: &str, name: &str, step: &str, text: &str) {
        if self.json {
            self.event("step", json!({"id": id, "name": name, "step": step, "text": text}));
        } else {
            self::step(&format!("{name}: {text} …"));
        }
    }

    /// How an item came out.
    pub fn result(&mut self, id: &str, name: &str, result: Ended, code: &str, text: &str, parts: &[Part]) {
        self.shown(id, name, result, code, text, parts, None);
    }

    /// The same for a tool that was tested, with its row: the places its test speaks for, and what is to be known of
    /// it all the same.
    #[allow(clippy::too_many_arguments)]
    pub fn shown(&mut self, id: &str, name: &str, result: Ended, code: &str, text: &str, parts: &[Part], row: Option<&Standing>) {
        self.bad |= !result.good();
        if self.json {
            let programs: Vec<Value> = parts
                .iter()
                .map(|p| {
                    let mut v = program_json(&p.program);
                    v["protected"] = p.outcome.as_ref().is_some_and(Outcome::protected).into();
                    v["code"] = p.outcome.as_ref().map_or("too_old", Outcome::code).into();
                    v
                })
                .collect();
            self.event("result", json!({"id": id, "name": name, "result": result.code(), "code": code, "text": text, "programs": programs, "covers": row.and_then(|r| r.covers.as_ref()), "note": row.and_then(|r| r.note.as_ref())}));
        } else {
            let mark = match result {
                r if r.good() => "✓",
                Ended::NotTested => "–",
                _ => "✗",
            };
            tell!("{mark} {name}: {text}");
        }
    }

    /// Something worth knowing.
    pub fn note(&self, code: &str, text: &str) {
        if self.json {
            self.event("note", json!({"code": code, "text": text}));
        } else if code == "own_pi" {
            tell!("– {text}");
        } else {
            tell!("{text}");
        }
    }

    /// What an uninstall leaves on the computer.
    pub fn leaves(&self, what: Vec<Value>) {
        self.event("leaves", json!({"items": what}));
    }

    /// The end: whether all went well, and what a person should still do.
    pub fn end(&self, restart: &[String], text: &str) -> i32 {
        self.end_with(restart, text, &[])
    }

    /// The same with what editors bring of their own: nothing that was done here changes how those stand, so they
    /// come last, and none has the mark of something that failed.
    pub fn end_with(&self, restart: &[String], text: &str, brought: &[CopyStanding]) -> i32 {
        if self.json {
            self.event("end", json!({"ok": !self.bad, "restart": restart, "text": text, "copies": brought.iter().map(CopyStanding::json).collect::<Vec<_>>()}));
        } else {
            step_goes();
            for last in [Some(text.to_string()), super::standing::of_editors(brought)].into_iter().flatten().filter(|t| !t.is_empty()) {
                tell!("\n{last}");
            }
        }
        if self.bad {
            super::super::EXIT_INTERNAL
        } else {
            super::super::EXIT_ALLOW
        }
    }
}

/// For a program: a command that did nothing, and why.
pub fn refused(command: &str, code: &str, why: &str) {
    Out::new(true).event("refused", json!({"command": command, "code": code, "text": why}));
}

/// A command that did nothing, and why.
pub fn fail(command: &str, json: bool, code: &str, why: &str) -> i32 {
    if json {
        refused(command, code, why);
    } else {
        tell_error!("{command}: {why}");
        tell_error!("Nothing was changed.");
    }
    super::super::EXIT_CONFIG
}

/// Whether `--yes` or `--apply` may stand for a person's yes. An AI agent that runs this can write them too,
/// so there the person is asked, at a terminal, and nobody else is believed. `Err`: the exit code, after it
/// was said.
pub fn agreed(command: &str, json: bool) -> Result<(), i32> {
    super::agent().map_or(Ok(()), |agent| agent_asks(agent, command, json))
}

/// The same, for the agent that is there.
pub fn agent_asks(agent: &str, command: &str, json: bool) -> Result<(), i32> {
    if json || !at_a_terminal() {
        return Err(fail(command, json, "agent", &super::only_a_person(agent, command)));
    }
    match ask(&format!("{agent} runs this for you. Do you want it? y for yes:")).as_deref() {
        Some("y" | "yes") => Ok(()),
        _ => {
            tell!("Nothing was changed.");
            Err(super::super::EXIT_CONFIG)
        }
    }
}

/// `1 folder`, `3 folders`.
pub fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What a test showed, for a person: what was seen, never the text itself, and what to do. `covers`: the
/// places it speaks for. `note`: what is to be known of the tool all the same. `quis`: what starts quis where it is said.
pub fn outcome(name: &str, quis: &str, outcome: &Outcome, covers: Option<&str>, note: Option<&str>) -> String {
    let places = covers.map(|c| format!(" {c}")).unwrap_or_default();
    let note = note.map(|n| format!(" {n}")).unwrap_or_default();
    match outcome {
        Outcome::Replaced => format!("protected{places}.{note}"),
        Outcome::Refused => format!("only what you type is protected{places}: a prompt with a secret isn't sent. In what {name} reads, nothing is replaced. The plugin's option mod is off, or this {name} is too old for it.{note}"),
        Outcome::NotCovered(which) => format!("not protected everywhere. {which}"),
        Outcome::WentOut => format!("not protected. A made-up key went out as it was typed: don't give {name} anything secret. Run {quis} setup once more, and if this stays, please report it."),
        Outcome::LetOut(why) => format!("not protected. {why}"),
        Outcome::StoodAside(why) => format!("not protected: {why}"),
        Outcome::Unreadable => format!("not protected. {name} sent something packed that quis can't have read, so it doesn't go through quis."),
        Outcome::GoesPast(to) => format!("not protected. {name} is set to use {to}, so what it sends goes past quis. Nothing was asked."),
        Outcome::NothingPasses(said) => format!("quis stops everything, so {name} can't be used: {}", sentence(said)),
        Outcome::WentPast(to) => format!("not protected. It went to {to} itself, past quis: don't give {name} anything secret."),
        Outcome::DidNotAsk(said, Some(to)) => format!("not tested: nothing of the test came through quis, and it asked for {to}. What came of it: {} Don't give {name} anything secret until a test shows ✓.", sentence(said)),
        Outcome::DidNotAsk(said, None) => format!("not tested: nothing of the test came through quis. {name} ended early, or it asked its model past quis. Don't give it anything secret until a test shows ✓. What came of it: {}", sentence(said)),
        Outcome::CantTest(why) => format!("not tested: {}", sentence(why)),
    }
}

/// Its first letter as one that begins a sentence.
pub fn capital(s: &str) -> String {
    let mut all = s.chars();
    all.next().map(|c| c.to_uppercase().chain(all).collect()).unwrap_or_default()
}

pub fn sentence(s: &str) -> String {
    let s = s.trim();
    if s.ends_with(['.', '!', '?']) {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// Ask on the terminal; the answer's first word, in lower case. `None`: the terminal has gone.
pub fn ask(question: &str) -> Option<String> {
    step_goes();
    let _ = write!(std::io::stdout(), "{} ", plain(question)).and_then(|()| std::io::stdout().flush());
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(n) if n > 0 => Some(line.trim().to_ascii_lowercase()),
        _ => None,
    }
}

/// Whether a person sits at it: only then is anything asked.
pub fn at_a_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_test_that_showed_it_says_protected() {
        for o in [Outcome::WentOut, Outcome::LetOut("x.".into()), Outcome::StoodAside("x.".into()), Outcome::Refused, Outcome::NotCovered("x.".into()), Outcome::GoesPast("x".into()), Outcome::WentPast("x".into()), Outcome::Unreadable, Outcome::NothingPasses("x".into()), Outcome::DidNotAsk("x".into(), None), Outcome::DidNotAsk("x".into(), Some("y".into())), Outcome::CantTest("x".into())] {
            let text = outcome("Codex", "quis", &o, Some("in your terminal"), None);
            assert!(!text.starts_with("protected") && text.ends_with('.'), "{text}");
        }
        assert!(outcome("Codex", "quis", &Outcome::Replaced, Some("in your terminal"), None).starts_with("protected in your terminal."));
        for r in [Ended::NotTested, Ended::NotProtected, Ended::PutBack, Ended::Failed] {
            assert!(!r.good() && r.code() != "protected");
        }
    }

    #[test]
    fn nothing_a_terminal_would_act_on_is_passed_on() {
        assert_eq!(plain("pi 1.11.0-\u{1b}[31mred\u{1b}[0m\r\n\u{9b}2J x\ty é"), "pi 1.11.0-[31mred[0m\n2J xy é");
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        line(&mut Gone, "nobody is there, and nothing happens");
    }

    #[test]
    fn counts_and_sentences() {
        assert_eq!((count(1, "folder"), count(0, "folder"), sentence("a "), sentence("b!")), ("1 folder".into(), "0 folders".into(), "a.".into(), "b!".into()));
    }
}
