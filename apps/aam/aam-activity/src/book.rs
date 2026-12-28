//! What one process has to write, as plain data: notes go in, lines and the live file's content come
//! out. No clock, no file and no thread of its own ([`crate::record`] has them), so that the
//! conformance vectors pin it byte for byte.
//!
//! `judged` and `masked` are added up per calendar minute. The others are written as they happen,
//! [`LINES_A_MINUTE`] a minute; what comes past those is added up too, with an `n`.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::format::{Blocked, Call, Cut, Failing, HeldBack, Kind, Place, Prompts, State, Stopped, Tool, LINES_A_MINUTE, LINE_BYTES, LINE_KINDS, MAX_COUNT, VERSION};
use crate::time;

/// The most lines kept for a disk that doesn't take them; past it the oldest go.
const MAX_WAITING: usize = 4096;

/// Something that happened, by count and type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// `n` texts were checked, `hosted` of them by the hosted gate too.
    Judged { n: u64, hosted: u64 },
    /// `n` new values of a kind were replaced by placeholders.
    Masked { place: Place, kind: Kind, n: u64 },
    /// Attack text was cut from `n` texts.
    Cut { place: Place, kind: Cut, n: u64 },
    /// A prompt was not sent.
    Blocked(Blocked),
    /// A tool call was not run.
    Stopped { call: Call, why: Stopped },
    /// Values stay out of this conversation's tool calls from now on (once a conversation).
    HeldBack(HeldBack),
    /// The conversation begins afresh: nothing is held back in it.
    NewConversation,
    /// Nothing can be judged, and what becomes of prompts. Said once, until the reason changes or judging works
    /// again.
    Failing(Failing, Prompts),
    /// Judging works. Said only after [`Note::Failing`].
    Recovered,
}

/// How long a process counts as a protected session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lasting {
    /// As long as it runs: it is one session's.
    Process,
    /// This many seconds after its last conversation's last request: one that serves many and runs on.
    Used(i64),
}

/// A finished line and the day it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// `YYYY-MM-DD`, UTC.
    pub day: String,
    /// With its newline.
    pub text: String,
}

#[derive(Default)]
struct Judged {
    at: i64,
    n: u64,
    hosted: u64,
}

struct Masked {
    at: i64,
    kinds: BTreeMap<Kind, u64>,
}

/// What a note past the minute's lines says, without its counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fields {
    Cut(Place),
    Blocked(Blocked),
    Stopped(Call, Stopped),
    HeldBack(HeldBack),
    Failing(Failing),
    Recovered(Failing),
}

struct Over {
    at: i64,
    tool: Tool,
    fields: Fields,
    n: u64,
    kinds: BTreeMap<Cut, u64>,
}

/// A conversation that holds values back, and when it was last used.
struct Held {
    why: HeldBack,
    used: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Protected,
    HeldBack(HeldBack),
    Failing(Failing, Prompts),
}

pub struct Book {
    tool: Tool,
    pid: u32,
    start: i64,
    lasting: Lasting,
    used: Option<i64>,
    minute: i64,
    judged: BTreeMap<Tool, Judged>,
    masked: BTreeMap<(Tool, Place), Masked>,
    written: u32,
    over: Vec<Over>,
    lines: std::collections::VecDeque<Line>,
    held: BTreeMap<u64, Held>,
    failing: Option<(Failing, Prompts)>,
    shown: Shown,
    since: i64,
    masked_all: BTreeMap<Kind, u64>,
    cut: u64,
    blocked: u64,
    stopped: u64,
    ended: bool,
}

fn add(to: &mut u64, n: u64) {
    *to = to.saturating_add(n).min(MAX_COUNT);
}

/// `{"A":1,"B":2}`, in the keys' order.
fn kinds_text<K: Copy>(kinds: &BTreeMap<K, u64>, name: fn(K) -> &'static str) -> String {
    let each: Vec<String> = kinds.iter().map(|(k, n)| format!("\"{}\":{n}", name(*k))).collect();
    format!("{{{}}}", each.join(","))
}

impl Book {
    /// The book of the process `pid` that began at `start`, opened at `at`.
    pub fn new(tool: Tool, pid: u32, start: i64, at: i64, lasting: Lasting) -> Book {
        Book {
            tool,
            pid,
            start,
            lasting,
            used: None,
            minute: at.div_euclid(60),
            judged: BTreeMap::new(),
            masked: BTreeMap::new(),
            written: 0,
            over: Vec::new(),
            lines: Default::default(),
            held: BTreeMap::new(),
            failing: None,
            shown: Shown::Protected,
            since: at,
            masked_all: BTreeMap::new(),
            cut: 0,
            blocked: 0,
            stopped: 0,
            ended: false,
        }
    }

    /// Note what happened at `at` in `conversation` (any number that tells this process's
    /// conversations apart: it is never written) of `tool`.
    pub fn note(&mut self, at: i64, conversation: u64, tool: Tool, note: Note) {
        self.turn(at);
        self.tool = tool;
        self.used = Some(at);
        if let Some(held) = self.held.get_mut(&conversation) {
            held.used = at;
        }
        match note {
            Note::Judged { n: 0, hosted: 0 } => {}
            Note::Judged { n, hosted } => {
                let sum = self.judged.entry(tool).or_insert_with(|| Judged { at, ..Judged::default() });
                add(&mut sum.n, n);
                add(&mut sum.hosted, hosted);
            }
            Note::Masked { n: 0, .. } | Note::Cut { n: 0, .. } => {}
            Note::Masked { place, kind, n } => {
                let sum = self.masked.entry((tool, place)).or_insert_with(|| Masked { at, kinds: BTreeMap::new() });
                add(sum.kinds.entry(kind).or_insert(0), n);
                add(self.masked_all.entry(kind).or_insert(0), n);
            }
            Note::Cut { place, kind, n } => {
                add(&mut self.cut, n);
                self.event(at, tool, Fields::Cut(place), Some((kind, n)));
            }
            Note::Blocked(why) => {
                add(&mut self.blocked, 1);
                self.event(at, tool, Fields::Blocked(why), None);
            }
            Note::Stopped { call, why } => {
                add(&mut self.stopped, 1);
                self.event(at, tool, Fields::Stopped(call, why), None);
            }
            Note::HeldBack(why) => {
                if let std::collections::btree_map::Entry::Vacant(e) = self.held.entry(conversation) {
                    e.insert(Held { why, used: at });
                    self.event(at, tool, Fields::HeldBack(why), None);
                }
            }
            Note::NewConversation => {
                self.held.remove(&conversation);
            }
            Note::Failing(why, prompts) => {
                let before = self.failing.replace((why, prompts));
                if before.is_none_or(|(before, _)| before != why) {
                    self.event(at, tool, Fields::Failing(why), None);
                }
            }
            Note::Recovered => {
                if let Some((why, _)) = self.failing.take() {
                    self.event(at, tool, Fields::Recovered(why), None);
                }
            }
        }
        self.show(at);
    }

    /// Time passed: a minute that is over is written, and what no conversation uses any more is let go.
    pub fn tick(&mut self, at: i64) {
        self.turn(at);
        self.show(at);
    }

    /// The process ends: what is added up is written, and the live file goes.
    pub fn end(&mut self, at: i64) {
        self.turn(at);
        self.close();
        self.ended = true;
    }

    /// The finished lines, in order, each once.
    pub fn take_lines(&mut self) -> Vec<Line> {
        self.lines.drain(..).collect()
    }

    /// Whether finished lines wait to be written.
    pub fn has_lines(&self) -> bool {
        !self.lines.is_empty()
    }

    /// Whether something is being added up, to be written when the minute is over.
    pub fn is_adding(&self) -> bool {
        !(self.judged.is_empty() && self.masked.is_empty() && self.over.is_empty())
    }

    /// Whether the live file may change with time alone ([`Lasting::Used`]).
    pub fn may_lapse(&self) -> bool {
        matches!(self.lasting, Lasting::Used(_))
    }

    /// The live file's content now; `None` when there is to be none.
    pub fn live(&self) -> Option<String> {
        if self.ended || !self.in_use() {
            return None;
        }
        let (state, why) = match self.shown {
            Shown::Protected => (State::Protected, None),
            Shown::HeldBack(why) => (State::HeldBack, Some(why.name())),
            Shown::Failing(why, _) => (State::Failing, Some(why.name())),
        };
        let prompts = if let Shown::Failing(_, p) = self.shown { format!("\"prompts\":\"{}\",", p.name()) } else { String::new() };
        let why = why.map_or("null".to_string(), |w| format!("\"{w}\""));
        Some(format!(
            "{{\"v\":{VERSION},\"pid\":{},\"start\":{},\"tool\":\"{}\",\"state\":\"{}\",\"why\":{why},{prompts}\"since\":\"{}\",\
             \"counts\":{{\"masked\":{},\"cut\":{},\"blocked\":{},\"stopped\":{}}}}}\n",
            self.pid,
            self.start,
            self.tool.name(),
            state.name(),
            time::text(self.since),
            kinds_text(&self.masked_all, Kind::name),
            self.cut,
            self.blocked,
            self.stopped,
        ))
    }

    /// Whether this process counts as a session: always, or while one of its conversations is in use.
    fn in_use(&self) -> bool {
        matches!(self.lasting, Lasting::Process) || self.used.is_some()
    }

    /// Close the minute when `at` is in another one (a clock set back too).
    fn turn(&mut self, at: i64) {
        let minute = at.div_euclid(60);
        if minute != self.minute {
            self.close();
            self.minute = minute;
        }
    }

    fn show(&mut self, at: i64) {
        if let Lasting::Used(seconds) = self.lasting {
            // A clock set back makes what was used look used in the future: that is no use either.
            let over = |used: i64| !(-1..=seconds).contains(&(at - used));
            self.held.retain(|_, h| !over(h.used));
            if self.used.is_some_and(over) {
                self.used = None;
                self.failing = None;
            }
        }
        let shown = match (self.failing, self.held.values().max_by_key(|h| h.used)) {
            (Some((why, prompts)), _) => Shown::Failing(why, prompts),
            (None, Some(held)) => Shown::HeldBack(held.why),
            (None, None) => Shown::Protected,
        };
        if shown != self.shown {
            self.shown = shown;
            self.since = at;
        }
    }

    fn event(&mut self, at: i64, tool: Tool, fields: Fields, cut: Option<(Cut, u64)>) {
        let kinds: BTreeMap<Cut, u64> = cut.into_iter().map(|(kind, n)| (kind, n.min(MAX_COUNT))).collect();
        if self.written < LINES_A_MINUTE {
            self.written += 1;
            self.write(at, tool, &fields.text(&kinds, 1));
            return;
        }
        let entry = match self.over.iter_mut().find(|o| o.tool == tool && o.fields == fields) {
            Some(entry) => entry,
            None => {
                self.over.push(Over { at, tool, fields, n: 0, kinds: BTreeMap::new() });
                self.over.last_mut().expect("just pushed")
            }
        };
        add(&mut entry.n, 1);
        for (kind, n) in kinds {
            add(entry.kinds.entry(kind).or_insert(0), n);
        }
    }

    /// Write what the minute added up: what was judged, what was masked by place, then the rest.
    fn close(&mut self) {
        for (tool, j) in std::mem::take(&mut self.judged) {
            self.write(j.at, tool, &format!("\"judged\",\"n\":{},\"n_hosted\":{}", j.n, j.hosted));
        }
        for ((tool, place), m) in std::mem::take(&mut self.masked) {
            // A line for every few kinds: all of them at once would be longer than a line may be.
            let mut kinds = m.kinds.into_iter().peekable();
            while kinds.peek().is_some() {
                let some: BTreeMap<Kind, u64> = kinds.by_ref().take(LINE_KINDS).collect();
                self.write(m.at, tool, &format!("\"masked\",\"in\":\"{}\",\"kinds\":{}", place.name(), kinds_text(&some, Kind::name)));
            }
        }
        for o in std::mem::take(&mut self.over) {
            self.write(o.at, o.tool, &o.fields.text(&o.kinds, o.n));
        }
        self.written = 0;
    }

    fn write(&mut self, at: i64, tool: Tool, what: &str) {
        let mut text = String::with_capacity(160);
        let _ = writeln!(text, "{{\"v\":{VERSION},\"t\":\"{}\",\"tool\":\"{}\",\"what\":{what}}}", time::text(at), tool.name());
        debug_assert!(text.len() <= LINE_BYTES, "{text}");
        if self.lines.len() >= MAX_WAITING {
            self.lines.pop_front();
        }
        self.lines.push_back(Line { day: time::day(at), text });
    }
}

impl Fields {
    /// The line from its `what` on.
    fn text(self, kinds: &BTreeMap<Cut, u64>, n: u64) -> String {
        let mut out = match self {
            Fields::Cut(place) => format!("\"cut\",\"in\":\"{}\",\"kinds\":{}", place.name(), kinds_text(kinds, Cut::name)),
            Fields::Blocked(why) => format!("\"blocked\",\"why\":\"{}\"", why.name()),
            Fields::Stopped(call, why) => format!("\"stopped\",\"in\":\"tool_call\",\"call\":\"{}\",\"why\":\"{}\"", call.name(), why.name()),
            Fields::HeldBack(why) => format!("\"held_back\",\"why\":\"{}\"", why.name()),
            Fields::Failing(why) => format!("\"failing\",\"why\":\"{}\"", why.name()),
            Fields::Recovered(why) => format!("\"recovered\",\"why\":\"{}\"", why.name()),
        };
        if n > 1 {
            let _ = write!(out, ",\"n\":{n}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: i64 = 1_798_069_801; // 2026-12-23T23:50:01Z
    const HOUR: i64 = 3600;

    fn proxy() -> Book {
        Book::new(Tool::Codex, 7, AT, AT, Lasting::Used(HOUR))
    }

    fn state(b: &Book) -> Option<(String, Option<String>)> {
        crate::Live::parse("7-1798069801.json", &b.live()?).map(|l| (l.state.name().to_string(), l.why))
    }

    fn shown(name: &str, why: Option<&str>) -> Option<(String, Option<String>)> {
        Some((name.into(), why.map(str::to_string)))
    }

    /// The proxy serves many conversations and runs on for days: it is a session while one is in use.
    #[test]
    fn a_process_that_serves_many_shows_while_it_is_used() {
        let mut b = proxy();
        assert_eq!(b.live(), None);
        b.note(AT + 10, 1, Tool::Codex, Note::Judged { n: 1, hosted: 0 });
        assert_eq!(state(&b), shown("protected", None));
        b.tick(AT + 10 + HOUR);
        assert!(b.live().is_some());
        b.tick(AT + 11 + HOUR);
        assert_eq!(b.live(), None);
        b.note(AT + 3 * HOUR, 1, Tool::ClaudeCodeProxy, Note::Judged { n: 1, hosted: 0 });
        assert!(b.live().unwrap().contains("\"tool\":\"claude-code-proxy\""));
    }

    /// Held back while a conversation that holds values back is in use, not for the proxy's life.
    #[test]
    fn a_conversation_that_holds_back_shows_while_it_is_used() {
        let mut b = proxy();
        b.note(AT, 1, Tool::Codex, Note::HeldBack(HeldBack::HiddenComment));
        b.note(AT + 60, 2, Tool::Codex, Note::Judged { n: 1, hosted: 0 });
        assert_eq!(state(&b), shown("held_back", Some("hidden_comment")));
        b.note(AT + 70, 2, Tool::Codex, Note::HeldBack(HeldBack::AttackInText));
        assert_eq!(state(&b), shown("held_back", Some("attack_in_text")));
        // Each conversation says it once.
        b.note(AT + 80, 1, Tool::Codex, Note::HeldBack(HeldBack::AttackInText));
        assert_eq!(state(&b), shown("held_back", Some("hidden_comment")));
        assert_eq!(b.take_lines().iter().filter(|l| l.text.contains("held_back")).count(), 2);
        for at in [HOUR, 2 * HOUR] {
            b.note(AT + 71 + at, 3, Tool::Codex, Note::Judged { n: 1, hosted: 0 });
        }
        assert_eq!(state(&b), shown("protected", None));
    }

    /// Judging that failed an hour ago, with nothing since, is not known to fail now.
    #[test]
    fn an_unused_process_forgets_that_it_was_failing() {
        let mut b = proxy();
        b.note(AT, 1, Tool::Codex, Note::Failing(Failing::GateUnreachable, Prompts::Refused));
        b.tick(AT + 2 * HOUR);
        b.note(AT + 3 * HOUR, 1, Tool::Codex, Note::Judged { n: 1, hosted: 0 });
        assert_eq!(state(&b), shown("protected", None));
    }

    /// Two tools through one proxy: each line names its own.
    #[test]
    fn sums_are_by_tool() {
        let mut b = proxy();
        for tool in [Tool::Codex, Tool::ClaudeCodeProxy, Tool::Codex] {
            b.note(AT, 1, tool, Note::Judged { n: 1, hosted: 0 });
            b.note(AT, 1, tool, Note::Masked { place: Place::Prompt, kind: Kind::Email, n: 1 });
        }
        b.end(AT + 1);
        let lines = b.take_lines();
        let events: Vec<_> = lines.iter().map(|l| crate::Event::parse(&l.text).unwrap()).collect();
        assert_eq!(events.iter().map(|e| (e.tool.as_str(), e.n)).collect::<Vec<_>>(), [("codex", 2), ("claude-code-proxy", 1), ("codex", 1), ("claude-code-proxy", 1)]);
        assert_eq!(events[2].kinds["EMAIL"], 2);
        // What comes past the minute's lines too.
        for i in 0..LINES_A_MINUTE + 4 {
            b.note(AT + 120, 1, if i % 2 == 0 { Tool::Codex } else { Tool::ClaudeCodeProxy }, Note::Blocked(Blocked::Attack));
        }
        b.end(AT + 121);
        let last: Vec<_> = b.take_lines().iter().skip(LINES_A_MINUTE as usize).map(|l| crate::Event::parse(&l.text).unwrap()).map(|e| (e.tool, e.n)).collect();
        assert_eq!(last, [("codex".to_string(), 2), ("claude-code-proxy".to_string(), 2)]);
    }

    /// A disk that takes nothing for hours costs a bounded amount of memory.
    #[test]
    fn waiting_lines_are_bounded() {
        let mut b = proxy();
        for i in 0..20_000 {
            b.note(AT + i, 1, Tool::Codex, Note::Blocked(Blocked::Attack));
        }
        assert_eq!(b.take_lines().len(), MAX_WAITING);
    }

    /// Every line a book can write fits, at the largest counts, and reads back.
    #[test]
    fn every_line_fits() {
        for &tool in Tool::ALL {
            let mut b = Book::new(tool, u32::MAX, i64::MAX, AT, Lasting::Process);
            let mut notes = vec![Note::Judged { n: u64::MAX, hosted: u64::MAX }, Note::NewConversation];
            for &place in Place::ALL {
                notes.extend(Kind::ALL.iter().map(|&kind| Note::Masked { place, kind, n: u64::MAX }));
                notes.extend(Cut::ALL.iter().map(|&kind| Note::Cut { place, kind, n: u64::MAX }));
            }
            notes.extend(Blocked::ALL.iter().map(|&why| Note::Blocked(why)));
            notes.extend(Call::ALL.iter().flat_map(|&call| Stopped::ALL.iter().map(move |&why| Note::Stopped { call, why })));
            notes.extend(HeldBack::ALL.iter().map(|&why| Note::HeldBack(why)));
            notes.extend(Failing::ALL.iter().map(|&why| Note::Failing(why, Prompts::Pass)));
            notes.push(Note::Recovered);
            for round in 0..4 {
                for (i, note) in notes.iter().enumerate() {
                    b.note(AT + round, (i as u64) << 32 | round as u64, tool, *note);
                }
            }
            b.end(AT + 120);
            let lines = b.take_lines();
            assert!(lines.len() > 60);
            for l in lines {
                assert!(l.text.len() <= LINE_BYTES && l.text.ends_with("}\n"), "{}", l.text);
                assert!(crate::Event::parse(&l.text).is_some(), "{}", l.text);
            }
        }
    }
}
