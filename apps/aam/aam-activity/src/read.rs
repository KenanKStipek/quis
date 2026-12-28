//! The reader: the running processes' live files, the events of a stretch of time, and what they add
//! up to. It skips what it can't read (a line cut short, another version, an unknown `what`) and
//! ignores fields it doesn't know. A name it doesn't know (a tool, a reason, a kind) stays as it is
//! written, for the caller to put in general words.
//!
//! It takes only what the recorder would write into: this user's own folders and files, closed to
//! everyone else. What lies in others may be old, since nothing is written there any more.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::format::{self, What, MAX_COUNT, VERSION};
use crate::{sys, time};

/// The most of one lines file, and of one line of it, that is read.
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_LINE: u64 = 4096;
/// The most of a live file that is read.
const MAX_LIVE: u64 = 64 * 1024;

/// One line of a day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Seconds since 1970.
    pub at: i64,
    /// `claude-code`, `codex`, …
    pub tool: String,
    pub what: What,
    /// How many it stands for: texts for `judged`, events for the others.
    pub n: u64,
    /// `judged`: how many of them the hosted gate checked too.
    pub n_hosted: u64,
    /// `masked` and `cut`: where the text came from.
    pub place: Option<String>,
    /// `masked` and `cut`: how many, by kind.
    pub kinds: BTreeMap<String, u64>,
    /// `stopped`: `file`, `command` or `other`.
    pub call: Option<String>,
    /// The others: why.
    pub why: Option<String>,
}

/// A count as every reader holds it exactly.
fn count(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n <= MAX_COUNT)
}

fn counts(v: Option<&Value>) -> Option<BTreeMap<String, u64>> {
    v?.as_object()?.iter().map(|(k, n)| Some((k.clone(), count(n)?))).collect()
}

impl Event {
    /// A line as the reader keeps it; `None` for one it skips.
    pub fn parse(line: &str) -> Option<Event> {
        let e: Value = serde_json::from_str(line).ok()?;
        if e.get("v")?.as_u64() != Some(VERSION) {
            return None;
        }
        let text = |key: &str| e.get(key).and_then(Value::as_str).map(str::to_string);
        let number = |key: &str, absent: u64| e.get(key).map_or(Some(absent), count);
        let what = What::parse(e.get("what")?.as_str()?)?;
        let mut event = Event {
            at: time::parse(e.get("t")?.as_str()?)?,
            tool: text("tool")?,
            what,
            n: number("n", u64::from(what != What::Judged))?,
            n_hosted: 0,
            place: None,
            kinds: BTreeMap::new(),
            call: None,
            why: None,
        };
        match what {
            What::Judged => event.n_hosted = number("n_hosted", 0)?,
            What::Masked | What::Cut => {
                event.place = Some(text("in")?);
                event.kinds = counts(e.get("kinds"))?;
            }
            What::Stopped => {
                event.call = Some(text("call")?);
                event.why = Some(text("why")?);
            }
            What::Blocked | What::HeldBack | What::Failing | What::Recovered => event.why = Some(text("why")?),
        }
        Some(event)
    }

    /// The event as JSON, for `quis activity --json`: what a line holds, without its version.
    pub fn json(&self) -> Value {
        let mut out = serde_json::Map::new();
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                out.insert(key.into(), value);
            }
        };
        put("t", Some(time::text(self.at).into()));
        put("tool", Some(self.tool.clone().into()));
        put("what", Some(self.what.name().into()));
        put("n", Some(self.n.into()));
        put("n_hosted", (self.what == What::Judged).then(|| self.n_hosted.into()));
        put("in", self.place.clone().map(Value::from));
        put("kinds", self.place.is_some().then(|| map_json(&self.kinds)));
        put("call", self.call.clone().map(Value::from));
        put("why", self.why.clone().map(Value::from));
        Value::Object(out)
    }
}

fn map_json(map: &BTreeMap<String, u64>) -> Value {
    Value::Object(map.iter().map(|(k, n)| (k.clone(), Value::from(*n))).collect())
}

/// What events add up to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sums {
    /// Texts checked, and those the hosted gate checked too.
    pub judged: u64,
    pub judged_hosted: u64,
    /// Values masked, by kind.
    pub masked: BTreeMap<String, u64>,
    /// Texts an attack was cut from, by its kind.
    pub cut: BTreeMap<String, u64>,
    /// Prompts not sent, and tool calls not run, by why.
    pub blocked: BTreeMap<String, u64>,
    pub stopped: BTreeMap<String, u64>,
}

fn add(to: &mut BTreeMap<String, u64>, key: &str, n: u64) {
    if let Some(sum) = to.get_mut(key) {
        *sum = sum.saturating_add(n);
    } else {
        to.insert(key.to_string(), n);
    }
}

impl Sums {
    pub fn add(&mut self, e: &Event) {
        match e.what {
            What::Judged => {
                self.judged = self.judged.saturating_add(e.n);
                self.judged_hosted = self.judged_hosted.saturating_add(e.n_hosted);
            }
            What::Masked => e.kinds.iter().for_each(|(kind, n)| add(&mut self.masked, kind, *n)),
            What::Cut => e.kinds.iter().for_each(|(kind, n)| add(&mut self.cut, kind, *n)),
            What::Blocked => add(&mut self.blocked, e.why.as_deref().unwrap_or_default(), e.n),
            What::Stopped => add(&mut self.stopped, e.why.as_deref().unwrap_or_default(), e.n),
            What::HeldBack | What::Failing | What::Recovered => {}
        }
    }

    pub fn total(counts: &BTreeMap<String, u64>) -> u64 {
        counts.values().fold(0, |sum, n| sum.saturating_add(*n))
    }

    pub fn is_empty(&self) -> bool {
        *self == Sums::default()
    }

    pub fn json(&self) -> Value {
        serde_json::json!({
            "judged": self.judged,
            "judged_hosted": self.judged_hosted,
            "masked": map_json(&self.masked),
            "cut": map_json(&self.cut),
            "blocked": map_json(&self.blocked),
            "stopped": map_json(&self.stopped),
        })
    }
}

/// What `events` add up to.
pub fn sums<'a>(events: impl IntoIterator<Item = &'a Event>) -> Sums {
    let mut out = Sums::default();
    events.into_iter().for_each(|e| out.add(e));
    out
}

/// A live file: one process that judges, now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    pub pid: u32,
    /// The process's start, in seconds since 1970.
    pub start: i64,
    pub tool: String,
    pub state: format::State,
    pub why: Option<String>,
    /// `failing`: what becomes of prompts; none from an older quis, which didn't say.
    pub prompts: Option<format::Prompts>,
    /// Since when it is in this state, as written.
    pub since: String,
    pub masked: BTreeMap<String, u64>,
    pub cut: u64,
    pub blocked: u64,
    pub stopped: u64,
}

impl Live {
    /// A live file named `name` as the reader keeps it; `None` for one it ignores. Whether its process
    /// still runs is asked apart ([`Folder::live`]).
    pub fn parse(name: &str, content: &str) -> Option<Live> {
        let named = format::parse_stem(name, ".json")?;
        let f: Value = serde_json::from_str(content).ok()?;
        if f.get("v")?.as_u64() != Some(VERSION) {
            return None;
        }
        let pid = u32::try_from(count(f.get("pid")?)?).ok()?;
        let start = i64::try_from(count(f.get("start")?)?).ok()?;
        if (pid, start) != named {
            return None;
        }
        let c = f.get("counts")?;
        let state = format::State::parse(f.get("state")?.as_str()?)?;
        Some(Live {
            pid,
            start,
            tool: f.get("tool")?.as_str()?.to_string(),
            state,
            prompts: f.get("prompts").and_then(Value::as_str).and_then(format::Prompts::parse).filter(|_| state == format::State::Failing),
            why: match f.get("why") {
                None | Some(Value::Null) => None,
                Some(why) => Some(why.as_str()?.to_string()),
            },
            since: f.get("since")?.as_str()?.to_string(),
            masked: counts(c.get("masked"))?,
            cut: count(c.get("cut")?)?,
            blocked: count(c.get("blocked")?)?,
            stopped: count(c.get("stopped")?)?,
        })
    }

    pub fn json(&self) -> Value {
        let mut live = serde_json::json!({
            "pid": self.pid,
            "start": self.start,
            "tool": self.tool,
            "state": self.state.name(),
            "why": self.why,
            "since": self.since,
            "counts": {"masked": map_json(&self.masked), "cut": self.cut, "blocked": self.blocked, "stopped": self.stopped},
        });
        if let Some(prompts) = self.prompts {
            live["prompts"] = prompts.name().into();
        }
        live
    }
}

/// A folder quis records in.
#[derive(Debug, Clone)]
pub struct Folder {
    dir: PathBuf,
}

impl Folder {
    pub fn new(dir: impl Into<PathBuf>) -> Folder {
        Folder { dir: dir.into() }
    }

    /// This machine's ([`sys::default_dir`], or `QUIS_ACTIVITY_DIR`); `None` without a home.
    pub fn of_this_user() -> Option<Folder> {
        sys::dir(&|name| std::env::var(name).ok()).map(Folder::new)
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Whether the recorder can say here which sessions run: the folder is there, and it would write a
    /// live file into it.
    pub fn is_sound(&self) -> bool {
        let live = self.dir.join("live");
        is_own_dir(&self.dir) && (is_own_dir(&live) || std::fs::symlink_metadata(live).is_err())
    }

    /// The live files of processes that still run, by process id. One of a process that ended (killed,
    /// or its pid taken by another since) is left out.
    pub fn live(&self) -> Vec<Live> {
        if !is_own_dir(&self.dir) {
            return Vec::new();
        }
        let mut out: Vec<Live> = names(&self.dir.join("live"))
            .into_iter()
            .filter_map(|name| {
                let mut text = String::new();
                open(&self.dir.join("live").join(&name))?.take(MAX_LIVE).read_to_string(&mut text).ok()?;
                Live::parse(&name, &text)
            })
            .filter(|f| sys::runs(f.pid, f.start))
            .collect();
        out.sort_by_key(|f| (f.pid, f.start));
        out
    }

    /// The events from `from` up to, not including, `until` (seconds since 1970), in order.
    pub fn events(&self, from: i64, until: i64) -> Vec<Event> {
        let mut out = Vec::new();
        self.each(from, until, &mut |e| out.push(e));
        out.sort_by_key(|e| e.at);
        out
    }

    /// The same, one by one and in no order, for a caller that adds them up.
    pub fn each(&self, from: i64, until: i64, keep: &mut dyn FnMut(Event)) {
        for path in self.files(from, until) {
            let Some(file) = open(&path) else { continue };
            read_lines(file.take(MAX_FILE), &mut |line| {
                if let Some(e) = parse(line).filter(|e| (from..until).contains(&e.at)) {
                    keep(e);
                }
            });
        }
    }

    /// The events of one process in all the days that are kept, in order. `start` may be off as far as
    /// a runtime's may ([`format::START_TOLERANCE`]).
    pub fn of_process(&self, pid: u32, start: i64) -> Vec<Event> {
        let mut out = Vec::new();
        for day in self.days(i64::MIN, i64::MAX) {
            for start in start - format::START_TOLERANCE..=start + format::START_TOLERANCE {
                if let Some(file) = open(&day.join(format!("{pid}-{start}.jsonl"))) {
                    read_lines(file.take(MAX_FILE), &mut |line| out.extend(parse(line)));
                }
            }
        }
        out.sort_by_key(|e| e.at);
        out
    }

    /// The folders of the days that hold something from `from` up to `until`.
    fn days(&self, from: i64, until: i64) -> Vec<PathBuf> {
        if !is_own_dir(&self.dir) {
            return Vec::new();
        }
        let days = self.dir.join("days");
        let within = |day: &String| time::parse_day(day).is_some_and(|start| start < until && start.saturating_add(time::DAY) > from);
        names(&days).into_iter().filter(within).map(|day| days.join(day)).collect()
    }

    /// The lines files of those days.
    fn files(&self, from: i64, until: i64) -> Vec<PathBuf> {
        let of = |day: PathBuf| names(&day).into_iter().filter(|f| format::parse_stem(f, ".jsonl").is_some()).map(move |f| day.join(f)).collect::<Vec<_>>();
        self.days(from, until).into_iter().flat_map(of).collect()
    }
}

/// The events since a moment as they come, for a reader that looks again and again: each file is read
/// on from where the last reading ended.
#[derive(Debug)]
pub struct Follow {
    from: i64,
    files: HashMap<PathBuf, Place>,
}

/// Where the last reading of a file ended, and which file it was.
#[derive(Debug, Clone, Copy)]
struct Place {
    read: u64,
    id: u64,
}

impl Follow {
    /// A longer file is read from this far before its end: its oldest lines aren't counted. That is
    /// some 80,000 lines, more than a process writes in a day of steady work.
    pub const MOST_OF_A_FILE: u64 = 8 * 1024 * 1024;
    /// One reading stops after about this much, and the next goes on.
    pub const MOST_AT_ONCE: u64 = 32 * 1024 * 1024;

    pub fn new(from: i64) -> Follow {
        Follow { from, files: HashMap::new() }
    }

    /// Hands over what is new, in no order. `false`: a file that was read is gone or another (the counts
    /// were cleared), so what was handed over before doesn't hold, and a new one has to begin.
    pub fn more(&mut self, folder: &Folder, until: i64, keep: &mut dyn FnMut(Event)) -> bool {
        let now = folder.files(self.from, i64::MAX);
        if self.files.keys().any(|known| now.binary_search(known).is_err()) {
            return false;
        }
        let mut left = Self::MOST_AT_ONCE;
        for path in now {
            let Some(mut file) = open(&path) else { continue };
            let Ok(meta) = file.metadata() else { continue };
            let (len, id) = (meta.len(), sys::file_id(&meta));
            let known = self.files.get(&path).copied();
            if known.is_some_and(|k| k.id != id || k.read > len) {
                return false;
            }
            let place = known.unwrap_or(Place { read: len.saturating_sub(Self::MOST_OF_A_FILE), id });
            if place.read == len || left == 0 {
                self.files.insert(path, place);
                continue;
            }
            if file.seek(SeekFrom::Start(place.read)).is_err() {
                continue;
            }
            // A start within a line: the rest of that line is no event, and is skipped as such.
            let read = read_lines(file.take((len - place.read).min(left)), &mut |line| {
                if let Some(e) = parse(line).filter(|e| (self.from..until).contains(&e.at)) {
                    keep(e);
                }
            });
            left -= read.min(left);
            self.files.insert(path, Place { read: place.read + read, id });
        }
        true
    }
}

fn is_own_dir(dir: &Path) -> bool {
    // Never through a link in the folder's own place.
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && sys::is_private(&m))
}

/// The names in a folder of the recorder's, sorted; none for one that isn't there or can't be read.
fn names(dir: &Path) -> Vec<String> {
    if !is_own_dir(dir) {
        return Vec::new();
    }
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| entries.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

/// A plain file of the recorder's, opened to read; never through a link.
fn open(path: &Path) -> Option<std::fs::File> {
    std::fs::symlink_metadata(path).ok().filter(|m| m.is_file() && sys::is_private(m))?;
    std::fs::File::open(path).ok()
}

fn parse(line: &[u8]) -> Option<Event> {
    std::str::from_utf8(line).ok().and_then(Event::parse)
}

/// Hands over each line that has ended, and says how many bytes that was: what follows the last of them
/// is still being written. A longer line than any quis writes comes in pieces, which are no events.
fn read_lines(from: impl Read, each: &mut dyn FnMut(&[u8])) -> u64 {
    let mut reader = BufReader::new(from);
    let (mut line, mut read) = (Vec::new(), 0);
    loop {
        line.clear();
        match reader.by_ref().take(MAX_LINE).read_until(b'\n', &mut line) {
            Ok(n) if n > 0 && (line.ends_with(b"\n") || n as u64 == MAX_LINE) => {
                each(&line);
                read += n as u64;
            }
            _ => return read,
        }
    }
}
