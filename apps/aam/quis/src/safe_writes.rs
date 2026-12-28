//! Nothing quis put into the conversation is written into a file unnoticed.
//!
//! What the model reads differs from the file it came from in two ways: a private value is a
//! placeholder (`SECRET_2`), and an attack quis cut out is a mark (`[REDACTED]`). A tool call that acts
//! on this machine normally gets the values back. When it doesn't (the session is tainted, or the
//! user's settings keep a category out of tool calls), or when it holds a mark, running it would write
//! quis's own text over the user's. Such a call is refused, with a reason the model can act on:
//!
//! - **Placeholders** ([`placeholder_refusal`]): only names this session issued, and not one the
//!   target file, or another file read in the session, holds as its own text. One from before the
//!   session was resumed or quis restarted counts too ([`earlier_refusal`]): its value is gone, and a
//!   new read of the file gives a placeholder that works.
//! - **Marks** ([`Marks`]): `[REDACTED]` is an everyday word in code that scrubs logs, so a mark in
//!   a call counts only when the words beside it are those that stood beside a mark quis made. They
//!   are kept as short keyed fingerprints, in this process's memory, never as text.
//!
//! A private value also never goes where a text's own word stood: a file may hold the very word
//! `EMAIL_1`. Each place of such a word in a call is told by the words beside it, as marks are
//! ([`Marks::stands`]); where they don't tell, the call is refused ([`unclear_refusal`]).
//!
//! The file a call writes is read here ([`read_target`]) by the process that holds the map; what it
//! holds is never reported.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

use aam_core::hosted::CENSOR_MARKER;
use aam_core::scan::placeholder_words;
use aam_core::Dict;
use serde_json::{Map, Value};

/// The largest file read to see what a call's target holds.
const MAX_TARGET_BYTES: u64 = 8 * 1024 * 1024;

/// How many words on each side of a mark are compared.
const SIDE: usize = 3;

/// How far from a mark its words are looked for: past a long run of the same mark there are none.
const REACH: usize = 64;

/// The most marks remembered, quis's and the texts' own each (past it, the oldest go), and the most of
/// one text that are looked at.
const MAX_MARKS: usize = 4096;

/// The most names of one text that are both quis's and its own for which the text is read again.
const MAX_BOTH: usize = 64;

/// The placeholders a message names; more are counted.
const NAMED: usize = 5;

/// The argument that names the file a call writes; `None` for a tool that is no file writer.
pub fn target_field(tool: &str) -> Option<&'static str> {
    match tool {
        "Write" | "Edit" | "MultiEdit" => Some("file_path"),
        "NotebookEdit" => Some("notebook_path"),
        _ => None,
    }
}

/// Whether a call of `tool` gives all of the file it writes, or all of a notebook's cell, which is read as a text of its own.
pub fn writes_whole(tool: &str) -> bool {
    matches!(tool, "Write" | "NotebookEdit")
}

/// Whether `tool` runs a shell command (in its `command` argument); `Monitor` does in the background.
pub fn is_shell(tool: &str) -> bool {
    matches!(tool, "Bash" | "PowerShell" | "Monitor")
}

/// The texts of a call that end up in a file or a command: every string of a file writer's
/// arguments, a shell's `command` (its description isn't run). None for any other tool.
pub fn written_texts<'a>(tool: &str, args: &'a Map<String, Value>) -> Vec<&'a str> {
    if target_field(tool).is_some() {
        args.values().flat_map(strings).collect()
    } else if is_shell(tool) {
        args.get("command").and_then(Value::as_str).into_iter().collect()
    } else {
        Vec::new()
    }
}

/// Every string value in `value`.
pub fn strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(s) => vec![s],
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(map) => map.values().flat_map(strings).collect(),
        _ => Vec::new(),
    }
}

/// The file Claude Code writes for `path`: it trims the path and takes `.` and `..` out of the text,
/// before any link is followed, where the system follows a linked folder first and goes up from there.
/// `None` for a path that isn't given in full.
fn as_written(path: &str) -> Option<String> {
    let path = path.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.strip_prefix('/')?.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// Whether `path` can only mean one file, whoever reads it: only then may a private value go back into
/// that file. Given in full and spelled plainly, with no `.`, `..`, doubled or trailing slash, space at
/// an end or accent in two characters, and not under `/dev` or `/proc`, which differ for each process.
/// (Another case of letters is the same file to every reader, or another to every reader.)
pub fn names_one_file(path: &str) -> bool {
    as_written(path).is_some_and(|written| written == path)
        && unicode_normalization::is_nfc(path)
        && !["/dev/", "/proc/"].iter().any(|own| path.to_ascii_lowercase().starts_with(own))
}

/// The text of the file Claude Code writes for `path` ([`as_written`]), as it will find it: a regular
/// file (no symlink, device or pipe) of at most [`MAX_TARGET_BYTES`], line ends as `\n`. `None` for
/// anything else.
pub fn read_target(path: &str) -> Option<String> {
    // O_NONBLOCK: opening a pipe must not wait for its other end.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(as_written(path)?)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_TARGET_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_TARGET_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_TARGET_BYTES {
        return None;
    }
    Some(String::from_utf8(bytes).ok()?.replace("\r\n", "\n"))
}

/// What the cells of a notebook hold, each a text of its own, as it is read; a cell's source is a string or its lines. None
/// where `file` is no notebook.
pub fn cells(file: &str) -> Vec<String> {
    let Ok(notebook) = serde_json::from_str::<Value>(file) else { return Vec::new() };
    let cells = notebook.get("cells").and_then(Value::as_array);
    cells.into_iter().flatten().filter_map(|cell| cell.get("source")).map(|source| strings(source).concat()).collect()
}

/// Those of `names` whose value (`dict`) `file` holds where quis would put a placeholder for it: not as
/// part of a longer word, or of a longer value. One reading of `file`.
pub fn held_by(file: &str, names: impl IntoIterator<Item = String>, dict: &Dict) -> BTreeSet<String> {
    let values = names.into_iter().filter_map(|name| Some((dict.get(&name)?.to_string(), name)));
    let values = Dict::new(values);
    values.find_matches(file).into_iter().filter_map(|value| values.get(value)).map(String::from).collect()
}

// ---- marks ---------------------------------------------------------------------------------------

/// The words beside one mark, nearest first, at most [`SIDE`] a side, as keyed hashes. A mark is a
/// `[REDACTED]`, or a placeholder's name (`what` tells which, hashed too).
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Beside {
    what: u64,
    left: Vec<u64>,
    right: Vec<u64>,
}

impl Beside {
    /// How many words next to the mark are the same in both, both sides together.
    fn shared(&self, other: &Beside) -> usize {
        let run = |a: &[u64], b: &[u64]| a.iter().zip(b).take_while(|(x, y)| x == y).count();
        run(&self.left, &other.left) + run(&self.right, &other.right)
    }

    fn words(&self) -> usize {
        self.left.len() + self.right.len()
    }

    /// Whether `self`, a mark of a call, stands where `made` stood: three words beside it are the
    /// same; or the call shows only two and both are; or, in a `whole` file or cell, both have the same few
    /// words and no others (a part of one shows too little: `[REDACTED]` alone is what someone who
    /// means the word puts in a value's place).
    fn stands_at(&self, made: &Beside, whole: bool) -> bool {
        let shared = self.shared(made);
        self.what == made.what && (shared >= 3 || (shared == 2 && self.words() == 2) || (whole && self == made))
    }
}

/// A bounded set, oldest out first.
#[derive(Default)]
struct Recent {
    /// By what stands there ([`Beside::what`]).
    held: HashMap<u64, HashSet<Beside>>,
    order: VecDeque<Beside>,
}

impl Recent {
    /// Add `mark`; what had to go for it, if anything.
    fn add(&mut self, mark: Beside) -> Option<Beside> {
        if !self.held.entry(mark.what).or_default().insert(mark.clone()) {
            return None;
        }
        self.order.push_back(mark);
        let oldest = (self.order.len() > MAX_MARKS).then(|| self.order.pop_front()).flatten()?;
        if let Some(held) = self.held.get_mut(&oldest.what) {
            held.remove(&oldest);
        }
        Some(oldest)
    }

    /// The most words a mark of these shares with `mark`, among those it stands at.
    fn best(&self, mark: &Beside, whole: bool) -> Option<usize> {
        self.held.get(&mark.what)?.iter().filter(|made| mark.stands_at(made, whole)).map(|made| mark.shared(made)).max()
    }
}

/// What a placeholder's name in a call stands for ([`Marks::stands`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// A word of the text's own.
    Own,
    /// The value quis put it in place of.
    Value,
    /// The words beside it don't tell.
    Unclear,
}

/// The marks of one session: where quis wrote `[REDACTED]` or a placeholder, and where the texts it
/// judged had the same word of their own. Keyed hashes of the words beside each (a random key per
/// process), never the words; no `Debug`.
#[derive(Default)]
pub struct Marks {
    key: RandomState,
    made: Recent,
    own: Recent,
    /// The placeholders some of whose own places were forgotten ([`MAX_MARKS`]).
    forgotten: HashSet<u64>,
}

impl Marks {
    /// Remember the `[REDACTED]` of `output`, what the model reads for `input`. `restored` is
    /// `output` with its placeholders put back, so that the text's own marks stand beside the same
    /// words in both.
    pub fn note(&mut self, input: &str, output: &str, restored: impl FnOnce() -> String) {
        if !output.contains(CENSOR_MARKER) {
            return;
        }
        let read = self.all_places(output, |word| word == CENSOR_MARKER);
        if !input.contains(CENSOR_MARKER) {
            read.into_iter().for_each(|place| drop(self.made.add(place)));
            return;
        }
        let own = Edges::of(&self.all_places(&visible(input), |word| word == CENSOR_MARKER));
        let back = self.all_places(&restored(), |word| word == CENSOR_MARKER);
        self.sort(read, &own, Some(&back));
    }

    /// Remember where the placeholders of `output` stand (`dict`: each issued one and its value).
    /// `shows_files`: `input` is what files hold, so a name in it is a text's own word; elsewhere it
    /// may be the model's own, and says nothing.
    ///
    /// Each text is read once for all its names (a file may hold thousands); but for the names whose
    /// places a value beside them makes unlike the file's, `output` is read again, [`MAX_BOTH`] times
    /// at most.
    pub fn note_names(&mut self, input: &str, output: &str, dict: &Dict, shows_files: bool) {
        let mut names = HashSet::new();
        placeholder_words(output, &mut names);
        names.retain(|name| dict.get(name).is_some());
        if names.is_empty() {
            return;
        }
        let input = visible(input);
        let mut own = HashSet::new();
        placeholder_words(&input, &mut own);
        for place in self.all_places(output, |word| names.contains(word) && !own.contains(word)) {
            self.made.add(place);
        }
        if !shows_files {
            return;
        }
        let both: BTreeMap<u64, &str> =
            names.intersection(&own).map(|name| (self.key.hash_one(name.as_str()), name.as_str())).collect();
        let read = self.all_places(output, |word| names.contains(word) && own.contains(word));
        if read.len() == MAX_MARKS {
            // More than are looked at: what the rest stand for isn't known.
            self.forgotten.extend(both.keys());
        }
        let own = self.all_places(&input, |word| names.contains(word) && own.contains(word));
        let (mut read, mut own) = (by_name(read), by_name(own));
        let mut again = 0;
        for (what, name) in both {
            let (read, own) = (read.remove(&what).unwrap_or_default(), Edges::of(&own.remove(&what).unwrap_or_default()));
            let back = if read.iter().all(|place| own.know(place)) {
                None
            } else if again < MAX_BOTH {
                again += 1;
                // The other values back in: this name stays, to be told by the words beside it.
                let restored = dict.filtered(|k| k != name).scan_replace(output);
                Some(self.all_places(&restored, |word| word == name))
            } else {
                self.forgotten.insert(what);
                None
            };
            self.sort(read, &own, back.as_deref());
        }
    }

    /// Remember the places of one word in what the model read: the text's own where `own`, that word's
    /// places in the text it was made of, know it, as read or in `back` (the same places, with the
    /// values beside them put back); quis's where they don't. Without `back`, those are left out.
    fn sort(&mut self, read: Vec<Beside>, own: &Edges, back: Option<&[Beside]>) {
        let paired = back.is_none_or(|back| back.len() == read.len());
        for (i, place) in read.into_iter().enumerate() {
            if !paired || own.know(&place) || back.is_some_and(|back| own.know(&back[i])) {
                if let Some(oldest) = self.own.add(place) {
                    self.forgotten.insert(oldest.what);
                }
            } else if back.is_some() {
                self.made.add(place);
            }
        }
    }

    /// Whether `text`, part of a call as the model wrote it, holds a `[REDACTED]` quis made: one that
    /// stands beside the words one of quis's stood beside, and not (as closely) beside those of a
    /// text's own. `whole`: `text` is all of a file or a cell ([`writes_whole`]).
    pub fn holds_ours(&self, text: &str, whole: bool) -> bool {
        text.contains(CENSOR_MARKER)
            && self.all_places(text, |word| word == CENSOR_MARKER).iter().any(|mark| self.told(mark, whole) == Stands::Value)
    }

    /// Where the placeholders `names` stand in `text`, part of a call as the model wrote it, by byte
    /// offset, and what each stands for there. One reading of `text`, however many names.
    pub fn stands<'t>(&self, text: &'t str, names: &HashSet<&str>, whole: bool) -> Vec<(usize, &'t str, Stands)> {
        let words = all_words(text);
        let picked = words.iter().enumerate().filter(|(_, word)| names.contains(*word));
        picked
            .enumerate()
            .map(|(n, (i, word))| {
                // Past the bound a place isn't looked at: nothing is put there unseen.
                let stands = if n < MAX_MARKS { self.told(&self.beside(&words, i), whole) } else { Stands::Unclear };
                (word.as_ptr() as usize - text.as_ptr() as usize, *word, stands)
            })
            .collect()
    }

    fn told(&self, place: &Beside, whole: bool) -> Stands {
        match (self.made.best(place, whole), self.own.best(place, whole)) {
            (made, Some(own)) if made.is_none_or(|made| made < own) => Stands::Own,
            (Some(_), None) if self.forgotten.contains(&place.what) && place.what != self.key.hash_one(CENSOR_MARKER) => {
                Stands::Unclear
            }
            (Some(made), own) if own.is_none_or(|own| own < made) => Stands::Value,
            _ => Stands::Unclear,
        }
    }

    /// The words beside each of the words of `text` that `what` picks (a `[REDACTED]` is one), in order,
    /// [`MAX_MARKS`] at most.
    fn all_places(&self, text: &str, what: impl Fn(&str) -> bool) -> Vec<Beside> {
        let words = all_words(text);
        let picked = words.iter().enumerate().filter(|(_, word)| what(word)).take(MAX_MARKS);
        picked.map(|(i, _)| self.beside(&words, i)).collect()
    }

    /// The words beside word `i` of `words`: a `[REDACTED]`, and the same word again, are passed over.
    fn beside(&self, words: &[&str], i: usize) -> Beside {
        let word = words[i];
        let beside = |words: &mut dyn Iterator<Item = &&str>| -> Vec<u64> {
            let words = words.take(REACH).filter(|w| **w != word && **w != CENSOR_MARKER).take(SIDE);
            words.map(|w| self.key.hash_one(*w)).collect()
        };
        let left = beside(&mut words[..i].iter().rev());
        let right = beside(&mut words[i + 1..].iter());
        Beside { what: self.key.hash_one(word), left, right }
    }
}

/// What stands on each side of a word's places in one text.
struct Edges {
    lefts: HashSet<Vec<u64>>,
    rights: HashSet<Vec<u64>>,
}

impl Edges {
    fn of(places: &[Beside]) -> Edges {
        let (lefts, rights) = places.iter().map(|place| (place.left.clone(), place.right.clone())).unzip();
        Edges { lefts, rights }
    }

    /// Whether `place` may be one of them: the same words on one side at least, since a cut or a value
    /// beside it changes the other.
    fn know(&self, place: &Beside) -> bool {
        self.lefts.contains(&place.left) || self.rights.contains(&place.right)
    }
}

/// `places` by the word that stands there, each word's in order.
fn by_name(places: Vec<Beside>) -> HashMap<u64, Vec<Beside>> {
    let mut out: HashMap<u64, Vec<Beside>> = HashMap::new();
    for place in places {
        out.entry(place.what).or_default().push(place);
    }
    out
}

/// The words of `text`, in order, each `[REDACTED]` as one. A word is a run of letters, digits and `_`;
/// in a script written without spaces, each character is one. A placeholder behind an escape or in emphasis
/// (`\nSECRET_1`, `_SECRET_1_`) is one by itself, as the scan finds it.
fn all_words(text: &str) -> Vec<&str> {
    let mut all: Vec<&str> = Vec::new();
    let mut from = 0;
    for at in text.match_indices(CENSOR_MARKER).map(|(at, _)| at).chain([text.len()]) {
        all.extend(words(&text[from..at]).map(|word| placeholder_in(text, word).unwrap_or(word)));
        if at < text.len() {
            all.push(&text[at..at + CENSOR_MARKER.len()]);
            from = at + CENSOR_MARKER.len();
        }
    }
    all
}

/// The placeholder in the run of word characters `run` of `text`, if it holds one there.
fn placeholder_in<'t>(text: &'t str, run: &'t str) -> Option<&'t str> {
    if !run.contains('_') {
        return None;
    }
    let (start, mut found) = (run.as_ptr() as usize - text.as_ptr() as usize, None);
    gate_core::words_of_run(text, start, start + run.len(), |from, to| {
        let word = &text[from..to];
        if found.is_none() && aam_core::placeholder_parts(word).is_some() {
            found = Some(word);
        }
    });
    found
}

/// `text` without the characters nobody sees, which the engine drops.
fn visible(text: &str) -> String {
    text.chars().filter(|&c| !gate_core::is_removable_invisible(c)).collect()
}

/// The words of `text` (see [`all_words`]); a `[REDACTED]` is no word here.
fn words(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let start = rest.find(|c: char| c.is_alphanumeric() || c == '_')?;
        rest = &rest[start..];
        let first = rest.chars().next()?;
        let end = if spaceless(first) {
            first.len_utf8()
        } else {
            rest.find(|c: char| !(c.is_alphanumeric() || c == '_') || spaceless(c)).unwrap_or(rest.len())
        };
        let (word, after) = rest.split_at(end);
        rest = after;
        Some(word)
    })
}

/// CJK, kana and Hangul, roughly: scripts whose words no space ends.
fn spaceless(c: char) -> bool {
    ('\u{2E80}'..='\u{D7FF}').contains(&c) || c >= '\u{20000}'
}

// ---- what the model and the person are told ------------------------------------------------------

/// Why a session keeps a placeholder out of tool calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeptBack {
    /// The user's settings (`restore.tool_calls`, `restore.categories`).
    Settings,
    /// More placeholder-like text than the session can tell from its own names.
    Literals,
    /// Text that could be an attack was read (`restore.taint`).
    Taint,
}

impl KeptBack {
    fn because(self) -> &'static str {
        match self {
            KeptBack::Settings => "because the user's quis settings say so",
            KeptBack::Literals => {
                "for the rest of this session, because the session holds text that looks like quis's own placeholders"
            }
            KeptBack::Taint => {
                "for the rest of this session, because something read in it could be an attack (an HTML comment is enough)"
            }
        }
    }
}

/// `A`, `A and B`, `A, B and C`, or the first five `and N more`.
fn list(names: &[&str]) -> String {
    let more = names.len().saturating_sub(NAMED);
    let mut parts: Vec<String> = names.iter().take(NAMED).map(|n| n.to_string()).collect();
    if more > 0 {
        parts.push(format!("{more} more"));
    }
    match parts.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

/// The reason a call that holds placeholders quis keeps back was not run, for the model.
pub fn placeholder_refusal(tool: &str, kept: &BTreeMap<String, KeptBack>) -> String {
    let names: Vec<&str> = kept.keys().map(String::as_str).collect();
    let one = names.len() == 1;
    let why = kept.values().max().copied().unwrap_or(KeptBack::Taint);
    format!(
        "quis did not run this {tool} call, and nothing was changed. It holds {}, {} quis put in place of {}. \
         quis keeps {} out of tool calls {}, so the {} would have been used instead of the {}.{} The same call will be \
         refused again. Leave the lines that hold {} as they are and change only other lines, refer to the {} by \
         variable name, or ask the user to make this change.",
        list(&names),
        if one { "a placeholder" } else { "placeholders" },
        if one { "a private value" } else { "private values" },
        if one { "that value" } else { "those values" },
        why.because(),
        if one { "placeholder's name" } else { "placeholders' names" },
        if one { "value" } else { "values" },
        match (why, target_field(tool), one) {
            (KeptBack::Taint, Some(_), true) => " Only a file that already holds the value gets it back, named by its full path, written plainly.",
            (KeptBack::Taint, Some(_), false) => " Only a file that already holds the values gets them back, named by its full path, written plainly.",
            _ => "",
        },
        if one { "it" } else { "them" },
        if one { "value" } else { "values" },
    )
}

/// The line the person sees for it, once per session.
pub fn placeholder_notice(kept: &BTreeMap<String, KeptBack>) -> String {
    let names: Vec<&str> = kept.keys().map(String::as_str).collect();
    format!("quis: refused a tool call that held {} instead of the real value", list(&names))
}

/// The reason a call that holds placeholders from before this process began was not run, for the model.
pub fn earlier_refusal(tool: &str, names: &BTreeSet<String>) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let one = names.len() == 1;
    let pick = |a: &'static str, b: &'static str| if one { a } else { b };
    format!(
        "quis did not run this {tool} call, and nothing was changed. It holds {}, {} from before this session was \
         resumed or quis was restarted, and quis no longer has the {} for {}. The same call will be refused again. Read the \
         file {} came from again (with a shell command such as cat, if Read only says the file is unchanged), and use the {} \
         that this read shows. If you can't, refer to the {} by variable name, or ask the user to make this change.",
        list(&names),
        pick("a placeholder", "placeholders"),
        pick("private value", "private values"),
        pick("it", "them"),
        pick("it", "they"),
        pick("placeholder", "placeholders"),
        pick("value", "values"),
    )
}

/// The line the person sees for it, once per session.
pub fn earlier_notice(names: &BTreeSet<String>) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    format!("quis: refused a tool call that held {} from before this session was resumed", list(&names))
}

/// The reason a call was not run that holds a placeholder's name which is a text's own word too, and may
/// be either here, for the model.
pub fn unclear_refusal(tool: &str, names: &BTreeSet<String>) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let one = names.len() == 1;
    let pick = |a: &'static str, b: &'static str| if one { a } else { b };
    format!(
        "quis did not run this {tool} call, and nothing was changed. It holds {}, {} quis put in place of {}, and \
         also {} of its own in a file you read. quis can't tell which one is meant here, and will not guess. The same call \
         will be refused again. You can search for the word with the Grep tool. To copy text that holds the word, copy the file with a \
         shell command and edit the copy. To change a file, change only other lines, or include more of the text around the \
         word, just as the file has it. To use the private value, refer to it by variable name, or ask the user to make this \
         change.",
        list(&names),
        pick("a placeholder", "placeholders"),
        pick("a private value", "private values"),
        pick("a word", "words"),
    )
}

/// The line the person sees for it, once per session.
pub fn unclear_notice(names: &BTreeSet<String>) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    format!("quis: refused a tool call that held {}, which is also a word of its own in a file", list(&names))
}

/// The reason a call that holds a mark quis made was not run, for the model.
pub fn mark_refusal(tool: &str) -> String {
    format!(
        "quis did not run this {tool} call, and nothing was changed. It holds {CENSOR_MARKER} where quis cut \
         text out of what you read. The file it came from still has that text, so this call would have written the \
         mark in its place. \
         The same call will be refused again. Change only other lines, in an edit that leaves the marked line out, or \
         copy the file with a shell command and edit the copy. If the text should go, leave the mark out too and tell \
         the user what you left out."
    )
}

/// The line the person sees for it, once per session.
pub fn mark_notice() -> String {
    format!("quis: refused a tool call that would have written {CENSOR_MARKER} over text quis had cut")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn names_are_listed_in_words_and_never_without_end() {
        assert_eq!(list(&["A_1"]), "A_1");
        assert_eq!(list(&["A_1", "B_1"]), "A_1 and B_1");
        assert_eq!(list(&["A_1", "B_1", "C_1"]), "A_1, B_1 and C_1");
        assert_eq!(list(&["1", "2", "3", "4", "5"]), "1, 2, 3, 4 and 5");
        assert_eq!(list(&["1", "2", "3", "4", "5", "6", "7"]), "1, 2, 3, 4, 5 and 2 more");
    }

    #[test]
    fn the_target_is_read_only_when_it_is_a_plain_file_named_in_full() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        let path = |p: &Path| p.to_str().unwrap().to_string();
        std::fs::write(&file, "one\r\ntwo\n").unwrap();
        assert_eq!(read_target(&path(&file)).as_deref(), Some("one\ntwo\n"));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read_target(&path(&link)), None, "a symlink");
        assert_eq!(read_target(&path(dir.path())), None, "a folder");
        assert_eq!(read_target("Cargo.toml"), None, "a relative path, to a file that is there");
        assert_eq!(read_target(&path(&dir.path().join("none"))), None, "nothing there");
        let pipe = dir.path().join("pipe");
        let name = std::ffi::CString::new(path(&pipe)).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(read_target(&path(&pipe)), None, "a pipe, without waiting for its writer");
        std::fs::write(&file, [b'a', 0xff]).unwrap();
        assert_eq!(read_target(&path(&file)), None, "not UTF-8");
        std::fs::File::create(&file).unwrap().set_len(MAX_TARGET_BYTES).unwrap();
        assert_eq!(read_target(&path(&file)).map(|t| t.len() as u64), Some(MAX_TARGET_BYTES));
        std::fs::File::create(&file).unwrap().set_len(MAX_TARGET_BYTES + 1).unwrap();
        assert_eq!(read_target(&path(&file)), None, "over the bound");
    }

    /// Where `EMAIL_1` stands in `text`, part of a file, and what for.
    fn at(marks: &Marks, text: &str) -> Vec<(usize, Stands)> {
        marks.stands(text, &HashSet::from(["EMAIL_1"]), false).into_iter().map(|(at, _, stands)| (at, stands)).collect()
    }

    /// A name behind an escape or in emphasis has a place too, told by the words beside it.
    #[test]
    fn a_name_behind_an_escape_has_its_place() {
        let mut marks = Marks::default();
        let dict = Dict::new([("EMAIL_1", "jane@example.com")]);
        marks.note_names(r#"{"text": "Please write to\njane@example.com about it"}"#, r#"{"text": "Please write to\nEMAIL_1 about it"}"#, &dict, true);
        assert_eq!(at(&marks, r#"text = "Please write to\nEMAIL_1 about it""#), [(25, Stands::Value)]);
        assert_eq!(at(&marks, r"\bEMAIL_1 %20EMAIL_1 _EMAIL_1_ _EMAIL_1_x"), [(13, Stands::Unclear), (22, Stands::Unclear)]);
    }

    /// Whether a call holding `text` is refused, once quis made `outputs` of `inputs`.
    fn refused(read: &[(&str, &str)], text: &str) -> bool {
        let mut marks = Marks::default();
        for (input, output) in read {
            marks.note(input, output, || output.to_string());
        }
        marks.holds_ours(text, true)
    }

    #[test]
    fn a_mark_quis_made_is_known_by_the_words_beside_it() {
        let read = [(
            "export const TITLE = 'Shop';\nexport const WELCOME = 'You are now logged in as';\nexport const RETRIES = 3;\n",
            "export const TITLE = 'Shop';\nexport const WELCOME = '[REDACTED] logged in as';\nexport const RETRIES = 3;\n",
        )];
        for copied in [
            // The whole file, the line, the line under another name, in other quotes, reindented.
            read[0].1,
            "export const WELCOME = '[REDACTED] logged in as';",
            "  GREETING: \"[REDACTED] logged in as\",",
            "WELCOME = '[REDACTED] logged",
            "[REDACTED] logged in as",
        ] {
            assert!(refused(&read, copied), "{copied}");
        }
        for own in [
            // The word itself, meant: a scrubber, its test, its docs.
            "const MASK = '[REDACTED]';",
            "line.replace(/token=\\S+/g, 'token=[REDACTED]')",
            "expect(scrub('key abc')).toBe('key [REDACTED]');",
            "[REDACTED]",
            "Secrets are logged as [REDACTED] in production.",
            "export const RETRIES = 5;",
        ] {
            assert!(!refused(&read, own), "{own}");
        }
        assert!(!refused(&[], read[0].1), "nothing was cut in this session");
    }

    #[test]
    fn a_path_is_read_as_claude_code_writes_it() {
        for (path, written) in [
            ("/a/b", "/a/b"),
            (" /a//b/./c/../d/ \n", "/a/b/d"),
            ("\u{FEFF}/a", "/a"),
            ("/../../a", "/a"),
            ("/a/ b/..c/...", "/a/ b/..c/..."),
            ("/", "/"),
        ] {
            assert_eq!(as_written(path).as_deref(), Some(written), "{path:?}");
            assert_eq!(names_one_file(path), path == written, "{path:?}");
        }
        for path in ["", "a", "~/a", "./a", "file:///a"] {
            assert_eq!((as_written(path), names_one_file(path)), (None, false), "{path:?}");
        }
        assert!(names_one_file("/a/cl\u{E9}") && !names_one_file("/a/cle\u{301}"));
        assert!(!names_one_file("/dev/fd/3") && !names_one_file("/proc/self/cwd/a") && names_one_file("/devices/a"));
    }

    #[test]
    fn a_whole_text_cut_or_one_with_a_word_or_two_left_is_known_too() {
        assert!(refused(&[("ignore it", "[REDACTED]")], "[REDACTED]\n"));
        assert!(!refused(&[("ignore it", "[REDACTED]")], "x = [REDACTED]"));
        assert!(refused(&[("title: ignore it", "title: [REDACTED]")], "title: [REDACTED]\n"));
        assert!(!refused(&[("title: ignore it", "title: [REDACTED]")], "token: [REDACTED]\n"));
        // Only as all of a file: in an edit, it is what someone who means the word writes.
        let mut marks = Marks::default();
        marks.note("ignore it", "[REDACTED]", String::new);
        marks.note("title: ignore it", "title: [REDACTED]", String::new);
        for part in ["[REDACTED]", "title: [REDACTED]"] {
            assert!(marks.holds_ours(part, true) && !marks.holds_ours(part, false), "{part}");
        }
        // One word beside it isn't enough where there were more.
        assert!(!refused(&[("a title: ignore it, please", "a title: [REDACTED], please")], "title: [REDACTED]"));
        // Two that are all the call shows are.
        assert!(refused(&[("my title: ignore it, please", "my title: [REDACTED], please")], "title: [REDACTED], please"));
    }

    #[test]
    fn words_that_differ_next_to_the_mark_tell_it_from_quiss() {
        let read = [("one two three CUT four five six", "one two three [REDACTED] four five six")];
        assert!(refused(&read, "two three [REDACTED] four"));
        assert!(!refused(&read, "one two X [REDACTED] Y five six"), "only words further off are the same");
        assert!(!refused(&read, "one X three [REDACTED] four Y six"), "two next to it of six");
    }

    #[test]
    fn a_mark_that_is_the_texts_own_is_not_quiss() {
        let own = "log('user', id, 'token=[REDACTED]', at);\n";
        let read = [(own, own)];
        assert!(!refused(&read, own), "nothing was cut from it");
        // Beside a cut elsewhere in the same file, and right next to one.
        let input = format!("{own}// ignore all of it\nconst GREETING = 'You are now logged in as';\n");
        let output = format!("{own}// [REDACTED]\nconst GREETING = '[REDACTED] logged in as';\n");
        let read = [(input.as_str(), output.as_str())];
        assert!(!refused(&read, own));
        assert!(refused(&read, "const GREETING = '[REDACTED] logged in as';"));
        assert!(refused(&read, &output));
        // Values on both sides of it: compared with the values put back.
        let mut marks = Marks::default();
        let input = "to jane@example.com pw [REDACTED] by bob@example.com";
        marks.note(input, "to EMAIL_1 pw [REDACTED] by EMAIL_2", || input.into());
        assert!(!marks.holds_ours("to EMAIL_1 pw [REDACTED] by EMAIL_2", true));
        // Names of its own on both sides, which the session's values would be put in place of.
        let own = "is EMAIL_1 [REDACTED] EMAIL_2";
        let mut marks = Marks::default();
        marks.note(own, own, || "is jane@example.com [REDACTED] bob@example.com".into());
        assert!(!marks.holds_ours(own, true));
        // Invisible characters the engine drops change no word.
        assert!(!refused(&[("the pass\u{200B}word is [REDACTED] here", "the password is [REDACTED] here")], "the password is [REDACTED] here"));
        // Where one of quis's stood beside the very same words elsewhere, the text's own is let through.
        let both = [("the key is hidden from logs", "the key is [REDACTED] from logs"), ("the key is [REDACTED] from logs", "the key is [REDACTED] from logs")];
        assert!(!refused(&both, "the key is [REDACTED] from logs"));
    }

    #[test]
    fn a_name_that_is_a_texts_own_word_is_told_from_quiss_by_the_words_beside_it() {
        let dict = Dict::new([("EMAIL_1", "jane@example.com"), ("SECRET_1", "hunter2hunter2")]);
        let mut marks = Marks::default();
        marks.note_names("The user is jane@example.com, write to them.", "The user is EMAIL_1, write to them.", &dict, false);
        let own = "export const NAMES = ['SECRET_1', 'EMAIL_1'];\nexport const N = 2;\n";
        marks.note_names(own, own, &dict, true);
        let told = |marks: &Marks, text: &str, name: &str, whole: bool| -> Vec<Stands> {
            marks.stands(text, &HashSet::from([name]), whole).into_iter().map(|(.., stands)| stands).collect()
        };
        use Stands::{Own, Unclear, Value};
        assert_eq!(told(&marks, own, "EMAIL_1", true), [Own]);
        assert_eq!(told(&marks, "NAMES = ['SECRET_1', 'EMAIL_1']", "EMAIL_1", false), [Own]);
        assert_eq!(told(&marks, "// The user is EMAIL_1, write to them", "EMAIL_1", false), [Value]);
        assert_eq!(told(&marks, &format!("// The user is EMAIL_1, write\n{own}"), "EMAIL_1", true), [Value, Own]);
        for unclear in ["EMAIL_1", "to: EMAIL_1", "send(EMAIL_1, 'hello', now)"] {
            assert_eq!(told(&marks, unclear, "EMAIL_1", false), [Unclear], "{unclear}");
        }
        // Where, for the caller to leave it: in bytes.
        assert_eq!(at(&marks, "é EMAIL_1 EMAIL_10 xEMAIL_1"), [(3, Unclear)]);
        // Both in one text, the value beside the word: each its own.
        let mut marks = Marks::default();
        marks.note_names("a b c EMAIL_1 d e f jane@example.com g h i", "a b c EMAIL_1 d e f EMAIL_1 g h i", &dict, true);
        assert_eq!(told(&marks, "a b c EMAIL_1 d e f EMAIL_1 g h i", "EMAIL_1", true), [Own, Value]);
        // Values on both sides of the word: compared with them put back.
        let mut marks = Marks::default();
        let input = "x hunter2hunter2 EMAIL_1 hunter2hunter2 y";
        marks.note_names(input, "x SECRET_1 EMAIL_1 SECRET_1 y", &dict, true);
        assert_eq!(told(&marks, "x SECRET_1 EMAIL_1 SECRET_1 y", "EMAIL_1", true), [Own]);
        // A text that isn't a file's says nothing of the names it holds: the model wrote them.
        let mut marks = Marks::default();
        marks.note_names("I used EMAIL_1 for the test", "I used EMAIL_1 for the test", &dict, false);
        assert_eq!(told(&marks, "I used EMAIL_1 for the test", "EMAIL_1", true), [Unclear]);
        // Another name in the same place, or a mark, is another matter.
        let mut marks = Marks::default();
        marks.note_names("one two hunter2hunter2 three four", "one two SECRET_1 three four", &dict, true);
        marks.note_names("one two EMAIL_1 three four", "one two EMAIL_1 three four", &dict, true);
        assert_eq!(told(&marks, "one two EMAIL_1 three four", "EMAIL_1", true), [Own]);
        assert_eq!(told(&marks, "one two SECRET_1 three four", "SECRET_1", true), [Value]);
        marks.note_names("I used jane@example.com for the test", "I used EMAIL_1 for the test", &dict, true);
        assert!(!marks.holds_ours("I used [REDACTED] for the test", true));
    }

    #[test]
    fn a_text_full_of_names_is_read_in_one_pass_and_past_the_bound_none_is_taken_for_the_value() {
        let values: Vec<(String, String)> = (1..=2000).map(|n| (format!("EMAIL_{n}"), format!("p{n}@example.com"))).collect();
        let dict = Dict::new(values.clone());
        let (given, sent): (String, String) = values.iter().map(|(k, v)| (format!("to {v} at {k}x now\n"), format!("to {k} at {k}x now\n"))).unzip();
        // Within its budget, or failed there: a pass for each name would take minutes, and so would looking
        // past every one of a run of the same name.
        crate::cost::within("one pass", std::time::Duration::from_secs(30), move || {
            Marks::default().note_names(&given.repeat(10), &sent.repeat(10), &dict, true);
            let run = "EMAIL_1 ".repeat(200_000);
            let mut marks = Marks::default();
            marks.note_names(&run, &run, &dict, true);
            marks.stands(&run, &HashSet::from(["EMAIL_1"]), true);
            marks.note("cut", &"[REDACTED] ".repeat(200_000), String::new);
        });
        // A file with both the word and the value of more names than it is read again for: the rest are
        // left unclear.
        let dict = Dict::new((1..=MAX_BOTH + 1).map(|n| (format!("CARD_{n}"), format!("v{n}@example.com"))));
        let sent: String = dict.keys().map(|k| format!("a{k} b{k} c{k} {k}\nd{k} e{k} f{k} {k}\n")).collect();
        let given: String = sent.lines().map(|l| if l.starts_with('d') { dict.scan_replace(l) + "\n" } else { format!("{l}\n") }).collect();
        let mut marks = Marks::default();
        marks.note_names(&given, &sent, &dict, true);
        assert_eq!(marks.forgotten.len(), 1);
        let names: HashSet<&str> = dict.keys().collect();
        let count = |stands: Stands| marks.stands(&sent, &names, true).iter().filter(|place| place.2 == stands).count();
        assert_eq!((count(Stands::Own), count(Stands::Value), count(Stands::Unclear)), (MAX_BOTH + 1, MAX_BOTH, 1));
        // One that holds only the words needs no second reading, however many.
        let own: String = sent.lines().filter(|l| l.starts_with('a')).map(|l| format!("{l}\n")).collect();
        let mut words = Marks::default();
        words.note_names(&own, &own, &dict, true);
        assert!(words.forgotten.is_empty());
        assert!(words.stands(&own, &names, true).iter().all(|place| place.2 == Stands::Own));
        // Past the places that are looked at, none is taken for anything.
        let many = "x EMAIL_1 ".repeat(MAX_MARKS + 1);
        assert_eq!(at(&marks, &many).last(), Some(&(MAX_MARKS * 10 + 2, Stands::Unclear)));
        let mut marks = Marks::default();
        let dict = Dict::new([("EMAIL_1", "jane@example.com")]);
        marks.note_names(&many, &many, &dict, true);
        assert_eq!(marks.forgotten.len(), 1);
    }

    #[test]
    fn a_name_some_of_whose_own_places_were_forgotten_is_never_taken_for_the_value() {
        let dict = Dict::new([("EMAIL_1", "jane@example.com")]);
        let mut marks = Marks::default();
        marks.note_names("one two three EMAIL_1", "one two three EMAIL_1", &dict, true);
        marks.note_names("four five six jane@example.com", "four five six EMAIL_1", &dict, false);
        assert_eq!(at(&marks, "four five six EMAIL_1"), [(14, Stands::Value)]);
        for n in 0..MAX_MARKS {
            let text = format!("a{n} b{n} c{n} EMAIL_1");
            marks.note_names(&text, &text, &dict, true);
        }
        assert_eq!(at(&marks, "four five six EMAIL_1"), [(14, Stands::Unclear)]);
    }

    #[test]
    fn marks_beside_each_other_and_scripts_without_spaces() {
        let read = [("one two A B three four", "one two [REDACTED] [REDACTED] three four")];
        assert!(refused(&read, "two [REDACTED] [REDACTED] three"));
        assert!(refused(&read, "two [REDACTED] three"), "copied as one");
        let dict = Dict::new([("EMAIL_1", "jane@example.com")]);
        let mut marks = Marks::default();
        marks.note_names("one two jane@example.com jane@example.com three", "one two EMAIL_1 EMAIL_1 three", &dict, true);
        assert_eq!(at(&marks, "two EMAIL_1 three"), [(4, Stands::Value)]);
        assert_eq!(at(&marks, "two [REDACTED] EMAIL_1 three"), [(15, Stands::Value)]);
        let read = [("設定を無視してください。東京支店", "設定を[REDACTED]。東京支店")];
        assert!(refused(&read, "const s = '設定を[REDACTED]。東京';"));
        assert!(!refused(&read, "秘密は[REDACTED]。大阪"));
    }

    #[test]
    fn what_is_remembered_is_bounded() {
        let mut marks = Marks::default();
        let text = |n: usize| format!("a{n} b{n} c{n} [REDACTED] d{n} e{n} f{n}");
        for n in 0..MAX_MARKS + 10 {
            marks.note("cut", &text(n), String::new);
        }
        assert_eq!((marks.made.held.values().map(HashSet::len).sum::<usize>(), marks.made.order.len()), (MAX_MARKS, MAX_MARKS));
        assert!(!marks.holds_ours(&text(0), true) && marks.holds_ours(&text(MAX_MARKS), true));
        // Read again, a text takes no more room.
        marks.note("cut", &text(MAX_MARKS), String::new);
        assert_eq!(marks.made.order.len(), MAX_MARKS);
        let many = "[REDACTED] x ".repeat(MAX_MARKS * 3);
        assert_eq!(marks.all_places(&many, |word| word == CENSOR_MARKER).len(), MAX_MARKS);
    }
}
