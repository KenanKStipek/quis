//! Whether a tool call changes quis's own folder, `~/.config/quis`: the marker there that pauses quis, its
//! settings, the sign-in. An agent that writes there turns quis off as surely as `quis folder off` does, so the
//! hook asks the person first ([`super::hook`]).
//!
//! A command is followed as far as its words tell: where `cd` takes it, what its variables hold, what braces and
//! links stand for. What only reads there, or only names the folder (a commit message, a text that it writes
//! elsewhere), asks nothing; where the words leave that open, the person is asked. A fence, not a wall: a script of the
//! agent's own that writes there isn't seen.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::hook::{names_by_a_pattern, shell_segments, Word};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// quis's folder for its settings, and a config that lies elsewhere.
fn own_places() -> Vec<PathBuf> {
    let config = var("HOME").map(|h| Path::new(&h).join(".config")).into_iter().chain(var("XDG_CONFIG_HOME").map(PathBuf::from));
    config.map(|c| c.join("quis")).chain(var("QUIS_CONFIG").map(PathBuf::from)).collect()
}

/// The files that lie there, for a pattern that may fit one.
const ITS_FILES: &[&str] = &["quis", "paused", "config.yaml", "credentials", "proxy-token", "codex-proxy-token", "codex-setup.json", "claude-code-plugin-settings.json", "config.yaml.bak-20260101-000000", "team", "team.joined", "joined.json", "key", "guardrails.json", "state.json"];

/// Where `path` really leads: without `.` and `..`, and with every link on the way followed, also one to something that
/// isn't there yet.
fn real(path: &Path) -> PathBuf {
    let mut to = PathBuf::new();
    // How many of its folders aren't there: nothing below one is.
    let mut missing = 0usize;
    for part in path.components() {
        match part {
            Component::ParentDir => {
                to.pop();
                missing = missing.saturating_sub(1);
            }
            Component::CurDir => {}
            other => {
                to.push(other);
                if missing > 0 {
                    missing += 1;
                } else if let Ok(real) = to.canonicalize() {
                    to = real;
                } else if let Ok(link) = std::fs::read_link(&to) {
                    to = plain(&to.parent().unwrap_or(&to).join(link));
                } else {
                    missing = 1;
                }
            }
        }
    }
    to
}

/// The same without a look at the disk, as a shell's `cd` takes `..`.
fn plain(path: &Path) -> PathBuf {
    let mut to = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => drop(to.pop()),
            Component::CurDir => {}
            other => to.push(other),
        }
    }
    to
}

/// A path to compare: macOS takes `QUIS` for `quis`.
fn folded(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") { PathBuf::from(path.to_string_lossy().to_lowercase()) } else { path.to_path_buf() }
}

/// quis's own places, by where they really are.
struct Own(Vec<PathBuf>);

impl Own {
    fn new() -> Own {
        Own(own_places().iter().flat_map(|p| [folded(&real(p)), folded(&plain(p))]).collect())
    }

    /// Whether `path`, a whole one, is there or below it.
    fn holds(&self, path: &Path) -> bool {
        [real(path), plain(path)].iter().any(|p| self.0.iter().any(|own| folded(p).starts_with(own)))
    }

    /// Whether `path` is a folder above them; `just`: the one right above.
    fn lie_below(&self, path: &Path, just: bool) -> bool {
        [real(path), plain(path)].iter().map(|p| folded(p)).any(|p| self.0.iter().any(|own| if just { own.parent() == Some(&p) } else { own.starts_with(&p) && *own != p }))
    }
}

/// Whether a file tool that writes `path`, from the folder `cwd`, writes there.
pub fn holds(path: &str, cwd: Option<&str>) -> bool {
    let path = match (path.strip_prefix("~/"), var("HOME")) {
        (Some(rest), Some(home)) => Path::new(&home).join(rest),
        _ => Path::new(cwd.unwrap_or("/")).join(path),
    };
    Own::new().holds(&path)
}

// ---- a command, made plain ----------------------------------------------------------------------------

/// Programs that only read what they are given, whatever their options.
const READS: &[&str] = &[
    "cat", "ls", "head", "tail", "less", "more", "bat", "grep", "egrep", "fgrep", "rg", "ag", "ack", "wc", "stat", "file", "diff", "cmp", "cd", "pushd", "popd", "pwd", "echo", "printf", "test", "[", "[[", "true",
    "false", ":", "jq", "shasum", "sha256sum", "md5", "md5sum", "realpath", "readlink", "basename", "dirname", "uniq", "cut", "tr", "tree", "du", "od", "xxd", "quis",
];
/// What sets a variable, or only heads a loop.
const SETS: &[&str] = &["export", "local", "declare", "typeset", "readonly", "unset", "for", "select", "case", "read"];
/// Words of the shell's own before a command.
const SHELLS: &[&str] = &["if", "then", "else", "elif", "fi", "do", "done", "esac", "while", "until", "!", "time", "command", "exec", "nohup"];
/// What git does without a change to a file.
const GIT_READS: &[&str] = &["grep", "log", "show", "diff", "status", "blame", "ls-files", "rev-parse", "commit", "add", "branch", "tag", "shortlog", "describe", "cat-file"];
/// Programs that change files, and run nothing.
const RUNS_NOTHING: &[&str] = &["mkdir", "touch", "cp", "mv", "ln", "rm", "chmod", "tee"];
/// Where following a command ends, so that a long one can't keep the person waiting: how long it may get, how long what a
/// variable holds, how many variables in a word, how many folders it stands in, how many looks at the disk.
const MOST: usize = 256 * 1024;
const MOST_HELD: usize = 4096;
const MOST_IN_A_WORD: usize = 16;
const MOST_FOLDERS: usize = 16;
const MOST_LOOKS: usize = 1000;
const MOST_PATHS: usize = 5000;

fn is_name(s: &str) -> bool {
    !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The program of a simple command, past what stands before it.
fn program(words: &[Word]) -> Option<usize> {
    words.iter().position(|w| !SHELLS.contains(&w.raw.as_str()) && !w.raw.split_once('=').is_some_and(|(k, _)| is_name(k)))
}

/// Where a command's texts stand, and the commands inside of its words, by their bytes.
#[derive(Default)]
struct Layout {
    /// The texts that it writes (`<<EOF`), each with the line that ends it, and whether the shell runs what stands there in
    /// `$(…)`.
    texts: Vec<(std::ops::Range<usize>, bool)>,
    /// What stands in `"$(…)"` or `"`…`"`.
    inner: Vec<std::ops::Range<usize>>,
}

/// What a place in a command stands in.
#[derive(Clone, Copy, PartialEq)]
enum Within {
    /// Commands, with so many `(` open: the whole, or `$(…)`.
    Commands(usize),
    /// A sum, `$((…))`: a `<<` there is none of a text's.
    Sum(usize),
    Quotes,
    Ticks,
}

fn layout(command: &str) -> Layout {
    let bytes = command.as_bytes();
    let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let mut out = Layout::default();
    let mut stack: Vec<(Within, usize)> = vec![(Within::Commands(0), 0)];
    let mut ends: Vec<(String, bool, bool)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let (within, _) = *stack.last().unwrap_or(&(Within::Commands(0), 0));
        i += 1;
        // What begins in quotes and among commands alike.
        match (within, c) {
            (_, b'\\') => {
                i += 1;
                continue;
            }
            (_, b'$') if at(i) == b'(' => {
                let sum = at(i + 1) == b'(';
                i += if sum { 2 } else { 1 };
                stack.push((if sum { Within::Sum(2) } else { Within::Commands(0) }, i));
                continue;
            }
            (Within::Sum(_), b'`') | (Within::Quotes | Within::Commands(_) | Within::Ticks, b'`') => {
                if let Some(open) = stack.iter().rposition(|(w, _)| *w == Within::Ticks) {
                    if open > 0 && stack[open - 1].0 == Within::Quotes {
                        out.inner.push(stack[open].1..i - 1);
                    }
                    stack.truncate(open);
                } else {
                    stack.push((Within::Ticks, i));
                }
                continue;
            }
            _ => {}
        }
        match within {
            Within::Quotes => {
                if c == b'"' {
                    stack.pop();
                }
            }
            Within::Sum(depth) => match c {
                b')' if depth == 1 => drop(stack.pop()),
                b')' => stack.last_mut().into_iter().for_each(|s| s.0 = Within::Sum(depth - 1)),
                b'(' => stack.last_mut().into_iter().for_each(|s| s.0 = Within::Sum(depth + 1)),
                _ => {}
            },
            Within::Commands(_) | Within::Ticks => {
                let depth = if let Within::Commands(depth) = within { depth } else { 0 };
                let before = if i > 1 { at(i - 2) } else { b'\n' };
                match c {
                    b'"' => stack.push((Within::Quotes, i)),
                    b'\'' => i = command[i..].find('\'').map_or(bytes.len(), |n| i + n + 1),
                    b'#' if before.is_ascii_whitespace() || b";|&(".contains(&before) => i = command[i..].find('\n').map_or(bytes.len(), |n| i + n),
                    b'(' if at(i) == b'(' && command[..i - 1].trim_end_matches([' ', '\t']).ends_with([';', '|', '&', '\n', '{']) | command[..i - 1].trim_start().is_empty() => {
                        i += 1;
                        stack.push((Within::Sum(2), i));
                    }
                    b'(' if within != Within::Ticks => stack.last_mut().into_iter().for_each(|s| s.0 = Within::Commands(depth + 1)),
                    b')' if depth > 0 => stack.last_mut().into_iter().for_each(|s| s.0 = Within::Commands(depth - 1)),
                    b')' if within != Within::Ticks && stack.len() > 1 => {
                        let from = stack.pop().map_or(0, |s| s.1);
                        if stack.last().is_some_and(|s| s.0 == Within::Quotes) {
                            out.inner.push(from..i - 1);
                        }
                    }
                    b'<' if at(i) == b'<' && at(i + 1) == b'<' => i += 2,
                    b'<' if at(i) == b'<' => {
                        i += 1;
                        let tabs = at(i) == b'-';
                        i += usize::from(tabs);
                        i += command[i..].len() - command[i..].trim_start_matches([' ', '\t']).len();
                        let word = command[i..].split(|c: char| c.is_whitespace() || ";|&()<>".contains(c)).next().unwrap_or_default();
                        i += word.len();
                        let end: String = word.chars().filter(|c| !['"', '\'', '\\'].contains(c)).collect();
                        if !end.is_empty() {
                            ends.push((end.clone(), tabs, word == end));
                        }
                    }
                    b'\n' => {
                        for (end, tabs, runs) in ends.drain(..) {
                            let from = i;
                            let mut to = i;
                            let ended = command[i..].split_inclusive('\n').any(|line| {
                                to += line.len();
                                let line = line.trim_end_matches('\n');
                                (if tabs { line.trim_start_matches('\t') } else { line }) == end
                            });
                            // No line ends it: then nothing of it is taken for a text.
                            if !ended {
                                break;
                            }
                            let live = runs && command[from..to].contains(['`', '$']) && (command[from..to].contains("$(") || command[from..to].contains('`'));
                            out.texts.push((from..to, live));
                            i = to;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// The commands that stand inside of a command's words, where the shell runs them all the same: `"$(…)"`.
fn inner(command: &str) -> Vec<String> {
    let mut left = MOST;
    let mut all: Vec<String> = Vec::new();
    for range in layout(command).inner.into_iter().rev() {
        // Whole ones first; what is in one is in it.
        if range.len() > left {
            break;
        }
        left -= range.len();
        all.extend(command.get(range).map(str::to_string));
    }
    all
}

/// `command` without the texts it writes (`<<EOF`), where nothing in it could run one of them.
fn without_documents(command: &str) -> String {
    let layout = layout(command);
    if layout.texts.is_empty() || layout.texts.iter().any(|(_, live)| *live) {
        return command.to_string();
    }
    let mut rest = String::with_capacity(command.len());
    let mut from = 0;
    for (text, _) in &layout.texts {
        rest.push_str(&command[from..text.start]);
        from = text.end;
    }
    rest.push_str(&command[from..]);
    let harmless = |s: &Vec<Word>| program(s).is_none_or(|at| reads(&s[at..]) || SETS.contains(&s[at].raw.as_str()) || RUNS_NOTHING.contains(&s[at].base.as_str()));
    let all = |text: &str| shell_segments(text, false).iter().all(harmless);
    if all(&rest) && inner(&rest).iter().all(|i| all(i)) { rest } else { command.to_string() }
}

/// `${NAME}` as `$NAME`, and `${NAME:-word}` as what it comes to.
fn without_braces(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    // Where each `${` stands that isn't closed yet: the innermost ends first.
    let mut open: Vec<usize> = Vec::new();
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '$' && chars.next_if_eq(&'{').is_some() {
            open.push(out.len() - 1);
            out.push('{');
        }
        let Some(start) = open.pop_if(|_| c == '}') else { continue };
        let inside = &out[start + 2..out.len() - 1];
        let (name, or) = inside.find([':', '-', '=']).map_or((inside, None), |at| (&inside[..at], Some(inside[at..].trim_start_matches(':'))));
        let goes_on = chars.peek().is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
        let new = match or.map(|o| o.strip_prefix(['-', '='])) {
            _ if !is_name(name) => None,
            Some(word) => word.map(|w| var(name).unwrap_or_else(|| w.to_string())),
            None => (!goes_on).then(|| format!("${name}")),
        };
        if let Some(new) = new {
            out.truncate(start);
            out.push_str(&new);
        }
    }
    out
}

/// `a{b,c}d` as `abd acd`.
fn without_choices(command: &str) -> String {
    let mut text = command.to_string();
    let ends = |c: char| c.is_whitespace() || ";|&()<>\"'`".contains(c);
    for _ in 0..64 {
        // The first that holds no other, and no end of a word.
        let mut open: Option<(usize, bool)> = None;
        let choice = text.char_indices().find_map(|(at, c)| {
            match c {
                '{' => open = Some((at, false)),
                ',' => open.iter_mut().for_each(|o| o.1 = true),
                '}' => return open.take().filter(|(_, several)| *several).map(|(start, _)| (start, at)),
                c if ends(c) => open = None,
                _ => {}
            }
            None
        });
        let Some((open, close)) = choice.filter(|_| text.len() < MOST) else { break };
        let start = text[..open].rfind(ends).map_or(0, |at| at + text[at..].chars().next().map_or(1, char::len_utf8));
        let end = text[close..].find(ends).map_or(text.len(), |at| close + at);
        let (before, after) = (&text[start..open], &text[close + 1..end]);
        let words: Vec<String> = text[open + 1..close].split(',').take(64).map(|w| format!("{before}{w}{after}")).collect();
        text.replace_range(start..end, &words.join(" "));
    }
    text
}

/// Where a command writes with `>`, outside of quotes: each target as it is written, without its quotes. (`2>&1` is none.)
fn written(command: &str) -> Vec<String> {
    let mut all = Vec::new();
    let mut quote = None;
    let mut before = ' ';
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\\') => drop(chars.next()),
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') if before.is_whitespace() => while chars.next_if(|c| *c != '\n').is_some() {},
            (None, '>') => {
                while chars.next_if(|c| ">|! \t".contains(*c)).is_some() {}
                if chars.next_if_eq(&'&').is_some() && chars.peek().is_some_and(|c| c.is_ascii_digit() || *c == '-') {
                    continue;
                }
                while chars.next_if(|c| " \t".contains(*c)).is_some() {}
                let mut target = String::new();
                let mut inside = None;
                while let Some(c) = chars.next_if(|c| inside.is_some() || !(c.is_whitespace() || ";&|()<>".contains(*c))) {
                    match inside {
                        Some(q) if c == q => inside = None,
                        None if c == '"' || c == '\'' => inside = Some(c),
                        _ => target.push(c),
                    }
                }
                all.push(target);
            }
            _ => {}
        }
        before = c;
    }
    all
}

// ---- its words ----------------------------------------------------------------------------------------

/// Whether the text of `word` is, or holds, a path into quis's folder: `~/.config/quis/…`, `$XDG_CONFIG_HOME/quis`,
/// `quis/paused`, the same by a pattern, or `$QUIS_CONFIG`.
fn names_it(word: &str) -> bool {
    let is = |part: &str, name: &str| part == name || names_by_a_pattern(part, name);
    word.to_ascii_lowercase().split(divides).any(|path| {
        let mut parts: Vec<&str> = Vec::new();
        for (i, part) in path.split('/').enumerate() {
            match part {
                "." => {}
                "" if i > 0 => {}
                ".." if parts.last().is_some_and(|p| *p != ".." && !p.is_empty()) => drop(parts.pop()),
                part => parts.push(part),
            }
        }
        let into = |(i, part): (usize, &&str)| {
            is(part, "quis")
                && match i.checked_sub(1).map(|before| parts[before]) {
                    Some(before) => is(before, ".config") || before.contains("config_home"),
                    None => parts.get(1).is_some_and(|next| ["paused", "config.yaml", "credentials", "team", "team.joined"].iter().any(|f| is(next, f))),
                }
        };
        parts.iter().enumerate().any(into) || path.contains("$quis_config") || path.contains("${quis_config")
    })
}

/// What stands between the paths in a word: `of=…`, `open('…')`.
fn divides(c: char) -> bool {
    c.is_whitespace() || "\"'(),;=".contains(c)
}

/// How far a command was followed.
struct Followed {
    own: Own,
    /// The folders it has stood in, the last one last.
    stood: Vec<PathBuf>,
    /// What its variables hold: `$` where nobody knows.
    holds: BTreeMap<String, Vec<String>>,
    /// The paths that were looked at, and whether each leads there.
    looked: std::cell::RefCell<BTreeMap<PathBuf, bool>>,
    /// How many more paths are followed.
    left: std::cell::Cell<usize>,
}

impl Followed {
    /// `word` with what its variables hold. A `$` that is left stands for something nobody knows.
    fn said(&self, word: &str) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut rest = word;
        for _ in 0..MOST_IN_A_WORD {
            let Some((before, after)) = rest.split_once('$') else { break };
            all.iter_mut().for_each(|a| a.push_str(before));
            let end = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len());
            let (name, next) = after.split_at(end);
            let values = self.holds.get(name).cloned().or_else(|| var(name).filter(|_| is_name(name)).map(|v| vec![v])).unwrap_or_else(|| vec![format!("${name}")]);
            all = all.iter().flat_map(|a| values.iter().map(move |v| format!("{a}{v}"))).take(8).collect();
            rest = next;
        }
        all.iter_mut().for_each(|a| a.push_str(rest));
        all
    }

    /// The whole paths that a part of a word may be.
    fn paths(&self, part: &str) -> Vec<PathBuf> {
        let home = part.strip_prefix('~').filter(|rest| rest.is_empty() || rest.starts_with('/')).and_then(|rest| Some(Path::new(&var("HOME")?).join(rest.trim_start_matches('/'))));
        match home {
            Some(path) => vec![path],
            None if part.starts_with('/') => vec![part.into()],
            None if part.is_empty() || part.contains('$') => Vec::new(),
            None => self.stood.iter().map(|d| d.join(part)).collect(),
        }
    }

    fn any(&self, word: &str, is: &dyn Fn(&Path) -> bool) -> bool {
        let one = |p: PathBuf| {
            self.left.set(self.left.get().saturating_sub(1));
            is(&p)
        };
        self.said(word).iter().any(|w| w.split(divides).chain([w.as_str()]).take_while(|_| self.left.get() > 0).flat_map(|part| self.paths(part)).any(one))
    }

    /// The same, to keep: what is too long to follow is something nobody knows.
    fn to_hold(&self, word: &str) -> Vec<String> {
        self.said(word).into_iter().map(|v| if v.len() > MOST_HELD { "$".into() } else { v }).collect()
    }

    /// Whether `path`, a whole one, is there, by its name or by where it leads.
    fn is_there(&self, path: &Path) -> bool {
        if let Some(known) = self.looked.borrow().get(path) {
            return *known;
        }
        let is = self.looked.borrow().len() < MOST_LOOKS && (names_it(&path.to_string_lossy()) || self.own.holds(path));
        self.looked.borrow_mut().insert(path.to_path_buf(), is);
        is
    }

    /// Whether `word` leads into quis's folder.
    fn leads_in(&self, word: &str) -> bool {
        self.said(word).iter().any(|w| names_it(w)) || self.any(word, &|p| self.is_there(p))
    }

    /// Whether it is the folder above it.
    fn is_above(&self, word: &str) -> bool {
        let named = |w: &String| {
            let last = w.trim_end_matches('/').to_ascii_lowercase();
            let last = last.rsplit('/').next().unwrap_or_default();
            last == ".config" || (w.starts_with('$') && last.trim_matches('$') == "xdg_config_home")
        };
        self.said(word).iter().any(named) || self.any(word, &|p| self.own.lie_below(p, true))
    }

    /// Whether it may be quis's folder by a pattern, or a variable, in the folder above it.
    fn may_be_it(&self, word: &str) -> bool {
        self.said(word).iter().any(|w| {
            let (above, last) = w.trim_end_matches('/').rsplit_once('/').unwrap_or((".", w));
            (last == "*" || last.contains('$') || names_by_a_pattern(last, "quis")) && self.is_above(above)
        })
    }

    fn unseen(&self, word: &str) -> bool {
        self.said(word).iter().any(|w| w.contains('$'))
    }

    fn stands_inside(&self) -> bool {
        self.stood.iter().any(|d| self.own.holds(d))
    }

    /// Take what a simple command sets, and where it goes, into account.
    fn follow(&mut self, words: &[Word]) {
        let sets = words.iter().take_while(|w| SHELLS.contains(&w.raw.as_str()) || SETS.contains(&w.raw.as_str()) || w.raw.starts_with('-') || w.raw.split_once('=').is_some_and(|(k, _)| is_name(k)));
        let set: Vec<(String, Vec<String>)> = sets.filter_map(|w| w.raw.split_once('=')).map(|(k, v)| (k.to_string(), self.to_hold(v))).collect();
        self.holds.extend(set);
        let raw = |i: usize| words.get(i).map(|w| w.raw.as_str());
        if let (Some("for" | "select"), Some(name), Some("in")) = (raw(0), raw(1), raw(2)) {
            let values = words[3..].iter().take(8).flat_map(|w| self.to_hold(&w.raw)).collect();
            self.holds.insert(name.to_string(), values);
        }
        // PowerShell: `$name = value`.
        if let (Some(name), Some("="), Some(value)) = (raw(0).and_then(|w| w.strip_prefix('$')), raw(1), raw(2)) {
            let value = self.to_hold(value);
            self.holds.insert(name.to_string(), value);
        }
        let Some(at) = program(words).filter(|at| ["cd", "pushd"].contains(&words[*at].raw.as_str())) else { return };
        let to = words[at + 1..].iter().find(|w| !w.raw.starts_with('-') || w.raw == "-").map_or("~", |w| w.raw.as_str());
        for to in self.said(to).iter().filter(|t| *t != "-") {
            // A name alone is one of the folder it stands in now.
            let now = self.stood.last().cloned();
            let new = if to.starts_with(['/', '~']) || now.is_none() { self.paths(to).into_iter().next() } else { now.map(|n| n.join(to)).filter(|_| !to.contains('$')) };
            // No system takes a longer path.
            let new = new.map(|p| plain(&p)).filter(|p| p.as_os_str().len() < MOST_HELD);
            if new.is_some() && self.stood.len() == MOST_FOLDERS {
                // The one it began in stays, and so does one that is quis's.
                let at = (1..MOST_FOLDERS).find(|i| !self.is_there(&self.stood[*i])).unwrap_or(1);
                self.stood.remove(at);
            }
            self.stood.extend(new);
        }
    }

    /// Whether a simple command changes something there. `named`: the folder was named somewhere in the command, so what
    /// can't be seen may be in it.
    fn changes(&self, words: &[Word], named: bool) -> bool {
        let Some(at) = program(words) else { return false };
        let words = &words[at..];
        let (base, args) = (words[0].base.as_str(), &words[1..]);
        let plain_args = || args.iter().filter(|w| !w.raw.starts_with('-'));
        let has = |option: &str| args.iter().any(|w| w.raw == option || w.raw.starts_with(&format!("{option}=")));
        // `git -C <folder>`, `tar -C <folder>`: its words are from there.
        if let Some(to) = args.iter().position(|w| w.raw == "-C").and_then(|i| args.get(i + 1)) {
            let mut there = Followed { own: Own(self.own.0.clone()), stood: Vec::new(), holds: self.holds.clone(), looked: self.looked.clone(), left: self.left.clone() };
            there.stood = self.said(&to.raw).iter().flat_map(|t| self.paths(t)).collect();
            let rest: Vec<Word> = words.iter().filter(|w| w.raw != "-C" && !std::ptr::eq(*w, to)).map(|w| Word { raw: w.raw.clone(), base: w.base.clone() }).collect();
            if !there.stood.is_empty() && there.changes(&rest, named) {
                return true;
            }
        }
        if ["rm", "mv", "trash", "rmdir"].contains(&base) && args.iter().any(|w| self.is_above(&w.raw) || self.may_be_it(&w.raw)) {
            return true;
        }
        if ["cp", "rsync", "ditto", "scp", "mv", "ln"].contains(&base) {
            // What is put into the folder above may be another `quis`.
            let all: Vec<&Word> = plain_args().collect();
            let Some((to, from)) = all.split_last() else { return named };
            let brings_one = |w: &&Word| w.base == "quis" || w.raw.ends_with(['/', '*', '.']) || names_by_a_pattern(&w.raw, "quis") || self.unseen(&w.raw);
            if self.is_above(&to.raw) && from.iter().any(brings_one) {
                return true;
            }
            // Out of it, it only reads.
            let elsewhere = args.iter().any(|w| w.raw.starts_with("-t") || w.raw.starts_with("--target") || w.raw.starts_with("--remove"));
            if ["cp", "rsync", "ditto", "scp"].contains(&base) && !elsewhere {
                return self.leads_in(&to.raw) || (named && self.unseen(&to.raw));
            }
        }
        if base == "find" {
            return self.finds(args, named);
        }
        if reads(words) {
            // A program of its own, in quotes: `sed 's/a/b/w …'`.
            return ["sed", "awk", "gawk"].contains(&base) && args.iter().any(|w| w.raw.contains(' ') && self.leads_in(&w.raw));
        }
        if SETS.contains(&base) {
            return false;
        }
        // What it does is in what it is given, by another command or a file.
        let given = base == "xargs" || (["sh", "bash", "zsh", "dash", "ksh", "fish"].contains(&base) && plain_args().next().is_none() && !has("--version"));
        self.stands_inside() || (named && (given || args.iter().any(|w| self.unseen(&w.raw) || w.raw == "{}"))) || words.iter().any(|w| self.leads_in(&w.raw))
    }

    /// `find` that deletes, or starts something that does.
    fn finds(&self, args: &[Word], named: bool) -> bool {
        const STARTS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];
        let starts_a_change = args.windows(2).any(|w| STARTS.contains(&w[0].raw.as_str()) && !READS.contains(&w[1].base.as_str())) || args.last().is_some_and(|w| STARTS.contains(&w.raw.as_str()));
        if !(starts_a_change || args.iter().any(|w| w.raw == "-delete" || w.raw.starts_with("-fprint"))) {
            return false;
        }
        let from: Vec<&str> = args.iter().map(|w| w.raw.as_str()).skip_while(|w| ["-H", "-L", "-P", "-E", "-x"].contains(w)).take_while(|w| !w.starts_with(['-', '!'])).collect();
        let from = if from.is_empty() { vec!["."] } else { from };
        // Which names it looks for, where it says so.
        let after = |options: &[&str]| args.windows(2).filter(|w| options.contains(&w[0].raw.as_str())).map(|w| w[1].raw.to_ascii_lowercase()).collect::<Vec<_>>();
        let (names, paths) = (after(&["-name", "-iname"]), after(&["-path", "-ipath", "-wholename", "-regex", "-iregex"]));
        let fits = |n: &String| n.contains('$') || n == "*" || ITS_FILES.iter().any(|f| n == f || names_by_a_pattern(n, f));
        let looks_for_it = if names.is_empty() { paths.is_empty() || paths.iter().any(|p| p.contains("quis") || p.contains('$')) } else { names.iter().any(fits) };
        from.iter().any(|w| self.leads_in(w) || (looks_for_it && self.any(w, &|p| self.own.lie_below(p, false))) || (named && self.unseen(w)))
    }
}

/// Whether a program only reads, with these options.
fn reads(words: &[Word]) -> bool {
    let (base, args) = (words[0].base.as_str(), &words[1..]);
    // `-uo` holds an `o`.
    let short = |letter: char| args.iter().any(|w| w.raw.starts_with('-') && !w.raw.starts_with("--") && w.raw.contains(letter));
    let long = |option: &str| args.iter().any(|w| w.raw.starts_with(option));
    match base {
        "sed" | "yq" => !short('i') && !long("--in"),
        "sort" => !short('o') && !long("--o"),
        "awk" | "gawk" | "mawk" => !short('i') && !long("--in") && !args.iter().any(|w| w.raw.contains(['>', '|']) || w.raw.contains("system")),
        "git" => {
            let mut rest = args.iter().map(|w| w.raw.as_str());
            loop {
                match rest.next() {
                    Some("-C") => drop(rest.next()),
                    Some("--no-pager" | "-P") => {}
                    Some(sub) if GIT_READS.contains(&sub) => return !long("--output") && !long("--open-files") && !(sub == "grep" && short('O')),
                    _ => return false,
                }
            }
        }
        _ => READS.contains(&base),
    }
}

/// Whether a shell command, started in the folder `cwd`, changes something there, as far as its words tell.
pub fn changed_by(command: &str, powershell: bool, cwd: Option<&str>) -> bool {
    let followed = |text: &str| without_choices(&without_braces(text));
    let whole = if powershell { command.replace('\\', "/") } else { without_documents(command) };
    let text = if powershell { whole.clone() } else { followed(&whole) };
    let inner: Vec<String> = if powershell { Vec::new() } else { inner(&whole).iter().map(|i| followed(i)).collect() };
    let segments: Vec<Vec<Word>> = std::iter::once(&text).chain(&inner).flat_map(|t| shell_segments(t, powershell)).collect();
    let start = cwd.map(PathBuf::from).into_iter().filter(|d| d.is_absolute()).collect();
    let mut f = Followed { own: Own::new(), stood: start, holds: BTreeMap::new(), looked: Default::default(), left: std::cell::Cell::new(MOST_PATHS) };
    // Folders it leaves again count all the way: `(cd …)` ends where nobody sees it.
    segments.iter().for_each(|s| f.follow(s));
    let targets: Vec<String> = std::iter::once(&text).chain(&inner).flat_map(|t| written(t)).collect();
    let into: Vec<bool> = targets.iter().map(|t| f.leads_in(t)).collect();
    let named = f.stands_inside() || into.contains(&true) || segments.iter().flatten().any(|w| f.leads_in(&w.raw));
    into.contains(&true) || (named && targets.iter().any(|t| f.unseen(t))) || segments.iter().any(|s| f.changes(s, named))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_made_plain() {
        for (from, to) in [("a ${B}/c ${B}c", "a $B/c ${B}c"), ("\"${NOBODY_SET_IT:-$X/${Y}}/z\"", "\"$X/$Y/z\""), ("${A[0]} ${#B} ${C%/*} }", "${A[0]} ${#B} ${C%/*} }")] {
            assert_eq!(without_braces(from), to);
        }
        for (from, to) in [("touch ~/{a,b}/c d", "touch ~/a/c ~/b/c d"), ("x{a,{b,c}}", "xa xb xa xc"), ("{ a; } {a b,c} ${X}", "{ a; } {a b,c} ${X}"), ("é{a,b}", "éa éb")] {
            assert_eq!(without_choices(from), to);
        }
        assert_eq!(written("a > x 2>&1 >>'y z' 2> /dev/null; echo '> no' \"> no\" # > no\nb >| \"$C\"/d &> e"), ["x", "y z", "/dev/null", "$C/d", "e"]);
        assert_eq!(without_documents("cat > a <<EOF\nx\nEOF\nls"), "cat > a <<EOF\nls");
        assert_eq!(without_documents("git commit -m \"$(cat <<'EOF'\nit's \"x\nEOF\n)\" && ls"), "git commit -m \"$(cat <<'EOF'\n)\" && ls");
        assert_eq!(inner("a \"$(b $(c) \"$(d)\")\" '$(e)' $(f) \"`g`\" \"$((1+2))\" \"\\$(h)\""), ["g", "b $(c) \"$(d)\"", "d"]);
        for whole in ["sh <<EOF\nx\nEOF", "cat <<EOF | sh\nx\nEOF", "cat <<EOF\n$(x)\nEOF", "cat > a <<'EOF'\nx\nEOF\n./a", "cat <<< x\ny", "echo $((1<<3))\nx", "(( 1<<3 ))\nx", "# a << b\nx", "echo \"x << y\"\nx", "grep '<<EOF' x\ny", "cat <<EOF\nx", "echo \"$(sh <<'EOF'\nx\nEOF\n)\""] {
            assert_eq!(without_documents(whole), whole);
        }
    }

    /// A hook that takes too long lets the command through: what is long, or refers to itself again and again, ends soon.
    #[test]
    fn a_long_command_is_read_in_no_time() {
        let n = 60_000;
        let doubled: String = (0..60).map(|i| format!("A{}=$A{i}$A{i}\n", i + 1)).collect();
        let long = [
            format!("{{{}", "}".repeat(n)), "{a,b}".repeat(n / 5), "${A".repeat(n), "${A}".repeat(n), "$A".repeat(n), format!("A0=x\n{doubled}touch $A60"), "cd a; ".repeat(n / 6), "touch a/b/c ".repeat(n / 12),
            (0..n / 8).map(|i| format!("a{i}/b ")).collect(), "cat <<A\n".repeat(n / 8), format!("rm {}", "*/".repeat(n)), ">".repeat(n), "find . -delete ".repeat(n / 15), "\"$(".repeat(n / 3), format!("{}{}", "\"$(".repeat(n / 6), ")\"".repeat(n / 6)), "((".repeat(n / 2), "`".repeat(n), "<<E ".repeat(n / 4), "x <<E\nE\n".repeat(n / 8),
        ];
        for text in long {
            let what = text.chars().take(20).collect::<String>();
            crate::cost::within(&what, std::time::Duration::from_secs(60), move || (changed_by(&text, false, Some("/tmp")), changed_by(&text, true, Some("/tmp"))));
        }
    }
}
