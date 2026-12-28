//! What a file that a shell reads **sets**: aliases, functions, variables, and which files it reads in turn. A shell shows
//! what one new window has; another window may get something else from the same files, by a branch that the asked one
//! didn't take. So the files are read too, for what they set anywhere: after `&&`, in one line of an `if` or a `case`, in
//! what `eval` or `trap` is given. What only names a tool (a comment, a list of plugins, a path) sets nothing.
//!
//! There are **two looks, and both count:** at the whole text, which knows what a line stands in, and at each line by
//! itself. A quote that nobody closes, or that only looks like one, leads the first look astray for all that follows; the
//! second loses no more than that line. It may take a text that is only written somewhere (`<<EOF`) for commands: then
//! a person reads one sentence more, and none is ever missing for it.
//!
//! This is a look at the words and no shell: what is put together while it runs is told as not known ([`UNKNOWN`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Stands in a word for something that only the shell knows.
pub const UNKNOWN: char = '\0';
/// Between the words that a loop's variable stands for.
const OR: char = '\u{1}';
/// How deep what `eval` is given is read, and how long a value may get.
const DEEP: usize = 3;
const LONGEST: usize = 4096;
/// How deep words in words are read (`${A:-${B:-…}}`, `"$("$(…)")"`).
const NESTED: usize = 32;
/// How many ends of texts are looked for in vain: each look goes to the end of the file.
const IN_VAIN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// An alias, with its text.
    Alias(String),
    /// fish's: it takes the name's place where a person types it, and nowhere else, so no test sees it.
    Abbreviation,
    Function,
    Variable(String),
    /// `hash name=path`: the program itself.
    Program(String),
}

impl What {
    fn kind(&self) -> u8 {
        match self {
            What::Alias(_) => 0,
            What::Abbreviation => 1,
            What::Function => 2,
            What::Variable(_) => 3,
            What::Program(_) => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub name: String,
    pub what: What,
    /// The function it stands in, by a number of its own.
    pub within: Option<usize>,
    /// The lines of the command that sets it: the first and the last.
    lines: (usize, usize),
}

/// What one file says.
#[derive(Debug, Clone, Default)]
pub struct Sets {
    pub all: Vec<Setting>,
    /// The files it reads, as they are written, patterns too.
    pub reads: Vec<String>,
    /// For each function, the names of what it starts.
    starts: Vec<(usize, String)>,
    /// The first lines of what sets the folders where programs are found, outside of a function.
    paths: Vec<usize>,
}

impl Sets {
    /// Whether the function that a setting stands in starts `name` itself: then the setting is for that.
    pub fn is_for(&self, setting: &Setting, name: &str) -> bool {
        setting.within.is_some_and(|f| self.starts.iter().any(|(g, n)| *g == f && n.rsplit('/').next() == Some(name)))
    }

    /// Whether a function in it starts `name`.
    pub fn a_function_starts(&self, name: &str) -> bool {
        self.starts.iter().any(|(_, n)| n.rsplit('/').next() == Some(name))
    }

    /// Whether it sets the folders where programs are found (`PATH`) at line `from` (0: the first) or after it. In a
    /// function that is for whoever calls it, and doesn't count.
    pub fn sets_path_behind(&self, from: usize) -> bool {
        self.paths.iter().any(|line| *line >= from)
    }
}

/// Whether this sets the folders where programs are found. zsh's `path=(…)` is the same list; another shell's `path` is
/// somebody's word, which holds no list.
fn is_path(s: &Setting) -> bool {
    matches!(&s.what, What::Variable(value) if s.name == "PATH" || (s.name == "path" && value.contains(UNKNOWN))) && s.within.is_none()
}

/// Read `text`. `vars`: what the variables hold that are known so far, and from here on.
pub fn read(text: &str, fish: bool, vars: &mut BTreeMap<String, String>) -> Sets {
    let mut by_line = vars.clone();
    let mut whole = Reader::new(vars, fish);
    whole.read(text, None, 0);
    let (functions, mut out) = (whole.functions, whole.out);
    // Each line by itself.
    let mut second = Reader { functions, ..Reader::new(&mut by_line, fish) };
    for (n, line) in text.lines().enumerate() {
        second.first = n;
        // It goes on in the next line, so what it begins with is for a command there.
        match line.strip_suffix('\\') {
            Some(line) => second.read(&format!("{line} {UNKNOWN}\n"), None, 0),
            None => second.read(&format!("{line}\n"), None, 0),
        }
    }
    out.paths = out.all.iter().filter(|s| is_path(s)).map(|s| s.lines.0).collect();
    let Sets { all, reads, starts, .. } = second.out;
    // What the first look told already, by its lines, which only grow.
    let mut known: BTreeMap<(String, u8), Vec<(usize, usize)>> = BTreeMap::new();
    out.all.iter().for_each(|s| known.entry((s.name.clone(), s.what.kind())).or_default().push(s.lines));
    let alone = |s: &Setting| {
        let lines = known.get(&(s.name.clone(), s.what.kind())).map_or(&[][..], Vec::as_slice);
        let before = &lines[..lines.partition_point(|(from, _)| *from <= s.lines.0)];
        before.last().is_none_or(|(_, to)| *to < s.lines.0)
    };
    let all: Vec<Setting> = all.into_iter().filter(alone).collect();
    // A line by itself doesn't say whether it stands in a function: one that is indented may.
    let lines: Vec<&str> = text.lines().collect();
    out.paths.extend(all.iter().filter(|s| is_path(s) && !lines[s.lines.0].starts_with([' ', '\t'])).map(|s| s.lines.0));
    out.all.extend(all);
    out.starts.extend(starts);
    let seen: BTreeSet<String> = out.reads.iter().cloned().collect();
    out.reads.extend(reads.into_iter().filter(|r| !seen.contains(r)));
    for (name, value) in by_line {
        vars.entry(name).or_insert(value);
    }
    out
}

/// The files that a path with `*` and `?` in it stands for, in order; the path itself where it has none.
pub fn files_of(pattern: &str, most: usize) -> Vec<PathBuf> {
    let mut all = vec![PathBuf::from("/")];
    for part in pattern.split('/').filter(|p| !p.is_empty()) {
        if !part.contains(['*', '?']) {
            all.iter_mut().for_each(|p| p.push(part));
            continue;
        }
        all = all
            .iter()
            .flat_map(|dir| {
                let mut names: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().take(2000).map(|e| e.file_name()).collect();
                names.retain(|n| n.to_str().is_some_and(|n| (part.starts_with('.') || !n.starts_with('.')) && fits(part, n)));
                names.sort();
                names.into_iter().map(move |n| dir.join(n))
            })
            .take(most)
            .collect();
    }
    all.retain(|p| p.is_file());
    all
}

/// Whether `name` fits a pattern of `*` and `?`: each `*` takes as little as it can.
fn fits(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        match p.get(i) {
            Some('*') => {
                star = Some((i, j));
                i += 1;
            }
            Some(c) if *c == '?' || *c == n[j] => (i, j) = (i + 1, j + 1),
            _ => match star {
                Some((at, taken)) => {
                    star = Some((at, taken + 1));
                    (i, j) = (at + 1, taken + 1);
                }
                None => return false,
            },
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// A word: its text without quotes, and whether all of it stands there without them.
#[derive(Debug, Clone, Default)]
struct Word {
    text: String,
    quoted: bool,
}

/// What a `{`, or a word of fish's, opened, and the function that it stands in.
struct Block {
    function: Option<usize>,
}

struct Reader<'a> {
    vars: &'a mut BTreeMap<String, String>,
    fish: bool,
    out: Sets,
    functions: usize,
    /// The number of the text's first line, and the lines of the command that is read now.
    first: usize,
    now: (usize, usize),
    /// How deep in words of words.
    nested: usize,
}

/// The place in a text, by its characters.
struct At<'t> {
    text: &'t [char],
    i: usize,
    /// The ends of texts (`<<EOF`) that no line has, and how many were looked for.
    in_vain: BTreeSet<String>,
}

/// What stands between brackets.
#[derive(Clone, Copy, PartialEq)]
enum Inside {
    /// Commands, or a list of words: with quotes, comments, and texts that a command is given.
    Commands,
    /// A sum, or a pattern: with quotes.
    Quotes,
    /// Neither: inside of `"…"`, an apostrophe is none.
    Plain,
}

impl At<'_> {
    fn new(text: &[char]) -> At<'_> {
        At { text, i: 0, in_vain: BTreeSet::new() }
    }

    fn peek(&self, n: usize) -> Option<char> {
        self.text.get(self.i + n).copied()
    }

    /// Past everything up to `end`, the place being behind what opened it; what is nested is seen to.
    fn past(&mut self, open: char, end: char, inside: Inside) {
        self.past_nested(open, end, inside, 0);
    }

    fn past_nested(&mut self, open: char, end: char, inside: Inside, nested: usize) {
        let mut depth = 1;
        let mut before = open;
        let mut texts: Vec<(String, bool)> = Vec::new();
        while let Some(c) = self.peek(0) {
            self.i += 1;
            match c {
                '\\' => self.i += 1,
                '\'' if inside != Inside::Plain => {
                    while self.peek(0).is_some_and(|q| q != '\'') {
                        // `$'…'` has escapes.
                        self.i += if before == '$' && self.peek(0) == Some('\\') { 2 } else { 1 };
                    }
                    self.i += 1;
                }
                '"' if inside != Inside::Plain => self.past_quotes(nested + 1),
                // `(#i)`, `${#x}`: no comment.
                '#' if inside == Inside::Commands && before.is_whitespace() => while self.peek(0).is_some_and(|c| c != '\n') {
                    self.i += 1;
                },
                '<' if inside == Inside::Commands && self.peek(0) == Some('<') => texts.extend(self.text_begins()),
                '\n' => self.past_texts(&mut texts),
                c if c == end => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                c if c == open => depth += 1,
                _ => {}
            }
            before = c;
        }
    }

    /// Past the end of `"…"`, the place being behind its beginning. `$(…)` in it has quotes of its own.
    fn past_quotes(&mut self, nested: usize) {
        while let Some(c) = self.peek(0) {
            self.i += 1;
            match (c, self.peek(0)) {
                ('"', _) => return,
                ('\\', _) => self.i += 1,
                ('$', Some('(')) if nested < NESTED => {
                    self.i += 1;
                    let inside = if self.peek(0) == Some('(') { Inside::Quotes } else { Inside::Commands };
                    self.past_nested('(', ')', inside, nested + 1);
                }
                ('$', Some('{')) => {
                    self.i += 1;
                    self.past_nested('{', '}', Inside::Plain, nested + 1);
                }
                _ => {}
            }
        }
    }

    /// A text may begin (`<<EOF`), the place being behind the first `<`: the line that ends it, and whether tabs may
    /// stand before that. (`<<<` is given a word.)
    fn text_begins(&mut self) -> Option<(String, bool)> {
        self.i += 1;
        if self.peek(0) == Some('<') {
            self.i += 1;
            return None;
        }
        let tabs = self.peek(0) == Some('-');
        self.i += usize::from(tabs);
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.i += 1;
        }
        let mut end = String::new();
        while let Some(c) = self.peek(0).filter(|c| !c.is_whitespace() && !";|&()<>".contains(*c)) {
            self.i += 1;
            end.extend(Some(c).filter(|c| !matches!(c, '\'' | '"' | '\\')));
        }
        (!end.is_empty()).then_some((end, tabs))
    }

    /// Past the texts that begin on this line, each to the line that ends it. One that no line ends is none.
    fn past_texts(&mut self, texts: &mut Vec<(String, bool)>) {
        for (end, tabs) in texts.drain(..) {
            if self.in_vain.contains(&end) || self.in_vain.len() >= IN_VAIN {
                continue;
            }
            let from = self.i;
            let mut ended = false;
            while !ended && self.i < self.text.len() {
                let line: String = self.text[self.i..].iter().take_while(|c| **c != '\n').collect();
                self.i += line.chars().count() + 1;
                ended = (if tabs { line.trim_start_matches('\t') } else { &line }) == end;
            }
            if !ended {
                self.i = from;
                self.in_vain.insert(end);
            }
        }
    }

    /// Past blanks, on this line; the next character.
    fn next_after_blanks(&self) -> Option<char> {
        self.text[self.i.min(self.text.len())..].iter().find(|c| !matches!(c, ' ' | '\t')).copied()
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Words of a shell's own before a command.
const BEFORE: &[&str] = &["if", "then", "elif", "else", "while", "until", "do", "!", "time", "builtin", "command", "noglob", "nocorrect", "and", "or", "not", "begin", "always"];

impl<'a> Reader<'a> {
    fn new(vars: &'a mut BTreeMap<String, String>, fish: bool) -> Reader<'a> {
        Reader { vars, fish, out: Sets::default(), functions: 0, first: 0, now: (0, 0), nested: 0 }
    }

    fn read(&mut self, text: &str, within: Option<usize>, depth: usize) {
        let chars: Vec<char> = text.chars().collect();
        let mut at = At::new(&chars);
        // Which line the place is in, up to where that was counted.
        let (mut line, mut counted) = (self.first, 0);
        let mut blocks: Vec<Block> = Vec::new();
        let mut words: Vec<Word> = Vec::new();
        let mut word: Option<Word> = None;
        // A function whose body comes next, and the ends of texts that start on the next line.
        let mut body: Option<usize> = None;
        let mut texts: Vec<(String, bool)> = Vec::new();
        // `for x (…)`: the words between the brackets are what it stands for.
        let mut looped: Option<String> = None;
        while let Some(c) = at.peek(0) {
            // What `eval` is given stands in the lines of its command.
            if depth == 0 {
                line += chars[counted..at.i].iter().filter(|c| **c == '\n').count();
                counted = at.i;
                self.now = (if words.is_empty() && word.is_none() { line } else { self.now.0 }, line);
            }
            at.i += 1;
            let ends = matches!(c, ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')');
            if ends {
                if let Some(w) = word.take() {
                    // `NAME=(…)`: a list, which sets that variable to something.
                    if c == '(' && w.text.ends_with('=') {
                        at.past('(', ')', Inside::Commands);
                        words.push(Word { text: format!("{}{UNKNOWN}", w.text), quoted: false });
                        continue;
                    }
                    let brace = (!w.quoted && !self.fish).then_some(w.text.as_str());
                    if brace == Some("{") && (words.is_empty() || body.is_some() || words[0].text == "function") {
                        if words.first().is_some_and(|w| w.text == "function") {
                            body = Some(self.function(&words[1..], &blocks, within));
                        }
                        words.clear();
                        blocks.push(Block { function: body.take().or(Self::within(&blocks, within)) });
                    } else if brace == Some("}") && !blocks.is_empty() {
                        self.command(&std::mem::take(&mut words), &blocks, within, depth);
                        blocks.pop();
                    } else if self.fish || !words.is_empty() || w.quoted || !BEFORE.contains(&w.text.as_str()) {
                        words.push(w);
                    }
                }
            }
            match c {
                ' ' | '\t' => {}
                '(' => {
                    let heads = words.len() == 1 || words.first().is_some_and(|w| w.text == "function");
                    if at.peek(0) == Some('(') && words.is_empty() {
                        at.past('(', ')', Inside::Quotes);
                    } else if heads && !self.fish && at.next_after_blanks() == Some(')') {
                        let names: Vec<Word> = words.iter().filter(|w| w.text != "function").cloned().collect();
                        body = Some(self.function(&names, &blocks, within));
                        words.clear();
                        at.past('(', ')', Inside::Plain);
                        // `name(){ …`
                        if at.peek(0) == Some('{') {
                            at.i += 1;
                            blocks.push(Block { function: body.take().or(Self::within(&blocks, within)) });
                        }
                    } else {
                        looped = words.iter().position(|w| w.text == "for").and_then(|i| words.get(i + 1)).map(|w| w.text.clone()).filter(|n| words.len() == 2 && is_name(n));
                        self.command(&std::mem::take(&mut words), &blocks, within, depth);
                    }
                }
                ')' => match looped.take() {
                    Some(name) => {
                        self.stands_for(&name, &std::mem::take(&mut words));
                    }
                    None => self.command(&std::mem::take(&mut words), &blocks, within, depth),
                },
                '\n' | ';' | '&' | '|' => {
                    if !self.fish && words.len() > 1 && words[0].text == "function" {
                        // Its `{` stands on the next line.
                        body = Some(self.function(&words[1..], &blocks, within));
                        words.clear();
                    } else if !words.is_empty() {
                        body = None;
                    }
                    if self.fish {
                        self.fishs(&words, &mut blocks, within);
                    }
                    self.command(&std::mem::take(&mut words), &blocks, within, depth);
                    if c == '\n' {
                        at.past_texts(&mut texts);
                    }
                }
                '#' if word.is_none() => while at.peek(0).is_some_and(|c| c != '\n') {
                    at.i += 1;
                },
                '<' if at.peek(0) == Some('<') => texts.extend(at.text_begins()),
                '<' | '>' => words.extend(word.take()),
                c => self.letter(c, &mut at, word.get_or_insert_with(Word::default)),
            }
        }
        if depth == 0 {
            self.now.1 = line + chars[counted.min(chars.len())..].iter().filter(|c| **c == '\n').count();
        }
        words.extend(word.filter(|w| w.quoted || w.text != "}"));
        self.command(&words, &blocks, within, depth);
    }

    /// One character of a word, or all that stands in quotes there.
    fn letter(&mut self, c: char, at: &mut At, word: &mut Word) {
        match c {
            '\\' => {
                let next = at.peek(0);
                at.i += 1;
                word.text.extend(next.filter(|c| *c != '\n'));
            }
            '\'' => {
                word.quoted = true;
                while let Some(c) = at.peek(0) {
                    at.i += 1;
                    match c {
                        '\'' => break,
                        '\\' if self.fish && matches!(at.peek(0), Some('\'' | '\\')) => {
                            word.text.extend(at.peek(0));
                            at.i += 1;
                        }
                        c => word.text.push(c),
                    }
                }
            }
            '"' => {
                word.quoted = true;
                while let Some(c) = at.peek(0) {
                    at.i += 1;
                    match c {
                        '"' => break,
                        '\\' => {
                            let next = at.peek(0);
                            at.i += 1;
                            match next {
                                Some(c @ ('"' | '\\' | '$' | '`')) => word.text.push(c),
                                Some('\n') | None => {}
                                Some(c) => word.text.extend(['\\', c]),
                            }
                        }
                        '$' => self.variable(at, word, true),
                        '`' => self.passed(at, word, '`'),
                        c => word.text.push(c),
                    }
                }
            }
            '$' => self.variable(at, word, false),
            '`' => self.passed(at, word, '`'),
            '~' if (word.text.is_empty() || word.text.ends_with('=')) && !word.quoted && at.peek(0).is_none_or(|c| c == '/' || c.is_whitespace() || ";)".contains(c)) => {
                word.text.push_str(self.vars.get("HOME").map_or("~", String::as_str));
            }
            c => word.text.push(c),
        }
    }

    fn passed(&mut self, at: &mut At, word: &mut Word, end: char) {
        at.past(UNKNOWN, end, Inside::Plain);
        word.text.push(UNKNOWN);
    }

    /// What stands after a `$`.
    fn variable(&mut self, at: &mut At, word: &mut Word, in_quotes: bool) {
        let mut name = String::new();
        match at.peek(0) {
            Some('(') => {
                at.i += 1;
                let inside = if at.peek(0) == Some('(') { Inside::Quotes } else { Inside::Commands };
                at.past('(', ')', inside);
            }
            Some('{') => {
                let from = at.i + 1;
                at.i += 1;
                at.past('{', '}', if in_quotes { Inside::Plain } else { Inside::Quotes });
                name = at.text[from.min(at.text.len())..at.i.saturating_sub(1).clamp(from.min(at.text.len()), at.text.len())].iter().collect();
            }
            Some('\'') if !in_quotes => {
                // `$'…'`: its escapes are the shell's.
                at.i += 1;
                word.quoted = true;
                while let Some(c) = at.peek(0) {
                    at.i += 1;
                    match c {
                        '\'' => break,
                        '\\' => {
                            at.i += 1;
                            word.text.push(UNKNOWN);
                        }
                        c => word.text.push(c),
                    }
                }
                return;
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                while let Some(c) = at.peek(0).filter(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    at.i += 1;
                    name.push(c);
                }
            }
            Some(c) if "?!#$*@-".contains(c) || c.is_ascii_digit() => at.i += 1,
            // zsh: `$+name`, `$~name`.
            Some('+' | '=' | '~' | '^') if at.peek(1).is_some_and(|c| c.is_ascii_alphabetic() || c == '_') => {}
            // bash: `$"…"`.
            Some('"') if !in_quotes => return,
            // It stands for itself.
            _ => return word.text.push('$'),
        }
        // `${NAME:-word}`: the word, where the variable holds nothing.
        if let Some((var, other)) = name.find([':', '-', '=']).and_then(|i| Some((&name[..i], name[i..].trim_start_matches(':').strip_prefix(['-', '='])?))).filter(|(var, _)| is_name(var)) {
            match self.vars.get(var).filter(|v| !v.is_empty()) {
                Some(_) => name = var.to_string(),
                None => {
                    let other = other.to_string();
                    return self.instead(&other, word, in_quotes);
                }
            }
        }
        match self.vars.get(&name).filter(|v| is_name(&name) && v.len() + word.text.len() < LONGEST) {
            Some(value) => word.text.push_str(value),
            None => word.text.push(UNKNOWN),
        }
    }

    /// What stands in place of a variable that holds nothing: as if it stood there itself.
    fn instead(&mut self, text: &str, word: &mut Word, in_quotes: bool) {
        if self.nested >= NESTED {
            return word.text.push(UNKNOWN);
        }
        self.nested += 1;
        let chars: Vec<char> = text.chars().collect();
        let mut at = At::new(&chars);
        let mut new = Word::default();
        while let Some(c) = at.peek(0) {
            at.i += 1;
            match c {
                '$' => self.variable(&mut at, &mut new, in_quotes),
                c if in_quotes && c != '`' && c != '\\' => new.text.push(c),
                c => self.letter(c, &mut at, &mut new),
            }
        }
        self.nested -= 1;
        word.quoted |= new.quoted;
        word.text.push_str(if word.text.len() + new.text.len() < LONGEST { &new.text } else { "\0" });
    }

    fn within(blocks: &[Block], within: Option<usize>) -> Option<usize> {
        blocks.last().and_then(|b| b.function).or(within)
    }

    /// A function of these names begins: its number.
    fn function(&mut self, names: &[Word], blocks: &[Block], outer: Option<usize>) -> usize {
        let within = Self::within(blocks, outer);
        self.out.all.extend(names.iter().filter(|w| !w.text.starts_with('-')).map(|w| Setting { name: w.text.clone(), what: What::Function, within, lines: self.now }));
        self.functions += 1;
        self.functions
    }

    /// fish's blocks: words open them, and `end` closes them.
    fn fishs(&mut self, words: &[Word], blocks: &mut Vec<Block>, within: Option<usize>) {
        let words: Vec<&Word> = words.iter().skip_while(|w| ["and", "or", "not", "else"].contains(&w.text.as_str())).collect();
        match words.first().map(|w| w.text.as_str()) {
            Some("function") => {
                let name: Vec<Word> = words.get(1).map(|w| (*w).clone()).into_iter().collect();
                let function = Some(self.function(&name, blocks, within));
                blocks.push(Block { function });
            }
            Some("if" | "for" | "while" | "switch" | "begin") => blocks.push(Block { function: Self::within(blocks, within) }),
            Some("end") => drop(blocks.pop()),
            _ => {}
        }
    }

    /// `name` stands for each of `words` in turn.
    fn stands_for(&mut self, name: &str, words: &[Word]) {
        let all: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        let all = all.join(&OR.to_string());
        self.vars.insert(name.to_string(), if all.len() < LONGEST { all } else { UNKNOWN.to_string() });
    }

    /// One command, by its words.
    fn command(&mut self, words: &[Word], blocks: &[Block], outer: Option<usize>, depth: usize) {
        let within = Self::within(blocks, outer);
        let from = words.iter().take_while(|w| !w.quoted && BEFORE.contains(&w.text.as_str())).count();
        let words = &words[from..];
        let assigned = |w: &Word| {
            let (name, value) = w.text.split_once('=')?;
            Some((name.strip_suffix('+').unwrap_or(name).to_string(), value.to_string()))
        };
        let sets: Vec<(String, String)> = words.iter().map_while(|w| assigned(w).filter(|(n, _)| is_name(n) || n.ends_with(']'))).collect();
        let lines = self.now;
        let mut set = |name: &str, what: What| self.out.all.push(Setting { name: name.to_string(), what, within, lines });
        let Some(first) = words.get(sets.len()) else {
            // Nothing but `NAME=value`: from here on.
            for (name, value) in sets {
                let inside = |list: &str| name.strip_prefix(list).and_then(|n| n.strip_suffix(']')).map(str::to_string);
                if let Some(name) = inside("aliases[") {
                    set(&name, What::Alias(value));
                } else if let Some(name) = inside("functions[") {
                    set(&name, What::Function);
                } else if is_name(&name) {
                    set(&name, What::Variable(value.clone()));
                    self.vars.insert(name, value);
                }
            }
            return;
        };
        let args = &words[sets.len() + 1..];
        let plain = || args.iter().filter(|w| !w.text.starts_with('-'));
        match first.text.as_str() {
            "alias" | "abbr" => {
                let mut rest = plain();
                while let Some(w) = rest.next() {
                    match assigned(w).filter(|_| first.text == "alias") {
                        Some((name, value)) => set(&name, What::Alias(value)),
                        // fish: `alias name value`. Elsewhere that only shows them.
                        None if self.fish => {
                            let text: Vec<&str> = rest.by_ref().map(|w| w.text.as_str()).collect();
                            if !text.is_empty() {
                                set(&w.text, if first.text == "abbr" { What::Abbreviation } else { What::Alias(text.join(" ")) });
                            }
                        }
                        None => {}
                    }
                }
            }
            "export" | "typeset" | "declare" | "local" | "readonly" => {
                for w in plain() {
                    let (name, value) = match assigned(w) {
                        Some(both) => both,
                        // What it holds by now, for everybody from here on.
                        None if first.text == "export" => match self.vars.get(&w.text) {
                            Some(v) => (w.text.clone(), v.clone()),
                            None => continue,
                        },
                        None => continue,
                    };
                    set(&name, What::Variable(value.clone()));
                    self.vars.insert(name, value);
                }
            }
            "set" if self.fish => {
                let mut rest = plain();
                if let Some(name) = rest.next().filter(|_| !args.iter().any(|w| w.text.starts_with('-') && !w.text.starts_with("--") && w.text.contains(['e', 'q', 'S']))) {
                    let value = rest.map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                    set(&name.text, What::Variable(value.clone()));
                    self.vars.insert(name.text.clone(), value);
                }
            }
            "fish_add_path" if self.fish => set("PATH", What::Variable(UNKNOWN.to_string())),
            "hash" => plain().filter_map(assigned).for_each(|(name, path)| set(&name, What::Program(path))),
            "source" | "." => self.out.reads.extend(plain().next().into_iter().flat_map(|w| w.text.split(OR)).filter(|f| f.starts_with('/') && !f.contains(UNKNOWN)).map(str::to_string)),
            "for" | "select" => {
                if let (Some(name), Some("in")) = (args.first(), args.get(1).map(|w| w.text.as_str())) {
                    self.stands_for(&name.text.clone(), &args[2..]);
                }
            }
            "eval" | "trap" if depth < DEEP => {
                let text = if first.text == "eval" { args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ") } else { args.first().map(|w| w.text.clone()).unwrap_or_default() };
                self.read(&text, within, depth + 1);
            }
            name => self.out.starts.extend(within.map(|f| (f, name.to_string()))),
        }
    }
}

/// The files that zsh said it reads (`-o sourcetrace`, with `PS4` as [`TRACE`]), in what it wrote for errors.
pub fn traced(err: &str) -> Vec<PathBuf> {
    let one = |line: &str| {
        let (before, _) = line.strip_suffix("> <sourcetrace>")?.rsplit_once(':')?;
        let path = Path::new(&before[before.find("+/")? + 1..]);
        Some(path.to_path_buf())
    };
    err.lines().filter_map(one).collect()
}

/// How zsh begins each such line, where the person's own files don't change it.
pub const TRACE: &str = "+%N:%i> ";

#[cfg(test)]
mod tests {
    use super::*;

    fn of(text: &str, fish: bool) -> (Sets, BTreeMap<String, String>) {
        let mut vars = BTreeMap::from([("HOME".to_string(), "/h".to_string())]);
        (read(text, fish, &mut vars), vars)
    }

    fn sets(text: &str) -> Vec<(String, What)> {
        of(text, false).0.all.into_iter().map(|s| (s.name, s.what)).collect()
    }

    fn alias(name: &str, text: &str) -> (String, What) {
        (name.into(), What::Alias(text.into()))
    }

    #[test]
    fn what_is_set_anywhere_in_a_line() {
        let c = || vec![alias("claude", "claude --bare")];
        for text in [
            "alias claude='claude --bare'", "[[ $T == vscode ]] && alias claude='claude --bare'", "if x; then alias claude=\"claude --bare\"; fi", "case $T in vscode) alias claude='claude --bare';; esac",
            "case $T in\n  (a|vscode) alias \"claude=claude --bare\" ;;\nesac", "x || { alias claude=claude\\ --bare; }", "(( x )) && aliases[claude]='claude --bare'", "eval \"alias claude='claude --bare'\"",
            "trap 'x && alias claude=\"claude --bare\"' DEBUG", "a=(b 'c)' claude); alias claude='claude --bare' # alias claude=x", "x <<< y; alias claude='claude --bare'", "alias -- claude='claude --bare'",
        ] {
            assert_eq!(sets(text).into_iter().filter(|(_, w)| !matches!(w, What::Variable(_))).collect::<Vec<_>>(), c(), "{text}");
        }
        for text in ["claude() { x; }", "x && claude() { x; }", "if x; then claude () { x; }; fi", "function claude { x; }", "function claude() { x; }", "function claude\n{\n x\n}", "claude(){ x; }", "eval 'claude() { x; }'", "claude()\n{\n x\n}"] {
            assert_eq!(sets(text), [("claude".to_string(), What::Function)], "{text}");
        }
        assert_eq!(sets("hash claude=~/old/claude"), [("claude".to_string(), What::Program("/h/old/claude".into()))]);
    }

    /// Ordinary lines that a look loses its place in easily: what stands after them is found all the same. The files in
    /// `tests/fixtures/guided/shell` are such ones, whole.
    #[test]
    fn what_stands_after_an_ordinary_line() {
        let window = "[[ $TERM_PROGRAM == vscode ]] && alias claude='claude --bare'\n";
        let found = |before: &str, setting: &str, name: &str| of(&format!("{before}\n{setting}"), false).0.all.iter().filter(|s| s.name == name).map(|s| s.what.clone()).collect::<Vec<_>>();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/guided/shell");
        let files: Vec<String> = std::fs::read_dir(dir).unwrap().map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap()).collect();
        assert!(files.len() >= 6);
        let lines = [
            "has() { echo \"$1\" | grep -q \"^x$\"; }", "PS1=\"%n %~ $\"", "plugins=(\n  git  # don't remove\n)", "now=$(\n  # it's late\n  date\n)", "help=$(cat <<EOF\nit's (me\nEOF\n)", "x='", "x=\"", "x=$(", "x=${", "x=(", "x=`", "cat <<EOF",
            "echo $", "a=$\"b\"", "a=\"$(echo \"it's\")\"", "((", "f() {",
        ];
        for before in files.iter().map(String::as_str).chain(lines) {
            assert_eq!(found(before, window, "claude"), [What::Alias("claude --bare".into())], "{before}");
            assert_eq!(found(before, "claude() {\n  command claude --bare\n}\n", "claude"), [What::Function], "{before}");
            assert_eq!(found(before, "function claude\n{\n  command claude --bare\n}\n", "claude"), [What::Function], "{before}");
            assert_eq!(found(before, "[ a ] && export X=1\n", "X").last(), Some(&What::Variable("1".into())), "{before}");
            assert_eq!(of(&format!("{before}\n[ a ] && . ~/more.sh\n"), false).0.reads.last().map(String::as_str), Some("/h/more.sh"), "{before}");
        }
    }

    /// The second look sees one line, and nothing of what it stands in: what the first one knows better, it doesn't tell twice.
    #[test]
    fn two_looks_tell_a_thing_once() {
        let of = |text: &str| of(text, false).0;
        for text in ["work() {\n  export X=1\n  claude\n}", "work() {\n  [ a ] &&\n    export X=1\n  claude\n}", "eval '\nwork() {\n  export X=1; claude\n}'"] {
            let s = of(text);
            let x: Vec<&Setting> = s.all.iter().filter(|s| s.name == "X").collect();
            assert!(x.len() == 1 && x[0].within.is_some() && s.is_for(x[0], "claude"), "{text}: {:?}", s.all);
        }
        assert_eq!(sets("alias a=1 \\\n  claude='x\ny'").iter().filter(|(n, w)| n == "claude" && matches!(w, What::Alias(_))).count(), 1);
        for none in ["X=1 \\\n  claude \"$@\"", "work() {\n  env \\\n    X=1 \\\n    claude\n}"] {
            assert!(!sets(none).iter().any(|(n, _)| n == "X"), "{none}");
        }
    }

    #[test]
    fn a_word_in_place_of_a_variable() {
        for (text, value) in [("X=\"${NONE:-$HOME/.config}/claude\"", "/h/.config/claude"), ("X=${HOME:-/x}/y", "/h/y"), ("X=${NONE-~/a}", "/h/a"), ("X=\"${NONE:-${NOR:-b}}\"", "b"), ("X=\"${NONE:=c}\"", "c"), ("X=\"5$\"", "5$"), ("X=\"${NONE:-$NOR}/z\"", "\0/z"), ("X=${HOME%/*}", "\0")] {
            assert_eq!(sets(text), [("X".to_string(), What::Variable(value.into()))], "{text}");
        }
        assert_eq!(of("source \"${ZDOTDIR:-$HOME}/.vscode.zsh\"", false).0.reads, ["/h/.vscode.zsh"]);
    }

    #[test]
    fn a_mention_sets_nothing() {
        for text in [
            "# alias claude=x", "plugins=(git claude)", "words=(alias claude=x)", "echo \"alias claude='x'\"", "alias claude", "claude --help", "[ -d ~/claude ] && ls claude",
            "x $(alias claude=y)", "case claude in claude) ;; esac", "compdef _x claude", "unalias claude", "unset claude",
        ] {
            assert!(sets(text).iter().all(|(n, w)| n != "claude" && matches!(w, What::Variable(_))), "{text}: {:?}", sets(text));
        }
    }

    #[test]
    fn variables_and_where_they_are_set() {
        let of = |text: &str| of(text, false).0;
        let first = |text: &str| of(text).all.into_iter().find(|s| s.name == "X").map(|s| (s.what, s.within.is_some()));
        assert_eq!(first("[[ a ]] && export X=1"), Some((What::Variable("1".into()), false)));
        assert_eq!(first("X=~/w; export X"), Some((What::Variable("/h/w".into()), false)));
        assert_eq!(first("f() {\n  if a; then export X=1; fi\n}"), Some((What::Variable("1".into()), true)));
        assert_eq!(first("f() { :; }\nexport X=\"$HOME/a\""), Some((What::Variable("/h/a".into()), false)));
        for none in ["X=1 claude", "alias a='X=1 claude'", "f() { X=1 claude; }", "echo X=1"] {
            assert_eq!(first(none), None, "{none}");
        }
        let s = of("f() { export X=1; command claude \"$@\"; }\ng() { export X=1; }");
        assert_eq!(s.all.iter().filter(|s| s.name == "X").map(|x| s.is_for(x, "claude")).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn the_files_it_reads() {
        for (text, reads) in [
            ("source ~/a; . \"$HOME/b\"", &["/h/a", "/h/b"][..]),
            ("for f in ~/d/*.zsh(N); do source $f; done", &["/h/d/*.zsh"]),
            ("D=~/d\nfor f in $D/*.sh ${D}/x; do [ -r \"$f\" ] && . \"$f\"; done", &["/h/d/*.sh", "/h/d/x"]),
            ("for f (~/d/*.zsh) source $f", &["/h/d/*.zsh"]),
            ("source $(x)/y; source $NOBODY/z; source relative; source <(x)", &[]),
        ] {
            assert_eq!(of(text, false).0.reads, reads, "{text}");
        }
        let t = tempfile::tempdir().unwrap();
        for f in ["a.sh", "b.sh", "c.txt", ".d.sh"] {
            std::fs::write(t.path().join(f), "").unwrap();
        }
        let names = |p: &str| files_of(&format!("{}/{p}", t.path().display()), 9).iter().map(|f| f.file_name().unwrap().to_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!((names("*.sh"), names("?.*"), names("a.sh"), names("none")), (vec!["a.sh".into(), "b.sh".into()], vec!["a.sh".into(), "b.sh".into(), "c.txt".into()], vec!["a.sh".into()], vec![]));
        assert!(fits("*a*b", "xaab") && !fits("*a*b", "xba") && fits("*", "") && !fits("?", ""));
    }

    #[test]
    fn what_fish_sets() {
        let text = "if test $T = vscode\n  alias claude 'claude --bare'\nend\nfunction codex\n  set -gx X 1\nend\nset -gx Y 2\nabbr -a pi 'pi -ne'\nalias c='claude --x'\n";
        let all: Vec<(String, What, bool)> = of(text, true).0.all.into_iter().map(|s| (s.name, s.what, s.within.is_some())).collect();
        let v = |n: &str, w: What, f: bool| (n.to_string(), w, f);
        assert_eq!(all, [v("claude", What::Alias("claude --bare".into()), false), v("codex", What::Function, false), v("X", What::Variable("1".into()), true), v("Y", What::Variable("2".into()), false), v("pi", What::Abbreviation, false), v("c", What::Alias("claude --x".into()), false)]);
    }

    #[test]
    fn where_the_folders_of_programs_are_set() {
        let behind = |text: &str, fish: bool| of(text, fish).0.sets_path_behind(1);
        for text in ["x\nexport PATH=a:$PATH", "x\nPATH=a", "x\nif a; then\n  PATH=b\nfi", "x\npath=(a $path)", "x\npath+=(a)", "x\ntypeset -x PATH=a"] {
            assert!(behind(text, false), "{text}");
        }
        for text in ["x\nset -gx PATH a $PATH", "x\nfish_add_path ~/a", "x\nif test a\n  fish_add_path -g ~/a\nend"] {
            assert!(behind(text, true), "{text}");
        }
        for text in ["PATH=a", "x\nf() {\n  export PATH=a\n}", "x\nPATH=a claude", "x\npath=/tmp/file", "x\nMANPATH=a", "x\necho PATH=a"] {
            assert!(!behind(text, false), "{text}");
        }
        assert!(!behind("x\nfunction f\n  fish_add_path a\nend", true));
        // Where the look at the whole is lost (a quote that nobody closes), what stands indented may stand in a function.
        assert!(!behind("x='\nf() {\n  export PATH=a\n}", false) && behind("x='\nexport PATH=a", false));
    }

    #[test]
    fn what_zsh_says_it_reads() {
        let err = "+/etc/zshrc:1> <sourcetrace>\nnoise+/h/a b/.zshrc:1> <sourcetrace>\nx> <sourcetrace>\n+relative:1> <sourcetrace>\n";
        assert_eq!(traced(err), [PathBuf::from("/etc/zshrc"), "/h/a b/.zshrc".into()]);
    }

    /// The files are other people's, and long: whatever stands in them, the look ends.
    #[test]
    fn a_long_file_and_an_odd_one_end() {
        let n = 200_000;
        let odd = ["{".repeat(n), "$(".repeat(n), "'".repeat(n), "a() ".repeat(n / 4), "$A".repeat(n), "A=$A$A\n".repeat(n / 7), "`".repeat(n), "eval ".repeat(n / 5), "x <<E\n".repeat(n / 6), "((".repeat(n), "${".repeat(n), "\\".into(), "$".into(), "${".into(), "'".into(), "\"$(".repeat(n / 3), "${A:-".repeat(n / 5), "x=$(cat <<E\n".repeat(n / 13), (0..n / 12).map(|i| format!("x <<E{i}\n")).collect(), "alias a=1\n".repeat(n / 10)];
        for text in odd {
            let what = text.chars().take(20).collect::<String>();
            crate::cost::within(&what, std::time::Duration::from_secs(20), move || (of(&text, false), of(&text, true)));
        }
    }
}
