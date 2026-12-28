//! A shell command read loosely, for [`super::carries`]: whatever stands in it, something is read. Quotes, `\`, `$'…'`,
//! `$HOME`, `${NAME:-x}`, a variable that the command itself sets, `{a,b}` and a continued line are undone; what stands in
//! `$(…)`, `` `…` `` and `<(…)` is handed on as commands of their own. [`super::read`] is the strict reader: that one answers
//! what a command can't do, this one what it might.

use std::collections::{HashMap, HashSet};

use super::read::{is_name, VAR};

/// How much text all variables together may put into a command.
const MAX_FILLED: usize = 1024 * 1024;
/// The longest value a variable is remembered with, and the most words that braces make of one.
const MAX_VALUE: usize = 4096;
const MAX_VARIANTS: usize = 32;
/// The most braces that are looked into.
const MAX_BRACES: usize = 1000;

/// One simple command.
#[derive(Debug, Default)]
pub(super) struct One {
    /// Its words, the assignments before its program left out; [`VAR`] where a value isn't known.
    pub words: Vec<String>,
    /// The files it is redirected from and to (`&3` for a stream that some file was opened as).
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    /// Its here-documents and here-strings.
    pub body: String,
    /// The commands in it whose output goes into it.
    pub subs: Vec<String>,
    /// Its output goes to the next one.
    pub piped: bool,
}

#[derive(Debug, Default)]
pub(super) struct Loose {
    pub all: Vec<One>,
    /// It has a group, a loop, a condition or a function: what goes where can't be told from the order.
    pub compound: bool,
}

/// What the command's own variables hold.
pub(super) struct Vars {
    values: HashMap<String, String>,
    left: usize,
    /// The names that the command itself sets.
    pub set: HashSet<String>,
}

impl Default for Vars {
    fn default() -> Self {
        let values = [("HOME", "~"), ("PWD", "."), ("IFS", " ")].map(|(k, v)| (k.to_string(), v.to_string()));
        Vars { values: values.into(), left: MAX_FILLED, set: HashSet::new() }
    }
}

impl Vars {
    fn get(&mut self, name: &str) -> Option<String> {
        let value = self.values.get(name)?;
        self.left = self.left.checked_sub(value.len())?;
        Some(value.clone())
    }

    fn set(&mut self, name: &str, value: &str) {
        let value = if value.len() <= MAX_VALUE { value.to_string() } else { VAR.to_string() };
        self.values.insert(name.to_string(), value);
        self.set.insert(name.to_string());
    }
}

pub(super) fn read(text: &str, vars: &mut Vars) -> Loose {
    let s: Vec<char> = text.chars().map(|c| if c.is_control() && !matches!(c, '\n' | '\t' | '\r') { ' ' } else { c }).collect();
    let mut r = Reader { s: &s, i: 0, vars, out: Loose::default(), now: One::default(), pending: Vec::new(), braces: 0 };
    r.commands();
    r.out
}

/// The commands whose output a text gets when a shell fills it in: a here-document's body, a `${x:-…}`.
fn subs_of(s: &[char], subs: &mut Vec<String>) {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            '\\' => i += 2,
            '$' if s.get(i + 1) == Some(&'(') => {
                let end = closing(s, i + 2);
                subs.push(s[i + 2..end].iter().collect());
                i = end + 1;
            }
            '`' => {
                let end = backtick(s, i + 1);
                subs.push(s[i + 1..end].iter().collect());
                i = end + 1;
            }
            _ => i += 1,
        }
    }
}

/// Where the `(` before `from` is closed, or the text's end.
fn closing(s: &[char], from: usize) -> usize {
    let mut open = vec![')'];
    let mut i = from;
    while i < s.len() {
        let quoted = open.last() == Some(&'"');
        match s[i] {
            '\\' => i += 1,
            '"' if quoted => {
                open.pop();
            }
            '"' => open.push('"'),
            '$' if quoted && s.get(i + 1) == Some(&'(') => {
                open.push(')');
                i += 1;
            }
            _ if quoted => {}
            '\'' => i = position(s, i + 1, '\''),
            '(' => open.push(')'),
            ')' => {
                open.pop();
                if open.is_empty() {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    s.len()
}

fn backtick(s: &[char], from: usize) -> usize {
    let mut i = from;
    while i < s.len() && s[i] != '`' {
        i += if s[i] == '\\' { 2 } else { 1 };
    }
    i.min(s.len())
}

fn position(s: &[char], from: usize, c: char) -> usize {
    s.get(from..).and_then(|rest| rest.iter().position(|x| *x == c)).map_or(s.len(), |n| from + n)
}

struct Reader<'t, 'v> {
    s: &'t [char],
    i: usize,
    vars: &'v mut Vars,
    out: Loose,
    now: One,
    /// Here-documents whose body hasn't come: the command's place, the delimiter, whether it is taken as it stands, `<<-`.
    pending: Vec<(usize, String, bool, bool)>,
    braces: usize,
}

/// One word in the making: braces make several of it.
struct Making {
    variants: Vec<String>,
    done: Vec<String>,
    /// Something stands in it, if only a pair of quotes.
    some: bool,
}

impl Making {
    /// Whether there is one word only, or several that are no longer than a value may be.
    fn fits(&self) -> bool {
        self.variants.len() == 1 || self.variants[0].len() < MAX_VALUE
    }

    fn push(&mut self, c: char) {
        self.some = true;
        if self.fits() {
            self.variants.iter_mut().for_each(|v| v.push(c));
        }
    }

    fn push_str(&mut self, text: &str) {
        self.some = true;
        if self.fits() {
            self.variants.iter_mut().for_each(|v| v.push_str(text));
        }
    }

    /// A variable's value outside quotes: white space in it ends the word.
    fn fill(&mut self, value: &str) {
        for (n, part) in value.split([' ', '\t', '\n']).enumerate() {
            if n > 0 {
                self.end();
            }
            if !part.is_empty() {
                self.push_str(part);
            }
        }
    }

    fn end(&mut self) {
        let variants = std::mem::replace(&mut self.variants, vec![String::new()]);
        if std::mem::take(&mut self.some) {
            self.done.extend(variants);
        }
    }
}

impl Reader<'_, '_> {
    fn at(&self, ahead: usize) -> Option<char> {
        self.s.get(self.i + ahead).copied()
    }

    fn finish(&mut self) {
        let one = std::mem::take(&mut self.now);
        // Which commands belong to a here-document is told by their place, so an empty one stays too.
        self.out.all.push(one);
    }

    fn commands(&mut self) {
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' | '\r' => self.i += 1,
                '\\' if self.at(1) == Some('\n') => self.i += 2,
                '\n' => {
                    self.finish();
                    self.i += 1;
                    self.bodies();
                }
                '#' => self.i = position(self.s, self.i, '\n'),
                ';' => {
                    self.finish();
                    self.i += 1;
                }
                '&' if self.at(1) == Some('>') => {
                    self.i += 1;
                    self.redirection();
                }
                '&' | '|' => {
                    let two = self.at(1) == Some(c) || (c == '|' && self.at(1) == Some('&'));
                    self.now.piped = c == '|' && self.at(1) != Some('|');
                    self.finish();
                    self.i += if two { 2 } else { 1 };
                }
                '(' | ')' => {
                    self.out.compound = true;
                    self.finish();
                    self.i += 1;
                }
                '<' | '>' if self.at(1) != Some('(') => self.redirection(),
                _ => {
                    let from = self.i;
                    let words = self.word();
                    // `2>file`: which stream, not a word.
                    let stream = matches!(self.at(0), Some('<' | '>')) && self.i > from && self.s[from..self.i].iter().all(char::is_ascii_digit);
                    if !stream {
                        words.into_iter().for_each(|w| self.take(w));
                    }
                }
            }
        }
        self.finish();
    }

    /// The next word of the command: an assignment before its program is remembered, a shell's own word is left out.
    fn take(&mut self, word: String) {
        let names = matches!(self.now.words.first().map(String::as_str), Some("export" | "declare" | "typeset" | "local" | "readonly"));
        if self.now.words.is_empty() || names {
            if let Some((name, value)) = word.split_once('=').filter(|(name, _)| is_name(name)) {
                self.vars.set(name, value);
                if !names {
                    return;
                }
            }
        }
        if self.now.words.is_empty() {
            match word.as_str() {
                "!" | "time" => return,
                "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "{" => {
                    self.out.compound = true;
                    return;
                }
                "for" | "select" | "case" | "function" | "done" | "fi" | "esac" | "}" | "coproc" => self.out.compound = true,
                _ => {}
            }
        }
        self.now.words.push(word);
    }

    fn redirection(&mut self) {
        let into = self.at(0) == Some('>');
        self.i += 1;
        if !into && self.at(0) == Some('<') {
            self.i += 1;
            return self.here();
        }
        // `<>` opens for both.
        let both = !into && self.at(0) == Some('>');
        let copies = self.at(usize::from(both)) == Some('&');
        while matches!(self.at(0), Some('>' | '|' | '&' | '!')) {
            self.i += 1;
        }
        self.blanks();
        for file in self.word() {
            let stream = copies && file.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            if stream && !matches!(file.as_str(), "0" | "1" | "2" | "-") {
                self.now.writes.push(format!("&{file}"));
            } else if !stream {
                if both || into {
                    self.now.writes.push(file.clone());
                }
                if both || !into {
                    self.now.reads.push(file);
                }
            }
        }
    }

    fn blanks(&mut self) {
        while matches!(self.at(0), Some(' ' | '\t')) {
            self.i += 1;
        }
    }

    /// Behind `<<`.
    fn here(&mut self) {
        if self.at(0) == Some('<') {
            self.i += 1;
            self.blanks();
            for text in self.word() {
                self.now.body.push_str(&text);
                self.now.body.push('\n');
            }
            return;
        }
        let tabs = self.at(0) == Some('-');
        self.i += usize::from(tabs);
        self.blanks();
        let from = self.i;
        let word = self.word().into_iter().next().unwrap_or_default();
        let literal = self.s[from..self.i].iter().any(|c| matches!(c, '\'' | '"' | '\\'));
        self.pending.push((self.out.all.len(), word, literal, tabs));
    }

    fn bodies(&mut self) {
        for (place, delimiter, literal, tabs) in std::mem::take(&mut self.pending) {
            let from = self.i;
            let mut to = self.s.len();
            while self.i < self.s.len() {
                let end = position(self.s, self.i, '\n');
                let mut line = &self.s[self.i..end];
                let start = self.i;
                self.i = end + 1;
                while tabs && line.first() == Some(&'\t') {
                    line = &line[1..];
                }
                if line.iter().copied().eq(delimiter.chars()) {
                    to = start;
                    break;
                }
            }
            self.i = self.i.min(self.s.len());
            let body = &self.s[from.min(to)..to];
            if let Some(one) = self.out.all.get_mut(place) {
                one.body.extend(body);
                if !literal {
                    subs_of(body, &mut one.subs);
                }
            }
        }
    }

    /// The words that begin here: several where braces or a variable make several of one.
    fn word(&mut self) -> Vec<String> {
        let start = self.i;
        let mut w = Making { variants: vec![String::new()], done: Vec::new(), some: false };
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' | '\n' | '\r' | ';' | '|' | '&' | ')' => break,
                '<' | '>' if self.at(1) == Some('(') => {
                    self.i += 1;
                    self.sub(&mut w);
                }
                '<' | '>' => break,
                // `=(…)` is zsh's, `x=(a b)` a list.
                '(' => break,
                '\'' => {
                    let end = position(self.s, self.i + 1, '\'');
                    w.some = true;
                    self.s[self.i + 1..end].iter().for_each(|c| w.push(*c));
                    self.i = end + 1;
                }
                '"' => {
                    self.i += 1;
                    self.double_quoted(&mut w);
                }
                '\\' => {
                    if let Some(next) = self.at(1).filter(|c| *c != '\n') {
                        w.push(next);
                    }
                    self.i += 2;
                }
                '`' => self.backticks(&mut w),
                '$' => self.dollar(&mut w, false),
                '{' => self.braces(&mut w),
                c => {
                    w.push(c);
                    self.i += 1;
                }
            }
            self.i = self.i.min(self.s.len());
        }
        // Whatever it was, it is behind us.
        if self.i == start {
            self.i = (start + 1).min(self.s.len());
        }
        w.end();
        w.done
    }

    /// `(…)` behind a `$`, `<` or `>`.
    fn sub(&mut self, w: &mut Making) {
        let end = closing(self.s, self.i + 1);
        let text: String = self.s[self.i + 1..end].iter().collect();
        self.i = end + 1;
        if text.trim() == "pwd" {
            return w.push('.');
        }
        w.push(VAR);
        self.now.subs.push(text);
    }

    fn backticks(&mut self, w: &mut Making) {
        let end = backtick(self.s, self.i + 1);
        self.now.subs.push(self.s[self.i + 1..end].iter().collect());
        self.i = end + 1;
        w.push(VAR);
    }

    fn double_quoted(&mut self, w: &mut Making) {
        w.some = true;
        while let Some(c) = self.at(0) {
            match c {
                '"' => {
                    self.i += 1;
                    return;
                }
                '\\' => {
                    match self.at(1) {
                        Some('\n') | None => {}
                        Some(c) => {
                            if !matches!(c, '"' | '\\' | '$' | '`') {
                                w.push('\\');
                            }
                            w.push(c);
                        }
                    }
                    self.i += 2;
                }
                '`' => self.backticks(w),
                '$' => self.dollar(w, true),
                c => {
                    w.push(c);
                    self.i += 1;
                }
            }
            self.i = self.i.min(self.s.len());
        }
    }

    fn dollar(&mut self, w: &mut Making, quoted: bool) {
        match self.at(1) {
            Some('(') if self.at(2) == Some('(') => {
                let end = closing(self.s, self.i + 2);
                subs_of(&self.s[self.i + 2..end], &mut self.now.subs);
                self.i = end + 1;
                w.push(VAR);
            }
            Some('(') => {
                self.i += 1;
                self.sub(w);
            }
            Some('{') => {
                let end = position(self.s, self.i, '}');
                let inside = &self.s[self.i + 2..end.max(self.i + 2)];
                let name: String = inside.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').collect();
                let rest: String = inside[name.len()..].iter().collect();
                subs_of(inside, &mut self.now.subs);
                self.i = end + 1;
                let or = [":-", ":=", "-", "="].iter().find_map(|o| rest.strip_prefix(o)).filter(|or| !or.contains(['$', '`']));
                let value = self.vars.get(&name).or_else(|| or.map(|or| or.trim_matches(['"', '\'']).to_string()));
                self.filled(w, value, quoted);
            }
            Some('\'') if !quoted => {
                self.i += 2;
                self.c_string(w);
            }
            Some('"') if !quoted => self.i += 1,
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let name: String = self.s[self.i + 1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').collect();
                self.i += 1 + name.len();
                let value = self.vars.get(&name);
                self.filled(w, value, quoted);
            }
            Some('@' | '*' | '#' | '?' | '$' | '!' | '-' | '0'..='9') => {
                self.i += 2;
                w.push(VAR);
            }
            _ => {
                self.i += 1;
                w.push('$');
            }
        }
    }

    fn filled(&mut self, w: &mut Making, value: Option<String>, quoted: bool) {
        match value {
            Some(value) if quoted => w.push_str(&value),
            Some(value) => w.fill(&value),
            None => w.push(VAR),
        }
    }

    /// Behind `$'`.
    fn c_string(&mut self, w: &mut Making) {
        w.some = true;
        while let Some(c) = self.at(0) {
            self.i += 1;
            match c {
                '\'' => return,
                '\\' => {
                    let c = self.at(0).unwrap_or('\\');
                    self.i += 1;
                    let (radix, most) = match c {
                        'x' => (16, 2),
                        'u' => (16, 4),
                        'U' => (16, 8),
                        '0'..='7' => {
                            self.i -= 1;
                            (8, 3)
                        }
                        'n' | 'r' | 't' => {
                            w.push(' ');
                            continue;
                        }
                        c => {
                            w.push(c);
                            continue;
                        }
                    };
                    let digits: String = self.s[self.i.min(self.s.len())..].iter().take(most).take_while(|c| c.is_digit(radix)).collect();
                    self.i += digits.len();
                    w.push(u32::from_str_radix(&digits, radix).ok().and_then(char::from_u32).filter(|c| !c.is_control()).unwrap_or(' '));
                }
                c => w.push(c),
            }
        }
    }

    /// `{a,b}`: a word for each.
    fn braces(&mut self, w: &mut Making) {
        self.braces += 1;
        let near = if self.braces <= MAX_BRACES { 1024 } else { 0 };
        let end = self.s[self.i..].iter().take(near).position(|c| *c == '}').map(|n| self.i + n);
        let inside: String = end.map(|end| self.s[self.i + 1..end].iter().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect()).unwrap_or_default();
        let parts: Vec<&str> = inside.split(',').collect();
        if parts.len() < 2 || inside.contains(char::is_whitespace) || w.variants.len() * parts.len() > MAX_VARIANTS || !w.fits() {
            w.push('{');
            self.i += 1;
            return;
        }
        w.some = true;
        w.variants = w.variants.iter().flat_map(|v| parts.iter().map(move |p| format!("{v}{p}"))).collect();
        self.i = end.unwrap_or(self.i) + 1;
    }
}
