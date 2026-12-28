//! A shell command as `sh`, `bash` and `zsh` all read it, or `None`.
//!
//! What it reads is small on purpose: simple commands joined by `;`, `&&`, `||`, `|` and newlines, quoted words,
//! `$NAME`, redirections, here-documents, comments. zsh runs commands out of plain words
//! (`f(e:'…':)`, `=(…)`, `${(e)x}`, `$[a[$(…)]]`, and `"$a[x]"`, whose index is arithmetic), so outside quotes only
//! the characters that mean the same everywhere are read, and everything else is a no.

/// Stands in a word's text where a variable's value will be: no text holds it, since no command with a control
/// character is read.
pub(super) const VAR: char = '\u{1}';

/// One word, as its program gets it: quotes removed, [`VAR`] for a variable.
#[derive(Debug, Clone, Default)]
pub(super) struct Word {
    pub text: String,
    /// No quote in it.
    pub plain: bool,
    /// A variable's value goes into it.
    pub vars: bool,
    /// …outside quotes: bash makes several words of it.
    pub loose: bool,
    /// An unquoted `*` or `?`: names of files go into its place.
    pub glob: bool,
    /// Where the `=` of `NAME=value` stands, with the name written plainly: an assignment, at a command's beginning.
    pub assign: Option<usize>,
}

/// What a program reads on its standard input, as far as the command says it.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) enum Input {
    #[default]
    Nothing,
    /// Another program's output.
    Piped,
    /// A file, or a here-document whose body hasn't come yet.
    Other,
    /// A here-document or here-string, as the program gets it.
    Text(String),
}

#[derive(Debug, Default)]
pub(super) struct Simple {
    pub words: Vec<Word>,
    /// The files its output and input are redirected to and from.
    pub files: Vec<Word>,
    pub input: Input,
}

/// A here-document whose body has not come yet.
struct Pending {
    simple: usize,
    delimiter: String,
    literal: bool,
    tabs: bool,
}

struct Reader<'t> {
    s: &'t [char],
    i: usize,
    done: Vec<Simple>,
    now: Simple,
    /// A redirection stands in the command so far.
    redirected: bool,
    pending: Vec<Pending>,
}

/// The simple commands of `text`, in order.
pub(super) fn read(text: &str) -> Option<Vec<Simple>> {
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\t')) {
        return None;
    }
    let s: Vec<char> = text.chars().collect();
    let mut r = Reader { s: &s, i: 0, done: Vec::new(), now: Simple::default(), redirected: false, pending: Vec::new() };
    r.commands()?;
    Some(r.done)
}

impl Reader<'_> {
    fn at(&self, ahead: usize) -> Option<char> {
        self.s.get(self.i + ahead).copied()
    }

    fn ends_word(&self, ahead: usize) -> bool {
        self.at(ahead).is_none_or(|c| matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | '<' | '>'))
    }

    /// Blanks, and a line continued behind a `\`.
    fn blanks(&mut self) -> Option<()> {
        loop {
            match (self.at(0), self.at(1)) {
                (Some(' ' | '\t'), _) => self.i += 1,
                (Some('\\'), Some('\n')) => self.continued()?,
                _ => return Some(()),
            }
        }
    }

    /// Past a `\` and its newline. With a here-document open the shells differ on where its body begins.
    fn continued(&mut self) -> Option<()> {
        self.i += 2;
        self.pending.is_empty().then_some(())
    }

    fn commands(&mut self) -> Option<()> {
        // Behind `&&`, `||` or `|`: a command must come.
        let mut open = false;
        loop {
            self.blanks()?;
            // A redirection alone starts a program in zsh.
            let waits = self.now.words.is_empty();
            let half = waits && self.redirected;
            match self.at(0) {
                None => {
                    self.pending.is_empty().then_some(())?;
                    if !waits {
                        self.finish();
                    } else if open || half {
                        return None;
                    }
                    return Some(());
                }
                Some('\n') => {
                    if !waits {
                        self.finish();
                        open = false;
                    } else if half {
                        return None;
                    }
                    self.i += 1;
                    self.bodies()?;
                }
                Some('#') => {
                    while self.at(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                _ if self.joins()? => {
                    if waits {
                        return None;
                    }
                    self.finish();
                    let c = self.at(0);
                    let two = c != Some(';') && self.at(1) == c;
                    self.i += if two { 2 } else { 1 };
                    open = c != Some(';');
                    if c == Some('|') && !two {
                        self.now.input = Input::Piped;
                    }
                }
                Some('<' | '>' | '&') => self.redirection()?,
                Some(_) => {
                    let word = self.word()?;
                    // `2>file`: which stream, not a word.
                    if word.plain && matches!(self.at(0), Some('<' | '>')) && word.text.bytes().all(|b| b.is_ascii_digit()) {
                        if !matches!((word.text.as_str(), self.at(0)), ("0", Some('<')) | ("1" | "2", Some('>'))) {
                            return None;
                        }
                        self.redirection()?;
                    } else {
                        self.now.words.push(word);
                    }
                }
            }
        }
    }

    /// Whether `;`, `&&`, `||` or `|` stands here. `;;`, `&` alone and `|&` aren't read.
    fn joins(&self) -> Option<bool> {
        match (self.at(0), self.at(1)) {
            (Some(';'), Some(';' | '&' | '|')) | (Some('|'), Some('&')) => None,
            (Some('&'), Some('&')) | (Some(';' | '|'), _) => Some(true),
            (Some('&'), Some('>')) => Some(false),
            (Some('&'), _) => None,
            _ => Some(false),
        }
    }

    fn finish(&mut self) {
        self.done.push(std::mem::take(&mut self.now));
        self.redirected = false;
    }

    fn redirection(&mut self) -> Option<()> {
        self.redirected = true;
        let both = self.at(0) == Some('&');
        self.i += usize::from(both);
        let into = self.at(0) == Some('>');
        self.i += 1;
        if into {
            match self.at(0) {
                Some('>') => self.i += 1,
                Some('|') if !both => self.i += 1,
                // `2>&1`.
                Some('&') if !both => {
                    self.i += 1;
                    let ours = matches!(self.at(0), Some('1' | '2')) && self.ends_word(1);
                    self.i += 1;
                    return ours.then_some(());
                }
                _ => {}
            }
        } else if self.now.input != Input::Nothing {
            // Two inputs: bash takes the last, zsh both.
            return None;
        } else if self.at(0) == Some('<') {
            self.i += 1;
            return self.here();
        }
        self.blanks()?;
        let file = self.word()?;
        // `>!` is zsh's own.
        if file.vars || file.glob || file.text.is_empty() || file.text == "!" {
            return None;
        }
        self.now.files.push(file);
        if !into {
            self.now.input = Input::Other;
        }
        Some(())
    }

    /// Behind `<<`.
    fn here(&mut self) -> Option<()> {
        if self.at(0) == Some('<') {
            self.i += 1;
            self.blanks()?;
            let word = self.word()?;
            self.now.input = if word.glob { return None } else { Input::Text(word.text) };
            return Some(());
        }
        let tabs = self.at(0) == Some('-');
        self.i += usize::from(tabs);
        self.blanks()?;
        let word = self.word()?;
        if word.text.is_empty() || !word.text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
            return None;
        }
        self.pending.push(Pending { simple: self.done.len(), delimiter: word.text, literal: !word.plain, tabs });
        // Until its body has come, nothing is known of it.
        self.now.input = Input::Other;
        Some(())
    }

    /// The here-documents' bodies, which begin here.
    fn bodies(&mut self) -> Option<()> {
        for doc in std::mem::take(&mut self.pending) {
            let mut body = String::new();
            loop {
                if self.i >= self.s.len() {
                    return None;
                }
                let end = self.s[self.i..].iter().position(|c| *c == '\n').map_or(self.s.len(), |n| self.i + n);
                let mut line = &self.s[self.i..end];
                self.i = (end + 1).min(self.s.len());
                if doc.tabs {
                    let from = line.iter().position(|c| *c != '\t').unwrap_or(line.len());
                    line = &line[from..];
                }
                if line.iter().copied().eq(doc.delimiter.chars()) {
                    break;
                }
                // The shell fills these in, and joins a line that ends in `\` with the next before it looks for the end.
                if !doc.literal && (line.last() == Some(&'\\') || line.iter().any(|c| matches!(c, '$' | '`')) || line.windows(2).any(|w| w == ['\\', '\\'])) {
                    return None;
                }
                body.extend(line);
                body.push('\n');
            }
            self.done.get_mut(doc.simple)?.input = Input::Text(body);
        }
        Some(())
    }

    fn word(&mut self) -> Option<Word> {
        let start = self.i;
        let mut w = Word { plain: true, ..Word::default() };
        // Nothing but a name so far, each letter written plainly.
        let mut name = true;
        while !self.ends_word(0) {
            let c = self.at(0)?;
            let first = self.i == start;
            match c {
                '\'' => {
                    self.i += 1;
                    (w.plain, name) = (false, false);
                    loop {
                        let c = self.at(0)?;
                        self.i += 1;
                        match c {
                            '\'' => break,
                            '\n' if !self.pending.is_empty() => return None,
                            c => w.text.push(c),
                        }
                    }
                }
                '"' => {
                    self.i += 1;
                    (w.plain, name) = (false, false);
                    self.double_quoted(&mut w)?;
                }
                '\\' if self.at(1) == Some('\n') => self.continued()?,
                '$' => {
                    self.i += variable(&self.s[self.i..])?;
                    w.text.push(VAR);
                    (w.vars, w.loose, w.plain, name) = (true, true, false, false);
                }
                '~' if first && (self.at(1) == Some('/') || self.ends_word(1)) => self.take(&mut w, c),
                '*' | '?' => {
                    w.glob = true;
                    self.take(&mut w, c);
                }
                '[' | ']' | '=' if first && self.ends_word(1) => self.take(&mut w, c),
                '!' if first && (self.ends_word(1) || (self.at(1) == Some('=') && self.ends_word(2))) => self.take(&mut w, c),
                // zsh looks for a program called `x` where a word begins with `=x`.
                '=' if first => return None,
                '=' => {
                    if name && w.assign.is_none() && is_name(&w.text) {
                        w.assign = Some(w.text.len());
                    }
                    name = false;
                    self.take(&mut w, c);
                }
                c if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ',' | '/' | ':' | '@' | '%' | '+') => self.take(&mut w, c),
                _ => return None,
            }
        }
        if self.i == start {
            return None;
        }
        Some(w)
    }

    fn take(&mut self, w: &mut Word, c: char) {
        w.text.push(c);
        self.i += 1;
    }

    /// Up to the closing `"`.
    fn double_quoted(&mut self, w: &mut Word) -> Option<()> {
        loop {
            match self.at(0)? {
                '"' => {
                    self.i += 1;
                    return Some(());
                }
                '`' => return None,
                '\n' if !self.pending.is_empty() => return None,
                '\\' => match self.at(1)? {
                    '\n' => self.continued()?,
                    '"' => {
                        w.text.push('"');
                        self.i += 2;
                    }
                    // A `\` before a letter or digit stands for itself, in every shell (`"a\n"`).
                    c if c.is_ascii_alphanumeric() => self.take(w, '\\'),
                    _ => return None,
                },
                '$' if matches!(self.at(1), Some(' ' | '"')) => self.take(w, '$'),
                '$' => {
                    self.i += variable(&self.s[self.i..])?;
                    w.text.push(VAR);
                    w.vars = true;
                }
                c => self.take(w, c),
            }
        }
    }
}

/// How long the `$NAME` or `$?` at `s[0]` is. Followed by a `[` it is an index, which zsh reckons.
fn variable(s: &[char]) -> Option<usize> {
    let name = s[1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').count();
    let end = 1 + if name == 0 && s.get(1) == Some(&'?') { 1 } else { name };
    (end > 1 && !s[1].is_ascii_digit() && s.get(end) != Some(&'[')).then_some(end)
}

pub(super) fn is_name(text: &str) -> bool {
    !text.is_empty() && !text.as_bytes()[0].is_ascii_digit() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
