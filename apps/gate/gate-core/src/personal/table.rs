//! Columns: a table's head names them (`name,ssn,city`), and the numbers stand in the lines below. Fields separated by a
//! comma, a semicolon, a tab or a `|`, and the rows of an SQL `INSERT` or `COPY`. Rows that don't fit are passed over: a
//! blank line, the rules that `psql` and `mysql` draw, a bad row of an export.

use std::cell::OnceCell;

use once_cell::sync::Lazy;
use regex::Regex;

use super::words::{self, Label, Number, STEMS};
use super::{label_at, read as read_value, shapes, Found};
use crate::passwords::{floor, names_password};

/// The longest head that is read as one.
pub(super) const HEAD: usize = 2048;
/// How many lines in a row may not fit before the table is over.
const ODD: usize = 8;
/// How many lines a row may have, where a field in quotes holds line breaks (an address), and how long the others are.
const ROW_LINES: usize = 5;
const ROW: usize = 1024;
/// How far the row of an `INSERT` goes, and the blanks before one.
const TUPLE: usize = 8192;
const BLANKS: usize = 256;

/// What the name of a column says.
#[derive(Clone, Copy)]
struct Column {
    /// Where the label stands in the field.
    name: (usize, usize),
    label: &'static Label,
    /// Only a number as long as a bank's counts: what the head says else is of banks and of much else, "Amount".
    long: bool,
}

/// What a line, or an `INSERT`, holds, and up to where nobody needs to look again.
pub(super) struct Table {
    pub found: Vec<Found>,
    pub end: usize,
    /// Where the line ends that names the columns, 0 if none does.
    pub head: usize,
}

/// The table whose head the label at `at` stands in, if it does.
pub(super) fn read(text: &str, at: usize) -> Table {
    let mut found = Vec::new();
    let (end, head) = rows(text, at, |fields, line| columns(text, fields, line), |column, from, to| found.extend(value(text, column, from, to)));
    Table { found, end, head }
}

/// Reads the lines below the one `at` stands in as the rows of a table, if `columns` knows a column in that line's fields:
/// it gets the fields and the line, and gives back which of them are columns, and what each is. `value` gets each field of
/// such a column. Gives back [`Table::end`] and [`Table::head`].
pub(crate) fn rows<C: Copy>(text: &str, at: usize, columns: impl Fn(&[(usize, usize)], &str) -> Vec<(usize, C)>, mut value: impl FnMut(C, usize, usize)) -> (usize, usize) {
    let bytes = text.as_bytes();
    let from = floor(text, at.saturating_sub(HEAD));
    let start = text[from..at].rfind('\n').map_or(from, |i| from + i + 1);
    let end = line_end(bytes, at);
    let none = (end, 0);
    if end == text.len() || end - start > HEAD || (from > 0 && start == from) {
        return none;
    }
    let line = &text[start..end];
    if line.trim_end().ends_with(['?', '.', '!']) {
        return none;
    }
    // The tab before an indented line is none, unless nothing else is.
    let one_of = |line: &str| ['|', '\t', ';', ','].into_iter().find(|&sep| line.contains(sep));
    let Some(sep) = one_of(line.trim()).or_else(|| one_of(line)) else { return none };
    let fields = split(text, start, end, sep, Quotes::Csv).fields;
    let named = columns(&fields, line);
    if named.is_empty() {
        return none;
    }
    let (mut table, head) = (end, end);
    let mut odd = 0;
    while table < text.len() && odd <= ODD {
        let start = table + 1;
        let end = line_end(bytes, start);
        let row = split(text, start, end, sep, Quotes::Csv);
        // The head of the next table.
        if end - start <= HEAD && bytes[start..end].iter().filter(|b| b.is_ascii_digit()).take(5).count() < 5 && !columns(&row.fields, &text[start..end]).is_empty() {
            break;
        }
        let (row, end) = match row.open.then(|| broken(text, start, end, sep, fields.len())).flatten() {
            Some(whole) => whole,
            None => (row.fields, end),
        };
        table = end;
        if row.len() == fields.len() {
            odd = 0;
            named.iter().for_each(|&(at, column)| value(column, row[at].0, row[at].1));
        } else {
            odd += 1;
        }
    }
    (table, head)
}

/// The fields of the row that begins at `start` and whose field in quotes goes on after the line's `end`, and its own end,
/// if it has as many as the head.
fn broken(text: &str, start: usize, end: usize, sep: char, count: usize) -> Option<(Vec<(usize, usize)>, usize)> {
    let limit = floor(text, end + ROW);
    let mut to = end;
    for _ in 1..ROW_LINES {
        to = line_end(&text.as_bytes()[..limit], (to + 1 < limit).then_some(to + 1)?);
        let row = split(text, start, to, sep, Quotes::Csv);
        if !row.open {
            return (row.fields.len() == count).then_some((row.fields, to));
        }
    }
    None
}

fn line_end(bytes: &[u8], at: usize) -> usize {
    bytes[at..].iter().position(|&b| b == b'\n').map_or(bytes.len(), |i| at + i)
}

/// The rows of `INSERT INTO staff (name, ssn) VALUES ('Jane Roe', '…'), (…)`, whose table's name stands at `at`, or of
/// `COPY staff (name, ssn) FROM stdin;`, which stand below it with tabs between their fields.
pub(super) fn insert(text: &str, at: usize) -> Option<Table> {
    let mut found = Vec::new();
    let (end, head) = insert_rows(text, at, |fields, line| columns(text, fields, line), |column, from, to| found.extend(value(text, column, from, to)))?;
    Some(Table { found, end, head })
}

/// [`rows`] of an `INSERT` or a `COPY`.
fn insert_rows<C: Copy>(text: &str, at: usize, columns: impl Fn(&[(usize, usize)], &str) -> Vec<(usize, C)>, mut value: impl FnMut(C, usize, usize)) -> Option<(usize, usize)> {
    let open = at + text[at..floor(text, at + 128)].find('(')? + 1;
    let close = open + text[open..floor(text, open + HEAD)].find(')')?;
    let mut pos = close + 1 + blanks(text, close + 1);
    let word = text.get(pos..pos + 6)?;
    let copied = word.eq_ignore_ascii_case("from s") && text.get(pos + 6..pos + 11)?.eq_ignore_ascii_case("tdin;");
    if !copied && !word.eq_ignore_ascii_case("values") {
        return None;
    }
    pos += 6;
    let fields = split(text, open, close, ',', Quotes::Sql).fields;
    let columns = columns(&fields, &text[open..close]);
    if columns.is_empty() {
        // Not to be read again for each `insert into` in it.
        return Some((close, 0));
    }
    let mut values = |row: &[(usize, usize)]| columns.iter().for_each(|&(at, column)| value(column, row[at].0, row[at].1));
    let (mut table, head) = (close, close);
    if copied {
        table = line_end(text.as_bytes(), pos);
        while table < text.len() {
            let end = line_end(text.as_bytes(), table + 1);
            let row = split(text, table + 1, end, '\t', Quotes::None).fields;
            if row.len() != fields.len() || text[table + 1..end].starts_with("\\.") {
                break;
            }
            values(&row);
            table = end;
        }
        return Some((table, head));
    }
    loop {
        pos += blanks(text, pos);
        if !text[pos..].starts_with('(') {
            return Some((table, head));
        }
        let Some(end) = tuple_end(text.as_bytes(), pos + 1) else { return Some((table, head)) };
        let row = split(text, pos + 1, end, ',', Quotes::Sql).fields;
        if row.len() == fields.len() {
            values(&row);
        }
        table = end;
        pos = end + 1 + blanks(text, end + 1);
        if !text[pos..].starts_with(',') {
            return Some((table, head));
        }
        pos += 1;
    }
}

// What the head of a column of secrets holds, and what rows of SQL stand behind.
static SECRETS: Lazy<Regex> = Lazy::new(|| {
    let names = "insert into |copy |pass|pwd|pw|kennwort|contrase|senha|wachtwoord|parol|has[lł]o|heslo|l[oö]senord|adgangskode|salasana|jelsz|парол|şifre|κωδικ|lozinka|clave|mdp|key|secret|token|credential\
                 |密[码碼]|口令|パス|비밀번호|패스워드|암호|كلمة|رمز|סיסמ|पासवर्ड|कूटशब्द|mật khẩu|sandi";
    Regex::new(&format!("(?i){names}")).expect("valid names")
});
static KEY: Lazy<Regex> = Lazy::new(|| Regex::new("(?i)(?:^|[^a-z])(?:(?:api|private|access|auth)[ _-]?key|secret|token|credentials?)$").expect("a valid name"));

/// What stands in the columns of `text` whose name is one of a password or a key: each field, whatever it is.
pub(super) fn secrets(text: &str) -> Vec<(usize, usize)> {
    let columns = |fields: &[(usize, usize)], _: &str| -> Vec<(usize, ())> {
        let names_one = |&(from, to): &(usize, usize)| to - from <= 64 && (KEY.is_match(&text[from..to]) || names_password(&text[from..to]));
        (0..fields.len()).filter(|&i| names_one(&fields[i])).map(|i| (i, ())).collect()
    };
    let (mut found, mut looked) = (Vec::new(), 0);
    for hit in SECRETS.find_iter(text) {
        if hit.start() < looked {
            continue;
        }
        let value = |(), from, to| if from < to { found.push((from, to)) };
        let table = if hit.as_str().ends_with(' ') { insert_rows(text, hit.end(), columns, value) } else { Some(rows(text, hit.start(), columns, value)) };
        looked = table.map_or(looked, |(end, _)| end);
    }
    found
}

/// What the whole head says, read once for all its fields and not once for each.
struct Head<'a> {
    text: &'a str,
    banks: OnceCell<bool>,
    statement: OnceCell<bool>,
    medicine: OnceCell<bool>,
}

impl Head<'_> {
    fn is(&self, asked: &OnceCell<bool>, of: fn(&str) -> bool) -> bool {
        *asked.get_or_init(|| of(self.text))
    }
}

/// Which of the fields of a head name a number, and what each is.
fn columns(text: &str, fields: &[(usize, usize)], head: &str) -> Vec<(usize, Column)> {
    let head = Head { text: head, banks: OnceCell::new(), statement: OnceCell::new(), medicine: OnceCell::new() };
    fields.iter().enumerate().filter_map(|(at, &(from, to))| Some((at, names(text, from, to, &head)?))).collect()
}

fn blanks(text: &str, at: usize) -> usize {
    let rest = &text[at..floor(text, at + BLANKS)];
    rest.len() - rest.trim_start().len()
}

/// Where the bracket opened before `at` closes, one in quotes aside.
fn tuple_end(bytes: &[u8], at: usize) -> Option<usize> {
    let (mut quoted, mut escaped) = (false, false);
    bytes[at..bytes.len().min(at + TUPLE)].iter().position(|&b| {
        // `'O\'Roe'`, and `'O''Roe'`, which closes and opens again.
        if escaped {
            escaped = false;
            return false;
        }
        escaped = quoted && b == b'\\';
        quoted ^= b == b'\'';
        b == b')' && !quoted
    }).map(|i| at + i)
}

/// How the fields of a row are quoted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quotes {
    None,
    /// In `"`, one of the field's own written twice; in `'` only where one ends it too (`'5035550162` is a spreadsheet's).
    Csv,
    /// In `'`, one of the field's own written twice or behind a backslash.
    Sql,
}

struct Row {
    /// Each without the spaces, quotes and stars around it.
    fields: Vec<(usize, usize)>,
    /// Whether the last one's quote is still open.
    open: bool,
}

/// The fields of `text[from..to]`; a separator in quotes is the field's own. The empty ones that a `|` at either end of a
/// line leaves are fields too, in every line alike.
fn split(text: &str, from: usize, to: usize, sep: char, quotes: Quotes) -> Row {
    let bytes = &text.as_bytes()[..to];
    let mut fields = Vec::new();
    let mut start = from;
    let mut push = |a: usize, b: usize| {
        let around = [' ', '"', '\'', '`', '*', '\r', '\t'];
        let inner = text[a..b].trim_start_matches(around);
        let a = b - inner.len();
        fields.push((a, a + inner.trim_end_matches(around).len()));
    };
    // Whether nothing but blanks stands in the field so far: only there a quote opens one.
    let mut blank = true;
    let mut quote = None;
    let mut at = from;
    while let Some(&b) = bytes.get(at) {
        match quote {
            Some(b'\'') if b == b'\\' && quotes == Quotes::Sql => at += 1,
            Some(q) if b == q && bytes.get(at + 1) == Some(&q) => at += 1,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == sep as u8 => {
                push(start, at);
                start = at + 1;
                blank = true;
            }
            None if blank && match b {
                b'"' => quotes == Quotes::Csv,
                b'\'' => quotes == Quotes::Sql || (quotes == Quotes::Csv && closes(bytes, at + 1, sep as u8)),
                _ => false,
            } =>
            {
                quote = Some(b);
                blank = false;
            }
            None => blank &= matches!(b, b' ' | b'\t' | b'\r'),
        }
        at += 1;
    }
    push(start, to);
    Row { fields, open: quote.is_some() }
}

/// Whether a `'` that opened before `at` closes at the end of a field.
fn closes(bytes: &[u8], at: usize, sep: u8) -> bool {
    let field = &bytes[at..bytes.len().min(at + 256)];
    field.iter().enumerate().any(|(i, &b)| b == b'\'' && bytes.get(at + i + 1).is_none_or(|&next| next == sep || next == b'\r'))
}

/// The column that `text[from..to]`, a field of a head, names: its label, with "number" and the like after it at most.
fn names(text: &str, from: usize, to: usize, head: &Head) -> Option<Column> {
    if to - from > 64 {
        return None;
    }
    STEMS.find_iter(&text[from..to]).filter(|hit| !words::is_rows(hit.pattern())).find_map(|hit| {
        // A field is a name, in small letters too: `ein`.
        let (label, end) = label_at(text, hit.pattern(), from + hit.start(), true)?;
        // A name of a field, not a sentence: `Customer's home phone`.
        if text[from..from + hit.start()].split_whitespace().count() > 2 {
            return None;
        }
        let mut rest = text.get(end..to)?;
        let mut numbered = label.number == Number::Said;
        loop {
            let word = rest.trim_start_matches([' ', '_', '-', '.', '#', ':']);
            // "Medical Record #"
            numbered |= rest[..rest.len() - word.len()].contains('#');
            rest = word;
            // "Phone 2", "Phone (work)"
            if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() || rest.starts_with('(') && rest.ends_with(')') && !rest.contains(|c: char| c.is_ascii_digit()) {
                rest = "";
            }
            let word = words::word(rest);
            if word.is_empty() {
                break;
            }
            let id = word.eq_ignore_ascii_case("id") && !matches!(label.number, Number::NotId | Number::Bank);
            if !(id || words::is_number_word(&word.to_lowercase())) {
                return None;
            }
            numbered = true;
            rest = &rest[word.len()..];
        }
        if !rest.is_empty() || words::is_merge_request(label) && !head.is(&head.medicine, words::is_of_medicine) {
            return None;
        }
        let (alone, long) = match label.number {
            Number::Call | Number::CallTo => return None,
            // `routing,account`; `Date,Account,Amount`
            Number::Bank if !numbered => {
                let banks = head.is(&head.banks, words::is_head_of_banks);
                (banks || head.is(&head.statement, words::is_head_of_statement), !banks)
            }
            number => (number == Number::Free, false),
        };
        (numbered || alone).then_some(Column { name: (from + hit.start(), end), label, long })
    })
}

/// The number that a field of that column is.
fn value(text: &str, Column { name, label, long }: Column, from: usize, to: usize) -> Option<Found> {
    // A ledger's account is shorter, and a cloud's has twelve digits.
    let fits = |value: &str| !long || value.len() >= 8 && value.len() != 12 && !shapes::is_date(value);
    let whole = from < to && !text[from..to].contains(['\n', '\r']) && fits(&text[from..to]);
    whole.then(|| read_value(text, from, label).filter(|f| f.end == to).map(|f| f.named(name)))?
}
