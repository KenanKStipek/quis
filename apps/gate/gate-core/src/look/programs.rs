//! The programs quis knows, each with the options that are known to be harmless, spelled exactly. A program comes on
//! the list only with a line that says why it sends nothing away; an option that isn't named here is a no.

use super::read::{is_name, Input, Simple, Word, VAR};
use super::{address, databases, inner_known};

/// Where a command stands.
#[derive(Clone, Copy)]
pub(super) struct Place<'i> {
    pub depth: usize,
    /// Inside a container: only a database client is known there, since the other programs are the image's own.
    pub inside: Option<Inside>,
    /// What it reads if it says nothing of its own.
    pub input: &'i Input,
    /// Some `cd` in the command goes upwards, so a relative path may begin at the root.
    pub climbs: bool,
}

impl Default for Place<'_> {
    fn default() -> Self {
        Place { depth: 0, inside: None, input: &Input::Nothing, climbs: false }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Inside {
    Container,
    /// …of a compose file, where a host of one single word is another service of it.
    Compose,
}

/// What an option or an argument may be.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    /// Any text, with a variable's value in it if that doesn't come first (it could be an option).
    Text,
    /// Digits and the few signs of a count, a size, a mode or a list of columns.
    Count,
    /// A file.
    File,
    /// Behind the option's own letter or its `=`, or nowhere.
    Glued,
}

/// A program that reads, writes and shows, and what it takes.
struct Program {
    name: &'static str,
    /// The letters of its options without an argument, and with one.
    letters: &'static str,
    takes: &'static [(char, Kind)],
    long: &'static [(&'static str, Option<Kind>)],
    /// Its other arguments. `first`: the first one is a text (a pattern), unless an option gave it.
    first: bool,
    rest: Kind,
    /// `-5`: a number is an option too.
    number: bool,
}

const fn plain(name: &'static str, letters: &'static str, rest: Kind) -> Program {
    Program { name, letters, takes: &[], long: &[], first: false, rest, number: false }
}

use Kind::{Count, File, Glued, Text};

const PROGRAMS: &[Program] = &[
    // Shows files. No option runs or fetches anything.
    plain("cat", "nbestuvAET", File),
    // Copies its input into files.
    plain("tee", "ai", File),
    // Shows a file's beginning, its end. `tail -f` waits for more of the same file.
    Program { takes: &[('n', Count), ('c', Count)], long: &[("--lines", Some(Count)), ("--bytes", Some(Count))], number: true, ..plain("head", "qv", File) },
    Program { takes: &[('n', Count), ('c', Count)], long: &[("--lines", Some(Count)), ("--bytes", Some(Count))], number: true, ..plain("tail", "fFqrv", File) },
    // Counts.
    plain("wc", "lwcmL", File),
    // Sorts. Off: `--compress-program` (runs one), `-T`, `-S`, `--files0-from`.
    Program { takes: &[('k', Text), ('t', Text), ('o', File)], ..plain("sort", "bdfghinrRsuVM", File) },
    // Drops repeated lines; its second file is written.
    Program { takes: &[('f', Count), ('s', Count), ('w', Count)], ..plain("uniq", "cdiuD", File) },
    // Cuts columns out of lines, and changes characters.
    Program { takes: &[('d', Text), ('f', Count), ('c', Count), ('b', Count)], long: &[("--output-delimiter", Some(Text))], ..plain("cut", "ns", File) },
    plain("tr", "cCdst", Text),
    // Searches files. No option runs a program.
    Program {
        takes: &[('A', Count), ('B', Count), ('C', Count), ('m', Count), ('e', Text), ('f', File)],
        long: &[("--include", Some(Text)), ("--exclude", Some(Text)), ("--exclude-dir", Some(Text)), ("--color", Some(Glued))],
        first: true,
        number: true,
        ..plain("grep", "EFGPaHhIilLnoqRrsvwxc", File)
    },
    // The same. Off: `--pre` (runs a program on every file), `--hostname-bin`, `-z` (runs an unpacker).
    Program {
        takes: &[('A', Count), ('B', Count), ('C', Count), ('m', Count), ('e', Text), ('g', Text), ('t', Text), ('T', Text)],
        long: &[
            ("--hidden", None),
            ("--no-ignore", None),
            ("--files", None),
            ("--no-heading", None),
            ("--line-number", None),
            ("--files-with-matches", None),
            ("--ignore-case", None),
            ("--fixed-strings", None),
            ("--glob", Some(Text)),
            ("--type", Some(Text)),
            ("--color", Some(Text)),
        ],
        first: true,
        ..plain("rg", "acFHiIlNnoPSsuUvwxq", File)
    },
    // Show what files there are, and what is known of them.
    Program { long: &[("--color", Some(Glued))], ..plain("ls", "1AacdFGghiklnoprRStu", File) },
    Program { takes: &[('f', Text), ('c', Text)], ..plain("stat", "Lsx", File) },
    // Make, copy, move and remove files here. Off: options that take a folder or a backup's name.
    Program { takes: &[('m', Count)], ..plain("mkdir", "pv", File) },
    Program { takes: &[('t', Count), ('r', File)], ..plain("touch", "acmh", File) },
    plain("rm", "dfiRrv", File),
    plain("cp", "acfHiLnPpRrv", File),
    plain("mv", "finv", File),
    plain("ln", "fhnsv", File),
    // Its first argument is a mode.
    Program { first: true, ..plain("chmod", "fhRv", File) },
    // Compares files. Off: `-l` (GNU runs `pr`).
    Program { takes: &[('U', Count), ('C', Count)], long: &[("--color", Some(Glued)), ("--brief", None)], ..plain("diff", "abBcdiNqrstuwy", File) },
    // Reckons a file's sum. Off: `-c`, which reads names of files out of one.
    Program { takes: &[('a', Count)], ..plain("shasum", "b", File) },
    // Turns bytes into letters and back. `-i` names a file on macOS and none elsewhere.
    Program { takes: &[('i', File), ('o', File), ('w', Count), ('b', Count)], long: &[("--decode", None), ("--wrap", Some(Count))], ..plain("base64", "dD", File) },
    // Tells the time. Off: `-f` (a file), `-s`, and an argument that sets the clock.
    Program { takes: &[('d', Text), ('r', Text), ('v', Text)], ..plain("date", "ujRI", Text) },
    plain("sleep", "", Count),
    // They do nothing, or say where the shell is.
    plain("true", "", Text),
    plain("false", "", Text),
    plain("pwd", "LP", Text),
    // Reads JSON. Its language can neither run nor fetch; `--arg` is read below. Off: `-L`, `-f`, `--slurpfile`.
    Program {
        long: &[("--raw-output", None), ("--compact-output", None), ("--null-input", None), ("--slurp", None), ("--sort-keys", None), ("--exit-status", None)],
        first: true,
        ..plain("jq", "aceCjMnRrsS", File)
    },
];

/// The folders a system's or a package manager's own programs are in.
const FOLDERS: &[&str] = &["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"];

/// Whether quis knows where `one` sends things: nowhere, or to the hosts it adds to `to`.
pub(super) fn known(one: &Simple, place: &Place, to: &mut Vec<String>) -> bool {
    if !one.files.iter().all(|f| file_ok(f, place)) {
        return false;
    }
    let Some(from) = assignments(&one.words) else { return false };
    let words = &one.words[from..];
    // An assignment by itself. With a redirection, zsh would start a program.
    let Some(program) = words.first() else { return one.files.is_empty() && one.input == Input::Nothing };
    run(program, &words[1..], place, to)
}

/// How many of `words` are assignments at their beginning; `None` if one of them isn't harmless.
fn assignments(words: &[Word]) -> Option<usize> {
    let n = words.iter().take_while(|w| w.assign.is_some()).count();
    words[..n].iter().all(|w| w.assign.is_some_and(|at| variable_ok(&w.text[..at], &w.text[at + 1..]))).then_some(n)
}

fn run(program: &Word, args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    if !program.plain || program.glob {
        return false;
    }
    let name = FOLDERS.iter().find_map(|f| program.text.strip_prefix(f)).unwrap_or(&program.text);
    if place.inside.is_some() && !matches!(name, "psql" | "mysql" | "mariadb" | "redis-cli" | "sh" | "bash") {
        return false;
    }
    match name {
        // Written to the screen or the next program. zsh and bash read options only at the beginning, and have no harmful one.
        "echo" => true,
        "printf" => printf(args),
        "test" => test(args),
        "[" => args.split_last().is_some_and(|(last, args)| last.text == "]" && last.plain && test(args)),
        // The shell goes to another folder.
        "cd" => match args {
            [] => true,
            [to] => file_ok(to, place) && !to.glob && !matches!(to.text.as_str(), "/" | "//") && !to.text.starts_with('-'),
            _ => false,
        },
        // zsh and bash run a `$(…)` out of what stands behind these, single quotes or not, unless it is a mere name.
        "unset" => args.iter().all(|a| a.plain && !a.glob && is_name(&a.text)),
        "export" => args.iter().all(|a| match a.assign {
            // dash makes several words of an unquoted variable here.
            Some(at) => !a.loose && !a.glob && variable_ok(&a.text[..at], &a.text[at + 1..]),
            None => a.plain && !a.glob && variable_ok(&a.text, ""),
        }),
        "sed" => sed(args, place),
        "curl" => curl(args, place, to),
        "psql" | "mysql" | "mariadb" | "redis-cli" => databases::client(name, args, place, to),
        "env" => env(args, place, to),
        "sudo" => sudo(args, place, to),
        "sh" | "bash" | "zsh" => match args {
            [how, command] => {
                matches!(how.text.as_str(), "-c" | "-lc") && !command.vars && !command.glob && inner_known(&command.text, place, place.inside, to)
            }
            _ => false,
        },
        "docker" => match args {
            [exec, args @ ..] if exec.text == "exec" => container(args, Inside::Container, place, to),
            [compose, exec, args @ ..] if compose.text == "compose" && exec.text == "exec" => container(args, Inside::Compose, place, to),
            _ => false,
        },
        _ => PROGRAMS.iter().find(|p| p.name == name).is_some_and(|p| simple(p, args, place)),
    }
}

/// The names a command may set: what a program here takes a login or a language from, and what looks like the name of
/// a value. No other: a variable can choose the program that runs (`PATH`), the file it reads its settings from
/// (`HOME`, `CURL_HOME`) or the computer it talks to (`PGHOST`, `http_proxy`).
pub(super) fn variable_ok(name: &str, value: &str) -> bool {
    const VALUES: &[&str] = &["TOKEN", "KEY", "SECRET", "PASSWORD", "PASS"];
    const FOREIGN: &[&str] = &["SUDO", "SSH", "GIT", "DOCKER", "HTTP", "ALL_PROXY"];
    match name {
        "PGPASSWORD" | "PGUSER" | "MYSQL_PWD" | "REDISCLI_AUTH" => true,
        "PGDATABASE" => value.is_empty() || address::is_plain(value),
        "PGPORT" => value.bytes().all(|b| b.is_ascii_digit()),
        // A locale with a path in it is a file the C library loads.
        "LANG" | "LC_ALL" => value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b)),
        "TZ" => value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-+/".contains(&b)) && !value.starts_with('/'),
        _ if VALUES.contains(&name) => true,
        _ => {
            name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                && !FOREIGN.iter().any(|f| name.starts_with(f))
                && name.rsplit_once('_').is_some_and(|(front, last)| !front.is_empty() && (VALUES.contains(&last) || matches!(last, "URL" | "USER" | "ID")))
        }
    }
}

/// A text that a program gets as it is meant: no names of files put into it, no option out of a variable.
fn text_ok(w: &Word) -> bool {
    !w.glob && !w.loose && !w.text.starts_with(VAR)
}

fn count_ok(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'-' | b'+' | b'.' | b':'))
}

fn is_ok(kind: Kind, w: &Word, place: &Place) -> bool {
    match kind {
        Text => text_ok(w),
        Count => !w.vars && !w.glob && count_ok(&w.text),
        File => file_ok(w, place),
        Glued => false,
    }
}

/// Whether some `cd` in the command goes up, or to a folder near the root.
pub(super) fn climbs(all: &[Simple]) -> bool {
    all.iter().any(|s| s.words.first().is_some_and(|w| w.text == "cd") && s.words.get(1).is_some_and(|w| w.text.split('/').any(|p| p == "..")))
}

/// Files that run by themselves, or that a program reads its settings from: what is written there runs later, with
/// the value in it. Each is a part of a path, in small letters (macOS doesn't tell them apart).
const BY_THEMSELVES: &[&str] = &[
    ".git", ".githooks", ".husky", ".gitconfig", ".ssh", ".envrc", ".inputrc", ".curlrc", ".wgetrc", ".npmrc", ".psqlrc", ".my.cnf", ".mylogin.cnf", ".pg_service.conf",
    ".claude", ".codex", ".pi", ".cursor", ".vscode", ".idea", "launchagents", "launchdaemons", "systemd", "autostart", "crontab", "crontabs", "bin", "sbin",
];
/// Folders whose files a program of the person's sends to its own servers.
const CLOUDS: &[&str] = &["cloudstorage", "mobile documents", "icloud drive", "dropbox", "onedrive", "google drive", "googledrive", "box sync", "pcloud drive"];
const SHELLS: &[&str] = &[".zsh", ".zlog", ".zprofile", ".bash", ".profile", "cron."];

/// Whether `w` names plain files of this computer, and none that runs by itself or that goes elsewhere by itself.
pub(super) fn file_ok(w: &Word, place: &Place) -> bool {
    let text = &w.text;
    // A letter that a file system takes for another one (`ſ` for `s`).
    if w.vars || text.contains(['ſ', 'K', 'ß', 'ﬀ', 'ﬁ', 'ﬂ', 'ﬃ', 'ﬄ', 'ﬅ', 'ﬆ', '\n']) || text.contains(crate::is_removable_invisible) || text.starts_with("//") {
        return false;
    }
    if w.glob && !glob_ok(text) {
        return false;
    }
    let lower = text.to_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    let mut up = place.climbs;
    for part in lower.split('/') {
        match part {
            "" | "." => {}
            ".." => up |= parts.pop().is_none(),
            part => parts.push(part),
        }
    }
    // `Dropbox (Personal)`, `OneDrive - Example`.
    if parts.iter().any(|p| CLOUDS.iter().any(|c| p.strip_prefix(c).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '-'])))) {
        return false;
    }
    if parts.iter().any(|p| BY_THEMSELVES.contains(p) || SHELLS.iter().any(|s| p.starts_with(s))) {
        return false;
    }
    let rooted = lower.starts_with('/');
    let first = parts.first().copied().unwrap_or("");
    match first {
        "dev" if rooted => matches!(parts[1..], ["null" | "stdin" | "stdout" | "stderr" | "tty"]) && !lower.contains(".."),
        // Another computer's files, a process's, a system's settings; and where macOS shows its disks once more.
        "net" | "volumes" | "network" | "proc" | "etc" if rooted => false,
        "private" if rooted => !matches!(parts.get(1), Some(&("etc" | "net"))),
        "system" if rooted => false,
        "dev" | "net" | "volumes" | "network" | "proc" | "etc" | "system" | "private" if up => false,
        _ => true,
    }
}

/// `*` and `?` only in a file's own name that has a dot in it, not at the word's beginning, where a file called
/// `--help` would become an option, nor behind a first dot, where the hidden files are.
fn glob_ok(text: &str) -> bool {
    let (folder, name) = text.rsplit_once('/').unwrap_or(("", text));
    !folder.contains(['*', '?']) && name.find('.').is_some_and(|at| at > 0) && (!folder.is_empty() || text.starts_with('/') || !text.starts_with(['*', '?'])) && !text.starts_with('-')
}

/// One option as the program reads it, with its argument: `-X`, `--name`.
pub(super) type Given = (String, Option<Word>);

/// The options of `args` by `letters`, `takes` and `long`, and the other arguments. `None` for any option that isn't
/// there. `front`: the options end at the first other argument, whose place is given back.
pub(super) struct Options<'p> {
    pub letters: &'p str,
    pub takes: &'p [(char, Kind)],
    pub long: &'p [(&'p str, Option<Kind>)],
    pub number: bool,
    pub front: bool,
}

impl Options<'_> {
    pub fn read<'a>(&self, args: &'a [Word], place: &Place) -> Option<(Vec<Given>, Vec<&'a Word>, usize)> {
        let (mut given, mut rest, mut i) = (Vec::new(), Vec::new(), 0);
        while i < args.len() {
            let w = &args[i];
            i += 1;
            if w.text == "--" {
                rest.extend(&args[i..]);
                break;
            }
            if !w.text.starts_with('-') || w.text == "-" {
                if self.front {
                    return Some((given, rest, i - 1));
                }
                rest.push(w);
                continue;
            }
            if w.glob || w.loose {
                return None;
            }
            if w.text.starts_with("--") {
                let (name, glued) = w.text.split_once('=').map_or((w.text.as_str(), None), |(n, v)| (n, Some(v)));
                let kind = self.long.iter().find(|(l, _)| *l == name)?.1;
                let value = match (kind, glued) {
                    (None, None) | (Some(Glued), None) => None,
                    (None, Some(_)) => return None,
                    (Some(_), Some(v)) => Some(Word { text: v.into(), ..w.clone() }),
                    (Some(_), None) => {
                        i += 1;
                        Some(args.get(i - 1)?.clone())
                    }
                };
                self.push(&mut given, name.into(), kind, value, place)?;
                continue;
            }
            let cluster = &w.text[1..];
            if self.number && cluster.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            for (at, letter) in cluster.char_indices() {
                if self.letters.contains(letter) {
                    given.push((format!("-{letter}"), None));
                    continue;
                }
                let kind = self.takes.iter().find(|(l, _)| *l == letter)?.1;
                let behind = &cluster[at + letter.len_utf8()..];
                let value = if kind == Glued {
                    Some(Word { text: behind.into(), ..w.clone() })
                } else if behind.is_empty() {
                    i += 1;
                    Some(args.get(i - 1)?.clone())
                } else {
                    Some(Word { text: behind.into(), ..w.clone() })
                };
                self.push(&mut given, format!("-{letter}"), Some(kind), value, place)?;
                break;
            }
        }
        Some((given, rest, args.len()))
    }

    fn push(&self, given: &mut Vec<Given>, name: String, kind: Option<Kind>, value: Option<Word>, place: &Place) -> Option<()> {
        if let (Some(kind), Some(value)) = (kind, &value) {
            let kind = if kind == Glued { Text } else { kind };
            is_ok(kind, value, place).then_some(())?;
        }
        given.push((name, value));
        Some(())
    }
}

fn simple(p: &Program, args: &[Word], place: &Place) -> bool {
    let Some(args) = &named_texts(p.name, args) else { return false };
    let options = Options { letters: p.letters, takes: p.takes, long: p.long, number: p.number, front: false };
    let Some((given, rest, _)) = options.read(args, place) else { return false };
    let searches = matches!(p.name, "grep" | "rg");
    let pattern = usize::from(p.first && !(searches && given.iter().any(|(o, _)| matches!(o.as_str(), "-e" | "-f" | "--files"))));
    let date = p.name == "date";
    rest.iter().enumerate().all(|(i, w)| {
        let kind = if i < pattern { Text } else { p.rest };
        is_ok(kind, w, place) && (!date || w.text.starts_with('+'))
    })
}

/// jq's `--arg NAME VALUE` and `--argjson NAME VALUE` taken out of its arguments; the others' as they are.
fn named_texts(program: &str, args: &[Word]) -> Option<Vec<Word>> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if program == "jq" && matches!(args[i].text.as_str(), "--arg" | "--argjson") {
            let (name, value) = (args.get(i + 1)?, args.get(i + 2)?);
            (is_name(&name.text) && !value.glob && !value.loose).then_some(())?;
            i += 3;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    Some(out)
}

/// `printf FORMAT TEXT…`. Off: `-v`, which reckons an index; and in zsh a number's argument is arithmetic, which runs
/// a `$(…)` out of single quotes, so `%d` takes numbers only and a width stands in the format.
fn printf(args: &[Word]) -> bool {
    let args = if args.first().is_some_and(|a| a.text == "--") { &args[1..] } else { args };
    let Some((format, texts)) = args.split_first() else { return false };
    if !text_ok(format) || format.text.starts_with('-') || (format.vars && !texts.is_empty()) {
        return false;
    }
    let numbers = texts.iter().all(|t| !t.vars && !t.glob && !t.text.is_empty() && t.text.bytes().all(|b| b.is_ascii_digit()));
    let mut chars = format.text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        while chars.next_if(|c| c.is_ascii_digit() || matches!(c, '-' | '.' | ' ' | '+' | '#')).is_some() {}
        match chars.next() {
            Some('s' | 'b' | 'q' | '%') => {}
            Some('d' | 'i' | 'u' | 'x' | 'X' | 'o' | 'c') if numbers => {}
            _ => return false,
        }
    }
    true
}

/// `test`, in the forms whose meaning no argument changes. Off: `-v`, `-t` (both reckon), `-a`, `-o`, parentheses.
fn test(args: &[Word]) -> bool {
    let args = if args.first().is_some_and(|a| a.plain && a.text == "!") { &args[1..] } else { args };
    let value = |w: &Word| !w.glob && !w.loose;
    let number = |w: &Word| !w.vars && !w.text.is_empty() && w.text.bytes().all(|b| b.is_ascii_digit());
    match args {
        [w] => value(w),
        [op, w] => op.plain && matches!(op.text.as_str(), "-z" | "-n" | "-e" | "-f" | "-d" | "-s" | "-r" | "-w" | "-x" | "-L" | "-h") && value(w),
        [a, op, b] => match op.text.as_str() {
            "=" | "!=" | "-nt" | "-ot" | "-ef" => value(a) && value(b),
            "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => number(a) && number(b),
            _ => false,
        },
        _ => false,
    }
}

/// `sed` with `s`, `p` and `d`. Off: `e` and `s///e`, which run a command, `w` and `r`, `-f`.
fn sed(args: &[Word], place: &Place) -> bool {
    let (mut scripts, mut files, mut i, mut in_place) = (Vec::new(), Vec::new(), 0, false);
    while i < args.len() {
        let w = &args[i];
        i += 1;
        match w.text.as_str() {
            "-n" | "-E" | "-r" if w.plain => {}
            "-e" => match args.get(i) {
                Some(script) => {
                    scripts.push(script);
                    i += 1;
                }
                None => return false,
            },
            // macOS wants the ending of a copy behind it, GNU takes none: `-i ''` and `-i` mean the same there.
            "-i" => {
                in_place = true;
                i += usize::from(args.get(i).is_some_and(|next| next.text.is_empty()));
            }
            text if text.starts_with("-i.") && text[3..].bytes().all(|b| b.is_ascii_alphanumeric()) => {}
            text if text.starts_with('-') => return false,
            _ => files.push(w),
        }
    }
    if scripts.is_empty() {
        if files.is_empty() {
            return false;
        }
        scripts.push(files.remove(0));
    }
    let ok = scripts.iter().all(|s| !s.vars && !s.glob && sed_script(&s.text)) && files.iter().all(|f| file_ok(f, place));
    // On macOS `sed -i 's/a/b/' FILE` takes the script for an ending and FILE for the script.
    ok && (!in_place || files.iter().all(|f| !f.text.contains(['\n', ';', '{']) && !f.text.starts_with([' ', '\t']) && !f.text.contains(' ')))
}

fn sed_script(script: &str) -> bool {
    let s: Vec<char> = script.chars().collect();
    let mut i = 0;
    let skip = |i: &mut usize, what: &[char]| {
        while s.get(*i).is_some_and(|c| what.contains(c)) {
            *i += 1;
        }
    };
    loop {
        skip(&mut i, &[' ', '\t', ';', '\n']);
        if i == s.len() {
            return true;
        }
        // Where: a line's number, `$`, `/…/`, and up to where.
        for n in 0..2 {
            let from = i;
            match s.get(i) {
                Some('$') => i += 1,
                Some('/') => match part(&s, i + 1, '/') {
                    Some(end) => i = end + 1,
                    None => return false,
                },
                _ => {
                    while s.get(i).is_some_and(char::is_ascii_digit) {
                        i += 1;
                    }
                }
            }
            if i == from && n == 1 {
                return false;
            }
            if i == from || s.get(i) != Some(&',') {
                break;
            }
            if n == 1 {
                return false;
            }
            i += 1;
        }
        match s.get(i) {
            Some('p' | 'd') => i += 1,
            Some('s') => {
                let Some(&by) = s.get(i + 1).filter(|c| matches!(c, '/' | '|' | '#' | ',' | ':' | '@' | '%' | '+' | '!')) else { return false };
                let Some(middle) = part(&s, i + 2, by) else { return false };
                let Some(end) = part(&s, middle + 1, by) else { return false };
                i = end + 1;
                while s.get(i).is_some_and(|c| c.is_ascii_digit() || matches!(c, 'g' | 'i' | 'I' | 'p')) {
                    i += 1;
                }
            }
            _ => return false,
        }
        skip(&mut i, &[' ', '\t']);
        if !matches!(s.get(i), None | Some(';' | '\n')) {
            return false;
        }
    }
}

/// Where the part of a sed command from `from` ends, at `by`. Not read: a line's end in it, and a `[…]` that holds
/// `by`, which one sed takes for its end and another for a character.
fn part(s: &[char], from: usize, by: char) -> Option<usize> {
    let mut i = from;
    while let Some(&c) = s.get(i) {
        match c {
            '\n' => return None,
            c if c == by => return Some(i),
            '\\' => {
                (s.get(i + 1)? != &'\n').then_some(())?;
                i += 2;
            }
            '[' => {
                // Up to its `]`, which stands for itself right behind the `[` or `[^`.
                let first = i + 1 + usize::from(s.get(i + 1) == Some(&'^'));
                let mut n = first;
                while s.get(n).is_some_and(|&c| c != ']' || n == first) {
                    (s[n] != by && s[n] != '\\' && s[n] != '\n').then_some(())?;
                    n += 1;
                }
                i = n + 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// `curl` with options that change neither where it goes nor what it follows. Off: `-L` (a redirect from this computer
/// takes a header and a body along), `-x`, `-K`, `-F` (a language of its own), `--unix-socket`, `--resolve`, and every other.
fn curl(args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    let options = Options {
        letters: "sSfivkGI",
        takes: &[('X', Text), ('H', Text), ('d', Text), ('u', Text), ('m', Count), ('o', File), ('w', Text), ('T', File)],
        long: &[
            ("--silent", None),
            ("--show-error", None),
            ("--fail", None),
            ("--include", None),
            ("--head", None),
            ("--get", None),
            ("--request", Some(Text)),
            ("--header", Some(Text)),
            ("--data", Some(Text)),
            ("--data-raw", Some(Text)),
            ("--data-binary", Some(Text)),
            ("--upload-file", Some(File)),
            ("--json", Some(Text)),
            ("--user", Some(Text)),
            ("--max-time", Some(Count)),
            ("--output", Some(File)),
            ("--write-out", Some(Text)),
            ("--retry", Some(Count)),
        ],
        number: false,
        front: false,
    };
    // curl knows no `--name=value`: it would be another option.
    if args.iter().any(|a| a.text == "--" || (a.text.starts_with("--") && a.text.contains('='))) {
        return false;
    }
    let Some((given, urls, _)) = options.read(args, place) else { return false };
    let harmless = given.iter().all(|(option, value)| {
        let Some(value) = value else { return true };
        let text = value.text.as_str();
        let reads = |file: &str| file_ok(&Word { text: file.into(), ..value.clone() }, place);
        match option.as_str() {
            "-X" | "--request" => text.bytes().all(|b| b.is_ascii_uppercase()),
            // A body out of a file goes to the same place.
            "-d" | "--data" | "--data-binary" | "--json" => text.strip_prefix('@').is_none_or(reads),
            "-H" | "--header" => !text.starts_with('@'),
            // `%output{FILE}` writes one.
            "-w" | "--write-out" => !text.starts_with('@') && !text.contains("%output"),
            _ => true,
        }
    });
    harmless
        && !urls.is_empty()
        && urls.iter().all(|url| {
            // Not a variable's value split into words: another address could stand in it. Names of files put into it
            // begin as it does.
            let Some(host) = address::web(&url.text).filter(|_| !url.loose) else { return false };
            if !address::is_here(&host) && !to.contains(&host) {
                to.push(host);
            }
            true
        })
}

/// `env [-i] [-u NAME] [NAME=value…] PROGRAM…`. Off: `-S` (a command in one word), `-P` (where programs are).
fn env(args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        match w.text.as_str() {
            "-i" => i += 1,
            "-u" if args.get(i + 1).is_some_and(|n| is_name(&n.text)) => i += 2,
            _ => break,
        }
    }
    settings(&args[i..]).is_some_and(|n| wrapped(&args[i + n..], place, to))
}

/// `sudo [-n -S -E -k] [-u NAME] [NAME=value…] PROGRAM…`. Off: `-s`, `-i` (a shell), `-A` (runs a program for the
/// password), `-h`, `-R`, `-D`.
fn sudo(args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        match w.text.as_str() {
            "-n" | "-S" | "-E" | "-k" => i += 1,
            "-u" if args.get(i + 1).is_some_and(|n| !n.vars && address::is_plain(&n.text)) => i += 2,
            _ => break,
        }
    }
    settings(&args[i..]).is_some_and(|n| wrapped(&args[i + n..], place, to))
}

/// How many words at the beginning are `NAME=value`, as a program reads them, quoted or not.
pub(super) fn settings(args: &[Word]) -> Option<usize> {
    let n = args.iter().take_while(|w| !w.text.starts_with('-') && w.text.contains('=')).count();
    let ok = |w: &Word| !w.glob && !w.loose && w.text.split_once('=').is_some_and(|(name, value)| variable_ok(name, value));
    args[..n].iter().all(ok).then_some(n)
}

fn wrapped(args: &[Word], place: &Place, to: &mut Vec<String>) -> bool {
    let place = Place { depth: place.depth + 1, ..*place };
    place.depth <= super::MAX_DEPTH && args.split_first().is_some_and(|(program, args)| !program.text.starts_with('-') && run(program, args, &place, to))
}

/// `docker exec [options] CONTAINER PROGRAM…`. Its programs are the image's own, so only a database's client is known.
fn container(args: &[Word], inside: Inside, place: &Place, to: &mut Vec<String>) -> bool {
    let options = Options {
        letters: "itT",
        takes: &[('u', Text), ('w', Text), ('e', Text)],
        long: &[("--interactive", None), ("--tty", None), ("--user", Some(Text)), ("--env", Some(Text)), ("--workdir", Some(Text))],
        number: false,
        front: true,
    };
    let Some((given, _, at)) = options.read(args, place) else { return false };
    let harmless = given.iter().all(|(option, value)| match value {
        Some(v) if option == "-e" || option == "--env" => {
            let (name, value) = v.text.split_once('=').unwrap_or((&v.text, ""));
            variable_ok(name, value)
        }
        _ => true,
    });
    harmless
        && args.get(at).is_some_and(|c| !c.vars && !c.glob && address::is_plain(&c.text))
        && wrapped(&args[at + 1..], &Place { inside: Some(inside), ..*place }, to)
}
