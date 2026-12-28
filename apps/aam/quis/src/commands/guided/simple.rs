//! Whether a person's own command, or a script, is a **simple** one: one command, every word of which quis can read. Then
//! there is one way through it, and the test took that way. This is a list of what is allowed, never one of what isn't:
//! people can write anything, and whatever isn't read to its end here is not simple. A branch, a loop, a file that is
//! read in, `$(…)`, `eval`, a variable that quis doesn't know, a pipe, another language: none of them needs a line here.
//!
//! Beside that command only what prints may stand (a title for the window, say). [`super::shell::Way::is_simple`] follows
//! it from the name that is typed to the tool's own program ([`is_the_tools`]).

use std::path::Path;

use super::{files, options};

/// Whose words are read: a few of them mean something else in each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    /// An alias's text, or a function's: zsh's and fish's have `$argv` for what they were given.
    Zsh,
    Fish,
    Shell,
    /// A shell script.
    Script,
}

/// The one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    /// Its program, by a name or a path; `escaped`: written so that no alias counts (`\claude`).
    pub program: String,
    pub escaped: bool,
    /// The words before it, that start it: `command`, `caffeinate`.
    pub before: Vec<String>,
    /// What prints beside it.
    pub beside: Vec<String>,
}

/// Programs, and words of the shell, that only print or do nothing.
const PRINTS: &[&str] = &["echo", "printf", "clear", "true", ":"];
/// Words that start the command after them.
pub const STARTS: &[&str] = &["command", "exec", "noglob", "nocorrect", "time", "nohup", "nice", "caffeinate", "env"];

/// A word as the shell gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Word {
    text: String,
    /// How much of it, from its beginning, stands there as it is, without quotes.
    open: usize,
    /// What the command itself was given: `"$@"`.
    given: bool,
    escaped: bool,
}

impl Word {
    /// Written plainly: the whole of it.
    fn is_plain(&self) -> bool {
        self.open == self.text.len() && !self.given && !self.text.is_empty()
    }

    /// `NAME=value`.
    fn sets(&self) -> Option<&str> {
        let (name, _) = self.text.split_once('=')?;
        let is_name = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        (is_name && self.open > name.len() && !self.given).then_some(name)
    }

    /// An option's name has to stand there plainly: the look for the options that decide reads it there.
    fn hides_an_option(&self) -> bool {
        let name = self.text.split('=').next().unwrap_or_default();
        self.text.starts_with('-') && self.open < name.len()
    }
}

/// The commands of `text`, one after another, each by its words. `None`: something there isn't on the list.
fn commands(text: &str, home: &str, of: Of) -> Option<Vec<Vec<Word>>> {
    let mut all: Vec<Vec<Word>> = vec![Vec::new()];
    let mut word: Option<Word> = None;
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let push = |word: &mut Option<Word>, s: &str, open: bool| {
        let w = word.get_or_insert_with(Word::default);
        if open && w.open == w.text.len() {
            w.open += s.len();
        }
        w.text.push_str(s);
    };
    // The variables whose value is known: what the command was given, and the home folder.
    let variable = |chars: &mut std::iter::Peekable<std::str::Chars>, word: &mut Option<Word>| -> Option<()> {
        let braced = chars.next_if_eq(&'{').is_some();
        let mut name = String::new();
        if let Some(c) = chars.next_if(|c| ['@', '*'].contains(c)) {
            name.push(c);
        } else {
            while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                name.push(c);
            }
        }
        if braced && chars.next() != Some('}') {
            return None;
        }
        match name.as_str() {
            "HOME" => push(word, home, false),
            "@" | "*" => word.get_or_insert_with(Word::default).given = true,
            "argv" if [Of::Zsh, Of::Fish].contains(&of) => word.get_or_insert_with(Word::default).given = true,
            _ => return None,
        }
        // `$argv[2]`: a part of it, which may be none.
        (chars.peek() != Some(&'[')).then_some(())
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' => quoted = false,
                '$' => variable(&mut chars, &mut word)?,
                '`' => return None,
                '\\' => match chars.next()? {
                    '\n' => {}
                    c @ ('$' | '`' | '"' | '\\') => push(&mut word, &c.to_string(), false),
                    c => push(&mut word, &format!("\\{c}"), false),
                },
                c => push(&mut word, &c.to_string(), false),
            }
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                push(&mut word, "", false);
            }
            '\'' => {
                push(&mut word, "", false);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        // fish has an escape there, and the others none.
                        '\\' if of == Of::Fish => return None,
                        c => push(&mut word, &c.to_string(), false),
                    }
                }
            }
            '$' => variable(&mut chars, &mut word)?,
            '~' if word.is_none() && chars.peek().is_none_or(|c| *c == '/' || c.is_whitespace()) => push(&mut word, home, false),
            '\\' => match chars.next()? {
                '\n' => {}
                c if c.is_ascii_alphabetic() && word.is_none() => {
                    push(&mut word, &c.to_string(), true);
                    word.iter_mut().for_each(|w| w.escaped = true);
                }
                _ => return None,
            },
            // A comment; typed into a shell, that isn't one.
            '#' if word.is_none() && of == Of::Script => while chars.next_if(|c| *c != '\n').is_some() {},
            ' ' | '\t' => all.last_mut()?.extend(word.take()),
            '\n' | ';' | '&' => {
                if c == '&' && chars.next() != Some('&') {
                    return None;
                }
                all.last_mut()?.extend(word.take());
                all.push(Vec::new());
            }
            // zsh takes `=name` for that program's path.
            '=' if word.is_none() => return None,
            c if c.is_alphanumeric() || "_-./:=,@%+~".contains(c) => push(&mut word, &c.to_string(), true),
            _ => return None,
        }
    }
    if quoted {
        return None;
    }
    all.last_mut()?.extend(word);
    all.retain(|words| !words.is_empty());
    Some(all)
}

/// The one command that `text` starts, where that is all it does. `None`: it isn't a simple one.
pub fn read(text: &str, home: &Path, of: Of) -> Option<Start> {
    let mut start: Option<Start> = None;
    let mut beside = Vec::new();
    for words in commands(text, home.to_str()?, of)? {
        let first = &words[0];
        let prints = first.is_plain() && !first.escaped && PRINTS.contains(&first.text.as_str());
        let option = words.get(1).is_none_or(|w| w.text.starts_with('-') || w.given);
        // `printf -v` writes into a variable; zsh's `print -P` reads what it prints once more.
        let zshs = || first.is_plain() && first.text == "print" && words[1..].iter().all(|w| !w.given && !w.text.contains(['$', '`']) && (!w.text.starts_with('-') || ["-n", "-r", "-P", "-Pn", "-nP", "-rn"].contains(&w.text.as_str())));
        if (prints && !(first.text == "printf" && option)) || zshs() {
            beside.push(first.text.clone());
        } else if of == Of::Script && stops_at_a_mistake(&words) {
            // Nothing else may come of it.
        } else if start.is_some() {
            return None;
        } else {
            start = Some(one(&words)?);
        }
    }
    start.map(|s| Start { beside, ..s })
}

/// `set -e` and the like at a script's head.
fn stops_at_a_mistake(words: &[Word]) -> bool {
    words[0].text == "set" && words.len() > 1 && words.iter().all(Word::is_plain) && words[1..].iter().all(|w| ["-e", "-u", "-eu", "-euo", "-o", "pipefail"].contains(&w.text.as_str()))
}

fn one(words: &[Word]) -> Option<Start> {
    let known = |w: &&Word| w.sets().is_some_and(options::is_known);
    let mut before = Vec::new();
    let mut rest = words.iter().skip_while(known).peekable();
    loop {
        let word = rest.next()?;
        if !word.escaped && word.is_plain() && STARTS.contains(&word.text.as_str()) {
            before.push(word.text.clone());
            match word.text.as_str() {
                "env" => while rest.next_if(known).is_some() {},
                "nice" => while rest.next_if(|w| w.is_plain() && (w.text == "-n" || is_number(&w.text))).is_some() {},
                "caffeinate" => while rest.next_if(|w| w.is_plain() && (is_number(&w.text) || w.text.strip_prefix('-').is_some_and(|o| !o.is_empty() && o.bytes().all(|b| b"dimsut".contains(&b))))).is_some() {},
                _ => {}
            }
            continue;
        }
        // A program by its name or its whole path, and its words as they are.
        let is_program = !word.given && !word.text.is_empty() && !word.text.starts_with('-') && word.sets().is_none();
        let read = is_program && !rest.any(Word::hides_an_option);
        // In quotes it is no alias either.
        return read.then(|| Start { program: word.text.clone(), escaped: word.escaped || word.open < word.text.len(), before, beside: Vec::new() });
    }
}

fn is_number(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

// ---- what a shell prints of an alias and a function -----------------------------------------------------------------

/// The text of an alias as bash prints it, `alias name='…'`.
pub fn bashs_alias(text: &str) -> Option<String> {
    let (_, value) = text.strip_prefix("alias ")?.split_once('=')?;
    let mut out = String::new();
    let mut rest = value.trim_end();
    while !rest.is_empty() {
        if let Some(quote) = rest.strip_prefix(r"\'") {
            out.push('\'');
            rest = quote;
        } else {
            let (inside, after) = rest.strip_prefix('\'')?.split_once('\'')?;
            out.push_str(inside);
            rest = after;
        }
    }
    Some(out)
}

/// What a function does, of bash's `declare -f`: `name () \n{ \n … \n}`.
pub fn bashs_function(text: &str) -> Option<&str> {
    let (head, body) = text.trim().split_once('\n')?;
    head.trim_end().strip_suffix("()")?;
    body.trim_start().strip_prefix('{')?.strip_suffix('}')
}

/// The same of fish's `functions`: comments, `function name …` with what it is called and what completes it, the words,
/// `end`. (Its alias is such a function.)
pub fn fishs_function(text: &str) -> Option<&str> {
    let mut text = text.trim();
    while text.starts_with('#') {
        text = text.split_once('\n')?.1.trim_start();
    }
    let (head, body) = text.split_once('\n')?;
    let head = commands(head, "/", Of::Script)?;
    let [words] = head.as_slice() else { return None };
    let options = words.get(2..).unwrap_or_default();
    let mut takes = false;
    let harmless = options.iter().all(|w| {
        let fine = takes || w.text.starts_with("--wraps=") || w.text.starts_with("--description=") || ["-d", "-w", "--wraps", "--description"].contains(&w.text.as_str());
        takes = !takes && !w.text.contains('=');
        fine
    });
    (words[0].text == "function" && harmless).then(|| body.trim_end().strip_suffix("end")).flatten()
}

/// A script's words, where a shell reads them.
pub fn shells_script(script: &str) -> Option<&str> {
    let (first, rest) = script.split_once('\n')?;
    let mut words = first.strip_prefix("#!")?.split_whitespace();
    let mut shell = words.next()?;
    if shell == "/usr/bin/env" {
        shell = words.next()?;
    } else if !["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"].iter().any(|d| shell.strip_prefix(d).is_some_and(|n| !n.contains('/'))) {
        return None;
    }
    let known = ["sh", "bash", "zsh", "dash", "ksh"].contains(&shell.rsplit('/').next()?);
    (known && words.all(|w| ["-e", "-u", "-eu", "-f"].contains(&w))).then_some(rest)
}

// ---- the end of the way ---------------------------------------------------------------------------------------------

/// The npm packages that a tool comes in.
pub fn packages(name: &str) -> &'static [&'static str] {
    match name {
        "claude" => &["@anthropic-ai/claude-code"],
        "codex" => &["@openai/codex"],
        _ => &["@earendil-works/pi-coding-agent", "@mariozechner/pi-coding-agent"],
    }
}

/// Launchers that a tool's own installer writes, by the SHA-256 of their text: pi's, which starts the version that pi
/// itself put in place last. (One that isn't known gets the sentence.)
const LAUNCHERS: &[&str] = &["99142ef3d4cd5ce154cc568c6e915930632808dd7010666e514551c1430ffd3d", "da0c6a49fe94aadc9765cc7afc6ba6b17e553eed0247d0385c160bc188f5cfbb"];

/// The folders that a tool's program comes in, beside its npm package: its own installer's, Homebrew's, an app's.
fn places(name: &str) -> &'static [&'static str] {
    match name {
        "claude" => &["/claude/versions/", "/Caskroom/claude-code/", "/Cellar/claude-code/", "/claude.app/Contents/MacOS/"],
        "codex" => &["/Caskroom/codex/", "/Cellar/codex/", "/ChatGPT.app/Contents/Resources/", "/Codex.app/Contents/Resources/"],
        _ => &["/Cellar/pi-coding-agent/"],
    }
}

/// No launcher is this large, and the tools are: Claude Code 2.1.356 has 340 MB, Codex 0.148 has 216.
const NO_LAUNCHER: u64 = 100 << 20;

/// Whether `real`, with no link left in it, is the tool's own program: a file of its npm package, or a program (never a
/// script) in a place of its own, or under its name and as large as only the tool is. Anything else under that name is
/// somebody's own, a compiled launcher too; and a version manager's shim (`volta-shim`, `mise`) decides by the folder
/// which version it starts.
pub fn is_the_tools(name: &str, real: &Path) -> bool {
    use std::io::Read;
    let path = real.to_string_lossy();
    if packages(name).iter().any(|p| path.contains(&format!("/node_modules/{p}/")) || path.contains(&format!("/node_modules/{p}-"))) {
        return true;
    }
    let mut head = [0u8; 4];
    let read = std::fs::File::open(real).and_then(|mut f| f.read_exact(&mut head));
    // Mach-O, for one processor or more; ELF.
    let is_program = read.is_ok() && [[0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], *b"\x7fELF"].contains(&head);
    let file = path.rsplit('/').next().unwrap_or_default();
    let named = file == name || file.strip_prefix(name).is_some_and(|rest| rest.starts_with('-'));
    let large = || real.metadata().is_ok_and(|m| m.len() >= NO_LAUNCHER);
    is_program && (places(name).iter().any(|p| path.contains(p)) || named && large())
}

/// Whether a script at the tool's place is one that its installer, or the package manager, wrote.
pub fn is_a_known_launcher(name: &str, script: &str) -> bool {
    LAUNCHERS.contains(&files::sha256(script.as_bytes()).as_str()) || is_pnpms(name, script)
}

/// Whether every line of `script` is one that pnpm writes, for a program in the tool's package.
fn is_pnpms(name: &str, script: &str) -> bool {
    const LINES: &[&str] = &[
        "#!/bin/sh", r#"basedir=$(dirname "$(echo "$0" | sed -e 's,\\,/,g')")"#, "case `uname` in", "*CYGWIN*|*MINGW*|*MSYS*)", "*CYGWIN*|*MINGW*|*MSYS*) basedir=`cygpath -w \"$basedir\"`;;",
        "if command -v cygpath > /dev/null 2>&1; then", "basedir=`cygpath -w \"$basedir\"`", "fi", ";;", "esac", "if [ -z \"$NODE_PATH\" ]; then", "else", "if [ -x \"$basedir/node\" ]; then", "exit $?",
    ];
    let plain = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b" /._-+@:".contains(&b));
    let paths = |l: &str| l.strip_prefix("export NODE_PATH=\"").and_then(|l| l.strip_suffix(":$NODE_PATH\"").or_else(|| l.strip_suffix('"'))).is_some_and(plain);
    let starts = |l: &str| {
        let rest = [r#"exec "$basedir/node"  ""#, r#"exec node  ""#, r#"exec ""#, "\""].iter().find_map(|p| l.strip_prefix(p));
        let path = rest.and_then(|r| r.strip_prefix("$basedir/")).and_then(|r| r.strip_suffix(r#"" "$@""#));
        path.is_some_and(|p| plain(p) && packages(name).iter().any(|k| p.contains(&format!("node_modules/{k}/"))))
    };
    let mut lines = script.lines().map(str::trim).filter(|l| !l.is_empty()).peekable();
    lines.peek().is_some() && script.lines().any(|l| starts(l.trim())) && lines.all(|l| LINES.contains(&l) || paths(l) || starts(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZSH: Of = Of::Zsh;
    const BASH: Of = Of::Shell;

    fn of(text: &str, of: Of) -> Option<Start> {
        read(text, Path::new("/h"), of)
    }

    #[test]
    fn one_command_that_can_be_read() {
        for (text, program, before) in [
            ("claude --model opus", "claude", &[][..]),
            ("command claude \"$@\"", "claude", &["command"]),
            ("caffeinate -i claude", "claude", &["caffeinate"]),
            ("caffeinate -dims -t 3600 nice -n 10 claude", "claude", &["caffeinate", "nice"]),
            ("noglob claude --add-dir ~/work --append-system-prompt 'be brief; $HOME'", "claude", &["noglob"]),
            ("ANTHROPIC_MODEL=opus claude", "claude", &[]),
            ("env ANTHROPIC_MODEL=\"opus\" FORCE_COLOR=1 claude", "claude", &["env"]),
            ("CLAUDE_CODE_USE_BEDROCK=1 claude", "claude", &[]),
            ("clear && claude", "claude", &[]),
            ("printf \"\\e]0;claude\\a\"\n\tcommand claude \"$@\"\n\techo done", "claude", &["command"]),
            ("claude \"$@\" --model=\"opus\" ${@}", "claude", &[]),
            ("claude \\\n  --verbose", "claude", &[]),
            ("~/bin/claude", "/h/bin/claude", &[]),
            ("\"$HOME/bin/claude\" $*", "/h/bin/claude", &[]),
            ("${HOME}/bin/claude", "/h/bin/claude", &[]),
        ] {
            let start = of(text, BASH).unwrap_or_else(|| panic!("{text}"));
            assert_eq!((start.program.as_str(), start.before), (program, before.iter().map(|b| b.to_string()).collect()), "{text}");
        }
        assert!(of("\\claude --x", ZSH).unwrap().escaped && of("'cc'", ZSH).unwrap().escaped, "no alias counts for it");
        assert_eq!(of("printf x; claude", ZSH).unwrap().beside, ["printf"]);
        assert!(of("command claude $argv", ZSH).is_some() && of("command claude $argv", BASH).is_none());
        assert!(of("set -euo pipefail\n# a word\nexec claude \"$@\" # --bare", Of::Script).is_some());
    }

    /// Whatever else a person writes: none of these has a line of its own in the code above.
    #[test]
    fn what_is_not_on_the_list() {
        for text in [
            "", "echo hello", "if x; then claude; fi", "[ -t 1 ] && claude", "x || claude", "claude; claude", "claude &", "claude | cat", "claude > /tmp/x", "claude < /tmp/x", "(claude)", "{ claude; }",
            "claude $(cat ~/args)", "claude `cat x`", "claude \"$(cat x)\"", "eval claude", "source ~/.x; claude", ". ~/.x\nclaude", "claude $ARGS", "claude \"$ARGS\"", "claude ${ARGS[@]}", "claude $1", "claude \"${@:2}\"",
            "claude $argv[2]", "claude \"$argv[2]\"", "$CLAUDE", "\"$@\"", "$HOME", "cd ~/x && claude", "claude *.md", "claude {a,b}", "claude [ab]", "claude $'--bare'", "claude --\"bare\"", "claude '--bare'", "claude \"--set\"tings x", "claude --b\\are",
            "CLAUDE_CODE_NEW=1 claude", "CLAUDE_BIN=/x claude", "PATH=/x claude", "NODE_OPTIONS=x claude", "HOME=/x claude", "ANTHROPIC_MODEL=$X claude", "export CLAUDE_CODE_NEW=1\nclaude", "unset X\nclaude", "env -i claude", "env -u X claude",
            "exec -a x claude", "command -v claude", "printf -v CLAUDE_CODE_SIMPLE 1; claude", "printf \"$@\"; claude", "ANTHROPIC_MODEL=opus", "claude 'open", "claude \"open", "claude\\", "=claude", "claude !!", "claude # --bare",
            "case x in x) claude;; esac", "while :; do claude; done", "for a in 1; do claude; done", "not claude", "claude; and x", "nice --x claude", "caffeinate -w 1 -x claude",
        ] {
            // A word that no list has is a program for the one who follows it: it isn't the tool.
            let start = of(text, ZSH);
            assert!(start.as_ref().is_none_or(|s| !["claude", "/h/bin/claude"].contains(&s.program.as_str())), "{text}: {start:?}");
        }
        assert!(of("claude '\\'", Of::Fish).is_none() && of("claude '\\'", ZSH).is_some(), "an escape of fish's");
        assert!(of("set -e; claude", BASH).is_none());
        for (text, yes) in [("print -Pn '\\e]0;claude\\a'; claude", true), ("print -v X 1; claude", false), ("print -P '$(x)'; claude", false), ("print -z x; claude", false)] {
            assert_eq!(of(text, ZSH).is_some_and(|s| s.program == "claude"), yes, "{text}");
        }
    }

    #[test]
    fn what_a_shell_prints_of_its_own() {
        assert_eq!(bashs_alias("alias claude='claude --x '\\''a b'\\'''").as_deref(), Some("claude --x 'a b'"));
        assert_eq!(bashs_alias("alias claude=x"), None);
        assert_eq!(bashs_function("claude () \n{ \n    command claude \"$@\"\n}").map(str::trim), Some("command claude \"$@\""));
        assert_eq!(bashs_function("claude () \n{ \n    command claude \"$@\"\n} > /tmp/x"), None);
        let alias = "# Defined in - @ line 1\nfunction claude --wraps='claude --model opus' --description 'alias claude=claude --model opus'\n  command claude --model opus $argv; \nend\n";
        assert_eq!(fishs_function(alias).map(str::trim), Some("command claude --model opus $argv;"));
        assert!(read(fishs_function(alias).unwrap(), Path::new("/h"), ZSH).is_some());
        for odd in ["function claude --on-variable PWD\n  claude\nend", "function claude -a x\n claude\nend", "claude"] {
            assert_eq!(fishs_function(odd), None, "{odd}");
        }
        for (yes, script) in [(true, "#!/bin/sh\nx"), (true, "#!/usr/bin/env bash\nx"), (true, "#! /bin/zsh -f\nx"), (false, "#!/usr/bin/python3\nx"), (false, "#!/usr/bin/env -S bash -c x\nx"), (false, "#!/bin/bash --rcfile\nx"), (false, "#!/h/bin/sh\nx"), (false, "x\nx")] {
            assert_eq!(shells_script(script).is_some(), yes, "{script}");
        }
    }

    #[test]
    fn the_tools_own_program() {
        let t = tempfile::tempdir().unwrap();
        let file = |path: &str, bytes: &[u8]| {
            let path = t.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
            path
        };
        const MACH: &[u8] = &[0xcf, 0xfa, 0xed, 0xfe, 1];
        for (name, path, bytes) in [
            ("claude", "lib/node_modules/@anthropic-ai/claude-code/cli.js", &b"#!/usr/bin/env node"[..]),
            ("claude", "lib/node_modules/@anthropic-ai/claude-code-darwin-arm64/claude", MACH),
            ("claude", ".local/share/claude/versions/2.1.356", MACH),
            ("codex", "Caskroom/codex/0.148/codex-aarch64-apple-darwin", b"\x7fELF.."),
            ("claude", "Caskroom/claude-code/2.1.356/claude", MACH),
            ("codex", "Cellar/codex/0.148/bin/codex", MACH),
            ("codex", "Applications/ChatGPT.app/Contents/Resources/codex", MACH),
            ("pi", "node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js", b"#!"),
        ] {
            assert!(is_the_tools(name, &file(path, bytes)), "{path}");
        }
        for (name, path, bytes) in [
            ("claude", ".volta/bin/volta-shim", MACH),
            ("claude", ".local/bin/mise", MACH),
            ("claude", "bin/claude", b"#!/bin/sh\nexec claude"),
            ("claude", "x/claude", b"claude --bare"),
            ("claude", "lib/node_modules/claude-yolo/claude.js", b"#!/usr/bin/env node"),
            ("codex", "x/claude", MACH),
            // A launcher of somebody's own, in C or Go: its name says nothing.
            ("claude", "bin/claude", MACH),
            ("codex", "bin/codex-aarch64-apple-darwin", MACH),
            ("claude", "Caskroom/claude-yolo/1/claude", MACH),
            ("codex", "Applications/Mine.app/Contents/Resources/codex", MACH),
        ] {
            assert!(!is_the_tools(name, &file(path, bytes)), "{path}");
        }
        // Put there by hand, it is known by its size: no launcher is that large. (The file has a hole for the most of it.)
        for (name, path, size, yes) in [("codex", "bin/codex", 200 << 20, true), ("codex", "bin/codex", 60 << 20, false), ("claude", "bin/mise", 200 << 20, false)] {
            let path = file(path, MACH);
            std::fs::File::options().write(true).open(&path).unwrap().set_len(size).unwrap();
            assert_eq!(is_the_tools(name, &path), yes, "{size}");
        }
    }

    #[test]
    fn a_launcher_that_pnpm_wrote() {
        let of = |path: &str| {
            format!(
                "#!/bin/sh\nbasedir=$(dirname \"$(echo \"$0\" | sed -e 's,\\\\,/,g')\")\n\ncase `uname` in\n    *CYGWIN*|*MINGW*|*MSYS*)\n        if command -v cygpath > /dev/null 2>&1; then\n            basedir=`cygpath -w \"$basedir\"`\n        fi\n    ;;\nesac\n\nif [ -z \"$NODE_PATH\" ]; then\n  export NODE_PATH=\"/h/pnpm/global/5/.pnpm/node_modules\"\nelse\n  export NODE_PATH=\"/h/pnpm/global/5/.pnpm/node_modules:$NODE_PATH\"\nfi\nif [ -x \"$basedir/node\" ]; then\n  exec \"$basedir/node\"  \"$basedir/{path}\" \"$@\"\nelse\n  exec node  \"$basedir/{path}\" \"$@\"\nfi\n"
            )
        };
        let its = of("global/5/node_modules/@anthropic-ai/claude-code/cli.js");
        assert!(is_a_known_launcher("claude", &its));
        assert!(!is_a_known_launcher("codex", &its));
        for other in [of("global/5/node_modules/claude-yolo/cli.js"), its.replace("exec node", "[ -d x ] || exec node"), format!("{its}export CLAUDE_CODE_SIMPLE=1\n"), its.replace(" \"$@\"", " --bare \"$@\""), String::new()] {
            assert!(!is_a_known_launcher("claude", &other), "{other}");
        }
    }
}
