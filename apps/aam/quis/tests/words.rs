//! What quis says to a person, in the site's words (docs/design-language.md §7.1), as `retired.ts` holds the site to them.
//! **Every message counts,** where it is made: each text of two words or more in the source of quis, of its client commands and
//! of aam-core, but for logs and tests; the Claude Code plugin's; and the help of every command that isn't hidden.
//!
//! What is ours alone has no place there: judge, gate, channel, mod, sidecar, hook, engine, AAM, hybrid mode, obfuscate, censor,
//! redact, unjudged, fail closed, radioactive, lane, shield, verdict, and "stand-in" beside "placeholder". A name stays a name: a
//! command, an option, a setting, a signal. [`EXCEPTIONS`] has the few that need a word of explanation.

use std::path::{Path, PathBuf};

/// Beginnings of words, and whole ones.
const OURS: &[&str] = &["judg", "unjudg", "obfuscat", "censor", "redact", "sidecar", "radioactiv", "shield", "verdict", "smit"];
const OURS_WHOLE: &[&str] = &["gate", "gates", "channel", "channels", "mod", "mods", "hook", "hooks", "engine", "engines", "aam", "lane", "lanes"];
const PHRASES: &[&str] = &["hybrid mode", "fail closed", "fails closed", "failed closed", "fail-closed", "stand-in", "quis ut deus", "passed the gate", "who is like god"];

/// Names of commands, options and results, with the words beside them that make them names.
const NAMES: &[&str] = &[
    // The command, wherever the text says that it is one.
    "quis judge", "judge --emit-map", "judge -", "judge without --remote", "results of judge", "login, judge and restore", "that judge wrote",
    // The results' names in the API, behind the person's own word.
    "(allow)", "(reject)", "(censor, redact)", "(obfuscate)",
    // The plugin's option, as Claude Code shows it.
    "option mod",
];

/// Where these words may stand, and why.
const EXCEPTIONS: &[(&str, &str)] = &[
    ("commands/sidecar.rs", "a hidden command: a program reads what it says"),
    ("commands/circuit.rs", "a hidden command, for whoever writes a circuit"),
    ("commands/explain.rs", "its report"),
    ("commands/gateway.rs", "an organisation's server: its operator reads this beside its README, which has the same words"),
    ("gateway/", "the same"),
    ("circuit/", "the engine's circuit"),
    ("json_text.rs", "no message"),
];
/// Single texts, by their beginning.
const TEXTS: &[(&str, &str)] = &[
    ("Quis ut Deus", "guided/check.rs knows an older plugin by it"),
    ("the circuit", "for whoever runs a circuit"),
    ("a circuit without a judge step", "the same"),
    ("judge steps", "the same"),
    ("{what} {verb} allowed in phase 1", "the same"),
    ("the pack {}: ", "for whoever writes a rule pack"),
    ("quis: team engine speaks", "a hidden command: pi's extension reads it"),
    ("a test", "a test's own"),
    ("judging permit", "names a wait, for the log"),
    ("--stream implies the remote engine", "can't happen"),
    ("engine error: {}", "aam-core's own, for the log; so are the next"),
    ("engine stage panicked", ""),
    ("non-reject verdict without output", ""),
    ("engine map", ""),
    ("aam-core gate-core", "goes into a digest; so do the next"),
    ("no judging version", ""),
    ("judging version", ""),
];

/// The texts of a Rust file that a person may read, each with its line.
fn texts(source: &str) -> Vec<(usize, String)> {
    let s: Vec<char> = source.chars().collect();
    let at = |i: usize, what: &str| what.chars().enumerate().all(|(k, c)| s.get(i + k) == Some(&c));
    let (mut out, mut i, mut line) = (Vec::new(), 0, 1);
    let (mut depth, mut tests_next, mut tests_from) = (0usize, false, None::<usize>);
    // The brackets of a log's macro: what stands in them isn't printed for a person.
    let (mut round, mut log_from) = (0usize, None::<usize>);
    while i < s.len() {
        let c = s[i];
        if at(i, "//") {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if at(i, "#[cfg(test)]") {
            tests_next = true;
        }
        if at(i, "tracing::") && log_from.is_none() {
            log_from = Some(round);
        }
        // A raw string: r"…", r#"…"#.
        let starts = |i: usize| i == 0 || !s[i - 1].is_alphanumeric() && s[i - 1] != '_';
        if c == 'r' && (starts(i) || s[i - 1] == 'b' && starts(i - 1)) {
            let hashes = s[i + 1..].iter().take_while(|c| **c == '#').count();
            if s.get(i + 1 + hashes) == Some(&'"') {
                let end: String = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                let from = i + 2 + hashes;
                let to = (from..s.len()).find(|&k| at(k, &end)).unwrap();
                if tests_from.is_none() && log_from.is_none() {
                    out.push((line, s[from..to].iter().collect()));
                }
                line += s[i..to].iter().filter(|c| **c == '\n').count();
                i = to + end.len();
                continue;
            }
        }
        match c {
            '"' => {
                let (first, mut text) = (line, String::new());
                i += 1;
                while s[i] != '"' {
                    if s[i] == '\\' {
                        i += 1;
                        match s[i] {
                            // The text goes on in the next line.
                            '\n' => {
                                line += 1;
                                while s[i + 1].is_whitespace() {
                                    i += 1;
                                    line += usize::from(s[i] == '\n');
                                }
                            }
                            'n' => text.push('\n'),
                            other => text.push(other),
                        }
                    } else {
                        line += usize::from(s[i] == '\n');
                        text.push(s[i]);
                    }
                    i += 1;
                }
                if tests_from.is_none() && log_from.is_none() {
                    out.push((first, text));
                }
            }
            // A character, or a lifetime.
            '\'' if s.get(i + 1) == Some(&'\\') => i += 2 + s[i + 2..].iter().position(|c| *c == '\'').unwrap().max(1),
            '\'' if s.get(i + 2) == Some(&'\'') => i += 2,
            '\n' => line += 1,
            '(' => round += 1,
            ')' => {
                round = round.saturating_sub(1);
                log_from = log_from.filter(|from| round >= *from);
            }
            ';' => {
                tests_next &= tests_from.is_some();
                if log_from == Some(round) {
                    log_from = None;
                }
            }
            ',' if log_from == Some(round) => log_from = None,
            '{' => {
                depth += 1;
                if tests_next && tests_from.is_none() {
                    tests_from = Some(depth);
                }
                tests_next = false;
            }
            '}' => {
                log_from = log_from.filter(|from| round != *from);
                if tests_from == Some(depth) {
                    tests_from = None;
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The words of ours in `text`, names apart.
fn of_ours(text: &str) -> Vec<String> {
    // The mark that the engine leaves is what stands in the text.
    let mut text = text.replace("[REDACTED]", " ").to_lowercase();
    for name in NAMES {
        text = text.replace(name, " ");
    }
    let mut found: Vec<String> = PHRASES.iter().filter(|p| text.contains(**p)).map(|p| p.to_string()).collect();
    for word in text.split(|c: char| c.is_whitespace() || "()[]{},;\"'`!?…·|".contains(c)) {
        let word = word.trim_matches(['.', ':']);
        // `judge_tools`, `aam.user`, `--judge-system`, `~/.config/quis`: a name.
        if word.starts_with('-') || word.contains(['_', '.', '/', '=', '@', ':', '$', '<', '#']) {
            continue;
        }
        for part in word.split('-') {
            if OURS_WHOLE.contains(&part) || OURS.iter().any(|w| part.starts_with(w)) {
                found.push(part.to_string());
            }
        }
    }
    found
}

/// Two words or more: a sentence, or a part of one. A single word is a key, a name or a pattern.
fn is_said(text: &str) -> bool {
    text.split_whitespace().filter(|w| w.chars().filter(|c| c.is_alphabetic()).count() > 1).count() > 1
}

fn files(dir: &Path, ending: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files(&path, ending));
        } else if path.to_string_lossy().ends_with(ending) {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
fn every_message_is_in_a_persons_words() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (mut wrong, mut read) = (Vec::new(), 0);
    let mut used = std::collections::BTreeSet::new();
    for dir in ["src", "../../cli/src", "../aam-core/src"] {
        for file in files(&here.join(dir), ".rs") {
            let name = file.strip_prefix(here.join(dir)).unwrap().display().to_string();
            if name.ends_with("tests.rs") {
                continue;
            }
            if let Some((except, _)) = EXCEPTIONS.iter().find(|(e, _)| name.starts_with(e)) {
                used.insert(*except);
                continue;
            }
            for (line, text) in texts(&std::fs::read_to_string(&file).unwrap()) {
                if !is_said(&text) {
                    continue;
                }
                read += 1;
                let words = of_ours(&text);
                if words.is_empty() {
                    continue;
                }
                match TEXTS.iter().find(|(t, _)| text.starts_with(t)) {
                    Some((except, _)) => drop(used.insert(*except)),
                    None => wrong.push(format!("{dir}/{name}:{line}: {words:?} in {text:?}")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} messages have a word of ours:\n{}", wrong.len(), wrong.join("\n"));
    assert!(read > 1500, "only {read} messages were read");
    let idle: Vec<&str> = EXCEPTIONS.iter().chain(TEXTS).map(|(e, _)| *e).filter(|e| !used.contains(e)).collect();
    assert!(idle.is_empty(), "exceptions that nothing needs: {idle:?}");
}

/// The help is made of comments, which are no texts in the source: here as it is printed, of every command that a person is shown.
#[test]
fn every_help_is_in_a_persons_words() {
    let home = tempfile::tempdir().unwrap();
    let help = |of: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_quis")).args(of).arg("--help").env("HOME", home.path()).env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0").output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let commands = |help: &str| -> Vec<String> {
        let list = help.lines().skip_while(|l| *l != "Commands:").skip(1).take_while(|l| !l.is_empty());
        list.filter(|l| l.starts_with("  ") && !l.starts_with("   ")).filter_map(|l| l.split_whitespace().next()).filter(|c| *c != "help").map(str::to_string).collect()
    };
    let mut todo: Vec<Vec<String>> = vec![Vec::new()];
    let mut seen = 0;
    while let Some(command) = todo.pop() {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        let text = help(&args);
        assert!(text.contains("Usage: quis"), "{command:?}: {text}");
        let words: Vec<String> = text.lines().filter(|l| !l.trim_start().starts_with("--") && !l.starts_with("  judge ")).flat_map(|l| of_ours(l).into_iter().map(move |w| format!("{w:?} in {l:?}"))).collect();
        assert!(words.is_empty(), "quis {} --help:\n{}", args.join(" "), words.join("\n"));
        todo.extend(commands(&text).into_iter().map(|c| [command.clone(), vec![c]].concat()));
        seen += 1;
    }
    assert!(seen > 25, "{seen}");
}

/// The Claude Code plugin's own: what its scripts say, and what Claude Code shows of it.
#[test]
fn the_plugin_is_in_a_persons_words() {
    let plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-code");
    let mut wrong = Vec::new();
    let mut check = |file: &str, text: &str| {
        let words = of_ours(text);
        if is_said(text) && !words.is_empty() {
            wrong.push(format!("{file}: {words:?} in {text:?}"));
        }
    };
    for file in ["hooks/register.js", "hooks/quis-hook.sh", "hooks/quis-install.sh"] {
        for line in std::fs::read_to_string(plugin.join(file)).unwrap().lines() {
            let code = line.trim_start();
            if code.starts_with("//") || code.starts_with('*') || code.starts_with("/*") || code.starts_with('#') || code.contains("quis-sidecar/") {
                continue;
            }
            // Each text on the line, whichever quotes it has.
            let mut rest = code;
            while let Some(at) = rest.find(['"', '\'', '`']) {
                let quote = rest[at..].chars().next().unwrap();
                let Some(end) = rest[at + 1..].find(quote) else { break };
                check(file, &rest[at + 1..at + 1 + end]);
                rest = &rest[at + end + 2..];
            }
        }
    }
    for file in ["hooks/hooks.json", ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"] {
        fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
            match v {
                serde_json::Value::String(s) => out.push(s.clone()),
                serde_json::Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
                serde_json::Value::Object(o) => o.values().for_each(|v| strings(v, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        strings(&serde_json::from_str(&std::fs::read_to_string(plugin.join(file)).unwrap()).unwrap(), &mut all);
        all.iter().filter(|s| !s.contains("quis-hook.sh")).for_each(|s| check(file, s));
    }
    for file in ["commands/setup.md", "commands/status.md", "skills/quis/SKILL.md"] {
        std::fs::read_to_string(plugin.join(file)).unwrap().lines().for_each(|l| check(file, l));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The test itself: it finds a word where one stands, and leaves names and logs alone.
#[test]
fn what_counts_as_a_word_of_ours() {
    for (text, words) in [
        ("nothing was judged", vec!["judged"]),
        ("the hosted gate's answer", vec!["gate"]),
        ("a stand-in for it", vec!["stand-in"]),
        ("the mod's sidecar", vec!["mod", "sidecar"]),
        ("run quis judge hello", vec![]),
        ("set judge_tools: all, or aam.user", vec![]),
        ("the plugin's option mod is off", vec![]),
        ("gateway, module, modern, investigate", vec![]),
    ] {
        assert_eq!(of_ours(text), words, "{text}");
    }
    let source = "fn f() {\n    // \"the gate\"\n    tracing::warn!(x = f(1), \"the gate is logged\");\n    let c = '\"'; let d = '\\'';\n    say(\"one \\\n         gate\", r#\"a \"raw\" gate\"#);\n}\n#[cfg(test)]\nmod tests {\n    const A: &str = \"a gate in a test\";\n}\nconst B: &str = \"after it\";\n";
    assert_eq!(texts(source), [(5, "one gate".to_string()), (6, "a \"raw\" gate".to_string()), (12, "after it".to_string())]);
}
