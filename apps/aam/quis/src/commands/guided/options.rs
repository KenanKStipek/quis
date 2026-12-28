//! Options that a person's own command, or a script of theirs, gives a tool, and that decide for themselves
//! which settings count or who gets the question. quis's test brings settings of its own, so with one of
//! these it would show nothing, or ask where nobody wants it to: the tool isn't asked then, and that is said.
//!
//! What switches the plugins off (`--bare`, `--safe-mode`, `--restricted`, `--setting-sources`), or a variable
//! that does, stays in the command that is tested. But a test shows one way through that command: where it came
//! out well, it didn't come by there ([`switched_off`]). These are the ones that quis knows, and only they are a
//! reason; a command that isn't a simple one ([`super::simple`]) gets a sentence whatever is in it. What only adds
//! something (`--plugin-dir`, `--add-dir`) is tested and no more.

use super::decides::CODEX_ELSE;
use crate::routing::CLOUD_SWITCHES;

/// Words that stand before a command, or before what is set.
const BEFORE: &[&str] = &["exec", "command", "builtin", "env", "noglob", "nocorrect", "nohup", "time", "if", "then", "else", "do", "!", "set", "local", "typeset", "declare", "export", "readonly"];

/// The words of each command in `text`, as far as a look at the text tells them apart.
fn commands(text: &str) -> Vec<Vec<String>> {
    let text = text.replace("\\\n", " ");
    let code = text.lines().map(without_comment).collect::<Vec<_>>().join("\n");
    let split = |s: &str, at: &[char]| s.split(|c: char| at.contains(&c)).map(str::to_string).collect::<Vec<_>>();
    // An option that is written down for later (`how=--bare`) is a word of its own.
    let later = |w: String| match w.split_once('=') {
        Some((k, v)) if v.starts_with('-') && !k.starts_with('-') => vec![format!("{k}="), v.to_string()],
        _ => vec![w],
    };
    split(&code, &[';', '|', '&', '(', ')', '{', '}', '`', '\n']).iter().map(|c| split(c, &[' ', '\t', '"', '\'', ',', '\\']).into_iter().filter(|w| !w.is_empty()).flat_map(later).collect()).collect()
}

/// A line without the comment at its end.
fn without_comment(line: &str) -> &str {
    let (mut quote, mut before) = (None, ' ');
    for (at, c) in line.char_indices() {
        match (quote, c) {
            (None, '#') if before.is_whitespace() || before == ';' => return &line[..at],
            (None, '"' | '\'') if before != '\\' => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            _ => {}
        }
        before = c;
    }
    line
}

/// The plain words of a script that may be a program's name, each once: what a PATH may find.
pub fn words(text: &str) -> std::collections::BTreeSet<String> {
    let plain = |w: &String| w.len() < 40 && w.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
    commands(text).into_iter().flatten().filter(plain).take(2000).collect()
}

/// The words that `name` gets, or may get: those after it, and whatever is only written down for later.
/// `own`: the person's other names that it stands on.
fn given(name: &str, own: &[String], text: &str) -> Vec<Vec<String>> {
    // Codex's question must reach nobody else's model: `codex-real` counts as Codex too.
    let alike = |w: &str| name == "codex" && !w.ends_with(':') && w.rsplit('/').next().is_some_and(|base| base.contains(name));
    let is_it = |w: &str| is_tool(name, w) || alike(w) || own.iter().any(|o| o == w);
    let of = |words: Vec<String>| {
        let start = words.iter().position(|w| !BEFORE.contains(&w.as_str()) && !w.contains('='))?;
        let from = if words[start].starts_with(['-', '$']) { start } else { words.iter().position(|w| is_it(w))? };
        Some(words[from..].to_vec())
    };
    commands(text).into_iter().filter_map(of).collect()
}

/// Whether `word` is the program `name`, by its path or not.
fn is_tool(name: &str, word: &str) -> bool {
    word == name || word.strip_suffix(name).is_some_and(|before| before.ends_with('/'))
}

/// Whether a command in `text` runs `name`.
pub fn runs(name: &str, text: &str) -> bool {
    commands(text).iter().any(|words| {
        let start = words.iter().position(|w| !BEFORE.contains(&w.as_str()) && !w.contains('=') && w != "alias");
        // What stood in quotes (`HOME="…" claude`) is apart from its name here.
        let quoted = |s: usize| words[..s].iter().any(|w| w.ends_with('=')) && words[s..].iter().any(|w| is_tool(name, w));
        start.is_some_and(|s| is_tool(name, &words[s]) || quoted(s)) || (words.first().is_some_and(|w| w == "alias") && words.iter().any(|w| is_tool(name, w)))
    })
}

/// Whether a command in `text` starts `name` by its name alone, so that the PATH finds the program.
pub fn starts_by_name(name: &str, text: &str) -> bool {
    const FIRST: &[&str] = &["caffeinate", "nice", "alias"];
    commands(text).iter().any(|words| words.iter().find(|w| !BEFORE.contains(&w.as_str()) && !FIRST.contains(&w.as_str()) && !w.contains('=') && !w.starts_with('-')).is_some_and(|w| w == name))
}

/// The npm package of `name` that `text` has another program fetch and start: `npx @openai/codex@0.1`, as a person knows it.
pub fn fetches(name: &str, text: &str) -> Option<String> {
    const BY: &[&[&str]] = &[&["npx"], &["bunx"], &["pnpx"], &["pnpm", "dlx"], &["yarn", "dlx"], &["npm", "exec"], &["npm", "x"], &["bun", "x"]];
    let bare = |w: &str| w.rfind('@').filter(|at| *at > 0).unwrap_or(w.len());
    commands(text).iter().find_map(|words| {
        let (at, by) = (0..words.len()).find_map(|i| BY.iter().find(|by| words[i..].starts_with(&by.iter().map(|b| b.to_string()).collect::<Vec<_>>())).map(|by| (i + by.len(), by)))?;
        let package = words[at..].iter().find(|w| super::simple::packages(name).contains(&&w[..bare(w)]))?;
        Some(format!("{} {package}", by.join(" ")))
    })
}

/// Whether `word` is the option `long`, alone or with its value.
fn is(word: &str, long: &str) -> bool {
    word.strip_prefix(long).is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
}

/// The option in `text` that takes the choice from the test, as a person can find it.
pub fn of_its_own(name: &str, own: &[String], text: &str) -> Option<String> {
    let first = |options: &[&str], words: &[String]| words.iter().find_map(|w| options.iter().find(|o| is(w, o)).map(|o| o.to_string()));
    match name {
        // It says one thing only, wherever it stands.
        "claude" => commands(text).iter().find_map(|words| first(&["--settings"], words)),
        "codex" => {
            let given = given(name, own, text);
            // A script that never names it starts it under another name: by the command that gets what the script
            // got. Elsewhere only the long options tell, since other programs have the short ones too.
            let unnamed = given.is_empty();
            let hands_on = |words: &[String]| words.iter().any(|w| ["$@", "$*", "$argv"].contains(&w.as_str()));
            let long = |words: &[String]| codexs(&words.iter().filter(|w| w.starts_with("--") || !w.starts_with('-')).cloned().collect::<Vec<_>>());
            given.iter().find_map(|words| codexs(words)).or_else(|| {
                commands(text).iter().find_map(|words| {
                    let any = || if hands_on(words) { codexs(words) } else { long(words) };
                    first(&["--oss", "--local-provider"], words).or_else(|| unnamed.then(any).flatten())
                })
            })
        }
        _ => given(name, own, text).iter().find_map(|words| first(&["--agent-dir", "--provider"], words)),
    }
}

/// The option in `text` by which Claude Code goes on with a conversation, or gets the id of one. quis's test needs one of
/// its own, and Claude Code takes no two.
pub fn of_a_conversation(own: &[String], text: &str) -> Option<String> {
    commands(text).iter().find_map(|words| {
        // Other programs have the short ones too, so only what stands after its name counts.
        let from = words.iter().position(|w| is_tool("claude", w) || own.iter().any(|o| o == w))?;
        words[from..].iter().find_map(|w| ["--continue", "--resume", "--session-id", "-c", "-r"].into_iter().find(|o| is(w, o)).map(str::to_string))
    })
}

/// Another provider, profile, folder or place: the question could go to a model past quis.
fn codexs(words: &[String]) -> Option<String> {
    const LONG: &[&str] = &["--profile", "--oss", "--local-provider", "--remote", "--ignore-user-config", "--cd"];
    let short = |w: &str, o: &str| w.starts_with(o) && !w.starts_with("--");
    words.iter().enumerate().find_map(|(i, w)| {
        if let Some(long) = LONG.iter().find(|o| is(w, o)) {
            return Some(long.to_string());
        }
        if let Some(o) = ["-p", "-C"].into_iter().find(|o| short(w, o)) {
            return Some(o.into());
        }
        let set = if is(w, "--config") { &w["--config".len()..] } else if short(w, "-c") { &w[2..] } else { return None };
        let set = match set.trim_start_matches('=') {
            "" => words.get(i + 1).map_or("", String::as_str),
            set => set,
        };
        let key = set.split('=').next().unwrap_or_default();
        // What says nothing about where it sends stays in the test. Two of those would start programs there.
        let harmless = |k: &str| k == "features" || CODEX_ELSE.contains(&k) && !["mcp_servers", "notify"].contains(&k);
        (!harmless(key.split('.').next().unwrap_or_default())).then(|| {
            let plain = !key.is_empty() && key.len() < 60 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            if plain { format!("-c {key}") } else { "-c".into() }
        })
    })
}

/// Claude Code's options that leave quis's plugin out, whatever its settings say.
const OFF: &[&str] = &["--bare", "--safe-mode", "--restricted"];
/// The variables that do the same: these, and those that have it read its plugins or its settings elsewhere.
const OFF_BY: &[&str] = &["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_CODE_USE_COWORK_PLUGINS"];
/// Variables that say nothing about whether quis is there: signing in, which model, how it looks.
const SAYS_NOTHING: &[&str] = &[
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_SUBAGENT_MODEL", "MAX_THINKING_TOKENS", "DISABLE_TELEMETRY",
    "DISABLE_ERROR_REPORTING", "DISABLE_AUTOUPDATER", "FORCE_COLOR", "NO_COLOR", "COLORTERM", "TERM", "LANG", "LC_ALL", "EDITOR", "VISUAL",
];

/// Whether a variable switches `name` past quis: one that quis knows for it. `by_proxy`: quis is there by an address,
/// so another address does too, and a provider that has its own; the plugin judges before either is chosen.
pub fn leaves_out(name: &str, by_proxy: bool, var: &str) -> bool {
    match name {
        "claude" => OFF_BY.contains(&var) || (by_proxy && (var == "ANTHROPIC_BASE_URL" || CLOUD_SWITCHES.iter().any(|(v, _)| *v == var))),
        "codex" => var == "OPENAI_BASE_URL",
        _ => false,
    }
}

/// Whether quis knows what a variable means for it: in a simple command, a test shows the rest.
pub fn is_known(var: &str) -> bool {
    SAYS_NOTHING.contains(&var) || ["claude", "codex"].iter().any(|name| leaves_out(name, true, var))
}

/// Claude Code's option in `text` that leaves quis's plugin out.
fn off(text: &str) -> Option<String> {
    // git has a `--bare` too.
    let gits = |words: &&Vec<String>| words.iter().any(|w| is_tool("git", w)) && !words.iter().any(|w| is_tool("claude", w));
    commands(text).iter().filter(|w| !gits(w)).find_map(|words| {
        words.iter().enumerate().find_map(|(i, w)| {
            if let Some(o) = OFF.iter().find(|o| is(w, o)) {
                return Some(o.to_string());
            }
            // The plugin is on in the person's own settings.
            let after = || words[i + 1..].iter().take_while(|w| !w.starts_with('-'));
            let users = || w.ends_with("=user") || after().any(|w| w == "user");
            (is(w, "--setting-sources") && !users()).then(|| "--setting-sources".into())
        })
    })
}

/// The variables that `text` sets, for a program or from there on.
fn set_in(text: &str) -> impl Iterator<Item = (String, String)> {
    commands(text).into_iter().flat_map(|words| {
        // fish: `set -gx NAME value`.
        let set = words.iter().position(|w| w == "set").filter(|at| words[..*at].iter().all(|w| BEFORE.contains(&w.as_str())));
        let fish = set.map(|at| words[at + 1..].iter().filter(|w| !w.starts_with('-')).take(2).cloned().collect::<Vec<_>>());
        let fish = fish.filter(|f| f.len() == 2).map(|f| (f[0].clone(), f[1].clone()));
        let plain: Vec<_> = words.iter().filter_map(|w| w.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect();
        plain.into_iter().chain(fish)
    })
}

/// Whether `text` sets another home folder. Every tool looks for its settings there, where no variable of its own names
/// a folder.
pub fn sets_home(text: &str) -> bool {
    set_in(text).any(|(k, _)| k == "HOME")
}

/// Whether a switch with this value is off.
pub fn is_off(value: &str) -> bool {
    ["0", "false"].contains(&value)
}

/// What in `text` starts `name` so that quis isn't there, on some way through it: an option or a variable that quis
/// knows. `by_proxy`: quis is there by an address, and not by a plugin.
pub fn switched_off(name: &str, own: &[String], by_proxy: bool, text: &str) -> Option<String> {
    let option = match name {
        "claude" => off(text),
        "pi" => given(name, own, text).iter().find_map(|words| words.iter().find(|w| ["--no-extensions", "-ne"].contains(&w.as_str())).cloned()),
        _ => None,
    };
    option.or_else(|| set_in(text).find(|(k, v)| leaves_out(name, by_proxy, k) && !is_off(v.as_str())).map(|(k, _)| k))
}

/// How a command of another name starts `name`, where that isn't as quis tested it: the option, and whether quis
/// isn't there with it.
pub fn of_another_name(name: &str, text: &str) -> Option<(String, bool)> {
    if !runs(name, text) {
        return None;
    }
    let off = || off(text).or_else(|| set_in(text).map(|(k, _)| k).find(|k| OFF_BY.contains(&k.as_str())));
    let off = (name == "claude").then(off).flatten().map(|o| (o, true));
    off.or_else(|| of_its_own(name, &[], text).map(|o| (o, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(name: &str, text: &str) -> Option<String> {
        of_its_own(name, &["cx".to_string()], text)
    }

    #[test]
    fn claudes_settings_wherever_they_stand() {
        for yes in ["claude --settings ~/q.json", "alias claude='claude --settings=q'", "args=(--settings x); command claude \"${args[@]}\" \"$@\"", "set -- --settings q \"$@\"\nexec claude \"$@\"", "claude \\\n  --settings q"] {
            assert_eq!(of("claude", yes).as_deref(), Some("--settings"), "{yes}");
        }
        for no in ["claude --bare", "claude --setting-sources user", "# claude --settings x\nclaude", "claude --settings-of-mine"] {
            assert_eq!(of("claude", no), None, "{no}");
        }
    }

    #[test]
    fn a_codex_that_may_ask_elsewhere() {
        for (yes, option) in [
            ("codex -c model_provider=mine", "-c model_provider"),
            ("alias codex='codex -c '\\''model_provider=\"mine\"'\\'''", "-c model_provider"),
            ("codex --config openai_base_url=http://x", "-c openai_base_url"),
            ("codex --config=model_providers.x.base_url=y", "-c model_providers.x.base_url"),
            ("codex -cprofile=x", "-c profile"),
            ("codex -c \"$THEIRS\"", "-c"),
            ("codex -m a -p work", "-p"),
            ("codex -pwork", "-p"),
            ("codex --profile work", "--profile"),
            ("codex --profile=work", "--profile"),
            ("codex --oss -m a", "--oss"),
            ("codex -C ~/x", "-C"),
            ("codex --remote ws://x", "--remote"),
            ("cx --oss", "--oss"),
            ("local args=\"-p work\"\ncommand codex $args", "-p"),
            ("args=(-p work); codex \"${args[@]}\"", "-p"),
            ("--profile work", "--profile"),
            ("how=--oss; codex $how", "--oss"),
            ("exec \"$CODEX\" -p work \"$@\"", "-p"),
            ("nice -n 10 ~/bin/codex --oss", "--oss"),
        ] {
            assert_eq!(of("codex", yes).as_deref(), Some(option), "{yes}");
        }
        for no in ["codex -m gpt-5 -s read-only", "codex -c model_reasoning_effort=high", "codex -c 'model=\"o3\"'", "codex -c tui.theme=dark -c features.x=true", "mkdir -p ~/x; codex", "grep -c codex file", "aws --profile x; codex", "codex --search --no-alt-screen"] {
            assert_eq!(of("codex", no), None, "{no}");
        }
        assert_eq!(of("codex", "codex -c mcp_servers.x.command=y").as_deref(), Some("-c mcp_servers.x.command"), "the test would start it");
    }

    /// Whatever name stands there, the question must not reach a provider of theirs.
    #[test]
    fn a_codex_under_another_name() {
        for (yes, option) in [
            ("exec /opt/x/codex-real --oss \"$@\"", "--oss"),
            ("exec /opt/x/codex-real -p work \"$@\"", "-p"),
            ("exec /opt/x/cx --profile work \"$@\"", "--profile"),
            ("exec /opt/x/cx -c model_provider=mine \"$@\"", "-c model_provider"),
            ("mkdir -p ~/x\nexec cx -p work $argv", "-p"),
            ("bash -lc \"codex.real --local-provider ollama\"", "--local-provider"),
            ("if true; then real --oss; else codex; fi", "--oss"),
        ] {
            assert_eq!(of_its_own("codex", &[], yes).as_deref(), Some(option), "{yes}");
        }
        assert_eq!(of("codex", "aws sso login --profile x\ncommand codex \"$@\""), None);
    }

    #[test]
    fn what_keeps_quis_out_in_a_way_that_a_test_did_not_take() {
        let off = |text: &str| switched_off("claude", &[], false, text);
        let branch = |what: &str| format!("if [[ $PWD == */oss* ]]; then {what}; else command claude \"$@\"; fi");
        for (word, what) in [
            ("--bare", "command claude --bare \"$@\""),
            ("--safe-mode", "claude --safe-mode"),
            ("--restricted", "claude --restricted"),
            ("--setting-sources", "claude --setting-sources project,local"),
            ("--setting-sources", "claude --setting-sources=local"),
            ("CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SIMPLE=1 claude"),
            ("CLAUDE_CODE_SIMPLE", "export CLAUDE_CODE_SIMPLE=1"),
            ("CLAUDE_CODE_SIMPLE", "set -gx CLAUDE_CODE_SIMPLE 1"),
            ("CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR=~/p claude"),
        ] {
            assert_eq!(off(&branch(what)).as_deref(), Some(word), "{what}");
        }
        assert_eq!(off("[[ \"$*\" == *-p* ]] || set -- --bare \"$@\"\nclaude \"$@\"").as_deref(), Some("--bare"));
        assert_eq!(off("CLAUDE_CODE_SIMPLE=$HOW claude").as_deref(), Some("CLAUDE_CODE_SIMPLE"), "nobody knows what it holds next time");
        // What nobody knows is no reason, nor is what only looks like one, or what quis's plugin doesn't mind.
        for none in [
            "claude --setting-sources user,project", &branch("claude --verbose"), &branch("CLAUDE_CODE_USE_BEDROCK=1 claude"), &branch("CLAUDE_CODE_MAX_OUTPUT_TOKENS=9 claude"), "# claude --bare\nclaude",
            &branch("CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1 claude"), &branch("export CLAUDE_CODE_ENABLE_TELEMETRY=1"), "CLAUDE_BIN=$(command -v claude)\nexec \"$CLAUDE_BIN\" \"$@\"", "exec claude \"$@\" # not --bare",
            "[ $1 = wt ] && git clone --bare \"$2\" .bare; claude", &branch("CLAUDE_CODE_SIMPLE=0 claude"),
        ] {
            assert_eq!(off(none), None, "{none}");
        }
        assert_eq!(off("echo '# x' && claude --bare").as_deref(), Some("--bare"), "no comment");
        assert_eq!(switched_off("claude", &[], true, &branch("CLAUDE_CODE_USE_BEDROCK=1 claude")).as_deref(), Some("CLAUDE_CODE_USE_BEDROCK"), "past a proxy it goes");
        assert_eq!(switched_off("codex", &[], true, "[ -n \"$X\" ] && export OPENAI_BASE_URL=http://x\ncodex").as_deref(), Some("OPENAI_BASE_URL"));
        assert_eq!(switched_off("pi", &[], false, "if x; then pi -ne; else pi; fi").as_deref(), Some("-ne"));
        assert_eq!(switched_off("pi", &[], false, "[ $a -ne 1 ] && pi"), None);
    }

    #[test]
    fn a_program_by_its_name_or_its_package() {
        for yes in ["claude", "if x; then command claude; fi", "caffeinate -i claude", "A=1 exec claude \"$@\"", "alias claude='claude --x'"] {
            assert!(starts_by_name("claude", yes), "{yes}");
        }
        for no in ["echo claude", "~/bin/claude", "git add claude"] {
            assert!(!starts_by_name("claude", no), "{no}");
        }
        assert_eq!(fetches("claude", "npx -y @anthropic-ai/claude-code@2.1.81 \"$@\"").as_deref(), Some("npx @anthropic-ai/claude-code@2.1.81"));
        assert_eq!(fetches("codex", "x && npm exec @openai/codex -- \"$@\"").as_deref(), Some("npm exec @openai/codex"));
        assert_eq!((fetches("codex", "npx @anthropic-ai/claude-code"), fetches("claude", "npm i @anthropic-ai/claude-code")), (None, None));
    }

    #[test]
    fn another_home() {
        for yes in ["HOME=$HOME/w claude", "env HOME=\"$HOME/w\" claude", "export HOME=${HOME}/w\nclaude", "set -gx HOME ~/w; claude", "if x; then HOME=/w claude; fi"] {
            assert!(sets_home(yes), "{yes}");
        }
        for no in ["JAVA_HOME=/x claude", "CODEX_HOME=/x codex", "claude --add-dir $HOME", "[ $HOME = /x ] && claude", "claude # HOME=/w"] {
            assert!(!sets_home(no), "{no}");
        }
    }

    #[test]
    fn a_command_of_another_name() {
        let of = |name: &str, text: &str| of_another_name(name, text);
        assert_eq!(of("claude", "alias c='claude --bare'"), Some(("--bare".into(), true)));
        assert_eq!(of("claude", "CLAUDE_CODE_SIMPLE=1 claude"), Some(("CLAUDE_CODE_SIMPLE".into(), true)));
        assert_eq!(of("claude", "claude --settings x"), Some(("--settings".into(), false)));
        assert_eq!(of("codex", "codex -p work"), Some(("-p".into(), false)));
        for (name, none) in [("claude", "claude --verbose"), ("claude", "echo claude --bare"), ("claude", "cd ~/claude && ls --bare"), ("codex", "mkdir -p codex"), ("codex", "codex -m x")] {
            assert_eq!(of(name, none), None, "{none}");
        }
    }

    #[test]
    fn a_claude_that_goes_on_with_a_conversation() {
        let of = |text: &str| of_a_conversation(&["cl".to_string()], text);
        for (yes, option) in [("claude --continue", "--continue"), ("command claude -c \"$@\"", "-c"), ("exec /x/bin/claude --model opus -r", "-r"), ("cl --resume=abc", "--resume"), ("claude --session-id \"$ID\"", "--session-id")] {
            assert_eq!(of(yes).as_deref(), Some(option), "{yes}");
        }
        for no in ["claude --model opus", "$SHELL -c 'claude \"$@\"'", "read -r x; claude \"$@\"", "git log -r --continue", "# claude --continue\nclaude"] {
            assert_eq!(of(no), None, "{no}");
        }
    }

    #[test]
    fn a_pi_with_a_folder_or_a_provider_of_its_own() {
        assert_eq!(of("pi", "command pi --agent-dir ~/x \"$@\"").as_deref(), Some("--agent-dir"));
        assert_eq!(of("pi", "pi --provider openai").as_deref(), Some("--provider"));
        assert_eq!(of("pi", "local aam=~/x/extension.js; command pi -e $aam \"$@\""), None);
    }
}
