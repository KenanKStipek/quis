//! The Claude Code plugin v0.2 (`integrations/claude-code`): its
//! manifests, hooks, commands and skill, and the launcher its hooks run, which
//! finds quis and hands over — or, with quis missing, says the session is not
//! protected and never blocks by accident.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const SECRET: &str = "sk-test-CANARY-5e6f7a8b9c0d1e2f3a4b5c6d";

fn plugin() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-code")
}

fn read_json(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(plugin().join(rel)).unwrap()).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// YAML frontmatter keys of a Markdown file, and its body.
fn frontmatter(rel: &str) -> (Vec<(String, String)>, String) {
    let text = std::fs::read_to_string(plugin().join(rel)).unwrap();
    let rest = text.strip_prefix("---\n").unwrap_or_else(|| panic!("{rel}: no frontmatter"));
    let (head, body) = rest.split_once("\n---\n").unwrap();
    let keys = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    (keys, body.to_string())
}

/// The marketplace at the root of the public repository, which installs the plugin from its
/// subdirectory. The repository this is developed in keeps it elsewhere and checks it there.
fn root_marketplace() -> Option<Value> {
    let path = plugin().join("../../../../.claude-plugin/marketplace.json");
    path.exists().then(|| serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap())
}

fn is_semver(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

#[test]
fn manifests_agree_on_the_version_with_safe_option_defaults() {
    let manifest = read_json(".claude-plugin/plugin.json");
    assert_eq!(manifest["name"], "quis");
    let version = manifest["version"].as_str().unwrap();
    assert!(is_semver(version), "{version}");
    assert_eq!(manifest["license"], "Apache-2.0");
    let config = &manifest["userConfig"];
    assert_eq!(config["require_routing"]["default"], false);
    assert_eq!(config["on_sensitive"]["default"], "block");
    assert_eq!(config["egress_guard"]["default"], "ask");
    for (key, option) in config.as_object().unwrap() {
        // Strict objects: only the documented keys (an unknown one stops the plugin loading).
        for field in option.as_object().unwrap().keys() {
            assert!(
                ["type", "title", "description", "default", "required", "sensitive"].contains(&field.as_str()),
                "{key}.{field}"
            );
        }
    }
    // Two marketplaces list the plugin, both named archangel-michael (so the id is quis@archangel-michael
    // either way): the public repository's root, and the plugin's own directory for local development.
    // Both carry plugin.json's version, which the release process bumps in all three.
    let local = read_json(".claude-plugin/marketplace.json");
    let root = root_marketplace().unwrap_or_else(|| {
        let mut copy = local.clone();
        copy["plugins"][0]["source"] = json!("./apps/aam/integrations/claude-code");
        copy
    });
    for (market, source) in [(&local, "./"), (&root, "./apps/aam/integrations/claude-code")] {
        assert_eq!(market["name"], "archangel-michael");
        assert_eq!(market["plugins"].as_array().unwrap().len(), 1);
        assert_eq!(market["plugins"][0]["name"], "quis");
        assert_eq!(market["plugins"][0]["version"], version, "{source}");
        assert_eq!(market["plugins"][0]["source"], source);
    }
    assert_eq!(root["owner"], local["owner"]);
    assert_eq!(root["plugins"][0]["description"], local["plugins"][0]["description"]);
    let changelog = std::fs::read_to_string(plugin().join("CHANGELOG.md")).unwrap();
    assert!(changelog.contains(&format!("\n## {version}\n")), "CHANGELOG.md has no entry for {version}");
}

#[test]
fn hooks_cover_the_four_events_through_the_launcher_with_timeouts() {
    let hooks = read_json("hooks/hooks.json");
    let events = hooks["hooks"].as_object().unwrap();
    let names: Vec<&String> = events.keys().collect();
    assert_eq!(names, ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"]);
    for (event, groups) in events {
        let handler = &groups[0]["hooks"][0];
        assert_eq!(handler["type"], "command");
        assert_eq!(handler["command"], format!("\"${{CLAUDE_PLUGIN_ROOT}}/hooks/quis-hook.sh\" {event}"));
        let timeout = handler["timeout"].as_u64().unwrap();
        assert!((5..=30).contains(&timeout), "{event}: {timeout}");
    }
    // The egress guard runs only for tools that can send data off the machine.
    assert_eq!(events["PreToolUse"][0]["matcher"], "^(Bash|PowerShell|Monitor|WebFetch|WebSearch|mcp__.*)$");
    // PostToolUse sees every tool: quis decides which output shapes it can censor.
    assert!(events["PostToolUse"][0].get("matcher").is_none());
    // A file write is checked for quis's own [REDACTED] (only one that holds the word starts quis).
    let write = &events["PreToolUse"][1];
    assert_eq!(write["matcher"], "^(Write|Edit|MultiEdit|NotebookEdit)$");
    assert_eq!(write["hooks"][0]["command"], "\"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh\" --file-write");
    assert!((5..=30).contains(&write["hooks"][0]["timeout"].as_u64().unwrap()));
    // One more SessionStart hook, once per session (not after /clear or a compaction): whether the quis
    // this plugin downloaded is the release it pins. Every other event has exactly one handler.
    for (event, groups) in events {
        let expected = if matches!(event.as_str(), "SessionStart" | "PreToolUse") { 2 } else { 1 };
        assert_eq!(groups.as_array().unwrap().len(), expected, "{event}");
    }
    let check = &events["SessionStart"][1];
    assert_eq!(check["matcher"], "^(startup|resume|fork)$");
    assert_eq!(check["hooks"][0]["command"], "\"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh\" --update-check");
    assert!((5..=30).contains(&check["hooks"][0]["timeout"].as_u64().unwrap()));
}

#[test]
fn layout_loads_on_every_surface() {
    // A top-level bin/ makes chat and Cowork refuse the whole plugin; CLAUDE.md is not loaded.
    assert!(!plugin().join("bin").exists());
    assert!(!plugin().join("CLAUDE.md").exists());
    let launcher = plugin().join("hooks/quis-hook.sh");
    use std::os::unix::fs::PermissionsExt;
    assert!(std::fs::metadata(&launcher).unwrap().permissions().mode() & 0o111 != 0, "the launcher is executable");
}

const TARGETS: [&str; 4] =
    ["aarch64-apple-darwin", "x86_64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"];

/// `quis-release.json` is either unpinned (`version: null`, every field null) or a release pin as
/// the release process writes it, in exactly the layout hooks/quis-install.sh and
/// hooks/quis-hook.sh read line by line (serde_json's pretty layout, which is also Prettier's).
fn check_release_pin(text: &str) -> Result<(), String> {
    let pin: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if serde_json::to_string_pretty(&pin).unwrap() + "\n" != text {
        return Err("not in the pretty-printed layout the scripts read".into());
    }
    let keys: Vec<&String> = pin.as_object().ok_or("not an object")?.keys().collect();
    if keys != ["description", "version", "repository", "platforms", "install_without_release"] {
        return Err(format!("keys {keys:?}"));
    }
    let platforms = pin["platforms"].as_object().ok_or("platforms")?;
    if platforms.keys().collect::<Vec<_>>() != TARGETS {
        return Err(format!("platforms {:?}", platforms.keys().collect::<Vec<_>>()));
    }
    let Some(version) = pin["version"].as_str() else {
        let unpinned = pin["version"].is_null()
            && pin["repository"].is_null()
            && platforms.values().all(Value::is_null);
        return if unpinned { Ok(()) } else { Err("version null but other fields set".into()) };
    };
    let (core, pre) = version.split_once('-').unwrap_or((version, ""));
    let pre_ok = pre.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()));
    if !is_semver(core) || (version.contains('-') && !pre_ok) {
        return Err(format!("version {version:?}"));
    }
    let slug = |s: &str| {
        let p: Vec<&str> = s.split('/').collect();
        p.len() == 2
            && p.iter().all(|x| !x.is_empty() && !x.starts_with(['-', '.']))
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
    };
    let repository = pin["repository"].as_str().ok_or("repository")?;
    if !slug(repository) || repository.ends_with(".git") {
        return Err(format!("repository {repository:?}"));
    }
    let mut digests = std::collections::HashSet::new();
    for target in TARGETS {
        let entry = &platforms[target];
        let keys = entry.as_object().map(|o| o.keys().map(String::as_str).collect::<Vec<_>>());
        if keys != Some(vec!["archive", "sha256"]) {
            return Err(format!("{target}: {entry}"));
        }
        if entry["archive"] != format!("quis-v{version}-{target}.tar.gz") {
            return Err(format!("{target}: archive {}", entry["archive"]));
        }
        let digest = entry["sha256"].as_str().unwrap_or("");
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(format!("{target}: sha256 {digest:?}"));
        }
        if !digests.insert(digest) {
            return Err(format!("{target}: the same sha256 as another platform"));
        }
    }
    Ok(())
}

#[test]
fn the_release_pin_is_null_or_a_valid_pin() {
    let committed = std::fs::read_to_string(plugin().join("quis-release.json")).unwrap();
    check_release_pin(&committed).unwrap();

    let committed: Value = serde_json::from_str(&committed).unwrap();
    let pinned = |edit: &dyn Fn(&mut Value)| {
        let mut pin = committed.clone();
        pin["version"] = json!("0.1.0");
        pin["repository"] = json!("example-owner/quis");
        for (n, target) in TARGETS.iter().enumerate() {
            pin["platforms"][target] =
                json!({"archive": format!("quis-v0.1.0-{target}.tar.gz"), "sha256": format!("{n}").repeat(64)});
        }
        edit(&mut pin);
        serde_json::to_string_pretty(&pin).unwrap() + "\n"
    };
    check_release_pin(&pinned(&|_| {})).unwrap();
    type Edit<'a> = &'a dyn Fn(&mut Value);
    let bad: [(&str, Edit); 8] = [
        ("version", &|p| p["version"] = json!("v0.1.0")),
        ("repository", &|p| p["repository"] = json!("../quis")),
        ("a key that nothing reads", &|p| p["homebrew"] = json!("example-owner/tap/quis")),
        ("archive", &|p| {
            p["platforms"]["x86_64-apple-darwin"]["archive"] = json!("quis-v0.1.0-aarch64-apple-darwin.tar.gz")
        }),
        ("sha256", &|p| p["platforms"]["x86_64-apple-darwin"]["sha256"] = json!("A".repeat(64))),
        ("same sha256", &|p| p["platforms"]["x86_64-apple-darwin"]["sha256"] = json!("0".repeat(64))),
        ("platforms", &|p| {
            p["platforms"].as_object_mut().unwrap().remove("x86_64-unknown-linux-musl");
        }),
        ("null", &|p| p["version"] = Value::Null),
    ];
    for (what, edit) in bad {
        assert!(check_release_pin(&pinned(edit)).is_err(), "{what} accepted");
    }
    // A pin in another layout is refused even when its JSON is valid: the scripts read lines.
    let compact = serde_json::to_string(&serde_json::from_str::<Value>(&pinned(&|_| {})).unwrap()).unwrap();
    assert!(check_release_pin(&compact).is_err());
}

#[test]
fn the_egress_guard_option_says_it_covers_every_shell_command() {
    // The hooks guard every Bash, PowerShell and Monitor command (hook.rs is_guarded), not only network ones.
    let manifest = read_json(".claude-plugin/plugin.json");
    let description = manifest["userConfig"]["egress_guard"]["description"].as_str().unwrap();
    assert!(description.starts_with("When a shell command (Bash, PowerShell, Monitor), WebFetch, WebSearch or an MCP tool call carries a secret"), "{description}");
    assert!(!description.contains("network command"), "{description}");
}

#[test]
fn setup_names_the_settings_file_claude_code_uses() {
    let (_, setup) = frontmatter("commands/setup.md");
    let setup = setup.split_whitespace().collect::<Vec<_>>().join(" "); // the Markdown is hand-wrapped
    assert!(setup.contains("their Claude Code user settings (`$CLAUDE_CONFIG_DIR/settings.json`, else `~/.claude/settings.json`)"));
    assert!(!setup.contains("their `~/.claude/settings.json`"));
}

#[test]
fn the_skill_does_not_promise_that_everything_is_restored() {
    // Taint, `restore.tool_calls: prose_only` and hooks-only sessions all leave placeholders in place.
    let (_, body) = frontmatter("skills/quis/SKILL.md");
    assert!(body.contains("where its settings allow"), "the restore is conditional");
    assert!(!body.contains("puts the originals back on the user's machine, in your tool calls"));
    assert!(!body.contains("the user's machine\n  restores them.\n"));
}

#[test]
fn the_skill_uses_only_portable_frontmatter_and_says_what_the_design_says() {
    let (keys, body) = frontmatter("skills/quis/SKILL.md");
    let names: Vec<&str> = keys.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["name", "description", "license"], "the six spec fields only, so it loads in chat too");
    assert_eq!(
        keys[1].1,
        "Use when you see placeholders such as SECRET_1 or EMAIL_2, a message from Archangel Michael or quis, or a tool result that quis took something out of."
    );
    for needle in ["verbatim", "Secret_1", "Never ask the user to reveal", "untrusted", "edit the prompt", "token file", "protects nothing"] {
        assert!(body.contains(needle) || body.to_lowercase().contains(&needle.to_lowercase()), "{needle:?} missing");
    }
}

#[test]
fn commands_run_only_when_the_user_asks() {
    for (file, needle) in [("commands/setup.md", "--setup --dry-run"), ("commands/status.md", "--status")] {
        let (keys, body) = frontmatter(file);
        let get = |k: &str| keys.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("disable-model-invocation"), Some("true"), "{file}");
        assert!(get("description").is_some(), "{file}");
        assert!(body.contains(needle), "{file}");
        assert!(body.contains("token"), "{file} tells Claude to stay away from the token");
        // Only the read-only command is pre-approved; `--yes` always goes through the permission prompt.
        assert!(!get("allowed-tools").unwrap_or("").contains("--yes"), "{file}");
    }
    let (keys, setup) = frontmatter("commands/setup.md");
    assert!(setup.contains("AskUserQuestion") && setup.contains("--setup --yes"), "consent before applying");
    // The download (a pinned release only) goes through Claude Code's own permission prompt too.
    let allowed = keys.iter().find(|(k, _)| k == "allowed-tools").map(|(_, v)| v.as_str()).unwrap_or("");
    assert!(!allowed.contains("quis-install"), "the download is never pre-approved");
    for needle in [
        "\"${CLAUDE_PLUGIN_ROOT}/hooks/quis-install.sh\"",
        "\"${CLAUDE_PLUGIN_ROOT}/hooks/quis-install.sh\" --update",
        "quis-install: would download",
        "quis-install: would update",
        "Never pass `--force`",
        "Never download quis from anywhere else",
        "never build",
    ] {
        assert!(setup.contains(needle), "setup.md: {needle:?} missing");
    }
    assert!(!setup.contains("Never download or build anything yourself"), "the old refusal is gone");
}

// ---- the launcher -----------------------------------------------------------------------------------

fn launcher(args: &[&str], stdin: &str, env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let mut c = Command::new(plugin().join("hooks/quis-hook.sh"));
    c.args(args)
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", home.path())
        .env("CLAUDE_PLUGIN_DATA", data.path())
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn prompt(text: &str) -> String {
    json!({ "hook_event_name": "UserPromptSubmit", "prompt": text }).to_string()
}

#[test]
fn the_launcher_hands_events_to_quis() {
    let quis = env!("CARGO_BIN_EXE_quis");
    let (code, stdout, stderr) = launcher(&["UserPromptSubmit"], &prompt(&format!("key {SECRET}")), &[("QUIS_BIN", quis)]);
    assert_eq!(code, Some(0), "{stderr}");
    let d: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(d["decision"], "block", "{d}");
    assert!(!stdout.contains(SECRET));
    let (code, stdout, _) = launcher(&["--locate"], "", &[("QUIS_BIN", quis)]);
    assert_eq!((code, stdout.trim()), (Some(0), quis));
    let (code, stdout, _) = launcher(&["--status"], "", &[("QUIS_BIN", quis)]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("quis setup claude-code: status"), "{stdout}");
    // `/quis:setup undo` → --undo (a dry run here: nothing to undo on a fresh HOME).
    let (code, stdout, stderr) = launcher(&["--setup", "--dry-run", "undo"], "", &[("QUIS_BIN", quis)]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("Nothing to undo"), "{stdout}");
}

#[test]
fn the_launcher_starts_quis_for_a_file_write_only_when_it_holds_the_mark_or_goes_to_quis() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("quis");
    std::fs::write(&fake, "#!/bin/sh\nprintf '%s:' \"$*\"\ncat\n").unwrap();
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let env = [("QUIS_BIN", fake.to_str().unwrap())];
    // A backslash and a percent sign go on as they are.
    let with = r#"{"tool_name":"Write","tool_input":{"content":"a\\n 100%s [REDACTED] \\\\ b"}}"#;
    let (code, stdout, _) = launcher(&["--file-write"], with, &env);
    assert_eq!((code, stdout.as_str()), (Some(0), format!("hook PreToolUse:{with}").as_str()));
    let (code, stdout, _) = launcher(&["--file-write"], r#"{"tool_name":"Write","tool_input":{"content":"REDACTED"}}"#, &env);
    assert_eq!((code, stdout.as_str()), (Some(0), ""));
    let own = r#"{"tool_name":"Write","tool_input":{"file_path":"/srv/jane/.config/quis/paused","content":""}}"#;
    assert_eq!(launcher(&["--file-write"], own, &env).1, format!("hook PreToolUse:{own}"));
    let elsewhere = r#"{"tool_name":"Write","tool_input":{"file_path":"/srv/jane/mine.yaml","content":""}}"#;
    assert_eq!(launcher(&["--file-write"], elsewhere, &env).1, "");
    // By a link whose path doesn't say it, by another case, from the folder that the session stands in, and into a folder
    // that isn't there yet. Its text may name a file too.
    let home = dir.path().join("home of jane");
    let own = home.join(".config/quis");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::create_dir_all(home.join("src")).unwrap();
    std::os::unix::fs::symlink(&own, home.join("cfg")).unwrap();
    std::os::unix::fs::symlink(own.join("paused"), home.join("a file")).unwrap();
    let at = [env[0], ("HOME", home.to_str().unwrap())];
    let write = |path: &str, cwd: &std::path::Path| json!({"cwd": cwd, "tool_name": "Write", "tool_input": {"content": "\"file_path\": \"/x\"", "file_path": path}}).to_string();
    let (src, h) = (home.join("src"), home.display().to_string());
    for (path, cwd) in [(format!("{h}/cfg/paused"), &src), (format!("{h}/cfg/new/er/x"), &src), (format!("{h}/a file"), &src), ("~/cfg/paused".into(), &src), ("../cfg/paused".into(), &src), ("paused".into(), &own), (format!("{h}/.config/QUIS/paused"), &src), (format!("{h}/a \"b\"/x"), &src)] {
        let input = write(&path, cwd);
        assert_eq!(launcher(&["--file-write"], &input, &at).1, format!("hook PreToolUse:{input}"), "{path}");
    }
    for path in [format!("{h}/src/x.rs"), "x.rs".into(), format!("{h}/.config/other.yaml"), format!("{h}/new/x")] {
        assert_eq!(launcher(&["--file-write"], &write(&path, &src), &at).1, "", "{path}");
    }
    let env = [env[0], ("QUIS_CONFIG", "/srv/jane/mine.yaml")];
    assert_eq!(launcher(&["--file-write"], elsewhere, &env).1, format!("hook PreToolUse:{elsewhere}"));
}

fn quis_installed_globally() -> bool {
    ["/opt/homebrew/bin/quis", "/usr/local/bin/quis"].iter().any(|p| Path::new(p).exists())
}

#[test]
fn without_quis_the_session_is_not_protected_and_nothing_is_blocked_by_accident() {
    if quis_installed_globally() {
        eprintln!("skipped: quis is installed in a fixed location on this machine");
        return;
    }
    let (code, stdout, _) = launcher(&["SessionStart"], "{\"hook_event_name\":\"SessionStart\"}", &[]);
    assert_eq!(code, Some(0));
    let d: Value = serde_json::from_str(stdout.trim()).unwrap();
    let message = d["systemMessage"].as_str().unwrap();
    assert!(message.contains("NOT protected") && message.contains("cargo install --locked --path apps/aam/quis"), "{message}");
    for event in ["UserPromptSubmit", "PreToolUse", "PostToolUse", "--file-write"] {
        let (code, stdout, stderr) = launcher(&[event], &prompt(&format!("key {SECRET} [REDACTED]")), &[]);
        assert_eq!((code, stdout.as_str(), stderr.as_str()), (Some(0), "", ""), "{event}");
    }
    // require_routing: an absent quis routes nothing, so prompts are blocked.
    let (_, stdout, _) = launcher(&["UserPromptSubmit"], &prompt("hello"), &[("CLAUDE_PLUGIN_OPTION_REQUIRE_ROUTING", "true")]);
    let d: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(d["decision"], "block");
    assert_eq!(d["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    let (code, stdout, _) = launcher(&["--locate"], "", &[]);
    assert_eq!(code, Some(1));
    assert!(stdout.contains("not installed"));
    let (code, stdout, _) = launcher(&["--status"], "", &[]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("missing"));
}

#[test]
fn the_launcher_finds_quis_in_the_plugin_data_directory() {
    if quis_installed_globally() {
        return;
    }
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("bin")).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_quis"), data.path().join("bin/quis")).unwrap();
    let (code, stdout, _) = launcher(&["--locate"], "", &[("CLAUDE_PLUGIN_DATA", data.path().to_str().unwrap())]);
    assert_eq!(code, Some(0));
    assert!(stdout.trim().ends_with("bin/quis"), "{stdout}");
}

// ---- the mod --------------------------------------------------------------------------------------

#[test]
fn the_mod_is_loaded_from_hooks_json_and_every_gating_hook_fails_closed() {
    let hooks = read_json("hooks/hooks.json");
    assert_eq!(hooks["modules"], json!(["./register.js"]));
    let module = std::fs::read_to_string(plugin().join("hooks/register.js")).unwrap();
    // Each hook that can let text through unjudged has a .catch that answers in its place.
    for event in ["prompt.submit", "prompt.attachment", "prompt.context", "tool.describe", "tool.call", "ui.render"] {
        let at = module.find(&format!("on('{event}'")).unwrap_or_else(|| panic!("no {event} hook"));
        let rest = &module[at..];
        let next_on = rest[1..].find("\n  on('").map_or(rest.len(), |i| i + 1);
        assert!(rest[..next_on].contains("}).catch("), "{event} has no .catch");
    }
    // The key goes to the sidecar on stdin, never in its arguments or the environment;
    // the cipher is the vendored one.
    assert!(module.contains("crypto.getRandomValues(new Uint8Array(32))"));
    assert!(module.contains("input: `${hex(key)}\\n`"));
    assert!(module.contains("import { chacha20poly1305 } from './vendor/noble-ciphers/chacha.js';"));
    assert!(!module.contains("env.set('QUIS_MOD_KEY"), "the key is never put in the environment");
    // Restore on screen is the terminal's only.
    assert!(module.contains("const LOCAL_SURFACES = new Set(['terminal']);"));
    let manifest = read_json(".claude-plugin/plugin.json");
    assert_eq!(manifest["userConfig"]["mod"]["default"], "on");
    // The placeholder marks are kept in Claude Code's $.state, which outlives a reload of the
    // module; the plugin's contract declares them (names and counts only).
    assert!(module.contains("const MARKS = { plugin: 'quis', key: 'issued' };"));
    assert_eq!(manifest["types"], "./types/quis.d.ts");
    let contract = std::fs::read_to_string(plugin().join("types/quis.d.ts")).unwrap();
    assert!(contract.contains("export type QuisMarks = { [category: string]: number };"), "{contract}");
    assert!(contract.contains("quis: { issued: QuisMarks; names: QuisNames; highest?: QuisMarks; start: QuisStart };"), "{contract}");
    // The passed-on names, content-free (category and numbers), declared too.
    assert!(module.contains("const NAMES = { plugin: 'quis', key: 'names' };"));
    assert!(contract.contains("export type QuisNames = { [category: string]: number[] };"), "{contract}");
    // What quis said at the session's start (whether it stands aside), content-free, declared too.
    assert!(module.contains("const START = { plugin: 'quis', key: 'start' };"));
    assert!(contract.contains("export type QuisStart = { aside: string | null };"), "{contract}");
}

/// `quis-hook.sh --sidecar`: hands its stdin (the mod's token) to `quis sidecar --listen`.
#[test]
fn the_launcher_starts_the_sidecar_or_says_quis_is_missing() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join("tmp")).unwrap();
    let mut child = Command::new("/bin/sh")
        .arg(plugin().join("hooks/quis-hook.sh"))
        .arg("--sidecar")
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("PATH", "/usr/bin:/bin")
        .env("QUIS_BIN", env!("CARGO_BIN_EXE_quis"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n").unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let hello: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    assert_eq!(hello["quis_sidecar"], 1, "{hello}");
    assert_eq!(hello["transport"], "socket");

    if quis_installed_globally() {
        return;
    }
    let (code, stdout, _) = launcher(&["--sidecar"], "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n", &[]);
    assert_eq!(code, Some(1));
    let hello: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(hello["quis_sidecar"], 1);
    assert_eq!(hello["error"], "missing");
    assert!(hello["message"].as_str().unwrap().contains("not installed"), "{hello}");
    assert!(!stdout.contains("0102030405060708"), "the key is never echoed");
}

/// `quis-hook.sh --sidecar --session-start`: the session's first sidecar, which says whether quis stands
/// aside (here: the folder it starts in is excluded) and exits; without the flag it serves.
#[test]
fn the_launcher_asks_the_sessions_first_sidecar_whether_to_stand_aside() {
    let home = tempfile::tempdir().unwrap();
    let home_path = std::fs::canonicalize(home.path()).unwrap();
    std::fs::create_dir_all(home_path.join("tmp")).unwrap();
    std::fs::create_dir_all(home_path.join(".config/quis")).unwrap();
    let project = home_path.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(home_path.join(".config/quis/config.yaml"), format!("claude_code:\n  exclude_dirs: [\"{}\"]\n", project.display())).unwrap();
    let hello = |args: &[&str]| -> Value {
        let mut child = Command::new("/bin/sh")
            .arg(plugin().join("hooks/quis-hook.sh"))
            .args(args)
            .current_dir(&project)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", &home_path)
            .env("TMPDIR", home_path.join("tmp"))
            .env("PATH", "/usr/bin:/bin")
            .env("QUIS_BIN", env!("CARGO_BIN_EXE_quis"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n").unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    };
    let first = hello(&["--sidecar", "--session-start"]);
    assert_eq!(first["aside"], "excluded_dir", "{first}");
    assert!(first.get("socket").is_none(), "{first}");
    let later = hello(&["--sidecar"]);
    assert!(later.get("aside").is_none() && later["transport"] == "socket", "{later}");
}

/// The vendored cipher is the released code, byte for byte (its README pins each file).
#[test]
fn the_vendored_cipher_is_unmodified() {
    let dir = plugin().join("hooks/vendor/noble-ciphers");
    let readme = std::fs::read_to_string(dir.join("README.md")).unwrap();
    let mut pinned = 0;
    for line in readme.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let file = cells[1].trim_matches('`');
        let expected = cells[2].trim_matches('`');
        let bytes = std::fs::read(dir.join(file)).unwrap();
        let actual = quis::sealed::hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
        assert_eq!(actual, expected, "{file}");
        pinned += 1;
    }
    assert_eq!(pinned, 5);
    let notices = std::fs::read_to_string(plugin().join("THIRD_PARTY_NOTICES.md")).unwrap();
    let license = std::fs::read_to_string(dir.join("LICENSE")).unwrap();
    assert!(notices.contains(license.trim()), "the notices carry the license text");
}

/// With no Node: fine on a developer's machine, an error where `CI` is set (as
/// every CI service sets it), so a CI job cannot lose the scenarios unnoticed.
fn without_node(ci: Option<std::ffi::OsString>) -> Result<(), String> {
    match ci {
        Some(value) if !["", "0", "false"].contains(&value.to_string_lossy().as_ref()) => Err(format!(
            "node is not installed, and CI is set ({value:?}): the mod's scenarios against this quis must run in CI"
        )),
        _ => Ok(()),
    }
}

#[test]
fn without_node_the_scenarios_fail_in_ci_and_are_skipped_elsewhere() {
    for ci in ["true", "1", "yes"] {
        assert!(without_node(Some(ci.into())).is_err(), "CI={ci}");
    }
    for ci in [None, Some(""), Some("false"), Some("0")] {
        assert!(without_node(ci.map(Into::into)).is_ok(), "CI={ci:?}");
    }
}

/// The mod under a stand-in for Claude Code's mod runtime, against the quis
/// just built (`test-node/e2e.mjs`): restarts, sizes, an impostor at the
/// socket, the hooks' session binding. Needs Node: skipped without it, except
/// in CI (`CI` set), where that fails.
#[test]
fn the_mod_against_this_quis_sidecar() {
    let node = ["node", "/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"]
        .into_iter()
        .find(|n| Command::new(n).arg("--version").output().is_ok_and(|o| o.status.success()));
    let Some(node) = node else {
        if let Err(why) = without_node(std::env::var_os("CI")) {
            panic!("{why}");
        }
        eprintln!("skipped: node is not installed");
        return;
    };
    let out = Command::new(node)
        .arg(plugin().join("test-node/e2e.mjs"))
        .arg(env!("CARGO_BIN_EXE_quis"))
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .output()
        .unwrap();
    let report = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{report}");
    assert!(report.matches("ok   ").count() >= 10, "{report}");
}
