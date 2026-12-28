//! `quis setup claude-code-plugin` (`docs/aam-plugin.md` §8.1): the quis plugin installed at user
//! scope through Claude Code's own `claude plugin` CLI, from a one-plugin marketplace that quis
//! writes from the plugin it was built with.
//!
//! Every test runs on a temporary HOME with a stand-in `claude` (`tests/fixtures/fake-claude/`,
//! answering as Claude Code 2.1.293's `--json` does) that records every call: no Claude Code is
//! run and the real `~/.claude` is never read. The real `claude` is exercised in a scratch HOME by
//! `apps/aam/integrations/claude-code/test-claude/`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

const DIR: &str = ".local/share/quis/claude-code-plugin";

struct Sandbox {
    _dir: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    claude: PathBuf,
}

fn sandbox() -> Sandbox {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".config/quis")).unwrap();
    let claude = root.join("bin/claude");
    std::fs::create_dir_all(claude.parent().unwrap()).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-claude/claude.py");
    std::fs::write(&claude, format!("#!/bin/sh\nexec python3 -I '{}' \"$@\"\n", script.display())).unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    Sandbox { state: root.join("claude-state.json"), _dir: dir, home, claude }
}

impl Sandbox {
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
        c.args(["setup", "claude-code-plugin"])
            .args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", &self.home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.claude.parent().unwrap().display()))
            .env("FAKE_CLAUDE_STATE", &self.state)
            .stdin(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn claude_state(&self) -> Value {
        std::fs::read_to_string(&self.state).map(|s| serde_json::from_str(&s).unwrap()).unwrap_or(json!({"markets": [], "plugins": [], "calls": []}))
    }

    fn set_claude_state(&self, v: Value) {
        std::fs::write(&self.state, v.to_string()).unwrap();
    }

    /// The `claude` calls that change something.
    fn changes(&self) -> Vec<String> {
        self.claude_state()["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect::<Vec<_>>().join(" "))
            .filter(|c| !c.ends_with("list --json") && c != "--version")
            .collect()
    }

    fn dir(&self) -> PathBuf {
        self.home.join(DIR)
    }

    fn installed_version(&self) -> String {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(self.dir().join(".claude-plugin/plugin.json")).unwrap()).unwrap();
        v["version"].as_str().unwrap().to_string()
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn without_yes_and_without_a_terminal_it_prints_the_plan_and_changes_nothing() {
    let s = sandbox();
    let o = s.run(&[], &[]);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(out.contains("quis setup claude-code-plugin will:"), "{out}");
    assert!(out.contains("claude plugin install quis@archangel-michael --scope user"), "{out}");
    assert!(out.contains("Nothing was changed"), "{out}");
    assert!(s.changes().is_empty(), "{:?}", s.changes());
    assert!(!s.dir().exists());
    let o = s.run(&["--dry-run"], &[]);
    assert!(o.status.success() && text(&o).contains("dry run"));
    assert!(s.changes().is_empty() && !s.dir().exists());
}

#[test]
fn yes_writes_the_marketplace_and_installs_at_user_scope() {
    let s = sandbox();
    let o = s.run(&["--yes"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    let dir = s.dir();
    assert_eq!(
        s.changes(),
        vec![
            format!("plugin marketplace add {} --scope user --json", dir.display()),
            "plugin install quis@archangel-michael --scope user --json".to_string(),
        ]
    );
    // The plugin as this tree has it, with the local version in both manifests and the scripts executable.
    let version = s.installed_version();
    assert!(version.contains("-local."), "{version}");
    let market: Value = serde_json::from_str(&std::fs::read_to_string(dir.join(".claude-plugin/marketplace.json")).unwrap()).unwrap();
    assert_eq!(market["name"], "archangel-michael");
    assert_eq!(market["plugins"][0]["version"], version.as_str());
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-code");
    for f in ["hooks/register.js", "hooks/hooks.json", "hooks/quis-hook.sh", "skills/quis/SKILL.md"] {
        assert_eq!(std::fs::read(dir.join(f)).unwrap(), std::fs::read(tree.join(f)).unwrap(), "{f}");
    }
    assert_eq!(std::fs::metadata(dir.join("hooks/quis-hook.sh")).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(std::fs::metadata(dir.join("hooks/register.js")).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(!dir.join("test-node").exists() && !dir.join("tests").exists());
    let out = text(&o);
    assert!(out.contains(&format!("Done: quis@archangel-michael {version} is installed at user scope and enabled")), "{out}");
    assert_eq!(s.claude_state()["plugins"][0]["enabled"], true);
}

#[test]
fn a_rerun_refreshes_updates_or_enables_as_needed() {
    let s = sandbox();
    assert!(s.run(&["--yes"], &[]).status.success());
    let version = s.installed_version();
    // Unchanged: the marketplace is refreshed; nothing else.
    let before = s.changes().len();
    assert!(s.run(&["--yes"], &[]).status.success());
    assert_eq!(s.changes()[before..], ["plugin marketplace update archangel-michael --json".to_string()]);
    // An older build installed: updated. Disabled: enabled.
    let mut st = s.claude_state();
    st["plugins"][0]["version"] = json!("0.3.0-local.000000000000");
    st["plugins"][0]["enabled"] = json!(false);
    s.set_claude_state(st);
    let before = s.changes().len();
    let o = s.run(&["--yes"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        s.changes()[before..],
        [
            "plugin marketplace update archangel-michael --json".to_string(),
            "plugin update quis@archangel-michael --scope user --json".to_string(),
            "plugin enable quis@archangel-michael --scope user --json".to_string(),
        ]
    );
    assert_eq!(s.claude_state()["plugins"][0]["version"], version.as_str());
}

#[test]
fn it_refuses_beside_another_marketplace_of_its_name_or_another_quis_plugin() {
    let s = sandbox();
    s.set_claude_state(json!({"markets": [{"name": "archangel-michael", "source": "github", "repo": "someone/quis"}], "plugins": [], "calls": []}));
    let o = s.run(&["--yes"], &[]);
    assert!(!o.status.success());
    assert!(text(&o).contains("already has a marketplace named archangel-michael (github someone/quis)"), "{}", text(&o));
    assert!(s.changes().is_empty() && !s.dir().exists());
    let s = sandbox();
    s.set_claude_state(json!({"markets": [], "plugins": [{"id": "quis@elsewhere", "version": "0.2.0", "scope": "user", "enabled": true}], "calls": []}));
    let o = s.run(&["--yes"], &[]);
    assert!(!o.status.success());
    assert!(text(&o).contains("another quis plugin is installed: quis@elsewhere (user scope)"), "{}", text(&o));
    assert!(s.changes().is_empty() && !s.dir().exists());
}

#[test]
fn a_failing_claude_command_is_reported() {
    let s = sandbox();
    let o = s.run(&["--yes"], &[("FAKE_CLAUDE_FAIL", "install")]);
    assert!(!o.status.success());
    assert!(text(&o).contains("install failed on purpose"), "{}", text(&o));
    // Without claude at all: refused.
    let o = Command::new(env!("CARGO_BIN_EXE_quis"))
        .args(["setup", "claude-code-plugin", "--yes"])
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", &s.home)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(!o.status.success() && text(&o).contains("`claude` is not on your PATH"), "{}", text(&o));
}

#[test]
fn undo_uninstalls_removes_the_marketplace_and_its_folder() {
    let s = sandbox();
    assert!(s.run(&["--yes"], &[]).status.success());
    let before = s.changes().len();
    let o = s.run(&["--undo", "--dry-run"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("would have:") && text(&o).contains("uninstalled quis@archangel-michael"), "{}", text(&o));
    assert_eq!(s.changes().len(), before);
    assert!(s.dir().exists());
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        s.changes()[before..],
        [
            "plugin uninstall quis@archangel-michael --scope user --json".to_string(),
            "plugin marketplace remove archangel-michael --scope user --json".to_string(),
        ]
    );
    assert!(!s.dir().exists());
    assert_eq!(s.claude_state()["plugins"], json!([]));
    assert_eq!(s.claude_state()["markets"], json!([]));
    // Again: nothing left to do.
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success() && text(&o).contains("was not installed"), "{}", text(&o));
}

/// Decided 2026-11-16: `--undo` deletes the integration's fingerprints, as
/// `quis setup claude-code --undo` and `quis setup codex --undo` do: Claude Code's judgment-memory
/// conversations (the plugin's hook and sidecar keep theirs as `claude-code`), never Codex's or the
/// key. A dry run says so and deletes nothing. All under this test's HOME, the key in a file.
#[test]
fn undo_deletes_claude_codes_judgment_memory_only() {
    let s = sandbox();
    assert!(s.run(&["--yes"], &[]).status.success());
    let store = if cfg!(target_os = "macos") {
        s.home.join("Library/Caches/app.archangelmichael/judgments")
    } else {
        s.home.join(".cache/quis/judgments")
    };
    let options = aam_core::memory::Options::new(store.clone(), aam_core::memory::KeySource::File(store.join("key")));
    let memory = aam_core::memory::Memory::open(&options).unwrap();
    for (integration, id) in [("codex", "a"), ("claude-code", "a"), ("claude-code", "b")] {
        let c = memory.conversation(integration, id).unwrap();
        c.load();
        let o = aam_core::memory::Outcome { kind: aam_core::memory::Kind::Local, action: aam_core::engine::Action::Allow, signals: vec![], spans: vec![] };
        c.remember(memory.keys().fingerprint(&[b"x"]), &o);
        c.flush();
    }
    drop(memory);
    let count = |prefix: &str| {
        std::fs::read_dir(&store)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(prefix) && n.ends_with(".jm")))
            .count()
    };
    assert_eq!((count("claude-code-"), count("codex-")), (2, 1));
    let o = s.run(&["--undo", "--dry-run"], &[]);
    assert!(o.status.success() && text(&o).contains("what quis remembers of 2 claude-code conversations"), "{}", text(&o));
    // The plan says this memory is the hooks setup's too, and what running sessions do.
    assert!(text(&o).contains("shared with quis setup claude-code") && text(&o).contains("until they restart"), "{}", text(&o));
    assert_eq!(count("claude-code-"), 2, "a dry run deletes nothing");
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("Deleted what quis remembered of 2 claude-code conversations (fingerprints only)"), "{}", text(&o));
    assert_eq!((count("claude-code-"), count("codex-")), (0, 1), "Codex's stay");
    assert!(store.join("key").exists(), "undo deletes fingerprints, not the key");
}

#[test]
fn undo_leaves_another_marketplaces_plugin_alone() {
    let s = sandbox();
    s.set_claude_state(json!({
        "markets": [{"name": "archangel-michael", "source": "github", "repo": "someone/quis"}],
        "plugins": [{"id": "quis@archangel-michael", "version": "0.3.0", "scope": "user", "enabled": true}],
        "calls": []
    }));
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("left quis@archangel-michael installed"), "{}", text(&o));
    assert!(s.changes().is_empty());
}

#[test]
fn status_reports_the_install_the_stand_aside_settings_and_who_loads_it() {
    let s = sandbox();
    let o = s.run(&["--status"], &[]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("plugin: not installed at user scope"), "{out}");
    assert!(out.contains("excluded folders: none"), "{out}");
    assert!(out.contains("paused: no"), "{out}");
    assert!(out.contains("the terminal's claude 2.1.293"), "{out}");
    assert!(out.contains("AAM_PROTECTED_BY=aam-pi"), "{out}");
    assert!(s.changes().is_empty());

    assert!(s.run(&["--yes"], &[]).status.success());
    std::fs::write(s.home.join(".config/quis/config.yaml"), "claude_code:\n  exclude_dirs: [/srv/jane/src/project]\n").unwrap();
    std::fs::write(s.home.join(".config/quis/paused"), "2026-11-16T10:00:00Z\n").unwrap();
    std::fs::create_dir_all(s.home.join("Library/Application Support/Claude/claude-code/2.1.325/485fdac4332e")).unwrap();
    std::fs::create_dir_all(s.home.join("Library/Application Support/Claude/claude-code/2.1.30")).unwrap();
    let out = text(&s.run(&["--status"], &[]));
    let version = s.installed_version();
    assert!(out.contains(&format!("plugin: quis@archangel-michael {version}, user scope, enabled")), "{out}");
    assert!(out.contains("marketplace: archangel-michael, ~/.local/share/quis/claude-code-plugin (this setup's)"), "{out}");
    assert!(out.contains("/srv/jane/src/project"), "{out}");
    assert!(out.contains("paused: yes"), "{out}");
    if cfg!(target_os = "macos") {
        assert!(out.contains("the desktop app's Code tab, Claude Code 2.1.325 (its own copy): the whole plugin"), "{out}");
    }
}

#[test]
fn the_routing_status_points_at_the_plugins() {
    let s = sandbox();
    let o = Command::new(env!("CARGO_BIN_EXE_quis"))
        .args(["setup", "claude-code", "--status"])
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", &s.home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(text(&o).contains("quis setup claude-code-plugin --status"), "{}", text(&o));
}

#[test]
fn undo_puts_the_settings_back_byte_for_byte_and_leaves_no_copy_behind() {
    // Settings of the user's own, written their way (indent, key order, a final newline), mode 600.
    let s = sandbox();
    let settings = s.home.join(".claude/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let original = "{\n    \"theme\": \"dark\",\n    \"env\": { \"EDITOR\": \"vi\" }\n}\n";
    std::fs::write(&settings, original).unwrap();
    std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(s.run(&["--yes"], &[]).status.success());
    assert_ne!(std::fs::read_to_string(&settings).unwrap(), original);
    // The user turns the mod off: Claude Code keeps that under pluginConfigs.
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    v["pluginConfigs"] = json!({"quis@archangel-michael": {"options": {"mod": "off"}}});
    std::fs::write(&settings, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), original, "{}", text(&o));
    assert_eq!(std::fs::metadata(&settings).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!s.home.join(".claude/plugins/cache/archangel-michael").exists());
    assert!(!s.home.join(".local/share/quis").exists());
    assert!(!s.home.join(".config/quis/claude-code-plugin-settings.json").exists());

    // No settings before: none after.
    let s = sandbox();
    assert!(s.run(&["--yes"], &[]).status.success());
    assert!(s.run(&["--undo"], &[]).status.success());
    assert!(!s.home.join(".claude/settings.json").exists());

    // Changed since setup (a key of the user's): left as it is, and said so.
    let s = sandbox();
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    assert!(s.run(&["--yes"], &[]).status.success());
    let mine = s.home.join(".claude/settings.json");
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&mine).unwrap()).unwrap();
    v["model"] = json!("opus");
    std::fs::write(&mine, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success() && text(&o).contains("changed since setup"), "{}", text(&o));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&mine).unwrap()).unwrap();
    assert_eq!(v["model"], "opus");
}

#[test]
fn undo_never_deletes_a_folder_that_is_not_setups() {
    let s = sandbox();
    std::fs::create_dir_all(s.dir()).unwrap();
    std::fs::write(s.dir().join("notes.txt"), "mine").unwrap();
    let o = s.run(&["--undo"], &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(s.dir().join("notes.txt")).unwrap(), "mine");
}

#[test]
fn setup_fails_when_claude_code_does_not_list_the_plugin_enabled_afterwards() {
    let s = sandbox();
    let o = s.run(&["--yes"], &[("FAKE_CLAUDE_STUCK_DISABLED", "1")]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("enabled"), "{}", text(&o));
}

#[test]
fn status_shows_the_mod_option_and_the_claude_config_folder() {
    let s = sandbox();
    assert!(s.run(&["--yes"], &[]).status.success());
    let out = text(&s.run(&["--status"], &[]));
    assert!(out.contains("Claude Code's settings: ~/.claude"), "{out}");
    assert!(out.contains("CLAUDE_CONFIG_DIR"), "{out}");
    assert!(out.contains(": the whole plugin"), "{out}");
    let settings = s.home.join(".claude/settings.json");
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    v["pluginConfigs"] = json!({"quis@archangel-michael": {"options": {"mod": "off"}}});
    std::fs::write(&settings, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let out = text(&s.run(&["--status"], &[]));
    assert!(out.contains("the plugin's option mod is off"), "{out}");
    assert!(out.contains("a prompt with a secret is blocked, not masked"), "{out}");
    assert!(!out.contains(": the whole plugin"), "{out}");
    // Another config folder: named, with what that means for this install.
    let work = s.home.join(".claude-work");
    let out = text(&s.run(&["--status"], &[("CLAUDE_CONFIG_DIR", work.to_str().unwrap())]));
    assert!(out.contains("Claude Code's settings: ~/.claude-work (CLAUDE_CONFIG_DIR)"), "{out}");
    assert!(out.contains("does not load this install"), "{out}");
}
