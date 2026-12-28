//! What decides whether quis's piece is used, beside the piece itself: the tool's settings, an
//! organisation's, quis's own, the person's shell. A test holds only while all of it is as it was, so each
//! has a digest here. A setting that is known to say nothing about it is left out, so that choosing
//! another model doesn't take "protected" away; one that isn't known counts.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::super::setup::policy;
use super::{files, system, Ctx};
use crate::routing::cloud_provider;

/// Claude Code's settings that say nothing about its plugins, its hooks or where it sends.
const CLAUDE_ELSE: &[&str] = &[
    "$schema", "model", "theme", "permissions", "statusLine", "outputStyle", "language", "effortLevel", "alwaysThinkingEnabled", "includeCoAuthoredBy", "attribution", "cleanupPeriodDays",
    "spinnerTipsEnabled", "verbose", "autoUpdatesChannel", "feedbackSurveyRate", "preferredNotifChannel", "editorMode", "fileSuggestion", "respectGitignore", "plansDirectory", "tui",
];
/// Codex's.
pub const CODEX_ELSE: &[&str] = &[
    "model", "model_reasoning_effort", "model_reasoning_summary", "model_verbosity", "plan_mode_reasoning_effort", "personality", "service_tier", "projects", "notice", "notices", "tui", "desktop", "history",
    "hide_agent_reasoning", "show_raw_agent_reasoning", "mcp_servers", "notify", "approval_policy", "sandbox_mode", "sandbox_workspace_write", "file_opener", "skills",
];
/// pi's.
const PI_ELSE: &[&str] = &[
    "theme", "defaultProvider", "defaultModel", "defaultThinkingLevel", "hideThinkingBlock", "lastChangelogVersion", "extensionChangelogVersions", "skills", "prompts", "themes", "enabledModels", "retry",
    "compaction", "terminal", "images", "quietStartup",
];

/// The same text for the same value, whatever the order of its keys.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.iter().collect();
            keys.sort_by_key(|(k, _)| *k);
            let inner: Vec<String> = keys.into_iter().map(|(k, v)| format!("{}:{}", Value::from(k.as_str()), canonical(v))).collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

fn digest(parts: &[String]) -> String {
    files::sha256(parts.join("\0").as_bytes())[..16].to_string()
}

fn file(path: &Path) -> String {
    match files::read(path) {
        Ok(Some(bytes)) => files::sha256(&bytes),
        Ok(None) => "none".into(),
        Err(_) => "unreadable".into(),
    }
}

/// A JSON settings file without `other`.
fn json(path: &Path, other: &[&str]) -> String {
    let Some(bytes) = files::read(path).ok().flatten() else { return file(path) };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(mut map)) => {
            map.retain(|k, _| !other.contains(&k.as_str()));
            canonical(&Value::Object(map))
        }
        _ => files::sha256(&bytes),
    }
}

/// A login's settings, the variables its state file sets (`env`), and an organisation's for this computer:
/// those on it, and those Claude Code fetched.
pub fn claude(dir: &Path, state: &Path) -> String {
    let managed = match policy::documents(&system::policy_root()) {
        Ok(all) => all.iter().map(|(path, v)| format!("{} {}", path.display(), canonical(v))).collect(),
        Err(why) => vec![why],
    };
    let own = vec![json(&dir.join("settings.json"), CLAUDE_ELSE), canonical(&state_env(state)), json(&dir.join("remote-settings.json"), CLAUDE_ELSE)];
    digest(&[own, managed].concat())
}

/// The variables that a login's own settings set for Claude Code and all it starts: those in its state file, and over
/// them its settings'.
pub fn env_of(dir: &Path, state: &Path) -> std::collections::HashMap<String, String> {
    let settings = files::read(&dir.join("settings.json")).ok().flatten().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).map(|s| s["env"].clone());
    let all = [state_env(state), settings.unwrap_or_default()];
    all.iter().filter_map(Value::as_object).flatten().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect()
}

/// `env` in the file where Claude Code keeps its state. The rest of it changes all the time, and says
/// nothing.
fn state_env(state: &Path) -> Value {
    let state = files::read(state).ok().flatten().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    state.map(|s| s["env"].clone()).unwrap_or_default()
}

/// The cloud provider a login sends to: by its settings, its state, an organisation's settings, a new
/// terminal or this one. With one on, Claude Code uses no address, so a proxy sees nothing of it.
pub fn cloud(ctx: &Ctx, settings: &Value, state: &Value) -> Option<&'static str> {
    let managed = policy::documents(&system::policy_root()).unwrap_or_default();
    let of = |v: &Value| cloud_provider(|var| v["env"][var].as_str().map(str::to_string));
    let here = || cloud_provider(|var| std::env::var(var).ok());
    let terminal = || ctx.ways().iter().find_map(|w| cloud_provider(|var| w.var(var).map(str::to_string)));
    managed.iter().find_map(|(_, v)| of(v)).or_else(|| of(settings)).or_else(|| of(state)).or_else(terminal).or_else(here)
}

/// The model provider a Codex config uses when it isn't OpenAI's own, the only one `openai_base_url` counts
/// for: its name, or `another` when that can't be shown.
pub fn codex_provider(config: &toml::Table) -> Option<String> {
    let of = |t: &toml::Table| t.get("model_provider").and_then(|v| v.as_str()).map(str::to_string);
    let profile = config.get("profile").and_then(|p| p.as_str()).and_then(|p| config.get("profiles")?.get(p)?.as_table());
    let own = || config.get("model_providers").and_then(|p| p.as_table()).is_some_and(|p| p.contains_key("openai"));
    let name = match profile.and_then(of).or_else(|| of(config)) {
        Some(name) if name != "openai" => name,
        // An `openai` of the person's own has an address of its own.
        _ if own() => "openai".into(),
        _ => return None,
    };
    let plain = name.len() <= 40 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    Some(if plain { name } else { "another".into() })
}

/// Whether a Codex config sends a log of its own to somebody (`[otel]`): what its tools read is in it, and
/// with `log_user_prompt` what is typed. No proxy of quis's sees it.
pub fn codex_export(config: &toml::Table) -> Option<String> {
    let otel = config.get("otel").and_then(|o| o.as_table())?;
    let sends = |key: &str| otel.get(key).is_some_and(|e| e.as_str() != Some("none"));
    let what = if otel.get("log_user_prompt").and_then(|v| v.as_bool()) == Some(true) { "what you type and what its tools read" } else { "what its tools read" };
    (sends("exporter") || sends("trace_exporter")).then(|| format!("Codex also sends a log of its own ([otel] in its config.toml), with {what} in it as it is: quis doesn't see that. Set its exporter to \"none\" to stop it."))
}

/// Codex's config, the profiles beside it, and what a system or an organisation adds.
pub fn codex(dir: &Path) -> String {
    let own = files::read(&dir.join("config.toml")).ok().flatten().and_then(|b| String::from_utf8(b).ok()?.parse::<toml::Table>().ok());
    let own = own.map(|mut t| {
        t.retain(|k, _| !CODEX_ELSE.contains(&k));
        toml::to_string(&t).unwrap_or_default()
    });
    let mut profiles: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(".config.toml")).collect();
    profiles.sort();
    let system = system::policy_root().join("etc/codex");
    let more = profiles.into_iter().chain([dir.join("managed_config.toml")]).chain(["config.toml", "managed_config.toml", "requirements.toml"].map(|f| system.join(f)));
    digest(&std::iter::once(own.unwrap_or_else(|| file(&dir.join("config.toml")))).chain(more.map(|p| format!("{} {}", p.display(), file(&p)))).collect::<Vec<_>>())
}

pub fn pi(dir: &Path) -> String {
    digest(&[json(&dir.join("settings.json"), PI_ELSE)])
}

/// quis's own settings, with the files they name. Not the folders where it is off: a test never runs in
/// one, and turning one off changes nothing for the others. `config`: `--config`, else `QUIS_CONFIG`, else
/// the usual place.
pub fn quis(config: Option<&Path>) -> String {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let usual = || var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config"))).unwrap_or_default().join("quis/config.yaml");
    let path = config.map(Path::to_path_buf).or_else(|| var("QUIS_CONFIG")).unwrap_or_else(usual);
    let bytes = match files::read(&path) {
        Ok(b) => b.unwrap_or_default(),
        Err(_) => return digest(&["unreadable".into()]),
    };
    // No file and an empty one are the same settings: the usual ones.
    let mut map = match serde_yaml::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => map,
        Ok(Value::Null) => serde_json::Map::new(),
        _ => return digest(&[files::sha256(&bytes)]),
    };
    for other in ["judgment_memory", "activity"] {
        map.remove(other);
    }
    if let Some(own) = map.get_mut("claude_code").and_then(Value::as_object_mut) {
        own.remove("exclude_dirs");
        if own.is_empty() {
            map.remove("claude_code");
        }
    }
    let map = Value::Object(map);
    let mut parts = vec![canonical(&map)];
    named_files(&map, path.parent().unwrap_or(Path::new("/")), &mut parts);
    digest(&parts)
}

/// The rule packs and the circuit a config names by `path`.
fn named_files(v: &Value, dir: &Path, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => map.iter().for_each(|(k, v)| match v.as_str().filter(|_| k == "path") {
            Some(name) => out.push(file(&dir.join(name))),
            None => named_files(v, dir, out),
        }),
        Value::Array(items) => items.iter().for_each(|v| named_files(v, dir, out)),
        _ => {}
    }
}

/// What a new terminal starts by this name, and what it sets for it.
pub fn shell(ctx: &Ctx, name: &str) -> String {
    match ctx.terminal() {
        Ok(ways) => digest(&ways.iter().flat_map(|w| [vec!["a way".to_string()], w.stands_on(ctx, name)].concat()).collect::<Vec<_>>()),
        Err(_) => "no answer".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_decides_counts_and_the_rest_does_not() {
        let t = tempfile::tempdir().unwrap();
        let settings = t.path().join("settings.json");
        let of = |text: &str| {
            std::fs::write(&settings, text).unwrap();
            claude(t.path(), &t.path().join(".claude.json"))
        };
        let base = of(r#"{"model":"a","enabledPlugins":{"quis@archangel-michael":true},"env":{"A":"1","B":"2"}}"#);
        assert_eq!(of(r#"{"env":{"B":"2","A":"1"},"enabledPlugins":{"quis@archangel-michael":true},"theme":"dark"}"#), base, "another order, another model");
        for other in [
            r#"{"enabledPlugins":{"quis@archangel-michael":true},"env":{"A":"1","B":"3"}}"#,
            r#"{"enabledPlugins":{"quis@archangel-michael":true},"env":{"A":"1","B":"2"},"disableAllHooks":true}"#,
            r#"{"enabledPlugins":{"quis@archangel-michael":true},"env":{"A":"1","B":"2"},"somethingNew":1}"#,
            "{broken",
        ] {
            assert_ne!(of(other), base, "{other}");
        }
        let base = of("{}");
        let state = |text: &str| {
            std::fs::write(t.path().join(".claude.json"), text).unwrap();
            claude(t.path(), &t.path().join(".claude.json"))
        };
        assert_eq!(state(r#"{"numStartups": 7}"#), base);
        assert_ne!(state(r#"{"numStartups": 8, "env": {"CLAUDE_CODE_SIMPLE": "1"}}"#), base);
        let config = t.path().join("config.toml");
        let of = |text: &str| {
            std::fs::write(&config, text).unwrap();
            codex(t.path())
        };
        let base = of("model = \"a\"\nopenai_base_url = \"x\"\n");
        assert_eq!(of("model = \"b\"\nopenai_base_url = \"x\"\n[projects.\"/y\"]\ntrust_level = \"trusted\"\n"), base);
        for other in ["openai_base_url = \"y\"\n", "openai_base_url = \"x\"\nmodel_provider = \"mine\"\n", "openai_base_url = \"x\"\nprofile = \"p\"\n", "openai_base_url = \"x\"\n[features]\na = true\n"] {
            assert_ne!(of(other), base, "{other}");
        }
        let base = of("openai_base_url = \"x\"\n");
        std::fs::write(t.path().join("work.config.toml"), "x = 1").unwrap();
        assert_ne!(codex(t.path()), base, "a profile");
        let of = |text: &str| {
            std::fs::write(&settings, text).unwrap();
            pi(t.path())
        };
        let base = of(r#"{"packages":["a"],"theme":"x"}"#);
        assert_eq!(of(r#"{"packages":["a"],"defaultModel":"y"}"#), base);
        assert_ne!(of(r#"{"packages":[{"source":"a","extensions":[]}]}"#), base);
        assert_ne!(of(r#"{"packages":["a"],"extensions":["-a"]}"#), base);
    }

    #[test]
    fn a_codex_that_uses_another_provider() {
        let of = |text: &str| codex_provider(&text.parse().unwrap());
        for none in ["", "model_provider = \"openai\"", "[model_providers.mine]\nname = \"x\"", "profile = \"p\"\n[profiles.p]\nmodel = \"m\""] {
            assert_eq!(of(none), None, "{none}");
        }
        assert_eq!(of("model_provider = \"mine\"").as_deref(), Some("mine"));
        assert_eq!(of("profile = \"p\"\n[profiles.p]\nmodel_provider = \"ollama\"").as_deref(), Some("ollama"));
        assert_eq!(of("[model_providers.openai]\nbase_url = \"x\"").as_deref(), Some("openai"));
        assert_eq!(of("model_provider = \"sk-secret with spaces\"").as_deref(), Some("another"));
    }

    #[test]
    fn a_codex_that_sends_a_log_elsewhere() {
        let of = |text: &str| codex_export(&text.parse().unwrap());
        for none in ["", "[otel]\nlog_user_prompt = true", "[otel]\nexporter = \"none\"", "[otel]\nmetrics_exporter = \"statsig\""] {
            assert_eq!(of(none), None, "{none}");
        }
        assert!(of("[otel]\nlog_user_prompt = true\nexporter = { otlp-http = { endpoint = \"http://x\", protocol = \"json\" } }").unwrap().contains("what you type"));
        assert!(of("[otel]\ntrace_exporter = \"otlp-grpc\"").is_some_and(|t| !t.contains("what you type")));
    }

    #[test]
    fn quiss_own_settings_and_the_files_they_name() {
        let t = tempfile::tempdir().unwrap();
        let config = t.path().join("config.yaml");
        let of = |text: &str| {
            std::fs::write(&config, text).unwrap();
            quis(Some(&config))
        };
        let base = of("policies: {user: aam.user}\n");
        assert_eq!(of("# mine\npolicies:\n  user: aam.user\nclaude_code:\n  exclude_dirs: [/x]\nactivity: {local: false}\n"), base, "a comment, a folder that is off");
        assert_ne!(of("policies: {user: default}\n"), base);
        assert_ne!(of("policies: [\n"), base);
        std::fs::write(t.path().join("p.json"), "1").unwrap();
        let packs = of("rule_packs: {a: {path: p.json}}\n");
        std::fs::write(t.path().join("p.json"), "2").unwrap();
        assert_ne!(quis(Some(&config)), packs);
        std::fs::remove_file(&config).unwrap();
        assert_ne!(quis(Some(&config)), base);
    }
}
