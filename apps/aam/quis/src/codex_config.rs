//! What Codex's `config.toml` says about its ChatGPT apps, and a watch on it for `quis proxy
//! --codex-apps-off --codex-config <path>`: apps stay known off only while the file sets
//! `[features] apps = false` and no profile turns them back on.
//!
//! Codex 0.148 turns apps on with `[features] apps = true` or the legacy `connectors = true`
//! (`codex-features` `legacy.rs`), and layers a profile file `$CODEX_HOME/<name>.config.toml` on
//! top of the config for `codex -p <name>`. A `[profiles.<name>.features]` table in the file is
//! counted too, though 0.148 no longer applies it. Per-run overrides (`--enable apps`, `-c
//! features.apps=true`) never reach a file: quis can't see them.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use toml::{Table, Value};

/// The suffix of a profile file Codex layers on top of its config (`codex -p <name>`).
const PROFILE_SUFFIX: &str = ".config.toml";

/// What a readable, parsable config says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsConfig {
    /// `[features] apps = false`, and no `connectors = true` beside it.
    pub off: bool,
    /// Profiles that turn apps on: `[profiles.<name>.features]` in the file, or a
    /// `<name>.config.toml` beside it (one Codex can't parse counts too).
    pub profiles_on: Vec<String>,
}

impl AppsConfig {
    /// Apps known off: off in the file, and no profile turns them on.
    pub fn known_off(&self) -> bool {
        self.off && self.profiles_on.is_empty()
    }
}

/// Whether a `[features]` table turns apps on (`apps` or the legacy `connectors`).
fn turns_on(features: Option<&Value>) -> bool {
    let flag = |k: &str| features.and_then(|f| f.get(k)).and_then(Value::as_bool);
    flag("apps") == Some(true) || flag("connectors") == Some(true)
}

/// What the config text says; `None` when it doesn't parse. Profile files beside it are not read
/// here ([`read`] does).
pub fn parse(text: &str) -> Option<AppsConfig> {
    let table: Table = text.parse().ok()?;
    let features = table.get("features");
    let off = features.and_then(|f| f.get("apps")).and_then(Value::as_bool) == Some(false) && !turns_on(features);
    let mut profiles_on: Vec<String> = table
        .get("profiles")
        .and_then(Value::as_table)
        .map(|profiles| {
            profiles
                .iter()
                .filter(|(_, p)| turns_on(p.get("features")))
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default();
    profiles_on.sort();
    Some(AppsConfig { off, profiles_on })
}

/// The profile files beside `config` (`<name>.config.toml`), sorted.
fn profile_files(config: &Path) -> Vec<(String, PathBuf)> {
    let Some(dir) = config.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let profile = name.strip_suffix(PROFILE_SUFFIX)?;
            (!profile.is_empty()).then(|| (profile.to_string(), e.path()))
        })
        .collect();
    out.sort();
    out
}

/// What `config` and the profile files beside it say; `None` when the config is missing,
/// unreadable or doesn't parse.
pub fn read(config: &Path) -> Option<AppsConfig> {
    let mut apps = parse(&std::fs::read_to_string(config).ok()?)?;
    for (name, path) in profile_files(config) {
        let on = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| t.parse::<Table>().ok())
            .is_none_or(|t| turns_on(t.get("features")));
        if on {
            apps.profiles_on.push(name);
        }
    }
    apps.profiles_on.sort();
    apps.profiles_on.dedup();
    Some(apps)
}

/// Modification time and size of the config and each profile file beside it: a change in any
/// means read again.
type Stamp = Vec<(PathBuf, Option<(SystemTime, u64)>)>;

fn stamp(config: &Path) -> Stamp {
    let meta = |p: &Path| std::fs::metadata(p).ok().and_then(|m| Some((m.modified().ok()?, m.len())));
    let mut out = vec![(config.to_path_buf(), meta(config))];
    out.extend(profile_files(config).into_iter().map(|(_, p)| {
        let m = meta(&p);
        (p, m)
    }));
    out
}

/// How often the watch looks at the files at most.
const RECHECK: Duration = Duration::from_secs(1);

/// Apps known off while Codex's config says so, re-read when the files change, looking at most
/// once a second. Each change of mode is logged once, without values.
#[derive(Debug)]
pub struct AppsWatch {
    config: PathBuf,
    state: Mutex<WatchState>,
}

#[derive(Debug)]
struct WatchState {
    checked: Option<Instant>,
    stamp: Option<Stamp>,
    off: bool,
}

impl AppsWatch {
    /// A watch on `config`, read once now.
    pub fn new(config: PathBuf) -> Self {
        let watch = AppsWatch {
            config,
            state: Mutex::new(WatchState { checked: None, stamp: None, off: false }),
        };
        watch.check(true);
        watch
    }

    /// Whether apps are known off now.
    pub fn known_off(&self) -> bool {
        self.check(false)
    }

    fn check(&self, first: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if state.checked.is_some_and(|t| now.duration_since(t) < RECHECK) {
            return state.off;
        }
        state.checked = Some(now);
        let stamp = stamp(&self.config);
        if state.stamp.as_ref() == Some(&stamp) {
            return state.off;
        }
        state.stamp = Some(stamp);
        let off = read(&self.config).is_some_and(|a| a.known_off());
        if !first && off != state.off {
            if off {
                tracing::warn!("Codex's ChatGPT apps known off again: its config sets apps = false; local MCP deferral no longer holds back code-mode exec");
            } else {
                tracing::warn!(
                    "Codex's ChatGPT apps are no longer known off: its config no longer sets apps = false, or a profile turns them \
                     on, or it can't be read; code-mode exec is held back on the deferral signals again"
                );
            }
        }
        state.off = off;
        off
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_are_off_only_with_apps_false_and_no_connectors_or_profile_turning_them_on() {
        let off = |t: &str| parse(t).map(|a| a.known_off());
        assert_eq!(off("[features]\napps = false\n"), Some(true));
        assert_eq!(off("features.apps = false\n"), Some(true), "dotted");
        assert_eq!(off("[features]\napps = true\n"), Some(false));
        assert_eq!(off("model = \"x\"\n"), Some(false), "Codex's default is on");
        assert_eq!(off("[features]\napps = \"false\"\n"), Some(false), "not a boolean");
        assert_eq!(off("[features]\napps = false\nconnectors = true\n"), Some(false), "the legacy key");
        assert_eq!(off("[features]\napps = false\n[profiles.work.features]\napps = true\n"), Some(false));
        assert_eq!(off("[features]\napps = false\n[profiles.work.features]\nconnectors = true\n"), Some(false));
        assert_eq!(off("[features]\napps = false\n[profiles.work]\nmodel = \"x\"\n"), Some(true), "a profile leaving apps alone");
        assert_eq!(off("[features\napps = "), None, "garbled");
        let a = parse("[features]\napps = false\n[profiles.b.features]\napps = true\n[profiles.a.features]\napps = true\n").unwrap();
        assert_eq!(a.profiles_on, ["a", "b"]);
    }

    #[test]
    fn profile_files_beside_the_config_count() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        assert_eq!(read(&config), None, "missing");
        std::fs::write(&config, "[features]\napps = false\n").unwrap();
        assert!(read(&config).unwrap().known_off());
        std::fs::write(dir.path().join("config.toml.quis-backup"), "[features]\napps = true\n").unwrap();
        std::fs::write(dir.path().join("plain.config.toml"), "model = \"x\"\n").unwrap();
        assert!(read(&config).unwrap().known_off(), "a backup and a profile leaving apps alone");
        std::fs::write(dir.path().join("work.config.toml"), "[features]\napps = true\n").unwrap();
        std::fs::write(dir.path().join("bad.config.toml"), "[features\n").unwrap();
        assert_eq!(read(&config).unwrap().profiles_on, ["bad", "work"]);
    }

    #[test]
    fn the_watch_follows_the_file_at_most_once_a_second() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "[features]\napps = false\n").unwrap();
        let watch = AppsWatch::new(config.clone());
        assert!(watch.known_off());
        std::fs::write(&config, "[features]\napps = true\n").unwrap();
        assert!(watch.known_off(), "not looked at again within a second");
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!watch.known_off(), "apps turned on");
        std::fs::write(&config, "[features]\napps = false\n").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(watch.known_off(), "off again");
        std::fs::remove_file(&config).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!watch.known_off(), "missing");
        assert!(!AppsWatch::new(dir.path().join("none.toml")).known_off(), "missing from the start");
    }
}
