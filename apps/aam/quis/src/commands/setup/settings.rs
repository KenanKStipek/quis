//! Claude Code's user settings (`~/.claude/settings.json`, or
//! `$CLAUDE_CONFIG_DIR/settings.json`): `env.ANTHROPIC_BASE_URL` merged in with
//! a backup, mode 600 (the URL carries the token), every other key kept in
//! its order; and put back on `--undo`.
//!
//! The file is the user's: one that is not a JSON object, or is a symlink
//! (a dotfiles manager's), is left alone. Writes are atomic (a private
//! temporary file in the same directory, then a rename).

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

pub const BASE_URL: &str = "ANTHROPIC_BASE_URL";

/// The settings file as found.
pub struct Current {
    pub exists: bool,
    pub bytes: Vec<u8>,
    pub json: Map<String, Value>,
    pub mode: u32,
}

impl Current {
    pub fn env(&self, var: &str) -> Option<&str> {
        self.json.get("env").and_then(|e| e.get(var)).and_then(Value::as_str)
    }

    pub fn base_url(&self) -> Option<&str> {
        self.env(BASE_URL)
    }
}

/// Read the settings file; `Err` says why it must be left alone.
pub fn inspect(path: &Path) -> Result<Current, String> {
    let shown = path.display();
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Current {
                exists: false,
                bytes: Vec::new(),
                json: Map::new(),
                mode: 0o600,
            })
        }
        Err(e) => return Err(format!("{shown} cannot be read ({})", e.kind())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{shown} is a symlink (a dotfiles manager's?); quis will not replace it. Run with --no-settings and add \
             the ANTHROPIC_BASE_URL line yourself, where the link points"
        ));
    }
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{shown} cannot be read ({})", e.kind()))?;
    let json = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Err(format!("{shown} is not a JSON object; fix it first, then run setup again")),
        // The parser's message may quote the file: say where, not what.
        Err(e) => {
            return Err(format!(
                "{shown} is not valid JSON (line {}, column {}); fix it first, then run setup again",
                e.line(),
                e.column()
            ))
        }
    };
    if json.get("env").is_some_and(|e| !e.is_object()) {
        return Err(format!("{shown}: \"env\" is not an object; fix it first, then run setup again"));
    }
    Ok(Current {
        exists: true,
        bytes,
        json,
        mode: meta.permissions().mode() & 0o777,
    })
}

/// `env.ANTHROPIC_BASE_URL` in the settings backup, if it holds one.
pub fn backup_base_url(backup: &Path) -> Option<String> {
    let json: Value = serde_json::from_slice(&std::fs::read(backup).ok()?).ok()?;
    json.get("env")?.get(BASE_URL)?.as_str().map(str::to_string)
}

/// What the settings backup says about the routing before setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backup {
    /// No backup, an unreadable one, or one that points at quis.
    Unusable,
    /// The `env.ANTHROPIC_BASE_URL` it held, if any (none: the public API).
    Usable(Option<String>),
}

pub fn backup_state(backup: &Path) -> Backup {
    let Ok(bytes) = std::fs::read(backup) else {
        return Backup::Unusable;
    };
    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(&bytes) else {
        return Backup::Unusable;
    };
    match json.get("env").and_then(|e| e.get(BASE_URL)).and_then(Value::as_str) {
        Some(u) if crate::routing::is_quis_url(u) => Backup::Unusable,
        url => Backup::Usable(url.map(str::to_string)),
    }
}

/// Write `bytes` to `path` atomically with `mode` (in place, where the file has a second name).
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    crate::commands::guided::replace(path, bytes, mode).map_err(|e| format!("cannot write {} ({})", path.display(), e.kind()))
}

fn pretty(json: &Map<String, Value>) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(json).expect("a JSON map serializes");
    out.push(b'\n');
    out
}

/// What [`apply`] did, for the state file and `--undo`.
pub struct Applied {
    pub existed: bool,
    pub mode: u32,
    pub backup: Option<PathBuf>,
}

/// Why [`apply`] wrote nothing.
pub enum ApplyError {
    /// The settings changed since `current` was read.
    Changed,
    Other(String),
}

impl From<String> for ApplyError {
    fn from(e: String) -> Self {
        ApplyError::Other(e)
    }
}

/// The settings with a quis `env.ANTHROPIC_BASE_URL` replaced by `before`
/// (the upstream quis used, which is where Claude Code went before), or taken
/// out (and `env` too if that was all it held) when there was none: what is
/// backed up when they already point at quis, so a backup never holds a quis
/// URL and undo never drops a gateway.
fn without_quis_url(json: &Map<String, Value>, before: Option<&str>) -> Map<String, Value> {
    let mut out = json.clone();
    if let Some(env) = out.get_mut("env").and_then(Value::as_object_mut) {
        if env.get(BASE_URL).and_then(Value::as_str).is_some_and(crate::routing::is_quis_url) {
            match before {
                Some(url) => {
                    env.insert(BASE_URL.into(), Value::String(url.into()));
                }
                None => {
                    env.remove(BASE_URL);
                    if env.is_empty() {
                        out.remove("env");
                    }
                }
            }
        }
    }
    out
}

/// Whether the backup holds a quis URL (written by an older setup): it then
/// counts as missing.
fn backup_points_at_quis(backup: &Path) -> bool {
    backup_base_url(backup).is_some_and(|u| crate::routing::is_quis_url(&u))
}

/// Merge `env.ANTHROPIC_BASE_URL = url`, back the original up (once: a re-run
/// keeps the first backup while the settings still point at quis), and make
/// the file mode 600. The file is re-read first: if it changed since
/// `current` was read, nothing is written ([`ApplyError::Changed`]).
/// `upstream`: the gateway quis forwards to, which a backup rebuilt from
/// settings that already point at quis records as the original.
pub fn apply(
    path: &Path,
    backup: &Path,
    current: &Current,
    url: &str,
    upstream: Option<&str>,
) -> Result<Applied, ApplyError> {
    let fresh = inspect(path)?;
    if fresh.exists != current.exists || fresh.bytes != current.bytes {
        return Err(ApplyError::Changed);
    }
    if let Some(dir) = path.parent().filter(|d| !d.exists()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {} ({})", dir.display(), e.kind()))?;
    }
    let mut backup_path = None;
    if current.exists {
        let points_at_quis = current.base_url().is_some_and(crate::routing::is_quis_url);
        let rerun = points_at_quis && backup.exists() && !backup_points_at_quis(backup);
        if !rerun {
            if points_at_quis {
                write_atomic(backup, &pretty(&without_quis_url(&current.json, upstream)), 0o600)?;
            } else {
                write_atomic(backup, &current.bytes, 0o600)?;
            }
        }
        backup_path = Some(backup.to_path_buf());
    }
    let mut json = current.json.clone();
    let env = json.entry("env").or_insert_with(|| Value::Object(Map::new()));
    env.as_object_mut()
        .expect("inspect checked env is an object")
        .insert(BASE_URL.into(), Value::String(url.into()));
    if json == current.json && current.exists {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set the mode of {} ({})", path.display(), e.kind()))?;
    } else {
        write_atomic(path, &pretty(&json), 0o600)?;
    }
    Ok(Applied {
        existed: current.exists,
        mode: current.mode,
        backup: backup_path,
    })
}

/// How `--undo` left the settings.
pub enum Undone {
    /// The backup, byte for byte, with its original mode.
    Restored,
    /// The file did not exist before setup and nothing else was added: removed.
    Removed,
    /// Changes made since setup were kept; only the quis entry was taken out.
    Edited,
    /// The settings no longer point at quis: left as they are.
    Untouched,
}

/// Take the quis entry out of the settings: restore the backup when that is
/// exactly what remains, else remove the entry and keep everything else. A
/// backup that points at quis counts as missing; afterwards the settings
/// must not point at quis, or it is an error.
pub fn undo(path: &Path, backup: &Path, existed: bool, mode: u32) -> Result<Undone, String> {
    let undone = undo_once(path, backup, existed, mode)?;
    if inspect(path).is_ok_and(|c| c.base_url().is_some_and(crate::routing::is_quis_url)) {
        return Err(format!(
            "{} still points at quis after undo; take env.ANTHROPIC_BASE_URL out of it by hand",
            path.display()
        ));
    }
    Ok(undone)
}

/// The file [`undo`] deletes: the settings, when setup made them and nothing else is in them, or the backup,
/// when it is what comes back.
pub fn undo_deletes(path: &Path, backup: &Path, existed: bool) -> Option<PathBuf> {
    let current = inspect(path).ok().filter(|c| c.base_url().is_some_and(crate::routing::is_quis_url))?;
    let (saved, candidate) = without_setup(&current, backup);
    if saved.is_some_and(|(_, json)| json == candidate) {
        return Some(backup.to_path_buf());
    }
    (!existed && candidate.is_empty()).then(|| path.to_path_buf())
}

/// The backup, where it can be used, and the settings without what setup put in.
fn without_setup(current: &Current, backup: &Path) -> (Option<Saved>, Map<String, Value>) {
    let saved = match std::fs::read(backup).ok().filter(|_| !backup_points_at_quis(backup)) {
        Some(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(json)) => Some((bytes, json)),
            _ => None,
        },
        None => None,
    };
    let original_url = saved.as_ref().and_then(|(_, j)| j.get("env")).and_then(|e| e.get(BASE_URL)).cloned();
    let had_env = saved.as_ref().is_some_and(|(_, j)| j.contains_key("env"));
    let mut candidate = current.json.clone();
    if let Some(env) = candidate.get_mut("env").and_then(Value::as_object_mut) {
        match original_url {
            Some(v) => {
                env.insert(BASE_URL.into(), v);
            }
            None => {
                env.remove(BASE_URL);
            }
        }
        if env.is_empty() && !had_env {
            candidate.remove("env");
        }
    }
    (saved, candidate)
}

/// A backup: its bytes, and what they say.
type Saved = (Vec<u8>, Map<String, Value>);

fn undo_once(path: &Path, backup: &Path, existed: bool, mode: u32) -> Result<Undone, String> {
    let current = inspect(path)?;
    if !current.exists || !current.base_url().is_some_and(crate::routing::is_quis_url) {
        return Ok(Undone::Untouched);
    }
    let (saved, candidate) = without_setup(&current, backup);
    if let Some((bytes, json)) = &saved {
        if *json == candidate {
            write_atomic(path, bytes, mode)?;
            let _ = std::fs::remove_file(backup);
            return Ok(Undone::Restored);
        }
    }
    if !existed && candidate.is_empty() {
        std::fs::remove_file(path).map_err(|e| format!("cannot remove {} ({})", path.display(), e.kind()))?;
        return Ok(Undone::Removed);
    }
    write_atomic(path, &pretty(&candidate), 0o600)?;
    Ok(Undone::Edited)
}
