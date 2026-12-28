//! Where the quis plugin for Claude Code stands aside (`docs/aam-plugin.md` §8.1): its hooks pass
//! everything through unchanged and its mod does nothing, and the session is told once why.
//!
//! The plugin is installed at user scope, so every Claude Code that reads the user's settings loads
//! it: the terminal's, the desktop app's Code tab, and Claude Code that other programs start
//! through the Agent SDK. It stands aside for three reasons, decided once, when the session starts:
//!
//! - **A host that already protects it:** `AAM_PROTECTED_BY=aam-pi:<pid>`, *and* that pid is the
//!   parent of this Claude Code, *and* an Agent SDK entrypoint (`CLAUDE_CODE_ENTRYPOINT` `sdk-ts` or
//!   `sdk-py`). AAM for pi sets the marker, naming its own pid, only while its own session's model
//!   call is in flight, so the Claude Code pi's Claude connection starts for that call inherits it.
//!   Anything else that inherits the marker is judged: a program pi runs (its Claude Code's parent is
//!   that program, not pi), a background subagent (its parent is the subagent's runner), a `claude`
//!   typed into pi's shell (not an SDK entrypoint), and a foreground subagent's call, which pi makes
//!   outside that window. Claude Code's pid comes from `CLAUDE_PID`, which it exports to its hooks,
//!   and must be one of the hook's ancestors; the mod's sidecar is Claude Code's own child.
//! - **An excluded folder:** the session's folder, with every link resolved, is one of quis's
//!   `claude_code.exclude_dirs` or inside one, by whole path components.
//! - **Paused:** `~/.config/quis/paused` is a plain file when the session starts. A session that
//!   was already running stays protected.
//!
//! **An error in the check protects.** A folder that cannot be resolved, a config quis cannot read,
//! a pause marker that is not a plain file, a record that cannot be written: each means *protect*,
//! never *stand aside* ([`decide`]).
//!
//! **How the hooks and the mod learn the decision.** Both decide with [`decide`] at the start from
//! the same facts. The mod keeps its decision in memory for the session's life: its sidecar
//! decides as it starts ([`sidecar_start`]) and, standing aside, exits at once. Hook processes keep
//! nothing, so `SessionStart` writes a record for a session that stands aside for its folder or the
//! pause: a file named by a digest of the session id ([`Records`]), holding Claude Code's pid and
//! start time and the reason, never anything of what the session says. Later hooks stand aside only
//! for the host marker or that record, and every prompt says why. For a session that stands aside for its
//! host, a note of its own says so to quis's app ([`Records::note_host`]), and no hook ever reads it. A record that
//! is missing (it was never written, the cache was purged) means protect. Should the two decide
//! differently (the pause changed in the milliseconds between them), one of them still protects.

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::{Config, Overrides};

/// The variable a host that already protects Claude Code sets, and the one value quis trusts.
pub const MARKER_VAR: &str = "AAM_PROTECTED_BY";
pub const MARKER_AAM_PI: &str = "aam-pi";
/// The Agent SDK's entrypoints: a Claude Code another program drives.
const SDK_ENTRYPOINTS: &[&str] = &["sdk-ts", "sdk-py"];
/// The launcher sets it for the mod's first sidecar of a session (`quis-hook.sh --sidecar --session-start`).
pub const SIDECAR_START_VAR: &str = "QUIS_SIDECAR_SESSION_START";
/// Records older than this are removed at a session's start.
const RECORD_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
/// The most records looked at when old ones are removed.
const PRUNE_SCAN: usize = 4096;
/// What a note for the app is called ([`Records::note_host`]): this, then `<pid>-<start>`.
pub const HOST_NOTE: &str = "host-";

/// Why the plugin stands aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// AAM for pi protects the process that started this Claude Code.
    ProtectedHost,
    /// The session's folder is excluded in quis's config.
    ExcludedDir,
    /// quis was paused when the session started.
    Paused,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::ProtectedHost => "protected_host",
            Reason::ExcludedDir => "excluded_dir",
            Reason::Paused => "paused",
        }
    }

    /// The reason a record holds: only those a session's start records (its folder, the pause).
    fn recorded(name: &str) -> Option<Reason> {
        [Reason::ExcludedDir, Reason::Paused].into_iter().find(|r| r.name() == name)
    }

    /// The one notice a session gets.
    pub fn notice(self) -> &'static str {
        match self {
            Reason::ProtectedHost => {
                "quis is off in this session: pi started it for a call to its model that quis's extension for pi has \
                 checked (AAM_PROTECTED_BY names that pi)."
            }
            Reason::ExcludedDir => {
                "quis is off in this session: it is turned off in this folder (quis folder list shows where, \
                 claude_code.exclude_dirs in the settings). Nothing is checked here; a session in another folder is \
                 protected."
            }
            Reason::Paused => {
                "quis is off in this session: it was paused (~/.config/quis/paused) when the session started. Nothing is \
                 checked here. Sessions from before the pause stay protected. Turn quis on again, then start a new \
                 session to protect it."
            }
        }
    }

    /// The short line at every prompt after the first of a session that stands aside on its start's
    /// record (the full notice repeated about 40 words a prompt): the reason
    /// only. Still every prompt, so a record nobody chose shows.
    pub fn short_notice(self) -> &'static str {
        match self {
            Reason::ProtectedHost => "quis: off in this session (checked by pi already)",
            Reason::ExcludedDir => "quis: off in this session (turned off in this folder)",
            Reason::Paused => "quis: off in this session (paused)",
        }
    }

    /// The notice at the first prompt of a session that stands aside on its start's record: the
    /// reason the start recorded, and what to do if it is a surprise (a record nobody chose shows
    /// here). Later prompts get [`Reason::short_notice`].
    pub fn prompt_notice(self) -> String {
        format!(
            "{} That was so when the session started, and every prompt says it; if you did not expect it, start a new \
             session, which looks again.",
            self.notice()
        )
    }
}

/// What the plugin does in a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Protect,
    Aside(Reason),
    /// The check itself failed (why, with no value in it): protect.
    CheckFailed(String),
}

impl Decision {
    pub fn stands_aside(&self) -> bool {
        matches!(self, Decision::Aside(_))
    }
}

/// The host's marker, Claude Code's entrypoint, and the pid of the process that started this
/// Claude Code (when it is known).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Host {
    pub protected_by: Option<String>,
    pub entrypoint: Option<String>,
    pub claude_code_parent: Option<u32>,
}

impl Host {
    /// From the environment, for the Claude Code whose pid is `claude_code` (see [`claude_code_for_hook`]
    /// and [`claude_code_for_sidecar`]); its parent is looked up only when there is a marker.
    pub fn from_env(claude_code: Option<u32>) -> Host {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let protected_by = get(MARKER_VAR);
        let claude_code_parent = protected_by.as_ref().and(claude_code).and_then(proc::parent);
        Host { protected_by, entrypoint: get("CLAUDE_CODE_ENTRYPOINT"), claude_code_parent }
    }

    /// The pid a marker names: `aam-pi:<decimal pid>`, above 1.
    pub fn marker_pid(marker: &str) -> Option<u32> {
        let pid = marker.strip_prefix(MARKER_AAM_PI)?.strip_prefix(':')?;
        if pid.is_empty() || pid.len() > 10 || !pid.bytes().all(|b| b.is_ascii_digit()) || pid.starts_with('0') {
            return None;
        }
        pid.parse::<u32>().ok().filter(|p| *p > 1)
    }

    /// AAM for pi protects the Agent SDK host that started this Claude Code: the marker names that
    /// host's pid.
    pub fn protects(&self) -> bool {
        let named = self.protected_by.as_deref().and_then(Host::marker_pid);
        named.is_some()
            && named == self.claude_code_parent
            && self.entrypoint.as_deref().is_some_and(|e| SDK_ENTRYPOINTS.contains(&e))
    }
}

/// Claude Code's pid for a hook: `CLAUDE_PID`, which Claude Code exports to its hooks, when it is one
/// of this process's ancestors (a stale or inherited value is not).
pub fn claude_code_for_hook() -> Option<u32> {
    let pid = std::env::var("CLAUDE_PID").ok()?.parse::<u32>().ok().filter(|p| *p > 1)?;
    let mut at = std::process::id();
    for _ in 0..16 {
        at = proc::parent(at)?;
        if at == pid {
            return Some(pid);
        }
        if at <= 1 {
            return None;
        }
    }
    None
}

/// Claude Code's pid for the mod's sidecar: its parent (the launcher `exec`s quis).
pub fn claude_code_for_sidecar() -> Option<u32> {
    Some(unsafe { libc::getppid() } as u32).filter(|p| *p > 1)
}

/// What identifies one Claude Code process: its pid and start time, as a record holds them.
fn identity(claude_code: Option<u32>) -> Option<String> {
    let pid = claude_code?;
    Some(format!("{pid}:{}", proc::started(pid)?))
}

/// A process's parent and start time.
mod proc {
    #[cfg(target_os = "macos")]
    fn info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is a zeroed proc_bsdinfo of `size` bytes, which the call fills.
        let n = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
        (n == size).then_some(info)
    }

    #[cfg(target_os = "macos")]
    pub fn parent(pid: u32) -> Option<u32> {
        info(pid).map(|i| i.pbi_ppid)
    }

    #[cfg(target_os = "macos")]
    pub fn started(pid: u32) -> Option<String> {
        info(pid).map(|i| format!("{}.{:06}", i.pbi_start_tvsec, i.pbi_start_tvusec))
    }

    /// `/proc/<pid>/stat`'s fields after the command (which may hold spaces and parentheses).
    #[cfg(not(target_os = "macos"))]
    fn stat(pid: u32) -> Option<Vec<String>> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &text[text.rfind(')')? + 1..];
        Some(rest.split_whitespace().map(str::to_string).collect())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn parent(pid: u32) -> Option<u32> {
        stat(pid)?.get(1)?.parse().ok()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn started(pid: u32) -> Option<String> {
        stat(pid)?.get(19).cloned()
    }
}

/// What [`decide`] reads, gathered beforehand. `None`: not consulted at this point (the pause
/// after `/clear`, the folder in a later hook); `Some(Err(why))`: the check failed.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub host: Host,
    /// Whether the session's folder is excluded.
    pub excluded: Option<Result<bool, String>>,
    /// Whether quis is paused.
    pub paused: Option<Result<bool, String>>,
    /// Why the session's start recorded that it stands aside (its folder or the pause), if it did.
    pub recorded: Option<Result<Option<Reason>, String>>,
}

/// The decision: any failed check protects; then the host, the folder, the pause, the record.
pub fn decide(facts: &Facts) -> Decision {
    for checked in [&facts.excluded, &facts.paused].into_iter().flatten() {
        if let Err(why) = checked {
            return Decision::CheckFailed(why.clone());
        }
    }
    if let Some(Err(why)) = &facts.recorded {
        return Decision::CheckFailed(why.clone());
    }
    let yes = |checked: &Option<Result<bool, String>>| matches!(checked, Some(Ok(true)));
    if facts.host.protects() {
        Decision::Aside(Reason::ProtectedHost)
    } else if yes(&facts.excluded) {
        Decision::Aside(Reason::ExcludedDir)
    } else if yes(&facts.paused) {
        Decision::Aside(Reason::Paused)
    } else if let Some(Ok(Some(reason))) = facts.recorded {
        Decision::Aside(reason)
    } else {
        Decision::Protect
    }
}

/// `dir` is `cwd` or one of its ancestors, by whole components (`/a/b` holds `/a/b/c`, not `/a/bc`).
pub fn within(cwd: &Path, dir: &Path) -> bool {
    fn normal(p: &Path) -> Vec<Component<'_>> {
        p.components().filter(|c| !matches!(c, Component::CurDir)).collect()
    }
    let (cwd, dir) = (normal(cwd), normal(dir));
    dir.len() <= cwd.len() && cwd[..dir.len()] == dir[..]
}

/// Whether `cwd` lies in one of `dirs`, both with every link resolved. A folder in the list that
/// does not exist holds nothing; any other failure to resolve one, or the session's folder, is
/// an error.
pub fn excluded(cwd: &Path, dirs: &[PathBuf]) -> Result<bool, String> {
    if dirs.is_empty() {
        return Ok(false);
    }
    let cwd = std::fs::canonicalize(cwd).map_err(|e| format!("the session's folder cannot be resolved ({})", e.kind()))?;
    for (i, dir) in dirs.iter().enumerate() {
        match std::fs::canonicalize(dir) {
            Ok(dir) if within(&cwd, &dir) => return Ok(true),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("claude_code.exclude_dirs[{}] cannot be resolved ({})", i + 1, e.kind())),
        }
    }
    Ok(false)
}

/// The user's home: `HOME`, which must be set.
fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

/// The pause marker the Quis menu-bar app writes.
pub fn pause_marker(home: &Path) -> PathBuf {
    home.join(".config/quis/paused")
}

/// Paused: a plain file at the marker (never followed). Anything else there is an error.
pub fn paused(marker: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(marker) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Ok(_) => Err("~/.config/quis/paused is not a plain file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("~/.config/quis/paused cannot be checked ({})", e.kind())),
    }
}

/// The excluded folders in quis's config; a config quis cannot load is an error.
fn exclude_dirs(overrides: &Overrides) -> Result<Vec<PathBuf>, String> {
    Config::load(overrides)
        .map(|c| c.claude_code_exclude_dirs)
        .map_err(|_| "the quis configuration is invalid".to_string())
}

/// The facts at a session's start, in `cwd`; `pause_counts`: the pause is read (a new session).
pub fn start_facts(host: Host, cwd: Result<PathBuf, String>, pause_counts: bool, overrides: &Overrides) -> Facts {
    let excluded = cwd.and_then(|cwd| exclude_dirs(overrides).and_then(|dirs| excluded(&cwd, &dirs)));
    let paused = pause_counts.then(|| home().and_then(|h| paused(&pause_marker(&h))));
    Facts { host, excluded: Some(excluded), paused, recorded: None }
}

/// The per-session records of hooks that stand aside: one file per session, mode 600, named by a
/// SHA-256 of its session id, in a private folder of the user's cache. It holds only the identity of
/// the Claude Code process whose `SessionStart` wrote it (pid and start time) and why it stands aside
/// (`excluded_dir` or `paused`), and a later hook honours it only for that same process: a record
/// written for another process, or anything else at that place, is none. That is no security boundary:
/// something that already runs as the user can switch the hooks off for a session. Every prompt of a
/// session that stands aside on its record says so, so it shows at the next prompt. The mod is not
/// affected: it decided in memory at the session's start.
pub struct Records {
    dir: PathBuf,
}

impl Records {
    /// macOS: `~/Library/Caches/app.archangelmichael/claude-code-aside`; elsewhere
    /// `$XDG_CACHE_HOME/quis/claude-code-aside` (default `~/.cache/quis/claude-code-aside`).
    pub fn new() -> Result<Records, String> {
        let home = home()?;
        let dir = if cfg!(target_os = "macos") {
            home.join("Library/Caches/app.archangelmichael/claude-code-aside")
        } else {
            std::env::var_os("XDG_CACHE_HOME")
                .filter(|x| !x.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".cache"))
                .join("quis/claude-code-aside")
        };
        Ok(Records { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, session: &str) -> PathBuf {
        let mut h = Sha256::new();
        h.update(b"quis claude-code stand-aside/1\0");
        h.update(session.as_bytes());
        self.dir.join(crate::sealed::hex(&h.finalize()))
    }

    /// Why this Claude Code process's start (`identity`) recorded that the session stands aside, if
    /// it did. No identity, or a record that is not a plain file holding it and a known reason, is none.
    pub fn get(&self, session: &str, identity: Option<&str>) -> Result<Option<Reason>, String> {
        Ok(self.read(session, identity)?.map(|(reason, _)| reason))
    }

    /// Whether the session's first prompt was told the full notice (the record ends ` told`).
    pub fn told(&self, session: &str, identity: Option<&str>) -> bool {
        matches!(self.read(session, identity), Ok(Some((_, true))))
    }

    /// Note on the record that the session's first prompt was told the full notice.
    pub fn mark_told(&self, session: &str, identity: &str, reason: Reason) -> Result<(), String> {
        self.write(session, identity, reason, true)
    }

    /// The record's reason, and whether its first prompt was told.
    fn read(&self, session: &str, identity: Option<&str>) -> Result<Option<(Reason, bool)>, String> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.path(session);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_file() && m.len() <= 128 => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("the session's record cannot be read ({})", e.kind())),
        }
        let Some(identity) = identity else { return Ok(None) };
        let mut held = String::new();
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|f| f.take(129).read_to_string(&mut held))
            .map_err(|e| format!("the session's record cannot be read ({})", e.kind()))?;
        let Some((held_identity, rest)) = held.trim_end_matches('\n').split_once(' ') else { return Ok(None) };
        let (reason, told) = match rest.strip_suffix(" told") {
            Some(reason) => (reason, true),
            None => (rest, false),
        };
        Ok(if held_identity == identity { Reason::recorded(reason).map(|r| (r, told)) } else { None })
    }

    /// Record that this Claude Code process (`identity`) stands aside in the session, and why.
    pub fn set(&self, session: &str, identity: &str, reason: Reason) -> Result<(), String> {
        self.write(session, identity, reason, false)
    }

    fn write(&self, session: &str, identity: &str, reason: Reason, told: bool) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        let fail = |e: std::io::Error| format!("the session's record cannot be written ({})", e.kind());
        if let Some(parent) = self.dir.parent() {
            std::fs::create_dir_all(parent).map_err(fail)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&self.dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(fail(e)),
        }
        let meta = std::fs::symlink_metadata(&self.dir).map_err(fail)?;
        if !meta.file_type().is_dir() {
            return Err("the records' folder is not a folder".into());
        }
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700)).map_err(fail)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.path(session))
            .and_then(|mut f| f.write_all(format!("{identity} {}{}\n", reason.name(), if told { " told" } else { "" }).as_bytes()))
            .map_err(fail)
    }

    /// Note, for quis's app only, that this Claude Code process stands aside because its host protects it:
    /// a file named by the process, holding what a record holds. It decides nothing. Those of processes that
    /// have ended go, since a host may start many. Best effort.
    pub fn note_host(&self, identity: &str) {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten().take(PRUNE_SCAN) {
            let ended = |name: &str| {
                let held = name.strip_prefix(HOST_NOTE)?;
                let pid: u32 = held.split('-').next()?.parse().ok()?;
                Some(proc::started(pid).is_none_or(|start| held != format!("{pid}-{start}")))
            };
            if entry.file_name().to_str().and_then(ended) == Some(true) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir);
        if !std::fs::symlink_metadata(&self.dir).is_ok_and(|m| m.file_type().is_dir()) {
            return;
        }
        let path = self.dir.join(format!("{HOST_NOTE}{}", identity.replace(':', "-")));
        let file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path);
        let _ = file.and_then(|mut f| f.write_all(format!("{identity} {}\n", Reason::ProtectedHost.name()).as_bytes()));
    }

    /// Whether this is the first time that `session` is to be told that it began before quis was updated: a file named by a
    /// digest of the session, which says nothing. Where none can be written it isn't told at all, rather than each time.
    pub fn first_told_older(&self, session: &str) -> bool {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir);
        if !std::fs::symlink_metadata(&self.dir).is_ok_and(|m| m.file_type().is_dir()) {
            return false;
        }
        let name = crate::sealed::hex(&Sha256::digest(format!("quis claude-code older/1\0{session}").as_bytes()));
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(self.dir.join(name)).is_ok()
    }

    /// Why `session` stood aside, by the note its start left, whichever process that was; the note goes. For a
    /// session that quis itself started, under an id that nobody else knows.
    pub fn take(&self, session: &str) -> Option<Reason> {
        let path = self.path(session);
        let held = path.symlink_metadata().is_ok_and(|m| m.file_type().is_file() && m.len() <= 128).then(|| std::fs::read_to_string(&path).ok()).flatten()?;
        let _ = self.clear(session);
        Reason::recorded(held.split_whitespace().nth(1)?)
    }

    pub fn clear(&self, session: &str) -> Result<(), String> {
        match std::fs::remove_file(self.path(session)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("the session's record cannot be removed ({})", e.kind())),
        }
    }

    /// Remove records older than [`RECORD_TTL`]; best effort.
    pub fn prune(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        let now = SystemTime::now();
        for entry in entries.flatten().take(PRUNE_SCAN) {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > RECORD_TTL);
            let ours = entry.file_name().to_str().is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()));
            if old && ours {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// What a hook does.
#[derive(Debug, PartialEq)]
pub enum HookOutcome {
    /// Judge as usual; at `SessionStart`, add this note to the answer.
    Protect(Option<String>),
    /// Pass everything through: this answer (the notice at `SessionStart`), else none.
    Aside(Option<Value>),
}

/// A hook's session id, if it reads as one.
fn session_id(input: &Value) -> Option<&str> {
    input.get("session_id").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 256)
}

/// The decision for a hook. `SessionStart` decides for the session (`startup`, `resume`, `fork`:
/// a new session, where the pause counts; `clear` and any other: the pause does not; `compact`:
/// what the start decided) and records it; every other hook reads the host marker and the record.
pub fn for_hook(event: &str, input: &Value, overrides: &Overrides) -> HookOutcome {
    let session = session_id(input);
    let records = Records::new();
    let source = input.get("source").and_then(Value::as_str);
    let claude_code = claude_code_for_hook();
    let host = Host::from_env(claude_code);
    if event != "SessionStart" || source == Some("compact") {
        let me = identity(claude_code);
        let recorded = match (session, &records) {
            (Some(s), Ok(r)) => r.get(s, me.as_deref()),
            (None, _) => Ok(None),
            (Some(_), Err(why)) => Err(why.clone()),
        };
        let decision = decide(&Facts { host, recorded: Some(recorded), ..Facts::default() });
        return match decision {
            Decision::Aside(reason) if event == "SessionStart" => Aside(Some(json!({ "systemMessage": reason.notice() }))),
            // Every prompt of a session that stands aside on its record says so, and why, so a forged
            // record shows. (The host marker is in Claude Code's own environment, fixed when it started.)
            // The first one in full, then a short line with the reason.
            Decision::Aside(reason) if event == "UserPromptSubmit" && reason != Reason::ProtectedHost => {
                let told = match (session, &records, me.as_deref()) {
                    (Some(s), Ok(r), Some(id)) if r.told(s, Some(id)) => true,
                    (Some(s), Ok(r), Some(id)) => {
                        if let Err(why) = r.mark_told(s, id, reason) {
                            tracing::debug!(why = %why, "the stand-aside record could not note the first notice");
                        }
                        false
                    }
                    _ => false,
                };
                let message = if told { reason.short_notice().to_string() } else { reason.prompt_notice() };
                Aside(Some(json!({ "systemMessage": message })))
            }
            Decision::Aside(_) => Aside(None),
            Decision::CheckFailed(why) => {
                tracing::warn!(why = %why, "the stand-aside check failed; protecting");
                Protect(None)
            }
            Decision::Protect => Protect(None),
        };
    }
    let cwd = input
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|c| c.starts_with('/'))
        .map(PathBuf::from)
        .ok_or(())
        .or_else(|()| std::env::current_dir())
        .map_err(|e| format!("the session's folder is unknown ({})", e.kind()));
    let new_session = matches!(source, Some("startup" | "resume" | "fork"));
    let mut decision = decide(&start_facts(host, cwd, new_session, overrides));
    // Later hooks learn a folder's or the pause's decision from the record, for this Claude Code
    // process only; without one they protect.
    let keep = match decision {
        Decision::Aside(reason @ (Reason::ExcludedDir | Reason::Paused)) => Some(reason),
        _ => None,
    };
    let me = identity(claude_code);
    let written = match (session, &records) {
        (Some(_), Ok(_)) if keep.is_some() && me.is_none() => Err("Claude Code's process is unknown (CLAUDE_PID)".into()),
        (Some(s), Ok(r)) => {
            r.prune();
            match (&me, keep) {
                (Some(me), Some(reason)) => r.set(s, me, reason),
                _ => r.clear(s),
            }
        }
        (None, _) => Err("Claude Code named no session".into()),
        (Some(_), Err(why)) => Err(why.clone()),
    };
    if let Err(why) = written {
        if keep.is_some() {
            decision = Decision::CheckFailed(why);
        } else {
            tracing::warn!(why = %why, "the session's stand-aside record could not be cleared");
        }
    }
    if let (Decision::Aside(Reason::ProtectedHost), Ok(r), Some(me)) = (&decision, &records, &me) {
        r.note_host(me);
    }
    match decision {
        Decision::Aside(reason) => Aside(Some(json!({ "systemMessage": reason.notice() }))),
        Decision::CheckFailed(why) => Protect(Some(format!(
            "quis could not check whether it is off in this session ({why}), so it protects it."
        ))),
        Decision::Protect => Protect(None),
    }
}

use HookOutcome::{Aside, Protect};

/// Add `note` to a `SessionStart` answer's `systemMessage` (or make one).
pub fn with_note(answer: Option<Value>, note: Option<String>) -> Option<Value> {
    let Some(note) = note else { return answer };
    let mut answer = answer.unwrap_or_else(|| json!({}));
    let message = match answer.get("systemMessage").and_then(Value::as_str) {
        Some(m) => format!("{m} {note}"),
        None => note,
    };
    answer["systemMessage"] = json!(message);
    Some(answer)
}

/// The mod's sidecar, as it starts for a session (the launcher sets [`SIDECAR_START_VAR`]): the
/// hello line that stands aside, if this session does. A restarted sidecar is never asked: the
/// session's start protected it.
pub fn sidecar_start(overrides: &Overrides, protocol: u64) -> Option<Value> {
    if std::env::var_os(SIDECAR_START_VAR).is_none_or(|v| v != "1") {
        return None;
    }
    let cwd = std::env::current_dir().map_err(|e| format!("the session's folder is unknown ({})", e.kind()));
    match decide(&start_facts(Host::from_env(claude_code_for_sidecar()), cwd, true, overrides)) {
        Decision::Aside(reason) => Some(json!({
            "quis_sidecar": 1,
            "protocol": protocol,
            "aside": reason.name(),
            "message": reason.notice(),
        })),
        Decision::CheckFailed(why) => {
            tracing::warn!(why = %why, "the stand-aside check failed; the mod protects this session");
            None
        }
        Decision::Protect => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host whose Claude Code was started by pid 4242.
    fn host(by: Option<&str>, entry: Option<&str>) -> Host {
        Host { protected_by: by.map(str::to_string), entrypoint: entry.map(str::to_string), claude_code_parent: Some(4242) }
    }

    const PI: Option<&str> = Some("aam-pi:4242");

    fn facts(host: Host, excluded: Option<Result<bool, String>>, paused: Option<Result<bool, String>>) -> Facts {
        Facts { host, excluded, paused, recorded: None }
    }

    #[test]
    fn nothing_applies_protects() {
        assert_eq!(decide(&Facts::default()), Decision::Protect);
        assert_eq!(decide(&facts(Host::default(), Some(Ok(false)), Some(Ok(false)))), Decision::Protect);
    }

    #[test]
    fn the_host_marker_needs_aam_pi_naming_claude_codes_parent_and_an_sdk_entrypoint() {
        let aside = Decision::Aside(Reason::ProtectedHost);
        assert_eq!(decide(&facts(host(PI, Some("sdk-ts")), Some(Ok(false)), Some(Ok(false)))), aside);
        assert_eq!(decide(&facts(host(PI, Some("sdk-py")), None, None)), aside);
        // Another process's marker (a subagent's runner, a script pi runs, a stale pid), or a parent unknown.
        for by in ["aam-pi:4243", "aam-pi:1", "aam-pi:0", "aam-pi:04242", "aam-pi:", "aam-pi", "aam-pi:4242 ", "aam-pi:+4242", "aam-pi:42420000000"] {
            assert_eq!(decide(&facts(host(Some(by), Some("sdk-ts")), None, None)), Decision::Protect, "{by}");
        }
        let unknown = Host { claude_code_parent: None, ..host(PI, Some("sdk-ts")) };
        assert_eq!(decide(&facts(unknown, None, None)), Decision::Protect);
        // The SDK alone: another host, which protects nothing.
        assert_eq!(decide(&facts(host(None, Some("sdk-ts")), None, None)), Decision::Protect);
        // The marker alone: a claude typed into pi's shell, or the desktop app, or the CLI.
        for entry in [None, Some("cli"), Some("sdk-cli"), Some("claude-desktop"), Some("claude-vscode")] {
            assert_eq!(decide(&facts(host(PI, entry), None, None)), Decision::Protect, "{entry:?}");
        }
        // Another value of the marker.
        for by in ["AAM-PI", "aam-pi ", "aam", "1", "aam-ai-sdk"] {
            assert_eq!(decide(&facts(host(Some(by), Some("sdk-ts")), None, None)), Decision::Protect, "{by}");
        }
    }

    #[test]
    fn an_excluded_folder_and_the_pause_stand_aside() {
        assert_eq!(decide(&facts(Host::default(), Some(Ok(true)), Some(Ok(false)))), Decision::Aside(Reason::ExcludedDir));
        assert_eq!(decide(&facts(Host::default(), Some(Ok(false)), Some(Ok(true)))), Decision::Aside(Reason::Paused));
        // The pause not consulted (a /clear): protect.
        assert_eq!(decide(&facts(Host::default(), Some(Ok(false)), None)), Decision::Protect);
        // A later hook: the reason the start recorded, whichever it was.
        for reason in [Reason::ExcludedDir, Reason::Paused] {
            let recorded = Facts { recorded: Some(Ok(Some(reason))), ..Facts::default() };
            assert_eq!(decide(&recorded), Decision::Aside(reason));
        }
        assert_eq!(decide(&Facts { recorded: Some(Ok(None)), ..Facts::default() }), Decision::Protect);
    }

    #[test]
    fn an_error_in_any_check_protects() {
        fn err<T>() -> Option<Result<T, String>> {
            Some(Err("boom".to_string()))
        }
        for f in [
            facts(Host::default(), err(), Some(Ok(true))),
            facts(Host::default(), Some(Ok(true)), err()),
            facts(host(PI, Some("sdk-ts")), err(), None),
            Facts { host: host(PI, Some("sdk-ts")), recorded: err(), ..Facts::default() },
            Facts { recorded: err(), ..Facts::default() },
        ] {
            assert_eq!(decide(&f), Decision::CheckFailed("boom".into()), "{f:?}");
            assert!(!decide(&f).stands_aside());
        }
    }

    #[test]
    fn within_matches_whole_components() {
        let w = |a: &str, b: &str| within(Path::new(a), Path::new(b));
        assert!(w("/a/b", "/a/b"));
        assert!(w("/a/b/c/d", "/a/b"));
        assert!(w("/a/b/c", "/a/b/"));
        assert!(!w("/a/bc", "/a/b"));
        assert!(!w("/a", "/a/b"));
        assert!(!w("/x/a/b", "/a/b"));
        assert!(w("/anything", "/"));
    }

    #[test]
    fn excluded_resolves_links_and_skips_missing_folders() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let am = root.join("archangel-michael");
        std::fs::create_dir_all(am.join("apps/deep")).unwrap();
        std::fs::create_dir_all(root.join("archangel-michael-other")).unwrap();
        std::os::unix::fs::symlink(&am, root.join("link")).unwrap();
        assert_eq!(excluded(&am.join("apps/deep"), std::slice::from_ref(&am)), Ok(true));
        // A link into an excluded folder is that folder; a link in the list too.
        assert_eq!(excluded(&root.join("link/apps"), std::slice::from_ref(&am)), Ok(true));
        assert_eq!(excluded(&am.join("apps"), &[root.join("link")]), Ok(true));
        // A sibling whose name only starts the same.
        assert_eq!(excluded(&root.join("archangel-michael-other"), std::slice::from_ref(&am)), Ok(false));
        // A missing folder in the list holds nothing; nothing listed excludes nothing.
        assert_eq!(excluded(&am, &[root.join("gone"), am.clone()]), Ok(true));
        assert_eq!(excluded(&am, &[root.join("gone")]), Ok(false));
        assert_eq!(excluded(&am, &[]), Ok(false));
        // The session's folder gone: an error.
        assert!(excluded(&root.join("gone"), &[am]).is_err());
    }

    #[test]
    fn paused_is_a_plain_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("paused");
        assert_eq!(paused(&marker), Ok(false));
        std::fs::write(&marker, "2026-11-16T00:00:00Z").unwrap();
        assert_eq!(paused(&marker), Ok(true));
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &marker).unwrap();
        assert!(paused(&marker).is_err());
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        assert!(paused(&marker).is_err());
    }

    #[test]
    fn records_are_private_files_named_by_a_digest_holding_the_process_identity() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let records = Records { dir: dir.path().join("cache/claude-code-aside") };
        let id = "0f1e2d3c-CANARY-session";
        let identity = "4242:1700000000.000001";
        let me = Some(identity);
        assert_eq!(records.get(id, me), Ok(None));
        records.set(id, identity, Reason::Paused).unwrap();
        assert_eq!(records.get(id, me), Ok(Some(Reason::Paused)));
        records.set(id, identity, Reason::ExcludedDir).unwrap();
        assert_eq!(records.get(id, me), Ok(Some(Reason::ExcludedDir)));
        assert_eq!(records.get("another", me), Ok(None));
        // Another process (pid or start time), or one unknown: not its record.
        for other in [Some("4243:1700000000.000001"), Some("4242:1700000000.000002"), Some(""), None] {
            assert_eq!(records.get(id, other), Ok(None), "{other:?}");
        }
        let entries: Vec<_> = std::fs::read_dir(records.dir()).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1);
        let name = entries[0].file_name().into_string().unwrap();
        assert!(!name.contains("CANARY") && name.len() == 64, "{name}");
        assert_eq!(std::fs::read_to_string(entries[0].path()).unwrap(), "4242:1700000000.000001 excluded_dir\n");
        // The identity without a reason, or with one a start never records: none.
        for held in ["4242:1700000000.000001\n", "4242:1700000000.000001 protected_host\n", "4242:1700000000.000001 x\n"] {
            std::fs::write(entries[0].path(), held).unwrap();
            assert_eq!(records.get(id, me), Ok(None), "{held:?}");
        }
        assert_eq!(entries[0].metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(records.dir()).unwrap().permissions().mode() & 0o777, 0o700);
        records.clear(id).unwrap();
        assert_eq!(records.get(id, me), Ok(None));
        records.clear(id).unwrap();
        // Quis's own test reads the note of the session it started, whichever process that was, and takes it away.
        assert_eq!(records.take(id), None);
        records.set(id, "4243:1700000000.000009", Reason::Paused).unwrap();
        assert_eq!((records.take(id), records.take(id)), (Some(Reason::Paused), None));
        // A folder at the record's place is none.
        std::fs::create_dir(records.path(id)).unwrap();
        assert_eq!((records.get(id, me), records.take(id)), (Ok(None), None));
    }

    #[test]
    fn this_process_has_a_parent_and_a_start_time() {
        let me = std::process::id();
        assert_eq!(proc::parent(me), Some(unsafe { libc::getppid() } as u32));
        assert!(proc::started(me).is_some());
        assert!(identity(Some(me)).unwrap().starts_with(&format!("{me}:")));
        assert_eq!(identity(None), None);
    }

    #[test]
    fn with_note_adds_to_the_message() {
        assert_eq!(with_note(None, None), None);
        assert_eq!(with_note(None, Some("n".into())), Some(json!({"systemMessage": "n"})));
        assert_eq!(
            with_note(Some(json!({"systemMessage": "m"})), Some("n".into())),
            Some(json!({"systemMessage": "m n"}))
        );
    }
}
