//! `quis folder list|off|on`: the folders where the quis plugin for Claude Code stands aside
//! (`claude_code.exclude_dirs`, [`crate::stand_aside`]). It changes that list in the user's config and
//! nothing else ([`crate::exclude_list`]): the file it replaces is kept beside it as
//! `<name>.bak-<date>`, and a config it can't change safely is left alone, with the reason.
//!
//! With `--json`, one line for a program (`conformance/aam/activity.json` `commands`).

use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::{Config, Overrides, MAX_EXCLUDE_DIRS, MAX_EXCLUDE_DIR_BYTES};
use crate::exclude_list::{self, Change};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Action {
    /// The folders where quis is off for Claude Code.
    List {
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// Turn quis off for Claude Code in a folder and everything inside it.
    Off {
        dir: PathBuf,
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
    /// Turn it on again there.
    On {
        dir: PathBuf,
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
}

/// The largest config quis changes.
const MAX_CONFIG: u64 = 1 << 20;
/// How long another `quis folder` is waited for.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Why nothing was changed: a code for programs, and the reason in words.
#[derive(Debug)]
struct Refused {
    code: &'static str,
    reason: String,
}

fn refused<T>(code: &'static str, reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused { code, reason: reason.into() })
}

/// What a change did.
struct Done {
    dirs: Vec<String>,
    /// The file it replaced, when it changed one.
    backup: Option<PathBuf>,
    changed: bool,
}

pub fn exec(args: Args, overrides: &Overrides) -> i32 {
    let (json, result) = match &args.action {
        Action::List { json } => {
            let listed = current(overrides);
            if let (false, Ok(dirs)) = (*json, &listed) {
                return say(&listing(dirs));
            }
            (*json, listed.map(|dirs| json!({"v": 1, "ok": true, "dirs": dirs})))
        }
        Action::Off { dir, json } | Action::On { dir, json } => {
            let off = matches!(args.action, Action::Off { .. });
            // Only turning it off needs a person's yes, where an AI agent runs this.
            if off && !*json {
                if let Err(code) = super::guided::a_person_agrees("quis folder off", false) {
                    return code;
                }
            }
            let agent = super::guided::an_agent_runs("quis folder off").filter(|_| off && *json);
            let done = if let Some(why) = agent { refused("agent", why) } else if off { turn_off(dir, overrides) } else { turn_on(dir, overrides) };
            if let (false, Ok(done)) = (*json, &done) {
                return say(&told(off, done));
            }
            let answer = done.map(|d| json!({"v": 1, "ok": true, "changed": d.changed, "dirs": d.dirs, "backup": d.backup.map(|b| b.to_string_lossy().into_owned())}));
            (*json, answer)
        }
    };
    match result {
        Ok(answer) => say(&answer.to_string()),
        Err(r) => {
            if json {
                say(&json!({"v": 1, "ok": false, "code": r.code, "reason": r.reason}).to_string());
            } else {
                eprintln!("quis: {}", r.reason);
            }
            if r.code == "not_written" { super::EXIT_INTERNAL } else { super::EXIT_USAGE }
        }
    }
}

fn say(text: &str) -> i32 {
    match writeln!(std::io::stdout().lock(), "{text}") {
        Ok(()) => super::EXIT_ALLOW,
        Err(_) => super::EXIT_OUTPUT,
    }
}

fn listing(dirs: &[String]) -> String {
    if dirs.is_empty() {
        "quis is on in every folder.".into()
    } else {
        format!("quis is off for Claude Code in:\n  {}", dirs.join("\n  "))
    }
}

fn told(off: bool, done: &Done) -> String {
    let state = if off { "off" } else { "on" };
    if !done.changed {
        return format!("quis was already {state} for Claude Code there. Nothing was changed.");
    }
    let mut out = format!("quis is {state} for Claude Code there. It counts for new sessions; one that is running stays as it is.");
    if let Some(backup) = &done.backup {
        out.push_str(&format!("\nThe config as it was: {}", backup.display()));
    }
    out
}

/// The list as the configuration has it, which must be a valid one.
fn current(overrides: &Overrides) -> Result<Vec<String>, Refused> {
    match Config::load(overrides) {
        Ok(c) => Ok(c.claude_code_exclude_dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect()),
        Err(e) => refused("invalid_config", format!("the configuration is invalid ({}), so nothing was changed", e.0.join("; "))),
    }
}

/// `dir` as it is on disk, every link resolved.
fn real(dir: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(dir).ok()
}

/// `dir` as it is written into the list: absolute, without `.`, `..` or a last slash.
fn absolute(dir: &Path) -> Option<String> {
    let full = std::env::current_dir().ok().map_or_else(|| dir.to_path_buf(), |cwd| cwd.join(dir));
    // `..` after a link means the link's own parent, which only the disk knows.
    let full = if full.components().any(|c| c == std::path::Component::ParentDir) { real(&full)? } else { full };
    let text = full.components().collect::<PathBuf>().to_str()?.to_string();
    text.starts_with('/').then_some(text)
}

fn turn_off(dir: &Path, overrides: &Overrides) -> Result<Done, Refused> {
    let held = hold(overrides)?;
    let dirs = current(overrides)?;
    let Some(there) = real(dir).filter(|d| d.is_dir()) else {
        return refused("bad_folder", "there is no such folder");
    };
    let holds = |name: &String| name.len() <= MAX_EXCLUDE_DIR_BYTES && !name.chars().any(char::is_control);
    let Some(name) = absolute(dir).filter(holds) else { return refused("bad_folder", "the folder's name isn't one quis's config can hold") };
    if std::env::var_os("HOME").and_then(|h| real(Path::new(&h))).is_some_and(|home| home.starts_with(&there)) {
        return refused("bad_folder", "that is your home folder or above it, which would turn quis off everywhere; name a folder inside it");
    }
    if dirs.iter().any(|d| real(Path::new(d)).is_some_and(|d| there.starts_with(d))) {
        return Ok(Done { dirs, backup: None, changed: false });
    }
    if dirs.len() >= MAX_EXCLUDE_DIRS {
        return refused("too_many", format!("quis is off in {MAX_EXCLUDE_DIRS} folders already, the most its config holds; turn it on in one first"));
    }
    let mut wanted = dirs;
    wanted.push(name.clone());
    change(overrides, held, wanted, |text| exclude_list::edit(text, Change::Add(&name)))
}

fn turn_on(dir: &Path, overrides: &Overrides) -> Result<Done, Refused> {
    let held = hold(overrides)?;
    let dirs = current(overrides)?;
    let (there, name) = (real(dir), absolute(dir));
    // The entries that are this folder: by what is on disk, or by name for one that is gone.
    let is_it = |d: &String| match (real(Path::new(d)), &there) {
        (Some(d), Some(there)) => d == *there,
        _ => absolute(Path::new(d)) == name,
    };
    let kept: Vec<String> = dirs.iter().filter(|d| !is_it(d)).cloned().collect();
    if let Some(parent) = kept.iter().find(|d| real(Path::new(d)).zip(there.as_ref()).is_some_and(|(d, there)| there.starts_with(d))) {
        return refused("parent_off", format!("quis is off in {parent}, and this folder is inside it; turn it on there"));
    }
    if kept.len() == dirs.len() {
        return Ok(Done { dirs, backup: None, changed: false });
    }
    change(overrides, held, kept, |text| {
        let mut text = text.to_string();
        for at in (0..dirs.len()).rev().filter(|&i| is_it(&dirs[i])) {
            text = exclude_list::edit(&text, Change::Remove(at))?;
        }
        Ok(text)
    })
}

/// The config file, where its name leads (a link to the file stays one), and whether it is there.
fn config_file(overrides: &Overrides) -> Result<(PathBuf, bool), Refused> {
    let Some(named) = crate::config::file_path(overrides) else {
        return refused("no_config_place", "there is no place for a config file (HOME is not set)");
    };
    if std::fs::symlink_metadata(&named).is_err() {
        let full = std::env::current_dir().map_or_else(|_| named.clone(), |cwd| cwd.join(&named));
        return Ok((full, false));
    }
    match std::fs::canonicalize(&named) {
        Ok(path) => Ok((path, true)),
        Err(e) => refused("cannot_edit", format!("quis can't read the config ({})", e.kind())),
    }
}

/// Hold the config against another `quis folder` from before it is read; `None` when its folder isn't
/// there yet.
fn hold(overrides: &Overrides) -> Result<Option<std::fs::File>, Refused> {
    let (path, _) = config_file(overrides)?;
    let folder = path.parent().unwrap_or(Path::new("/"));
    if !folder.is_dir() {
        return Ok(None);
    }
    lock(folder).map(Some).ok_or(Refused { code: "not_written", reason: "another quis is changing the config; try again".into() })
}

/// Change the config's text with `edit`, so that its list is `wanted`: the file it replaces is kept,
/// and the new one takes its place whole. `held`: the config's folder, locked ([`hold`]).
fn change(overrides: &Overrides, held: Option<std::fs::File>, wanted: Vec<String>, edit: impl Fn(&str) -> Result<String, exclude_list::CannotEdit>) -> Result<Done, Refused> {
    let (path, exists) = config_file(overrides)?;
    let io = |what: &str, e: std::io::Error| Refused { code: "not_written", reason: format!("{what} ({}), so nothing was changed", e.kind()) };
    let folder = path.parent().unwrap_or(Path::new("/"));
    let _held = match held {
        Some(held) => held,
        None => {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(|e| io("the config's folder can't be made", e))?;
            hold(overrides)?.ok_or(Refused { code: "not_written", reason: "the config's folder is gone; try again".into() })?
        }
    };
    let text = if exists { read(&path)? } else { String::new() };
    let after = edit(&text).map_err(|e| Refused {
        code: "cannot_edit",
        reason: format!("quis can't change this list safely: {}. Change claude_code.exclude_dirs in {} by hand.", e.0, path.display()),
    })?;
    // The new file, whole, beside the old one: read as quis will read it before it takes its place.
    let (mut file, new) = create_beside(&path, &format!("quis-new-{}", std::process::id())).map_err(|e| io("the config can't be written", e))?;
    let made = (|| {
        if exists {
            like(&file, &std::fs::File::open(&path)?)?;
        }
        file.write_all(after.as_bytes())?;
        file.sync_all()
    })();
    let done = made.map_err(|e| io("the config can't be written", e)).and_then(|()| {
        let read_back = Config::load(&Overrides { config_path: Some(new.clone()), ..overrides.clone() });
        let as_wanted = read_back.is_ok_and(|c| c.claude_code_exclude_dirs.iter().map(|d| d.to_string_lossy()).eq(wanted.iter().map(|d| d.as_str())));
        if !as_wanted {
            return refused("cannot_edit", format!("quis can't change this list safely: read again, the config would not be the same. Change claude_code.exclude_dirs in {} by hand.", path.display()));
        }
        // Tests only (not in release builds): time for someone else to change it.
        #[cfg(debug_assertions)]
        if let Some(ms) = std::env::var("QUIS_TEST_FOLDER_DELAY_MS").ok().and_then(|v| v.parse().ok()) {
            std::thread::sleep(Duration::from_millis(ms));
        }
        let backup = if exists { Some(keep(&path, text.as_bytes()).map_err(|e| io("the config as it is can't be kept", e))?) } else { None };
        // Nobody else changed it meanwhile (an editor, by hand).
        let same = if exists { std::fs::read(&path).is_ok_and(|now| now == text.as_bytes()) } else { !path.exists() };
        if !same {
            backup.map(std::fs::remove_file);
            return refused("changed_meanwhile", "the config was changed while quis was changing it; try again");
        }
        std::fs::rename(&new, &path).map_err(|e| io("the config can't be replaced", e))?;
        Ok(backup)
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    let _ = std::fs::File::open(folder).and_then(|d| d.sync_all());
    Ok(Done { dirs: wanted, backup: done?, changed: true })
}

fn read(path: &Path) -> Result<String, Refused> {
    let cannot = |why: &str| refused("cannot_edit", format!("quis can't change {}: {why}", path.display()));
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() => cannot("it isn't a plain file"),
        Ok(m) if m.len() > MAX_CONFIG => cannot("it is over 1 MiB"),
        // SAFETY: geteuid has no preconditions.
        Ok(m) if m.uid() != unsafe { libc::geteuid() } => cannot("it belongs to another user"),
        Ok(_) => match std::fs::read(path).map(String::from_utf8) {
            Ok(Ok(text)) => Ok(text),
            Ok(Err(_)) => cannot("it isn't UTF-8"),
            Err(e) => cannot(&e.kind().to_string()),
        },
        Err(e) => cannot(&e.kind().to_string()),
    }
}

/// Keep the config's `text` as `<name>.bak-<date>`, for this user only: it holds their terms.
fn keep(path: &Path, text: &[u8]) -> std::io::Result<PathBuf> {
    let now: String = aam_activity::time::text(aam_activity::time::now()).chars().filter(char::is_ascii_digit).collect();
    let (mut file, backup) = create_beside(path, &format!("bak-{}-{}", &now[..8], &now[8..]))?;
    match file.write_all(text).and_then(|()| file.sync_all()) {
        Ok(()) => Ok(backup),
        Err(e) => {
            let _ = std::fs::remove_file(&backup);
            Err(e)
        }
    }
}

/// A new file `<name>.<ending>` beside `path`, 0600; with a number after it when there is one already.
/// Never a file that is there, nor through a link.
fn create_beside(path: &Path, ending: &str) -> std::io::Result<(std::fs::File, PathBuf)> {
    let name = format!("{}.{ending}", path.file_name().unwrap_or_default().to_string_lossy());
    for n in 0..100 {
        let new = path.with_file_name(if n == 0 { name.clone() } else { format!("{name}-{n}") });
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new) {
            Ok(file) => return Ok((file, new)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

/// Give `new` the rights of `old`, and what else the system keeps with a file (macOS: tags, access lists).
fn like(new: &std::fs::File, old: &std::fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    // SAFETY: both descriptors are open for the call, and no state is passed.
    if unsafe { libc::fcopyfile(old.as_raw_fd(), new.as_raw_fd(), std::ptr::null_mut(), libc::COPYFILE_SECURITY | libc::COPYFILE_XATTR) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    new.set_permissions(old.metadata()?.permissions())
}

/// Hold the config's folder against another `quis folder`; released when it is dropped.
fn lock(folder: &Path) -> Option<std::fs::File> {
    let dir = std::fs::File::open(folder).ok()?;
    let started = Instant::now();
    // SAFETY: the descriptor is open for as long as `dir` lives.
    while unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if started.elapsed() > LOCK_WAIT {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(dir)
}
