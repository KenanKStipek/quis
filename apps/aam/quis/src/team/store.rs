//! What quis keeps of a team, in `<config>/quis/team/` (`team.json`, `files`): what it joined, its key, the copy of the
//! team's guardrails, and the state of the reports. The folder is 0700 and each file 0600, this user's own. A link in the
//! folder's or a file's place, another owner, or rights with which others could write: nothing in it is believed or written,
//! and no prompt is sent. (Where others could only read, quis closes it again.) Every file is opened relative to the folder
//! that was checked.
//!
//! - A file is written beside its place and renamed: whoever reads sees the old one or the new one.
//! - One writer at a time holds the folder ([`Folder::hold`]); one program at a time syncs, and holds the key's file
//!   ([`Folder::sync_turn`]), so a command never waits for the network.
//! - `config.yaml` is never touched.
//! - Beside the folder an empty file says that there is one (`team.joined`): what takes the folder away without leaving the team
//!   is noticed, and the person hears of it.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aam_activity::time;
use aam_core::team::PiiKind;
use serde::{Deserialize, Serialize};

use super::document::{self, BadCopy, Document, InForceNow};
use super::report::DayReport;
use super::says::{self, Before, Say};

pub const JOINED: &str = "joined.json";
pub const KEY: &str = "key";
pub const COPY: &str = "guardrails.json";
pub const STATE: &str = "state.json";
/// Every file quis makes there.
pub const FILES: [&str; 4] = [JOINED, KEY, COPY, STATE];

const FORMAT: u64 = 1;
/// The most of a file that is read: a document of 2 MiB, escaped once more.
const MOST: u64 = 16 * 1024 * 1024;
/// How long another writer is waited for.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// How many ids of what was said are kept.
const MOST_SAID: usize = 8;

/// `joined.json`: this computer in its team, and what its person chose there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Joined {
    pub v: u64,
    pub computer_id: String,
    pub team: String,
    pub name: String,
    pub url: String,
    pub joined_on: String,
    /// The kinds this person turned off here.
    pub off: Vec<String>,
    /// Whether they let the team have numbers from here.
    pub numbers: bool,
}

impl Joined {
    pub fn new(computer_id: &str, team: &str, name: &str, url: &str, joined_on: &str) -> Joined {
        Joined { v: FORMAT, computer_id: computer_id.into(), team: team.into(), name: name.into(), url: url.into(), joined_on: joined_on.into(), off: Vec::new(), numbers: true }
    }

    pub fn off(&self) -> Vec<PiiKind> {
        says::kinds(&self.off)
    }

    fn is_whole(&self) -> bool {
        !self.team.is_empty() && time::parse_day(&self.joined_on).is_some() && crate::config::remote_url_ok(&self.url)
    }
}

/// A change that the person hasn't read yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unread {
    pub id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Before>,
    /// The same without the last change, and that one's version: it may be noted here and not be in force yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Before>,
    #[serde(default)]
    pub of: u64,
}

/// The next try after one that failed, or while one runs: every program here keeps to it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Try {
    pub next: String,
    #[serde(default)]
    pub tries: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub v: u64,
    #[serde(default)]
    pub heard_at: Option<String>,
    /// The day this computer showed that the team sees numbers.
    #[serde(default)]
    pub told_on: Option<String>,
    /// The last day that was reported.
    #[serde(default)]
    pub counted_through: Option<String>,
    /// The last report, word for word.
    #[serde(default)]
    pub last: Option<DayReport>,
    #[serde(default)]
    pub said: Vec<String>,
    #[serde(default)]
    pub changed: Option<Unread>,
    /// It was joined without a person's own yes (`--yes`), and none has read so since.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unasked: bool,
    /// Only while something is wrong, or a sync runs.
    #[serde(default, rename = "try", skip_serializing_if = "Option::is_none")]
    pub again: Option<Try>,
}

impl Default for State {
    fn default() -> State {
        State { v: FORMAT, heard_at: None, told_on: None, counted_through: None, last: None, said: Vec::new(), changed: None, unasked: false, again: None }
    }
}

impl State {
    /// What a person here hasn't read yet.
    pub fn to_say(&self, joined: Option<&Joined>, now: Option<&Document>) -> Vec<Say> {
        let change = self.changed.iter().map(|c| Say { id: c.id.clone(), text: c.text.clone() });
        let unasked = joined.filter(|_| self.unasked).map(|j| Say::joined(&j.name, &j.joined_on, &time::day(super::sync::now())));
        unasked.into_iter().chain(change).chain(self.numbers_unread(joined, now).then(Say::numbers)).collect()
    }

    /// The team asks for numbers, the person lets it, and nobody told them here yet.
    fn numbers_unread(&self, joined: Option<&Joined>, now: Option<&Document>) -> bool {
        self.told_on.is_none() && joined.is_some_and(|j| j.numbers) && now.is_some_and(|d| d.numbers)
    }

    /// `id` was shown. Whether that was still to be said.
    pub fn told(&mut self, id: &str, at: i64, joined: Option<&Joined>, now: Option<&Document>) -> bool {
        if id == says::NUMBERS_ID {
            let tells = self.numbers_unread(joined, now);
            if tells {
                self.told_on = Some(self.day_of(at, joined));
            }
            return tells;
        }
        if id == says::JOINED_ID {
            return std::mem::take(&mut self.unasked);
        }
        let was_unread = self.changed.take_if(|c| c.id == id).is_some();
        if was_unread {
            self.said.push(id.into());
            let over = self.said.len().saturating_sub(MOST_SAID);
            self.said.drain(..over);
        }
        was_unread
    }

    /// The day at `at`, by a clock that may have been set back: never before a day that is known to have come.
    fn day_of(&self, at: i64, joined: Option<&Joined>) -> String {
        let heard = self.heard_at.as_deref().and_then(time::parse).map(time::day);
        let known = [heard, joined.map(|j| j.joined_on.clone()), self.counted_through.clone()];
        known.into_iter().flatten().chain([time::day(at)]).max().unwrap_or_default()
    }
}

/// How this computer stands to a team.
#[derive(Clone)]
pub enum Standing {
    NoTeam,
    /// In a team whose guardrails hold here.
    Holds(Box<Here>),
    /// In a team, without a copy that holds: no prompt is sent. (`joined`: when that much can be read.)
    Refuses(BadCopy, Option<Box<Joined>>),
}

#[derive(Clone)]
pub struct Here {
    pub joined: Joined,
    pub now: InForceNow,
}

impl Standing {
    pub fn is_in_a_team(&self) -> bool {
        !matches!(self, Standing::NoTeam)
    }

    pub fn joined(&self) -> Option<&Joined> {
        match self {
            Standing::NoTeam => None,
            Standing::Holds(here) => Some(&here.joined),
            Standing::Refuses(_, joined) => joined.as_deref(),
        }
    }

    pub fn document(&self) -> Option<&Document> {
        if let Standing::Holds(here) = self { Some(&here.now.document) } else { None }
    }
}

/// Why something couldn't be written or deleted, for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotWritten(pub String);

impl From<std::io::Error> for NotWritten {
    fn from(e: std::io::Error) -> NotWritten {
        NotWritten(match e.raw_os_error() {
            Some(libc::ENOSPC | libc::EDQUOT | libc::EFBIG) => "the disk is full".into(),
            Some(libc::EROFS) => "the disk is read-only".into(),
            Some(libc::EACCES | libc::EPERM) => "this user may not write there".into(),
            Some(libc::ELOOP | libc::ENOTDIR) => "something else is in the folder's place".into(),
            _ => e.kind().to_string(),
        })
    }
}

fn own(meta: &std::fs::Metadata) -> bool {
    meta.uid() == me()
}

/// This user. (**Test seam, debug builds only:** `QUIS_TEST_UID` makes everything here another's.)
fn me() -> u32 {
    #[cfg(debug_assertions)]
    if let Some(uid) = std::env::var("QUIS_TEST_UID").ok().and_then(|v| v.parse().ok()) {
        return uid;
    }
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Whether `sudo` runs this quis: then its user isn't the person, and what it makes would shut the person out.
pub fn by_sudo() -> bool {
    // SAFETY: geteuid has no preconditions.
    is_sudos(unsafe { libc::geteuid() }, std::env::var_os("SUDO_USER").is_some())
}

/// Root alone, as in a container, is its own person.
pub(super) fn is_sudos(user: u32, by_somebody: bool) -> bool {
    user == 0 && by_somebody
}

/// What keeps quis from its folder, and how it is put right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InTheWay {
    /// Another user's.
    Anothers(PathBuf),
    /// This user's own, and closed even to them.
    Closed(PathBuf),
    /// In the folder's place: a link, or something else that is no folder.
    Link(PathBuf),
    NoFolder(PathBuf),
    /// Others could have written it.
    Open(PathBuf),
    /// Only `sudo` is.
    Sudo,
}

impl InTheWay {
    /// For a person: what it is and what to do, by one command each time.
    pub fn says(&self) -> String {
        const ANEW: &str = "Run quis team leave, then quis team join with a new code.";
        let word = |p: &Path| crate::config::shell_word(&p.to_string_lossy());
        match self {
            InTheWay::Anothers(p) => {
                let me = crate::config::passwd_name().unwrap_or_else(|| me().to_string());
                format!("{} belongs to another user of this computer, so quis can't use it. To make it yours, run this, then try again:\n    sudo chown -R {} {}\n", p.display(), crate::config::shell_word(&me), word(p))
            }
            InTheWay::Closed(p) => format!("{} is closed even to you, so quis can't use it. To open it, run this, then try again:\n    chmod u+rwx {}\n", p.display(), word(p)),
            InTheWay::Link(p) => format!("{} is a link, and quis doesn't follow one there. {ANEW}", p.display()),
            InTheWay::NoFolder(p) => format!("Something else is in the place of quis's folder for your team, {}. {ANEW}", p.display()),
            InTheWay::Open(p) => format!("Other users of this computer could have changed {}, so quis doesn't trust it. {ANEW}", p.display()),
            InTheWay::Sudo => "Run it as yourself, without sudo.".into(),
        }
    }
}

/// Said when a folder was left that others could have written, or without a key: the gate wasn't told.
pub const NOT_TOLD: &str = "quis couldn't tell our cloud, so your admin still sees this computer until they remove it.";

/// What tells one version of a file from another that took its place.
type Stamp = Option<(u64, i64, i64, u64)>;
/// The same of the folder and the two files that say what holds.
pub type Stamps = [Stamp; 3];

fn stamp(meta: &std::fs::Metadata) -> Stamp {
    Some((meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.len()))
}

/// The folder, opened.
struct Dir(File);

fn c(name: &str) -> std::io::Result<CString> {
    CString::new(name).map_err(|_| std::io::ErrorKind::InvalidInput.into())
}

fn open_at(dir: RawFd, name: &CString, flags: libc::c_int) -> std::io::Result<File> {
    // SAFETY: `name` is a NUL-terminated string that outlives the call; a non-negative answer is a new descriptor nobody
    // else owns.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o600) };
    if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
}

/// See that nobody else gets in. Where others could only read, that is taken away again; where they could write, nothing
/// there is believed.
fn close(file: &File) -> std::io::Result<()> {
    let meta = file.metadata()?;
    if !own(&meta) || meta.mode() & 0o022 != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    if meta.mode() & 0o077 == 0 { Ok(()) } else { file.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o700)) }
}

impl Dir {
    fn open(path: &Path) -> std::io::Result<Dir> {
        let name = CString::new(path.as_os_str().as_bytes())?;
        let dir = open_at(libc::AT_FDCWD, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        close(&dir)?;
        Ok(Dir(dir))
    }

    fn file(&self, name: &str) -> std::io::Result<File> {
        let file = open_at(self.0.as_raw_fd(), &c(name)?, libc::O_RDONLY)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(std::io::Error::from_raw_os_error(libc::EACCES));
        }
        close(&file)?;
        Ok(file)
    }

    /// The file's text; `Ok(None)`: there is none.
    fn read(&self, name: &str) -> std::io::Result<Option<String>> {
        let file = match self.file(name) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut text = String::new();
        file.take(MOST).read_to_string(&mut text)?;
        Ok(Some(text))
    }

    /// Put `text` at `name`, whole or not at all.
    fn write(&self, name: &str, text: &str) -> std::io::Result<()> {
        let new = format!(".{name}.new");
        self.remove(&new)?;
        let fd = self.0.as_raw_fd();
        let written = open_at(fd, &c(&new)?, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL).and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()
        });
        let (from, to) = (c(&new)?, c(name)?);
        // SAFETY: both names outlive the call.
        let renamed = written.and_then(|()| if unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
        if renamed.is_err() {
            let _ = self.remove(&new);
        }
        renamed
    }

    fn remove(&self, name: &str) -> std::io::Result<()> {
        let name = c(name)?;
        // SAFETY: `name` outlives the call.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        Some(std::io::Error::last_os_error()).filter(|e| e.kind() != std::io::ErrorKind::NotFound).map_or(Ok(()), Err)
    }

    fn state(&self) -> State {
        let read = self.read(STATE).ok().flatten().and_then(|t| serde_json::from_str::<State>(&t).ok());
        read.filter(|s| s.v == FORMAT).unwrap_or_default()
    }

    /// `Ok(None)`: this computer is in no team.
    fn joined(&self) -> Result<Option<Joined>, BadCopy> {
        let Some(text) = self.read(JOINED).map_err(|_| BadCopy::Bad)? else { return Ok(None) };
        let v = document::read_json(&text).ok_or(BadCopy::Bad)?;
        if v["v"].as_u64().is_some_and(|v| v > FORMAT) {
            return Err(BadCopy::NeedsUpdate);
        }
        serde_json::from_value::<Joined>(v).ok().filter(|j| j.v == FORMAT && j.is_whole()).map(Some).ok_or(BadCopy::Bad)
    }

    fn standing(&self) -> Standing {
        let joined = match self.joined() {
            Ok(None) => return Standing::NoTeam,
            Ok(Some(joined)) => joined,
            Err(why) => return Standing::Refuses(why, None),
        };
        let now = self.read(COPY).map_err(|_| BadCopy::Bad).and_then(|text| document::start(&joined.team, text.as_deref()));
        match now {
            Ok(now) => Standing::Holds(Box::new(Here { joined, now })),
            Err(why) => Standing::Refuses(why, Some(Box::new(joined))),
        }
    }
}

/// `team/`, by its path: opened anew for each piece of work.
#[derive(Debug, Clone)]
pub struct Folder {
    dir: PathBuf,
}

impl Folder {
    pub fn new(dir: PathBuf) -> Folder {
        Folder { dir }
    }

    /// This user's: beside quis's own settings, wherever `--config` or `QUIS_CONFIG` name others. `None` without a home.
    ///
    /// **Test seam (debug builds only):** never the one in the real home.
    pub fn of_this_user() -> Option<Folder> {
        let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let config = var("XDG_CONFIG_HOME").or_else(|| Some(var("HOME").or_else(crate::config::passwd_home)?.join(".config")))?;
        if cfg!(debug_assertions) && crate::config::passwd_home().is_some_and(|home| home.join(".config") == config) {
            return None;
        }
        Some(Folder::new(config.join("quis/team")))
    }

    /// Whether every program of this user's looks there: one that starts without `XDG_CONFIG_HOME` looks in `~/.config`.
    pub fn is_everybodys(&self) -> bool {
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(crate::config::passwd_home);
        let real = |p: PathBuf| p.ancestors().find_map(|up| Some(up.canonicalize().ok()?.join(p.strip_prefix(up).ok()?))).unwrap_or(p);
        home.is_some_and(|home| real(home.join(".config/quis/team")) == real(self.dir.clone()))
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Beside the folder, for as long as this computer is in a team.
    pub fn mark(&self) -> PathBuf {
        self.dir.with_extension("joined")
    }

    fn marked(&self) -> bool {
        self.mark().symlink_metadata().is_ok()
    }

    /// Why quis can't use its folder, if it is one of these. What is there is only looked at.
    pub fn in_the_way(&self) -> Option<InTheWay> {
        if by_sudo() {
            return Some(InTheWay::Sudo);
        }
        let meta = match std::fs::symlink_metadata(&self.dir) {
            Ok(meta) => meta,
            // It can't be seen, or not be made: by quis's folder or `.config`, whichever is there. Nothing further up is a
            // person's to change for quis.
            Err(_) => {
                let above = self.dir.ancestors().skip(1).take(2).find_map(|p| std::fs::metadata(p).ok().map(|m| (p, m)));
                return above.filter(|(p, m)| m.is_dir() && !p.is_symlink()).and_then(|(p, m)| match () {
                    () if !own(&m) => Some(InTheWay::Anothers(p.into())),
                    () if m.mode() & 0o700 != 0o700 => Some(InTheWay::Closed(p.into())),
                    () => None,
                });
            }
        };
        let open = |m: &std::fs::Metadata| m.mode() & 0o022 != 0;
        match () {
            () if meta.is_symlink() => Some(InTheWay::Link(self.dir.clone())),
            () if !own(&meta) => Some(InTheWay::Anothers(self.dir.clone())),
            () if !meta.is_dir() => Some(InTheWay::NoFolder(self.dir.clone())),
            () if open(&meta) => Some(InTheWay::Open(self.dir.clone())),
            () if meta.mode() & 0o700 != 0o700 => Some(InTheWay::Closed(self.dir.clone())),
            () => {
                let files = FILES.iter().map(|name| self.dir.join(name)).filter_map(|p| p.symlink_metadata().ok().map(|m| (p, m)));
                files.into_iter().find_map(|(p, m)| match () {
                    () if m.is_symlink() => Some(InTheWay::Link(p)),
                    () if !own(&m) || open(&m) => Some(InTheWay::Open(p)),
                    () if m.mode() & 0o400 == 0 => Some(InTheWay::Closed(p)),
                    () => None,
                })
            }
        }
    }

    /// Before the folder is left or joined anew: this user's own is closed to others and opened to them, and what stands in its
    /// place or in a file's goes, or is moved aside where it may hold something. What the person has to know of that.
    /// What others could have written goes first: it isn't believed from then on, and no key goes to an address in it.
    pub fn put_right(&self) -> Result<Vec<String>, NotWritten> {
        let mut left = Vec::new();
        let link = |path: &Path, left: &mut Vec<String>| {
            let to = std::fs::read_link(path).ok().map(|to| path.parent().unwrap_or(path).join(to)).filter(|to| to.exists());
            left.extend(to.map(|to| format!("There was a link at {}. What it led to is still there: {}. It may hold your team's words: delete it if you don't need it.", path.display(), to.display())));
        };
        let aside = |path: &Path, left: &mut Vec<String>| {
            let to = (1..).map(|n| format!("{}.aside{}", path.display(), if n == 1 { String::new() } else { format!("-{n}") })).map(PathBuf::from);
            let to = to.into_iter().find(|to| to.symlink_metadata().is_err()).unwrap_or_default();
            std::fs::rename(path, &to)?;
            left.push(format!("Something that isn't quis's was at {}. It is at {} now.", path.display(), to.display()));
            Ok::<_, std::io::Error>(())
        };
        let meta = match std::fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(left),
            meta => meta?,
        };
        if meta.is_symlink() {
            link(&self.dir, &mut left);
            std::fs::remove_file(&self.dir)?;
            return Ok(left);
        }
        if !own(&meta) {
            return Err(NotWritten("it belongs to another user".into()));
        }
        if !meta.is_dir() {
            aside(&self.dir, &mut left)?;
            return Ok(left);
        }
        let rights = |mode: u32| std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(mode));
        let open = meta.mode() & 0o022;
        if meta.mode() & 0o777 != 0o700 {
            rights(0o700 | open)?;
        }
        for path in FILES.map(|name| self.dir.join(name)) {
            match std::fs::symlink_metadata(&path) {
                // The link itself goes with the rest.
                Ok(m) if m.is_symlink() => link(&path, &mut left),
                Ok(m) if m.is_dir() => aside(&path, &mut left)?,
                _ => {}
            }
        }
        if open != 0 {
            for name in [JOINED, KEY] {
                std::fs::remove_file(self.dir.join(name)).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })?;
            }
            rights(0o700)?;
        }
        Ok(left)
    }

    /// Whether nothing at all is there.
    fn absent(&self) -> bool {
        std::fs::symlink_metadata(&self.dir).is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory))
    }

    fn missing(&self) -> bool {
        std::fs::symlink_metadata(self.dir.join(JOINED)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }

    /// How this computer stands, by the files as they are now.
    pub fn standing(&self) -> Standing {
        let once = || match Dir::open(&self.dir) {
            Ok(dir) => dir.standing(),
            // Whatever is in the way: without `joined.json` in it, it is no team's. But for what stands where the team's was.
            Err(_) if self.absent() || (self.missing() && !self.marked()) => Standing::NoTeam,
            Err(_) => Standing::Refuses(BadCopy::Bad, None),
        };
        let first = once();
        if !matches!(first, Standing::Refuses(..)) {
            return first;
        }
        // Another quis may be putting a new one in place right now.
        std::thread::sleep(Duration::from_millis(30));
        once()
    }

    pub fn state(&self) -> State {
        Dir::open(&self.dir).map(|d| d.state()).unwrap_or_default()
    }

    /// What changes when the standing may have.
    pub fn stamps(&self) -> Stamps {
        let of = |path: &Path| std::fs::symlink_metadata(path).ok().and_then(|m| stamp(&m));
        // Of the folder only its rights and which it is: its time changes with every write.
        let dir = std::fs::symlink_metadata(&self.dir).ok().map(|m| (m.ino(), i64::from(m.mode()), i64::from(m.uid()), 0));
        [dir, of(&self.dir.join(JOINED)), of(&self.dir.join(COPY))]
    }

    /// Hold the folder to change what is in it.
    pub fn hold(&self) -> Result<Held, NotWritten> {
        self.hold_for(LOCK_WAIT)
    }

    fn hold_for(&self, wait: Duration) -> Result<Held, NotWritten> {
        let started = Instant::now();
        loop {
            let dir = Dir::open(&self.dir)?;
            // SAFETY: the descriptor is open for as long as `dir` lives.
            if unsafe { libc::flock(dir.0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                // Somebody may have left the team and joined again meanwhile: then this folder is another's.
                let same = std::fs::symlink_metadata(&self.dir).is_ok_and(|now| dir.0.metadata().is_ok_and(|was| was.ino() == now.ino()));
                if same {
                    return Ok(Held { dir, path: self.dir.clone() });
                }
            }
            if started.elapsed() > wait {
                return Err(NotWritten("another quis is changing it".into()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The same, with the folder made if it isn't there.
    pub fn make(&self) -> Result<Held, NotWritten> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
        self.hold()
    }

    /// The one turn to sync, for as long as the answer lives.
    pub fn sync_turn(&self) -> Turn {
        let Ok(mut file) = Dir::open(&self.dir).and_then(|d| d.file(KEY)) else { return Turn::NoKey };
        // SAFETY: the descriptor is open for as long as `file` lives.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Turn::Anothers;
        }
        let mut key = String::new();
        let read = Read::by_ref(&mut file).take(1024).read_to_string(&mut key).is_ok();
        let key = key.trim().to_string();
        if read && key_ok(&key) { Turn::Mine(file, key) } else { Turn::NoKey }
    }

    /// Change the state. `None`: this computer is in no team and has nothing to say.
    pub fn change_state<T>(&self, change: impl FnOnce(&mut State, &Standing) -> T) -> Result<Option<T>, NotWritten> {
        self.sweep();
        if !self.dir.join(STATE).exists() && self.missing() {
            return Ok(None);
        }
        let held = self.hold()?;
        let mut state = held.dir.state();
        let before = state.clone();
        let standing = held.dir.standing();
        let out = change(&mut state, &standing);
        if matches!(standing, Standing::NoTeam) && state.changed.is_none() {
            // The last thing to say of a team that is gone was said.
            held.clear(None)?;
        } else if state != before {
            held.write_state(&state)?;
        }
        Ok(Some(out))
    }

    /// Delete all that quis keeps here, also what it still had to say: quis goes.
    pub fn remove(&self) {
        if let Some(held) = Some(self).filter(|f| f.dir.exists()).and_then(|f| f.hold().ok()) {
            let _ = held.clear(None);
        }
        let _ = std::fs::remove_file(self.mark());
    }

    /// Delete what is left of a team that this computer isn't in: a copy without `joined.json` is nobody's. Where nobody left the
    /// team here, that is kept for the person to read.
    pub fn sweep(&self) {
        let left = |name: &str| std::fs::symlink_metadata(self.dir.join(name)).is_ok();
        let lost = self.marked();
        if !self.missing() || !(lost || left(KEY) || left(COPY)) {
            return;
        }
        // Whoever joins right now holds the folder until `joined.json` is there.
        if let Ok(held) = if lost { self.make() } else { self.hold() } {
            if matches!(held.standing(), Standing::NoTeam) {
                let _ = held.clear(self.marked().then(Say::gone));
            }
        }
    }
}

/// Whose turn it is to sync ([`Folder::sync_turn`]).
pub enum Turn {
    /// This program's, while the file is open; and the key.
    Mine(File, String),
    Anothers,
    /// There is no key that can be read.
    NoKey,
}

/// A key as the gate makes one: what goes into a header.
pub fn key_ok(key: &str) -> bool {
    (16..=256).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
}

/// The folder, held: nobody else writes there until this is dropped.
pub struct Held {
    dir: Dir,
    path: PathBuf,
}

impl Held {
    pub fn standing(&self) -> Standing {
        self.dir.standing()
    }

    pub fn state(&self) -> State {
        self.dir.state()
    }

    pub fn key(&self) -> Option<String> {
        self.dir.read(KEY).ok().flatten().map(|k| k.trim().to_string()).filter(|k| key_ok(k))
    }

    pub fn write_state(&self, state: &State) -> Result<(), NotWritten> {
        Ok(self.dir.write(STATE, &line(state))?)
    }

    pub fn write_joined(&self, joined: &Joined) -> Result<(), NotWritten> {
        Ok(self.dir.write(JOINED, &line(joined))?)
    }

    pub fn write_copy(&self, text: &str) -> Result<(), NotWritten> {
        Ok(self.dir.write(COPY, text)?)
    }

    /// Everything of a team that was just joined; `joined.json`, which makes it one, comes last.
    pub fn write_all(&self, key: &str, copy: &str, state: &State, joined: &Joined) -> Result<(), NotWritten> {
        self.dir.write(KEY, key)?;
        self.write_copy(copy)?;
        self.write_state(state)?;
        self.write_joined(joined)?;
        self.mark();
        Ok(())
    }

    /// Note beside the folder that this computer is in a team. Without that only its loss isn't noticed.
    pub fn mark(&self) {
        let _ = std::fs::OpenOptions::new().write(true).create_new(true).open(Folder::new(self.path.clone()).mark());
    }

    /// Whether the folder takes a file as large as any here.
    pub fn takes_a_file(&self) -> Result<(), NotWritten> {
        const TRY: &str = ".try";
        let written = self.dir.write(TRY, &" ".repeat(4096));
        let _ = self.dir.remove(TRY);
        Ok(written?)
    }

    /// Delete what quis has of the team: first what makes it one, so that what a crash leaves behind is nobody's. `notice`: what
    /// the person still has to read. The folder goes with it when nothing else is in it.
    pub fn clear(self, notice: Option<Say>) -> Result<(), NotWritten> {
        let unmark = || drop(std::fs::remove_file(Folder::new(self.path.clone()).mark()));
        // First where nobody has to hear of it, last where they do: a crash between the two loses no notice, and makes none up.
        if notice.is_none() {
            unmark();
        }
        let mut failed = None;
        for name in FILES {
            for name in [name.to_string(), format!(".{name}.new")] {
                if let Err(e) = self.dir.remove(&name) {
                    failed.get_or_insert(e);
                }
            }
        }
        if let Some(e) = failed {
            return Err(e.into());
        }
        if let Some(say) = notice {
            self.write_state(&State { changed: Some(Unread { id: say.id, text: say.text, before: None, until: None, of: 0 }), ..State::default() })?;
            unmark();
            return Ok(());
        }
        let _ = std::fs::remove_dir(&self.path);
        Ok(())
    }
}

fn line<T: Serialize>(value: &T) -> String {
    format!("{}\n", serde_json::to_string(value).unwrap_or_default())
}
