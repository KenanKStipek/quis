//! The folder as the recorder writes it, on Unix: folders 0700 and files 0600, this user's own. A link
//! in a folder's or a file's place, another owner or wider rights: nothing is written there. The same
//! holds for quis's own folder that this one is in ([`OWN`]), which others may read. Every file is
//! opened relative to the folder that was checked, so nothing swapped in between is followed.
//!
//! Every failure is the same to the caller: not written.

use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::book::Line;
use crate::{format, time};

/// The recorder's folder: the path only, opened anew for each piece of work (it may be cleared).
#[derive(Debug, Clone)]
pub struct Files {
    dir: PathBuf,
}

/// A folder that was opened and checked.
struct Dir(File);

/// The names of quis's own folder, which holds this one ([`super::default_dir`]).
const OWN: [&str; 2] = ["app.archangelmichael", "quis"];

fn c(name: &str) -> Option<CString> {
    CString::new(name).ok()
}

/// This user's own, and closed to everyone else.
pub(super) fn private(meta: &std::fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
}

fn open_at(dir: RawFd, name: &CString, flags: libc::c_int) -> Option<File> {
    // SAFETY: `name` is a NUL-terminated string that outlives the call; a non-negative answer is a new
    // descriptor nobody else owns.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o600) };
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

impl Dir {
    fn checked(file: File) -> Option<Dir> {
        let meta = file.metadata().ok()?;
        (meta.is_dir() && private(&meta)).then_some(Dir(file))
    }

    fn at(path: &Path) -> Option<Dir> {
        let name = CString::new(path.as_os_str().as_bytes()).ok()?;
        Dir::checked(open_at(libc::AT_FDCWD, &name, libc::O_RDONLY | libc::O_DIRECTORY)?)
    }

    /// A folder of this user's with none of the rights in `without`, by itself and not through a link.
    fn of_this_user(path: &Path, without: u32) -> Option<Dir> {
        let name = CString::new(path.as_os_str().as_bytes()).ok()?;
        let file = open_at(libc::AT_FDCWD, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        // SAFETY: geteuid has no preconditions.
        let own = file.metadata().is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & without == 0);
        own.then_some(Dir(file))
    }

    /// The folder `name` in this one, made if it isn't there; and whether it was made now.
    fn folder(&self, name: &str) -> Option<(Dir, bool)> {
        let name = c(name)?;
        let fd = self.0.as_raw_fd();
        // SAFETY: `name` outlives the call.
        let made = unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) } == 0;
        Some((Dir::checked(open_at(fd, &name, libc::O_RDONLY | libc::O_DIRECTORY)?)?, made))
    }

    /// A plain file of this user's in this folder, with one name only.
    fn file(&self, name: &CString, flags: libc::c_int) -> Option<File> {
        // macOS answers "no such file" to one of two processes that make the same file at once.
        let file = (0..8).find_map(|_| open_at(self.0.as_raw_fd(), name, flags))?;
        let meta = file.metadata().ok()?;
        (meta.is_file() && meta.nlink() == 1 && private(&meta)).then_some(file)
    }

    fn remove(&self, name: &CString) -> bool {
        // SAFETY: `name` outlives the call.
        unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) == 0 }
    }

    /// Remove `name` with all that is in it; `path` is this folder's, and is only listed. A link goes itself,
    /// never what it points to, also when something is swapped in meanwhile: each folder is opened from the
    /// one it is in.
    fn remove_all(&self, path: &Path, name: &str) -> bool {
        let Some(at) = c(name) else { return false };
        if self.remove(&at) {
            return true;
        }
        if let Some(dir) = open_at(self.0.as_raw_fd(), &at, libc::O_RDONLY | libc::O_DIRECTORY).map(Dir) {
            let path = path.join(name);
            for name in names(&path) {
                dir.remove_all(&path, &name);
            }
        }
        // SAFETY: `at` outlives the call.
        unsafe { libc::unlinkat(self.0.as_raw_fd(), at.as_ptr(), libc::AT_REMOVEDIR) == 0 }
    }
}

/// Mark the folder as not to be backed up, as `tmutil addexclusion` does, unless it is: a copy in Time
/// Machine would outlast the 30 days. Best effort, and other backup programs may not heed it.
#[cfg(target_os = "macos")]
fn keep_out_of_backups(dir: &Dir) {
    const NAME: &std::ffi::CStr = c"com.apple.metadata:com_apple_backup_excludeItem";
    // A binary property list of the one string "com.apple.backupd".
    const VALUE: &[u8] = b"bplist00\x5f\x10\x11com.apple.backupd\x08\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";
    let fd = dir.0.as_raw_fd();
    // SAFETY: the descriptor is open, the name is NUL-terminated, and the value is read for its length.
    unsafe {
        if libc::fgetxattr(fd, NAME.as_ptr(), std::ptr::null_mut(), 0, 0, 0) < 0 {
            libc::fsetxattr(fd, NAME.as_ptr(), VALUE.as_ptr().cast(), VALUE.len(), 0, 0);
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn keep_out_of_backups(_dir: &Dir) {}

/// The names in a folder.
fn names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).map(|d| d.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()).unwrap_or_default()
}

impl Files {
    pub fn new(dir: &Path) -> Files {
        Files { dir: dir.to_path_buf() }
    }

    /// Whether quis's own folder, if this one is in it, may be gone through: it is one of this user's
    /// that nobody else writes to, or isn't there yet.
    fn may_enter(&self) -> bool {
        match self.dir.parent().filter(|p| p.file_name().is_some_and(|n| OWN.iter().any(|own| n == *own))) {
            Some(own) if std::fs::symlink_metadata(own).is_ok() => Dir::of_this_user(own, 0o022).is_some(),
            _ => true,
        }
    }

    /// The folder, if it is there and this user's, whatever its rights: what is over is deleted also where
    /// somebody has opened it to others, and nothing is written any more.
    fn there(&self) -> Option<Dir> {
        if self.may_enter() { Dir::of_this_user(&self.dir, 0) } else { None }
    }

    /// The folder `name` in it, the same.
    fn within(&self, name: &str) -> Option<Dir> {
        self.there().and_then(|_| Dir::of_this_user(&self.dir.join(name), 0))
    }

    /// The folder, made now if it isn't there, with what leads to it, closed to others.
    fn root(&self) -> Option<Dir> {
        if !self.may_enter() {
            return None;
        }
        Dir::at(&self.dir).or_else(|| {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir).ok()?;
            Dir::at(&self.dir).inspect(keep_out_of_backups)
        })
    }

    /// Append `lines` to the process's file of each line's day, each in one write. Returns whether a
    /// day began (its folder was made).
    pub fn append(&self, stem: &str, lines: &[Line]) -> Option<bool> {
        let (days, _) = self.root()?.folder("days")?;
        let name = c(&format!("{stem}.jsonl"))?;
        let mut began = false;
        for of_day in lines.chunk_by(|a, b| a.day == b.day) {
            let (day, made) = days.folder(&of_day[0].day)?;
            began |= made;
            let mut file = day.file(&name, libc::O_RDWR | libc::O_APPEND | libc::O_CREAT)?;
            // A line cut short by a full disk or a crash: the next one begins on a line of its own.
            let len = file.metadata().ok()?.len();
            let mut last = *b"\n";
            if len > 0 && file.read_exact_at(&mut last, len - 1).is_ok() && last != *b"\n" {
                file.write_all(b"\n").ok()?;
            }
            for line in of_day {
                let text = line.text.as_bytes();
                // Short: the disk is full. The rest of this batch isn't written.
                if file.write(text).ok()? != text.len() {
                    return None;
                }
            }
        }
        Some(began)
    }

    /// Replace the process's live file, whole or not at all.
    pub fn show(&self, stem: &str, content: &str) -> Option<()> {
        let (live, _) = self.root()?.folder("live")?;
        let (new, name) = (c(&format!("{stem}.tmp"))?, c(&format!("{stem}.json"))?);
        live.remove(&new);
        let written = live.file(&new, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL).and_then(|mut f| f.write_all(content.as_bytes()).ok());
        let fd = live.0.as_raw_fd();
        // SAFETY: both names outlive the call.
        if written.is_none() || unsafe { libc::renameat(fd, new.as_ptr(), fd, name.as_ptr()) } != 0 {
            live.remove(&new);
            return None;
        }
        Some(())
    }

    /// Remove the process's live file, even from a folder that has been opened to others since.
    pub fn hide(&self, stem: &str) {
        if let Some((live, name)) = self.within("live").zip(c(&format!("{stem}.json"))) {
            live.remove(&name);
        }
    }

    /// Delete the days that are over ([`format::day_goes`]) and the live files of processes that ended.
    pub fn sweep(&self, now: i64) {
        // One that something else made (pi can't mark it) is marked at the next start.
        self.there().iter().for_each(keep_out_of_backups);
        let today = time::day(now);
        self.delete_days(&|name| format::day_goes(name, &today));
        self.delete_live(&|pid, start| !super::runs(pid, start));
    }

    /// Delete every day, and the live files of processes that ended (a running session's says whether
    /// it is protected). Returns how many days went, and whether none is left.
    pub fn clear(&self) -> (usize, bool) {
        let gone = self.delete_days(&|name| time::parse_day(name).is_some());
        self.delete_live(&|pid, start| !super::runs(pid, start));
        let left = names(&self.dir.join("days")).iter().any(|name| time::parse_day(name).is_some());
        (gone, !left)
    }

    /// Counting is turned off: what is there goes ([`Files::clear`]), and the folders with it when
    /// nothing else is in them.
    pub fn forget(&self) {
        if self.there().is_none() {
            return;
        }
        self.clear();
        for dir in [self.dir.join("days"), self.dir.join("live"), self.dir.clone()] {
            // Only an empty folder goes, and never a link.
            let _ = std::fs::remove_dir(dir);
        }
    }

    fn delete_days(&self, goes: &dyn Fn(&str) -> bool) -> usize {
        let Some(days) = self.within("days") else { return 0 };
        let path = self.dir.join("days");
        names(&path).iter().filter(|name| goes(name) && days.remove_all(&path, name)).count()
    }

    fn delete_live(&self, goes: &dyn Fn(u32, i64) -> bool) {
        let Some(live) = self.within("live") else { return };
        for name in names(&self.dir.join("live")) {
            let process = format::parse_stem(&name, ".json").or_else(|| format::parse_stem(&name, ".tmp"));
            if process.is_some_and(|(pid, start)| goes(pid, start)) {
                if let Some(name) = c(&name) {
                    live.remove(&name);
                }
            }
        }
    }
}
