//! Files as they were: kept before a change, put back exactly after it.
//!
//! A file is kept once, by its content, in a private folder beside the record. Putting it back writes the
//! same bytes, rights and time, through a link where there was one. A file somebody changed since is left
//! alone, unless what differs is only what the change under way left behind.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The largest file kept: settings files are small, and a program is at most a few dozen megabytes.
const MOST: u64 = 512 * 1024 * 1024;

pub fn sha256(bytes: &[u8]) -> String {
    crate::sealed::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// A file before a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    pub path: PathBuf,
    /// `None`: there was no file.
    pub before: Option<Was>,
    /// The SHA-256 of what quis itself wrote there, where it did: a file that is still that is quis's. A
    /// tool's own command may have been overtaken by the person, so its files are compared by what they say.
    #[serde(default)]
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Was {
    pub sha256: String,
    pub mode: u32,
    /// When it was last changed, in nanoseconds since 1970; 0 when that isn't known.
    pub changed: u64,
    /// How many names it had, and which extended attributes: a tool that replaces it takes them away.
    #[serde(default)]
    pub links: u64,
    #[serde(default)]
    pub attributes: Vec<String>,
}

/// Whether what is in a file now (first) differs from before (`None`: there was no file) only by what the
/// change under way left behind.
pub type Leftover<'a> = dyn Fn(&[u8], Option<&[u8]>) -> bool + 'a;

/// What became of a file that was to be put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// As it was, to the byte (or gone, when there was none).
    Back,
    /// It already was.
    Same,
    /// Changed since by somebody else: left alone.
    Left,
}

/// Why a file can't be kept or put back.
fn cannot(what: &str, path: &Path, e: &std::io::Error) -> String {
    let why = match e.raw_os_error() {
        Some(libc::ENOSPC) | Some(libc::EDQUOT) => "the disk is full".to_string(),
        Some(libc::EROFS) => "the disk is read-only".to_string(),
        _ => match e.kind() {
            std::io::ErrorKind::PermissionDenied => "this user may not".to_string(),
            kind => kind.to_string(),
        },
    };
    format!("can't {what} {} ({why})", path.display())
}

/// The file's content, or `None` when there is none. A link is followed; anything but a file is an error.
pub fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MOST => std::fs::read(path).map(Some).map_err(|e| cannot("read", path, &e)),
        Ok(m) if m.is_file() => Err(format!("{} is too large", path.display())),
        Ok(_) => Err(format!("{} is not a file", path.display())),
        // A link to nothing is somebody's file all the same: never taken for "there is none".
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.symlink_metadata().is_err() => Ok(None),
        Err(e) => Err(cannot("read", path, &e)),
    }
}

/// A folder only this user can open, made if it isn't there.
pub fn private_dir(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| cannot("make", dir, &e))
}

/// Write `bytes` at `path` in one step: whoever reads it sees the old file or the new one, never half of
/// one. Through a link, where `path` is one.
pub fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let real = match path.symlink_metadata() {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(path).map_err(|e| cannot("write", path, &e))?,
        _ => path.to_path_buf(),
    };
    replace(&real, bytes, mode & 0o7777).map_err(|e| cannot("write", path, &e))
}

/// Put `bytes` at `path`, which is no link. A file with a second name (a hard link) is written in place, so
/// that both names stay one file; any other appears whole or not at all, with the attributes and the access
/// list of the one it replaces.
pub(crate) fn replace(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let there = std::fs::symlink_metadata(path).ok().filter(|m| m.is_file());
    let in_place = || {
        if there.as_ref().is_some_and(|m| m.mode() & 0o200 == 0) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o200))?;
        }
        let mut f = std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
        f.write_all(bytes)?;
        f.set_len(bytes.len() as u64)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()
    };
    if there.as_ref().is_some_and(|m| m.nlink() > 1) {
        return in_place();
    }
    let dir = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let new = dir.join(format!(".{name}.quis-{}", std::process::id()));
    let _ = std::fs::remove_file(&new);
    let old = std::fs::File::open(path).ok().filter(|_| there.is_some());
    let written: std::io::Result<std::fs::File> = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
        f.write_all(bytes)?;
        old.iter().for_each(|old| attributes::copy(old, &f));
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        Ok(f)
    })();
    let renamed: std::io::Result<()> = written.and_then(|f| {
        std::fs::rename(&new, path)?;
        // Its access list last: one that forbids to delete it would keep the new file from its place.
        old.iter().for_each(|old| attributes::copy_access_list(old, &f));
        Ok(())
    });
    let Err(e) = renamed else { return Ok(()) };
    let made = new.symlink_metadata().is_ok();
    let _ = std::fs::remove_file(&new);
    // The folder takes a new file, and this one may not give way: it is written as it lies.
    if made && there.is_some() && e.kind() == std::io::ErrorKind::PermissionDenied { in_place() } else { Err(e) }
}

/// What a file has beside its bytes, its rights and its time. Best effort: a disk may know none of it.
mod attributes {
    use std::os::fd::AsRawFd;
    /// Give `to` the extended attributes of `from`.
    #[cfg(target_os = "macos")]
    pub fn copy(from: &std::fs::File, to: &std::fs::File) {
        // SAFETY: both descriptors are open, and no state is asked for.
        unsafe { libc::fcopyfile(from.as_raw_fd(), to.as_raw_fd(), std::ptr::null_mut(), libc::COPYFILE_XATTR) };
    }

    #[cfg(target_os = "macos")]
    pub fn copy_access_list(from: &std::fs::File, to: &std::fs::File) {
        // SAFETY: as above.
        unsafe { libc::fcopyfile(from.as_raw_fd(), to.as_raw_fd(), std::ptr::null_mut(), libc::COPYFILE_ACL) };
    }

    #[cfg(not(target_os = "macos"))]
    pub fn copy(from: &std::fs::File, to: &std::fs::File) {
        for name in names(from) {
            let Ok(name) = std::ffi::CString::new(name) else { continue };
            // SAFETY: the descriptors are open, the name ends in NUL, and the buffers are as long as said.
            unsafe {
                let len = libc::fgetxattr(from.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0);
                let mut value = vec![0u8; usize::try_from(len).unwrap_or(0)];
                if len >= 0 && libc::fgetxattr(from.as_raw_fd(), name.as_ptr(), value.as_mut_ptr().cast(), value.len()) == len {
                    libc::fsetxattr(to.as_raw_fd(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0);
                }
            }
        }
    }

    /// An access list is one of the attributes there.
    #[cfg(not(target_os = "macos"))]
    pub fn copy_access_list(_: &std::fs::File, _: &std::fs::File) {}

    /// The names of a file's extended attributes. (An access list is one of them on Linux.)
    pub fn names(file: &std::fs::File) -> Vec<String> {
        let list = |buf: *mut libc::c_char, len: usize| {
            // SAFETY: the descriptor is open, and the buffer is as long as said.
            #[cfg(target_os = "macos")]
            return unsafe { libc::flistxattr(file.as_raw_fd(), buf, len, 0) };
            #[cfg(not(target_os = "macos"))]
            return unsafe { libc::flistxattr(file.as_raw_fd(), buf, len) };
        };
        let mut buf = vec![0u8; usize::try_from(list(std::ptr::null_mut(), 0)).unwrap_or(0)];
        let n = usize::try_from(list(buf.as_mut_ptr().cast(), buf.len())).unwrap_or(0);
        buf[..n.min(buf.len())].split(|b| *b == 0).filter(|n| !n.is_empty()).map(|n| String::from_utf8_lossy(n).into_owned()).collect()
    }
}

/// What a tool's own write took from a file, that putting its bytes back can't bring: for a person.
pub fn lost(kept: &Kept) -> Option<String> {
    let was = kept.before.as_ref()?;
    let links = std::fs::metadata(&kept.path).ok()?.nlink();
    let names = std::fs::File::open(&kept.path).map(|f| attributes::names(&f)).unwrap_or_default();
    let gone: Vec<&str> = was.attributes.iter().filter(|a| !names.contains(a)).map(String::as_str).collect();
    let mut said = Vec::new();
    if was.links > 1 && links < was.links {
        said.push("a second name (a hard link; that one holds the content from before)".to_string());
    }
    if !gone.is_empty() {
        said.push(format!("the attributes {}", gone.join(", ")));
    }
    (!said.is_empty()).then(|| format!("the tool's own command replaced this file, and with it went {}", said.join(" and ")))
}

/// Write a file that is there, with the rights it has.
pub fn rewrite(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mode = std::fs::metadata(path).map_or(0o600, |m| m.mode() & 0o7777);
    write(path, bytes, mode)
}

/// Where kept content lies: one private file per content, named by its SHA-256.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Store {
        Store { dir }
    }

    /// Keep `path` as it is now.
    pub fn keep(&self, path: &Path) -> Result<Kept, String> {
        let Some(bytes) = read(path)? else {
            return Ok(Kept { path: path.to_path_buf(), before: None, after: None });
        };
        let meta = std::fs::metadata(path).map_err(|e| cannot("read", path, &e))?;
        // macOS marks what a program wrote by itself; that is nobody's.
        let attributes = std::fs::File::open(path).map(|f| attributes::names(&f)).unwrap_or_default().into_iter().filter(|n| n != "com.apple.provenance").collect();
        let was = Was { sha256: self.put_in(&bytes)?, mode: meta.mode() & 0o7777, changed: nanos(meta.modified().ok()), links: meta.nlink(), attributes };
        Ok(Kept { path: path.to_path_buf(), before: Some(was), after: None })
    }

    /// Keep `bytes`: their name.
    pub fn put_in(&self, bytes: &[u8]) -> Result<String, String> {
        private_dir(&self.dir)?;
        let sha256 = sha256(bytes);
        if self.content(&sha256).is_err() {
            write(&self.dir.join(&sha256), bytes, 0o600)?;
        }
        Ok(sha256)
    }

    /// Kept content, checked: a file that is not what was kept is never put anywhere.
    pub fn content(&self, sha256: &str) -> Result<Vec<u8>, String> {
        let path = self.dir.join(sha256);
        let bytes = read(&path)?.ok_or_else(|| format!("the kept file {} is gone", path.display()))?;
        if self::sha256(&bytes) != sha256 {
            return Err(format!("the kept file {} is damaged", path.display()));
        }
        Ok(bytes)
    }

    /// Put a kept file back as it was.
    pub fn put_back(&self, kept: &Kept, leftover: &Leftover) -> Result<Put, String> {
        let now = read(&kept.path)?;
        let before = kept.before.as_ref().map(|was| self.content(&was.sha256)).transpose()?;
        let (now, was) = match (now, &before) {
            (None, None) => return Ok(Put::Same),
            // Somebody deleted it: theirs to decide.
            (None, Some(_)) => return Ok(Put::Left),
            (Some(now), Some(before)) if now == *before => return self.touch(kept),
            (Some(now), _) => (now, before),
        };
        let ours = kept.after.as_deref() == Some(sha256(&now).as_str());
        if !ours && !leftover(&now, was.as_deref()) {
            return Ok(Put::Left);
        }
        match (was, &kept.before) {
            (Some(bytes), Some(meta)) => {
                write(&kept.path, &bytes, meta.mode)?;
                self.touch(kept)?;
            }
            _ => std::fs::remove_file(&kept.path).map_err(|e| cannot("remove", &kept.path, &e))?,
        }
        Ok(Put::Back)
    }

    /// The rights and the time of a file whose content is as it was.
    fn touch(&self, kept: &Kept) -> Result<Put, String> {
        let Some(was) = &kept.before else { return Ok(Put::Same) };
        let meta = std::fs::metadata(&kept.path).map_err(|e| cannot("read", &kept.path, &e))?;
        if meta.mode() & 0o7777 != was.mode {
            std::fs::set_permissions(&kept.path, std::fs::Permissions::from_mode(was.mode)).map_err(|e| cannot("change", &kept.path, &e))?;
        }
        if nanos(meta.modified().ok()) != was.changed {
            set_time(&kept.path, was.changed);
        }
        Ok(Put::Same)
    }

    /// Delete kept content that nothing in `used` names. What isn't named as kept content stays.
    pub fn sweep(&self, used: &std::collections::BTreeSet<String>) {
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) && !used.contains(&name) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Best effort: a file with the wrong time is still the right file.
fn set_time(path: &Path, nanos: u64) {
    if nanos > 0 {
        let _ = std::fs::File::open(path).and_then(|f| f.set_modified(UNIX_EPOCH + Duration::from_nanos(nanos)));
    }
}

fn nanos(t: Option<SystemTime>) -> u64 {
    t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64)
}

/// A name for exactly the files below a folder: their paths and what is in them. `None`: there is none.
pub fn digest_of_folder(dir: &Path) -> Option<String> {
    fn walk(root: &Path, dir: &Path, list: &mut Vec<String>) -> Option<()> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                walk(root, &path, list)?;
            } else {
                let name = path.strip_prefix(root).unwrap_or(&path).display().to_string();
                list.push(format!("{name}\0{}", read(&path).ok().flatten().map_or("?".into(), |b| sha256(&b))));
            }
        }
        Some(())
    }
    let mut list = Vec::new();
    walk(dir, dir, &mut list)?;
    list.sort();
    Some(sha256(list.join("\n").as_bytes()))
}

/// The folders on the way to each of `paths` that aren't there yet: a change makes them, and undoing it
/// removes those that are empty again.
pub fn missing_dirs<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Vec<PathBuf> {
    let mut missing: Vec<PathBuf> =
        paths.into_iter().flat_map(|p| p.ancestors().take_while(|d| d.symlink_metadata().is_err()).map(Path::to_path_buf).collect::<Vec<_>>()).collect();
    missing.sort();
    missing.dedup();
    missing
}

/// Remove those of `dirs` that are empty, deepest first. A folder with anything in it stays.
pub fn remove_empty(dirs: &[PathBuf]) {
    let mut dirs = dirs.to_vec();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for dir in dirs {
        // A Finder window leaves this behind; nobody put it there.
        let only_ds_store = std::fs::read_dir(&dir).is_ok_and(|mut entries| entries.all(|e| e.is_ok_and(|e| e.file_name() == ".DS_Store")));
        if only_ds_store {
            let _ = std::fs::remove_file(dir.join(".DS_Store"));
        }
        let _ = std::fs::remove_dir(&dir);
    }
}

/// A path as a person writes it: `~/…` inside the home folder.
pub fn show(home: &Path, path: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never(_: &[u8], _: Option<&[u8]>) -> bool {
        false
    }

    struct Place {
        dir: tempfile::TempDir,
        store: Store,
    }

    fn place() -> Place {
        let dir = tempfile::tempdir().unwrap();
        Place { store: Store::new(dir.path().join("kept")), dir }
    }

    impl Place {
        fn file(&self, text: &str, mode: u32) -> PathBuf {
            let path = self.dir.path().join("a file.json");
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    fn state(path: &Path) -> (String, u32, SystemTime) {
        let m = std::fs::metadata(path).unwrap();
        (std::fs::read_to_string(path).unwrap(), m.mode() & 0o7777, m.modified().unwrap())
    }

    #[test]
    fn a_file_comes_back_to_the_byte_with_its_rights_and_time() {
        let p = place();
        for mode in [0o644, 0o600, 0o444, 0o755] {
            let path = p.file("{ \"a\":1 }\r\n", mode);
            std::fs::File::open(&path).unwrap().set_modified(UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789)).unwrap();
            let before = state(&path);
            let mut kept = p.store.keep(&path).unwrap();
            write(&path, b"changed by setup", 0o600).unwrap();
            kept.after = Some(sha256(b"changed by setup"));
            assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Back));
            assert_eq!(state(&path), before);
            assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Same), "twice is once");
        }
        // Only its rights were changed.
        let path = p.file("same", 0o644);
        let kept = p.store.keep(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Same));
        assert_eq!(state(&path).1, 0o644);
    }

    #[test]
    fn what_was_not_there_goes_away_again() {
        let p = place();
        let path = p.dir.path().join("new.json");
        let mut kept = p.store.keep(&path).unwrap();
        assert_eq!(kept.before, None);
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Same));
        std::fs::write(&path, "{}").unwrap();
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Left), "somebody else's");
        assert_eq!(p.store.put_back(&kept, &|now, before| now == b"{}" && before.is_none()), Ok(Put::Back));
        assert!(!path.exists());
        std::fs::write(&path, "ours").unwrap();
        kept.after = Some(sha256(b"ours"));
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Back));
        assert!(!path.exists());
    }

    #[test]
    fn a_file_somebody_changed_since_is_left_alone() {
        let p = place();
        let path = p.file("mine", 0o644);
        let mut kept = p.store.keep(&path).unwrap();
        kept.after = Some(sha256(b"setup's"));
        std::fs::write(&path, "setup's, then edited by hand").unwrap();
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Left));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "setup's, then edited by hand");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Left), "deleted: theirs to decide");
        assert!(!path.exists());
    }

    #[test]
    fn a_link_stays_a_link_and_a_damaged_copy_is_never_used() {
        let p = place();
        let real = p.file("dotfile", 0o640);
        let link = p.dir.path().join("settings.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut kept = p.store.keep(&link).unwrap();
        write(&link, b"setup's", 0o600).unwrap();
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "setup's");
        kept.after = Some(sha256(b"setup's"));
        // The copy was changed: nothing is written.
        let copy = p.dir.path().join("kept").join(&kept.before.as_ref().unwrap().sha256);
        assert_eq!(std::fs::metadata(&copy).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.dir.path().join("kept")).unwrap().mode() & 0o777, 0o700);
        std::fs::write(&copy, "tampered").unwrap();
        assert!(p.store.put_back(&kept, &never).unwrap_err().contains("is damaged"));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "setup's");
        // Keeping it again mends the copy.
        std::fs::write(&real, "dotfile").unwrap();
        p.store.keep(&link).unwrap();
        std::fs::write(&real, "setup's").unwrap();
        assert_eq!(p.store.put_back(&kept, &never), Ok(Put::Back));
        assert_eq!(state(&real).0, "dotfile");
        assert_eq!(state(&real).1, 0o640);
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        // A link to nothing is not "no file".
        std::fs::remove_file(&real).unwrap();
        assert!(p.store.keep(&link).is_err());
    }

    #[test]
    fn a_second_name_and_attributes_stay() {
        let p = place();
        let path = p.file("mine", 0o444);
        let second = p.dir.path().join("second name");
        std::fs::hard_link(&path, &second).unwrap();
        write(&path, b"longer than before", 0o600).unwrap();
        assert_eq!(std::fs::read(&second).unwrap(), b"longer than before");
        write(&path, b"short", 0o444).unwrap();
        assert_eq!((std::fs::read(&second).unwrap(), state(&path).1), (b"short".to_vec(), 0o444));
        // One name: replaced whole, with what it had beside its bytes. (A disk may know no attributes.)
        std::fs::remove_file(&second).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let name = if cfg!(target_os = "macos") { "com.example.mine" } else { "user.mine" };
        let tool = if cfg!(target_os = "macos") { ("xattr", vec!["-w", name, "yes"]) } else { ("setfattr", vec!["-n", name, "-v", "yes"]) };
        if std::process::Command::new(tool.0).args(tool.1).arg(&path).status().is_ok_and(|s| s.success()) {
            write(&path, b"other", 0o600).unwrap();
            assert!(attributes::names(&std::fs::File::open(&path).unwrap()).contains(&name.to_string()));
            // A tool that replaces it by a new file takes them: that is told.
            let kept = p.store.keep(&path).unwrap();
            assert_eq!(lost(&kept), None);
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, "other").unwrap();
            assert!(lost(&kept).unwrap().contains(name));
        }
    }

    /// An access list that forbids to delete the file forbids to put another in its place: it is written as it
    /// lies, and keeps its list.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_file_that_may_not_be_deleted_is_written_in_place() {
        let p = place();
        let path = p.file("longer than what comes", 0o640);
        let acl = |args: &[&str]| assert!(std::process::Command::new("/bin/chmod").args(args).arg(&path).status().unwrap().success());
        let listed = || String::from_utf8(std::process::Command::new("/bin/ls").arg("-le").arg(&path).output().unwrap().stdout).unwrap();
        acl(&["+a", "everyone deny delete"]);
        let kept = p.store.keep(&path).unwrap();
        write(&path, b"short", 0o640).unwrap();
        assert!(state(&path).0 == "short" && listed().contains("deny delete"), "{}", listed());
        assert_eq!(p.store.put_back(&kept, &|_, _| true), Ok(Put::Back));
        assert_eq!((state(&path).0.as_str(), state(&path).1), ("longer than what comes", 0o640));
        let left = std::fs::read_dir(p.dir.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".quis-")).count();
        assert_eq!(left, 0, "nothing half written stays beside it");
        // One that may be: its list goes on to the new one.
        acl(&["-N"]);
        acl(&["+a", "everyone deny append"]);
        write(&path, b"new", 0o640).unwrap();
        assert!(state(&path).0 == "new" && listed().contains("deny append"), "{}", listed());
        acl(&["-N"]);
    }

    #[test]
    fn a_folder_that_cant_be_written_changes_nothing() {
        let p = place();
        let dir = p.dir.path().join("locked");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f"), "x").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let e = write(&dir.join("f"), b"y", 0o600).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("this user may not"), "{e}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(std::fs::read_to_string(dir.join("f")).unwrap(), "x");
    }

    #[test]
    fn folders_made_on_the_way_go_when_they_are_empty() {
        let p = place();
        let root = p.dir.path();
        let deep = root.join("a/b/c");
        let missing = missing_dirs([deep.as_path(), root.join("a/d").as_path(), root]);
        assert_eq!(missing, [root.join("a"), root.join("a/b"), root.join("a/b/c"), root.join("a/d")]);
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(root.join("a/d")).unwrap();
        std::fs::write(root.join("a/d/theirs"), "x").unwrap();
        std::fs::write(deep.join(".DS_Store"), "x").unwrap();
        remove_empty(&missing);
        assert!(!root.join("a/b").exists() && root.join("a/d/theirs").exists());
    }

    #[test]
    fn unused_copies_go() {
        let p = place();
        let a = p.store.put_in(b"a").unwrap();
        let b = p.store.put_in(b"b").unwrap();
        p.store.sweep(&[a.clone()].into());
        assert!(p.store.content(&a).is_ok() && p.store.content(&b).is_err());
    }

    #[test]
    fn paths_are_shown_as_a_person_writes_them() {
        let home = Path::new("/srv/jane doe");
        assert_eq!(show(home, &home.join(".claude")), "~/.claude");
        assert_eq!(show(home, home), "~");
        assert_eq!(show(home, Path::new("/usr/bin/quis")), "/usr/bin/quis");
        assert_eq!(show(home, Path::new("/srv/jane doe2/x")), "/srv/jane doe2/x");
    }
}
