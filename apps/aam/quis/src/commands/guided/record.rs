//! What setup did on this computer, in one file (`$XDG_DATA_HOME/quis/setup/record.json`, default
//! `~/.local/share/quis/setup`): what it added for each tool, the files as they were before, which build is
//! in use and which one was before it, and what each tool's last test showed. Written before a change and
//! again after it, so a setup that was cut off is found and put back.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::files::{self, Kept, Store};

const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub v: u32,
    /// The quis program the pieces use, and what was at its place before setup came.
    pub quis: Option<Kept>,
    /// The build in use, and the one before it (`quis update --back`).
    pub build: Option<String>,
    pub before: Option<String>,
    /// An update that hasn't ended: from which build, to which.
    pub updating: Option<Updating>,
    /// When the last update ended: what started earlier still runs the build before.
    #[serde(default)]
    pub updated: u64,
    /// Shells that a person started quis from and that aren't their login shell: their names. Asked from
    /// then on, by the app too.
    #[serde(default)]
    pub shells: Vec<String>,
    /// What setup added, by item.
    pub items: BTreeMap<String, Item>,
    /// Folders of quis's own that weren't there.
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
    #[serde(default)]
    pub tests: BTreeMap<String, Tested>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updating {
    pub from: Option<String>,
    pub to: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// Setup added it, and what was before is kept.
    Added,
    /// It was here already, put there by one of quis's other commands: `quis setup codex`, say.
    Found,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub how: How,
    /// Not finished: a setup that was cut off here is put back by the next one.
    #[serde(default)]
    pub doing: bool,
    pub at: u64,
    /// The tool's own settings folder.
    pub folder: PathBuf,
    /// Its files as they were.
    #[serde(default)]
    pub files: Vec<Kept>,
    /// Folders that weren't there.
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
}

/// What a tool's last test showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tested {
    pub protected: bool,
    /// The outcome's code (`super::check::Outcome::code`).
    pub code: String,
    pub at: u64,
    /// What was tested: the SHA-256 of quis, its piece's version, and each program with its version.
    /// Another of any of these, and the test counts no more.
    pub with: Vec<String>,
    /// The model's address that the tool asked for, where nothing of the test came through quis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_for: Option<String>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The record's folder.
pub struct Book {
    dir: PathBuf,
}

/// Held while something changes: one setup at a time.
pub struct Lock(#[allow(dead_code)] std::fs::File);

impl Book {
    pub fn new(data: &Path) -> Book {
        Book { dir: data.join("setup") }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("record.json")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn store(&self) -> Store {
        Store::new(self.dir.join("kept"))
    }

    /// The record; an empty one where setup never ran. `Err`: it is there and can't be used, so nothing may
    /// be changed: what is in place can't be known.
    pub fn read(&self) -> Result<Record, String> {
        let path = self.path();
        let Some(bytes) = files::read(&path)? else { return Ok(Record { v: VERSION, ..Record::default() }) };
        #[derive(Deserialize)]
        struct Only {
            v: u32,
        }
        let bad = || format!("quis's record of what it set up, {}, can't be read", path.display());
        let only: Only = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        if only.v != VERSION {
            return Err(format!("quis's record of what it set up, {}, was written by a newer quis: use that one", path.display()));
        }
        serde_json::from_slice(&bytes).map_err(|_| bad())
    }

    pub fn write(&self, record: &Record) -> Result<(), String> {
        files::private_dir(&self.dir)?;
        let mut bytes = serde_json::to_vec_pretty(record).map_err(|_| "the record can't be written".to_string())?;
        bytes.push(b'\n');
        files::write(&self.path(), &bytes, 0o600)
    }

    /// One change at a time. `Err`: another setup is under way.
    pub fn lock(&self) -> Result<Lock, String> {
        files::private_dir(&self.dir)?;
        let path = self.dir.join("lock");
        let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).map_err(|e| format!("can't open {} ({})", path.display(), e.kind()))?;
        // SAFETY: flock on a descriptor this function owns.
        match unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } {
            0 => Ok(Lock(file)),
            _ => Err("another quis setup, update or uninstall is under way: wait for it to end".into()),
        }
    }

    /// Delete the copies no part of the record needs.
    pub fn sweep(&self, record: &Record) {
        let kept = record.items.values().flat_map(|i| &i.files).chain(&record.quis);
        let used: BTreeSet<String> = kept.filter_map(|k| k.before.as_ref().map(|w| w.sha256.clone())).collect();
        self.store().sweep(&used);
    }

    /// Forget everything: nothing is set up any more.
    pub fn remove(&self) -> Result<(), String> {
        super::made::records(&self.dir).remove().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_is_private_and_comes_back_as_it_was_written() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        let book = Book::new(&t.path().join("quis"));
        assert_eq!(book.read().unwrap(), Record { v: 1, ..Record::default() });
        assert!(!book.dir().exists(), "reading makes nothing");
        let mut r = book.read().unwrap();
        r.items.insert("codex".into(), Item { how: How::Added, doing: true, at: 7, folder: "/x".into(), files: vec![Kept { path: "/x/a".into(), before: None, after: None }], dirs: vec![] });
        r.updating = Some(Updating { from: None, to: "abc".into() });
        book.write(&r).unwrap();
        assert_eq!(book.read().unwrap(), r);
        assert_eq!(std::fs::metadata(book.path()).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(book.dir()).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn a_record_that_cant_be_used_is_never_taken_for_none() {
        let t = tempfile::tempdir().unwrap();
        let book = Book::new(t.path());
        files::private_dir(book.dir()).unwrap();
        for (text, why) in [("{", "can't be read"), ("{\"v\":2,\"new\":[]}", "newer quis"), ("{\"v\":1}", "can't be read")] {
            std::fs::write(book.path(), text).unwrap();
            assert!(book.read().unwrap_err().contains(why), "{text}");
        }
    }

    #[test]
    fn one_change_at_a_time() {
        let t = tempfile::tempdir().unwrap();
        let (a, b) = (Book::new(t.path()), Book::new(t.path()));
        let held = a.lock().unwrap();
        assert!(b.lock().is_err());
        drop(held);
        // Another test's child, between its fork and its exec, holds the file a moment longer.
        assert!((0..200).any(|_| b.lock().map_err(|_| std::thread::sleep(std::time::Duration::from_millis(10))).is_ok()));
    }
}
