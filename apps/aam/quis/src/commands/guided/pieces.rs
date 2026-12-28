//! The pieces of one build of quis: the program (the Claude Code plugin is inside it) and the extension
//! for pi. They are only ever used together. A folder that holds a build says so in `build.json`, which
//! names every file with its SHA-256; a file that isn't what it says is never copied.
//!
//! ```text
//! build.json   {"v": 1, "version": "0.1.0", "commit": "13fe4b11", "made": 1798069801, "files": {"quis": "<sha256>", …}}
//! quis
//! aam-pi/node_modules/@archangelmichael/{aam,aam-pi}/…  aam-pi/node_modules/yaml/…
//! app/Contents/…   the desktop app (macOS), which a build may leave out
//! ```

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::files;

pub const MANIFEST: &str = "build.json";
pub const QUIS: &str = "quis";
/// The extension's folder in a build, as pi loads a package.
pub const AAM_PI: &str = "aam-pi/node_modules/@archangelmichael/aam-pi";
/// The desktop app's folder in a build. It isn't called `Quis.app` there, so that the system doesn't take it
/// for a second one.
pub const APP: &str = "app";
/// Its program, in `Contents/MacOS`.
pub const APP_PROGRAM: &str = "quis-desktop";
/// The file pi loads of it.
pub const AAM_PI_ENTRY: &str = "dist/extension.js";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Manifest {
    v: u32,
    version: String,
    #[serde(default)]
    commit: String,
    /// The time of its commit, in Unix seconds; none in a build from before this was written.
    #[serde(default)]
    made: u64,
    files: BTreeMap<String, String>,
}

/// The version of a "build" that is another program which happened to be called quis: it was there first, and is kept as it was.
pub const NOT_OURS: &str = "another-program";
pub const ANOTHER_PROGRAM: &str = "another program named quis";

/// A build in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub dir: PathBuf,
    /// Twelve hex digits that name exactly these files.
    pub id: String,
    pub version: String,
    pub commit: String,
    made: u64,
    files: BTreeMap<String, String>,
    /// Where its quis lies, when not in `dir`.
    program: Option<PathBuf>,
}

/// A name in a manifest stays inside its folder.
fn stays_inside(name: &str) -> bool {
    let path = Path::new(name);
    !name.is_empty() && !name.contains(['\\', '\0']) && path.components().all(|c| matches!(c, Component::Normal(_))) && path.components().count() == name.split('/').count()
}

fn id_of(files: &BTreeMap<String, String>) -> String {
    let all: String = files.iter().map(|(name, sha)| format!("{name}\0{sha}\n")).collect();
    files::sha256(all.as_bytes())[..12].to_string()
}

impl Build {
    /// The build a folder says it holds. Its files are checked when they are copied.
    pub fn read(dir: &Path) -> Result<Build, String> {
        let path = dir.join(MANIFEST);
        let bytes = files::read(&path)?.ok_or_else(|| format!("{} holds no build of quis ({MANIFEST} is missing)", dir.display()))?;
        let bad = |why: &str| format!("{} can't be used: {why}", path.display());
        let m: Manifest = serde_json::from_slice(&bytes).map_err(|_| bad("it isn't a list of a build's files"))?;
        if m.v != 1 {
            return Err(bad("it was made for a newer quis"));
        }
        let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let word = |s: &str| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b));
        if !m.files.iter().all(|(name, sha)| stays_inside(name) && hex(sha)) || !word(&m.version) || !word(&m.commit) {
            return Err(bad("it names something it may not"));
        }
        if !m.files.contains_key(QUIS) {
            return Err(bad("it has no quis program"));
        }
        Ok(Build { dir: dir.to_path_buf(), id: id_of(&m.files), version: m.version, commit: m.commit, made: m.made, files: m.files, program: None })
    }

    /// The build of a quis that lies alone, without the other pieces: its own program and nothing else.
    pub fn alone(program: &Path, version: &str) -> Result<Build, String> {
        let bytes = files::read(program)?.ok_or_else(|| format!("{} is gone", program.display()))?;
        let files = BTreeMap::from([(QUIS.to_string(), files::sha256(&bytes))]);
        Ok(Build { dir: PathBuf::new(), id: id_of(&files), version: version.into(), commit: String::new(), made: 0, files, program: Some(program.to_path_buf()) })
    }

    /// Whether it is from before `other`: by its version, and of one version by its time. Versions of builds
    /// that weren't released are all alike.
    pub fn is_older_than(&self, other: &Build) -> bool {
        let numbers = |v: &str| v.split(['-', '+']).next().unwrap_or_default().split('.').map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
        match (numbers(&self.version), numbers(&other.version)) {
            (Some(own), Some(others)) if own != others => own < others,
            _ => self.made < other.made,
        }
    }

    /// The SHA-256 of its quis.
    pub fn quis(&self) -> &str {
        &self.files[QUIS]
    }

    /// The names of its files.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Its files, each with its SHA-256.
    pub fn files(&self) -> impl Iterator<Item = (&str, &str)> {
        self.files.iter().map(|(name, sha)| (name.as_str(), sha.as_str()))
    }

    pub fn has_pi(&self) -> bool {
        self.files.contains_key(&format!("{AAM_PI}/{AAM_PI_ENTRY}")) && self.files.contains_key(&format!("{AAM_PI}/package.json"))
    }

    pub fn has_app(&self) -> bool {
        self.files.contains_key(&format!("{APP}/Contents/MacOS/{APP_PROGRAM}")) && self.files.contains_key(&format!("{APP}/Contents/Info.plist"))
    }

    /// Copy the app alone to `to`, which isn't there yet, each file checked on the way.
    pub fn copy_app(&self, to: &Path) -> Result<(), String> {
        for (name, sha256) in &self.files {
            if let Some(rest) = name.strip_prefix(APP).and_then(|r| r.strip_prefix('/')) {
                self.copy_file(name, sha256, &to.join(rest), 0o755)?;
            }
        }
        Ok(())
    }

    /// How a person tells it from another: `0.1.0 (13fe4b11)`, by its commit, or by its quis when it names
    /// none. What was there before the first update may be somebody else's program.
    pub fn name(&self) -> String {
        if self.version == NOT_OURS {
            return ANOTHER_PROGRAM.into();
        }
        format!("{} ({})", self.version, if self.commit.is_empty() { &self.quis()[..8] } else { &self.commit })
    }

    /// Copy it to `to`, which isn't there yet, each file checked on the way: `to` appears whole or not at
    /// all.
    pub fn copy(&self, to: &Path) -> Result<Build, String> {
        let parent = to.parent().ok_or("a build needs a folder")?;
        files::private_dir(parent)?;
        let new = parent.join(format!(".new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&new);
        let copied = self.copy_into(&new).and_then(|()| {
            std::fs::rename(&new, to).map_err(|e| format!("can't make {} ({})", to.display(), e.kind()))
        });
        if copied.is_err() {
            let _ = std::fs::remove_dir_all(&new);
        }
        copied?;
        Build::read(to)
    }

    fn copy_into(&self, new: &Path) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        // Its list first: a copy that is cut off says by it which files are quis's.
        std::fs::DirBuilder::new().mode(0o700).create(new).map_err(|e| format!("can't make {} ({})", new.display(), e.kind()))?;
        let m = Manifest { v: 1, version: self.version.clone(), commit: self.commit.clone(), made: self.made, files: self.files.clone() };
        let mut json = serde_json::to_vec_pretty(&m).map_err(|_| "a build can't be written down".to_string())?;
        json.push(b'\n');
        files::write(&new.join(MANIFEST), &json, 0o644)?;
        self.files.iter().try_for_each(|(name, sha256)| self.copy_file(name, sha256, &new.join(name), 0o700))
    }

    /// One file of the build, checked, to `to`; its folders are made with `dirs`' rights.
    fn copy_file(&self, name: &str, sha256: &str, to: &Path, dirs: u32) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        let program = self.program.as_ref().filter(|_| name == QUIS);
        let from = program.cloned().unwrap_or_else(|| self.dir.join(name));
        // Not through a link: a build is files, and a link could name anything.
        if program.is_none() && from.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{} is a link, not a file of the build", from.display()));
        }
        let bytes = files::read(&from)?.ok_or_else(|| format!("{} is missing from the build", from.display()))?;
        if files::sha256(&bytes) != *sha256 {
            return Err(format!("{} isn't the file the build names: it is damaged, or from another build", from.display()));
        }
        let dir = to.parent().ok_or("a file needs a folder")?;
        std::fs::DirBuilder::new().recursive(true).mode(dirs).create(dir).map_err(|e| format!("can't make {} ({})", dir.display(), e.kind()))?;
        let runs = name == QUIS || name.strip_prefix(APP).is_some_and(|rest| rest.starts_with("/Contents/MacOS/"));
        files::write(to, &bytes, if runs { 0o755 } else { 0o644 })
    }

    /// Whether every file is still what the build names.
    pub fn whole(&self) -> Result<(), String> {
        for (name, sha256) in &self.files {
            let path = self.dir.join(name);
            match files::read(&path)? {
                Some(bytes) if files::sha256(&bytes) == *sha256 => {}
                Some(_) => return Err(format!("{} isn't the file the build names", path.display())),
                None => return Err(format!("{} is missing", path.display())),
            }
        }
        Ok(())
    }

    /// Whether the extension in the folder `dir` is this build's, file for file; `None` when this build
    /// has none to compare.
    pub fn same_pi(&self, dir: &Path) -> Option<bool> {
        let prefix = format!("{AAM_PI}/");
        self.has_pi().then(|| self.same(&prefix, dir))
    }

    /// The same for the app.
    pub fn same_app(&self, dir: &Path) -> bool {
        self.same(&format!("{APP}/"), dir)
    }

    fn same(&self, prefix: &str, dir: &Path) -> bool {
        self.files.iter().filter_map(|(name, sha)| name.strip_prefix(prefix).map(|rest| (rest, sha))).all(|(rest, sha)| {
            files::read(&dir.join(rest)).ok().flatten().is_some_and(|b| files::sha256(&b) == *sha)
        })
    }
}

/// Whether only this user or the system can have put `path` there, and nobody else can change it.
fn is_ours(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    path.symlink_metadata().is_ok_and(|m| !m.file_type().is_symlink() && [0, me].contains(&m.uid()) && m.mode() & 0o022 == 0)
}

/// The build a running quis belongs to: the folder its program lies in, or where an installer puts the
/// other pieces beside it. Only one that names this very program counts, in a folder that nobody else could
/// have put there: its extension's code runs in the person's pi.
pub fn beside(program: &Path) -> Option<Build> {
    let real = program.canonicalize().ok()?;
    let sha256 = files::sha256(&std::fs::read(&real).ok()?);
    let dir = real.parent()?;
    let up = dir.parent();
    let places = [Some(dir.to_path_buf()), up.map(|u| u.join("Resources/quis")), up.map(|u| u.join("lib/quis")), up.map(|u| u.join("share/quis"))];
    places.into_iter().flatten().filter(|d| is_ours(d) && is_ours(&d.join(MANIFEST)) && d.parent().is_some_and(is_a_safe_way)).filter_map(|d| Build::read(&d).ok()).find(|b| b.quis() == sha256).map(|b| Build { program: Some(real.clone()), ..b })
}

/// Whether nobody else can put another folder at a place in `dir`: it is this user's or the system's, and
/// one that others may write to keeps them from what isn't theirs (`/tmp`).
fn is_a_safe_way(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    dir.metadata().is_ok_and(|m| [0, me].contains(&m.uid()) && (m.mode() & 0o002 == 0 || m.mode() & 0o1000 != 0))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A folder holding a build: `quis` and a made-up extension.
    pub fn folder(dir: &Path, quis: &[u8], pi: Option<&str>) -> PathBuf {
        let mut list = BTreeMap::new();
        let mut put = |name: &str, bytes: &[u8]| {
            let to = dir.join(name);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(&to, bytes).unwrap();
            list.insert(name.to_string(), files::sha256(bytes));
        };
        put(QUIS, quis);
        if let Some(text) = pi {
            put(&format!("{AAM_PI}/{AAM_PI_ENTRY}"), text.as_bytes());
            put(&format!("{AAM_PI}/package.json"), br#"{"name":"@archangelmichael/aam-pi"}"#);
        }
        let m = Manifest { v: 1, version: "0.1.0".into(), commit: "abcd1234".into(), made: 0, files: list };
        std::fs::write(dir.join(MANIFEST), serde_json::to_vec(&m).unwrap()).unwrap();
        dir.to_path_buf()
    }

    #[test]
    fn a_build_is_copied_whole_and_checked() {
        let t = tempfile::tempdir().unwrap();
        let from = folder(&t.path().join("from here"), b"program one", Some("one"));
        let build = Build::read(&from).unwrap();
        assert!(build.has_pi() && build.id.len() == 12 && build.name() == "0.1.0 (abcd1234)");
        let to = t.path().join("builds").join(&build.id);
        let copied = build.copy(&to).unwrap();
        assert_eq!((copied.id.clone(), copied.whole()), (build.id.clone(), Ok(())));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(to.join("quis")).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(copied.same_pi(&from.join(AAM_PI)), Some(true));
        std::fs::write(from.join(AAM_PI).join(AAM_PI_ENTRY), "two").unwrap();
        assert_eq!(copied.same_pi(&from.join(AAM_PI)), Some(false));
        // Another build has another name, whichever piece differs.
        let other = Build::read(&folder(&t.path().join("other"), b"program one", Some("two"))).unwrap();
        assert_ne!(other.id, build.id);
        assert_eq!(other.quis(), build.quis());
    }

    #[test]
    fn a_copy_names_its_files_before_it_has_them() {
        let t = tempfile::tempdir().unwrap();
        let from = folder(&t.path().join("from"), b"quis", Some("pi"));
        let build = Build::read(&from).unwrap();
        std::fs::remove_file(from.join(QUIS)).unwrap();
        std::fs::create_dir(t.path().join("to")).unwrap();
        // It stops at a file that isn't there: by then the list is.
        assert!(build.copy_into(&t.path().join("to/new")).is_err());
        assert!(t.path().join("to/new").join(MANIFEST).exists());
    }

    #[test]
    fn a_damaged_mixed_or_strange_build_is_refused_and_leaves_nothing() {
        let t = tempfile::tempdir().unwrap();
        let builds = t.path().join("builds");
        let refused = |change: &dyn Fn(&Path), why: &str| {
            let from = folder(&t.path().join("from"), b"program", Some("pi"));
            change(&from);
            let e = Build::read(&from).and_then(|b| b.copy(&builds.join("x"))).unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
            assert!(std::fs::read_dir(&builds).map_or(0, |d| d.count()) == 0, "{why}: something was left");
            std::fs::remove_dir_all(&from).unwrap();
        };
        refused(&|d| std::fs::write(d.join("quis"), "program of another build").unwrap(), "from another build");
        refused(&|d| std::fs::remove_file(d.join("quis")).unwrap(), "is missing from the build");
        refused(&|d| std::fs::remove_file(d.join(MANIFEST)).unwrap(), "holds no build of quis");
        refused(&|d| std::fs::write(d.join(MANIFEST), "{").unwrap(), "isn't a list");
        refused(
            &|d| {
                std::fs::remove_file(d.join("quis")).unwrap();
                std::os::unix::fs::symlink("/bin/sh", d.join("quis")).unwrap();
            },
            "is a link",
        );
        let manifest = |files: &str| format!(r#"{{"v":1,"version":"0.1.0","files":{files}}}"#);
        let sha = "0".repeat(64);
        for (text, why) in [
            (manifest(&format!(r#"{{"quis":"{sha}","../evil":"{sha}"}}"#)), "names something it may not"),
            (manifest(&format!(r#"{{"quis":"{sha}","/etc/evil":"{sha}"}}"#)), "names something it may not"),
            (manifest(&format!(r#"{{"quis":"{sha}","a//b":"{sha}"}}"#)), "names something it may not"),
            (manifest(r#"{"quis":"short"}"#), "names something it may not"),
            (manifest("{}"), "has no quis program"),
            (manifest(&format!(r#"{{"quis":"{sha}"}}"#)).replace("\"v\":1", "\"v\":2"), "newer quis"),
        ] {
            refused(&|d| std::fs::write(d.join(MANIFEST), &text).unwrap(), why);
        }
    }

    #[test]
    fn of_two_builds_the_later_one_is_told_also_when_their_versions_are_alike() {
        let of = |version: &str, made: u64| Build { dir: PathBuf::new(), id: String::new(), version: version.into(), commit: String::new(), made, files: BTreeMap::new(), program: None };
        let older = |a: (&str, u64), b: (&str, u64)| of(a.0, a.1).is_older_than(&of(b.0, b.1));
        assert!(older(("0.1.0", 5), ("0.1.0", 6)) && !older(("0.1.0", 6), ("0.1.0", 5)) && !older(("0.1.0", 5), ("0.1.0", 5)));
        assert!(older(("0.9.0", 9), ("0.10.0", 5)) && !older(("0.10.0", 5), ("0.9.0", 9)));
        // One from before builds had a time is the older one.
        assert!(older(("0.1.0", 0), ("0.1.0", 5)) && !older(("0.1.0", 5), ("0.1.0", 0)));
        // The time is kept with the build, wherever it goes.
        let t = tempfile::tempdir().unwrap();
        let from = t.path().join("from");
        folder(&from, b"program", None);
        let list = std::fs::read_to_string(from.join(MANIFEST)).unwrap();
        std::fs::write(from.join(MANIFEST), list.replace("\"made\":0", "\"made\":7")).unwrap();
        let there = Build::read(&from).unwrap().copy(&t.path().join("to")).unwrap();
        assert_eq!((there.made, Build::read(&t.path().join("to")).unwrap().made), (7, 7));
    }

    #[test]
    fn a_quis_finds_the_pieces_it_came_with_and_no_others() {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("Quis.app/Contents");
        folder(&app.join("Resources/quis"), b"program", Some("pi"));
        std::fs::create_dir_all(app.join("MacOS")).unwrap();
        let program = app.join("MacOS/quis");
        std::fs::write(&program, "program").unwrap();
        let found = beside(&program).unwrap();
        assert!(found.has_pi());
        std::fs::remove_file(app.join("Resources/quis/quis")).unwrap();
        assert_eq!(found.copy(&t.path().join("b/app")).unwrap().whole(), Ok(()), "its quis is the program itself");
        folder(&app.join("Resources/quis"), b"program", Some("pi"));
        assert!(beside(&app.join("Resources/quis/quis")).is_some());
        // A folder, or its list, that somebody else may write to isn't believed.
        use std::os::unix::fs::PermissionsExt;
        let rights = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        for (path, open, closed) in [(app.join("Resources/quis"), 0o777, 0o755), (app.join("Resources/quis"), 0o775, 0o755), (app.join("Resources/quis").join(MANIFEST), 0o666, 0o644), (app.join("Resources"), 0o777, 0o755)] {
            rights(&path, open);
            assert_eq!(beside(&program), None, "{} {open:o}", path.display());
            rights(&path, closed);
            assert!(beside(&program).is_some());
        }
        std::fs::write(&program, "another program").unwrap();
        assert_eq!(beside(&program), None);
        let alone = Build::alone(&program, "0.1.0").unwrap();
        assert!(!alone.has_pi() && alone.quis() == files::sha256(b"another program"));
        let copied = alone.copy(&t.path().join("b/x")).unwrap();
        assert_eq!((copied.whole(), copied.id), (Ok(()), alone.id));
    }
}
