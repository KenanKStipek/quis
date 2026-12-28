//! What quis made on this computer, by name. An uninstall deletes these files and nothing else, and a
//! folder only when it is empty afterwards: whatever a person put beside them stays, and so does its
//! folder. The same lists are what `--plan` shows.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::super::setup::claude_plugin;
use super::pieces::{self, Build};

/// A folder with files of quis's in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    pub dir: PathBuf,
    /// Its files, whole paths, those that are there.
    pub files: Vec<PathBuf>,
}

impl Tree {
    fn of(dir: &Path, own: &dyn Fn(&str) -> bool) -> Tree {
        let mut files = Vec::new();
        walk(dir, dir, &mut |name, path| {
            if own(name) {
                files.push(path.to_path_buf());
            }
        });
        files.sort();
        Tree { dir: dir.to_path_buf(), files }
    }

    /// Whether its folder holds a file or a link that isn't on the list.
    pub fn is_shared(&self) -> bool {
        Tree::of(&self.dir, &|_| true).files.len() > self.files.len()
    }

    /// Delete the files, then every folder in it that is empty, and itself. Whether nothing is left of it.
    pub fn remove(&self) -> Result<bool, String> {
        for file in &self.files {
            match std::fs::remove_file(file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("can't remove {} ({})", file.display(), e.kind())),
                _ => {}
            }
        }
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::from([self.dir.clone()]);
        folders(&self.dir, &mut dirs);
        // A folder comes before what is in it, so backwards is deepest first. None that holds anything goes.
        for dir in dirs.iter().rev() {
            let _ = std::fs::remove_dir(dir);
        }
        Ok(self.dir.symlink_metadata().is_err())
    }
}

/// Every file and link below `dir`, by its name from `root`. No link is followed.
fn walk(root: &Path, dir: &Path, each: &mut dyn FnMut(&str, &Path)) {
    if dir.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            walk(root, &path, each);
        } else if let Some(name) = path.strip_prefix(root).ok().and_then(Path::to_str) {
            each(name, &path);
        }
    }
}

fn folders(dir: &Path, all: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
        all.insert(entry.path());
        folders(&entry.path(), all);
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A name of a build in quis's folder.
pub fn is_build_id(s: &str) -> bool {
    is_hex(s, 12)
}

/// The name a file gets that was being written, by the name it has until then: `.<name>.quis-<process>`.
fn written_as(name: &str) -> Option<String> {
    let (dir, file) = name.rsplit_once('/').map_or(("", name), |(d, f)| (d, f));
    let (file, pid) = file.strip_prefix('.')?.rsplit_once(".quis-")?;
    digits(pid).then(|| if dir.is_empty() { file.to_string() } else { format!("{dir}/{file}") })
}

/// A build, or a copy of one that was cut off: the files its list names, the list, and one half written.
pub fn build(dir: &Path) -> Tree {
    let names = Build::read(dir).map(|b| b.names().map(str::to_string).collect::<BTreeSet<_>>()).unwrap_or_default();
    let own = |name: &str| name == pieces::MANIFEST || names.contains(name);
    Tree::of(dir, &|name| own(name) || written_as(name).is_some_and(|n| own(&n)))
}

/// Every build in `builds/`, and what an interrupted copy left there.
pub fn builds(dir: &Path) -> Vec<Tree> {
    let named = |n: &str| is_build_id(n) || n.strip_prefix(".new-").is_some_and(digits);
    let mut all: Vec<Tree> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_name().to_str().is_some_and(named)).map(|e| build(&e.path())).collect();
    all.sort_by(|a, b| a.dir.cmp(&b.dir));
    all
}

/// The desktop app at `dir`, or a copy of it that was cut off: the files that `build`, or a build in
/// `builds/`, names for it. Where one of them has another content it is another app, and none of it is quis's: even
/// a file that is the same in both is a part of that one. A copy of quis's own, hidden beside it, goes by names.
pub fn app(dir: &Path, builds: &Path, build: Option<&Build>) -> Tree {
    let there = std::fs::read_dir(builds).into_iter().flatten().flatten().filter_map(|e| Build::read(&e.path()).ok());
    let prefix = format!("{}/", pieces::APP);
    let named: BTreeSet<(String, String)> = there.chain(build.cloned()).flat_map(|b| b.files().filter_map(|(n, sha)| Some((n.strip_prefix(&prefix)?.to_string(), sha.to_string()))).collect::<Vec<_>>()).collect();
    let is_named = |name: &str| named.iter().any(|(n, _)| n == name);
    let as_named = |name: &str| super::files::read(&dir.join(name)).ok().flatten().is_some_and(|b| named.contains(&(name.to_string(), super::files::sha256(&b))));
    let tree = Tree::of(dir, &|name| is_named(name) || written_as(name).is_some_and(|n| is_named(&n)));
    let whole = tree.files.iter().filter_map(|f| f.strip_prefix(dir).ok()?.to_str()).all(|name| !is_named(name) || as_named(name));
    let a_copy = dir.file_name().is_some_and(|n| n.to_string_lossy().starts_with(super::app::BESIDE));
    if whole || a_copy { tree } else { Tree { files: Vec::new(), ..tree } }
}

/// What the app keeps for itself, and what the system keeps under its name.
pub fn of_the_app(library: &Path, identifier: &str) -> Vec<Tree> {
    let own = Tree::of(&library.join("Application Support").join(identifier), &|name| ["app.json", "app.json.new"].contains(&name));
    let preferences = library.join(format!("Preferences/{identifier}.plist"));
    vec![own, Tree { files: if preferences.is_file() { vec![preferences.clone()] } else { Vec::new() }, dir: preferences }]
}

/// The plugin's files in a folder quis or Claude Code wrote, with what Claude Code adds beside them.
fn of_plugin(name: &str) -> bool {
    let added = ["tsconfig.json", ".orphaned_at"].contains(&name) || name.starts_with(".claude-plugin/types/") || name.starts_with(".in_use/");
    added || claude_plugin::FILES.iter().any(|(path, ..)| *path == name)
}

/// The folder every login's plugin is installed from.
pub fn plugin_folder(data: &Path) -> Tree {
    Tree::of(&data.join("claude-code-plugin"), &of_plugin)
}

/// The copies a Claude Code keeps of it, one folder per version, and the plugin's data there: the quis it
/// may have downloaded.
pub fn plugin_copies(login: &Path) -> Vec<Tree> {
    let plugins = login.join("plugins");
    let copies = Tree::of(&plugins.join("cache").join(claude_plugin::MARKETPLACE), &|name| {
        let mut parts = name.splitn(3, '/');
        parts.next() == Some("quis") && parts.next().is_some() && parts.next().is_some_and(of_plugin)
    });
    let data = Tree::of(&plugins.join("data").join(claude_plugin::PLUGIN_ID.replace('@', "-")), &|name| ["bin/quis", "bin/quis.sha256"].contains(&name));
    vec![copies, data]
}

/// The record's folder: the record, its lock, and the files kept by their digest.
pub fn records(dir: &Path) -> Tree {
    Tree::of(dir, &|name| {
        let temporary = |of: &str| name.strip_prefix(&format!(".{of}.quis-")).is_some_and(digits);
        let kept = |n: &str| is_hex(n, 64) || n.strip_prefix('.').and_then(|n| n.split_once(".quis-")).is_some_and(|(sha, pid)| is_hex(sha, 64) && digits(pid));
        ["record.json", "lock"].contains(&name) || temporary("record.json") || name.strip_prefix("kept/").is_some_and(kept)
    })
}

/// quis's memory of what it checked; with `integration`, that one's part.
pub fn memory(dir: &Path, integration: Option<&str>) -> Tree {
    Tree::of(dir, &|name| !name.contains('/') && aam_core::memory::is_own(&dir.join(name), integration))
}

/// Its counts: a file per process now, and one per process and day.
pub fn counts(dir: &Path) -> Tree {
    let process = |stem: &str| stem.split_once('-').is_some_and(|(pid, start)| digits(pid) && digits(start));
    let day = |s: &str| s.len() == 10 && s.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
    Tree::of(dir, &|name| match name.split('/').collect::<Vec<_>>()[..] {
        ["live", file] => file.strip_suffix(".json").or_else(|| file.strip_suffix(".tmp")).is_some_and(process),
        ["days", date, file] => day(date) && file.strip_suffix(".jsonl").is_some_and(process),
        _ => false,
    })
}

/// The sessions in which the plugin stands aside, each by a digest, and those their host protects, each by
/// its process.
pub fn aside(dir: &Path) -> Tree {
    let process = |name: &str| name.strip_prefix(crate::stand_aside::HOST_NOTE).and_then(|n| n.split_once('-')).is_some_and(|(pid, start)| digits(pid) && start.split('.').all(digits));
    Tree::of(dir, &|name| is_hex(name, 64) || process(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(dir: &Path, names: &[&str]) {
        for name in names {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
    }

    /// Quis's files in `own`, a person's in `theirs`: only the first go, and no folder with the others.
    fn only_quiss_go(tree: &dyn Fn(&Path) -> Tree, own: &[&str], theirs: &[&str]) {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("Documents");
        put(&dir, own);
        put(&dir, theirs);
        let tree_ = tree(&dir);
        assert_eq!(tree_.files.len(), own.len(), "{:?}", tree_.files);
        assert_eq!(tree_.remove(), Ok(false));
        assert!(own.iter().all(|n| !dir.join(n).exists()) && theirs.iter().all(|n| dir.join(n).exists()));
        // With none of theirs the folder goes too, and with nothing at all it is no error.
        std::fs::remove_dir_all(&dir).unwrap();
        put(&dir, own);
        assert_eq!(tree(&dir).remove(), Ok(true));
        assert_eq!(tree(&dir).remove(), Ok(true));
        assert!(!dir.exists());
    }

    #[test]
    fn a_persons_files_stay_wherever_quis_kept_its_own() {
        let jm = format!("codex-{}.jm", "a".repeat(64));
        only_quiss_go(&|d| memory(d, None), &[&jm, ".expiry"], &["thesis.txt", "letters/key", "notes.jm.txt", "key", "pi.key", "key.tmp-x"]);
        // quis's keys: 32 random bytes.
        let t = tempfile::tempdir().unwrap();
        for name in ["key", "pi.key", "key.tmp-12", "key.tmp-notes.txt", "keys"] {
            std::fs::write(t.path().join(name), (0..32).map(|i| i * 7 + 1).collect::<Vec<u8>>()).unwrap();
        }
        let names: Vec<String> = memory(t.path(), None).files.iter().map(|f| f.file_name().unwrap().to_str().unwrap().into()).collect();
        assert_eq!(names, ["key", "key.tmp-12", "pi.key"]);
        only_quiss_go(&|d| memory(d, Some("codex")), &[&jm], &["key", "thesis.txt"]);
        only_quiss_go(&counts, &["live/12-3456.json", "days/2026-12-23/12-3456.jsonl"], &["live/mine.json", "days/2026-12-23/notes.txt", "days/plans/12-34.jsonl", "budget.xlsx"]);
        only_quiss_go(&aside, &[&"b".repeat(64), "host-12-3456.000789", "host-12-3456"], &["b.txt", "sub/x", "host-mine", "host-12-x"]);
        only_quiss_go(&records, &["record.json", "lock", &format!("kept/{}", "c".repeat(64)), ".record.json.quis-12"], &["mine.json", "kept/mine"]);
    }

    #[test]
    fn a_build_and_a_plugin_by_their_lists() {
        let t = tempfile::tempdir().unwrap();
        let dir = pieces::tests::folder(&t.path().join("0123456789ab"), b"quis", Some("pi"));
        put(&dir, &["notes.txt"]);
        assert_eq!(build(&dir).files.len(), 4);
        assert_eq!(builds(t.path()).len(), 1);
        assert_eq!(build(&dir).remove(), Ok(false));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let login = t.path().join("login");
        put(&login, &["plugins/cache/archangel-michael/quis/0.3.0/hooks/register.js", "plugins/cache/archangel-michael/quis/0.3.0/mine.js", "plugins/cache/other/quis/0.3.0/hooks/register.js"]);
        let files: Vec<PathBuf> = plugin_copies(&login).into_iter().flat_map(|t| t.files).collect();
        assert_eq!(files, [login.join("plugins/cache/archangel-michael/quis/0.3.0/hooks/register.js")]);
    }

    #[test]
    fn a_copy_of_a_build_that_was_cut_off_anywhere_goes_whole() {
        let t = tempfile::tempdir().unwrap();
        let from = pieces::tests::folder(&t.path().join("from"), b"quis", Some("pi"));
        let builds_ = t.path().join("builds");
        let copy = |keep: &[&str]| {
            let dir = builds_.join(".new-77");
            for name in keep {
                let (to, whole) = (dir.join(name), from.join(name));
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                std::fs::write(to, std::fs::read(whole).unwrap_or_else(|_| b"half".to_vec())).unwrap();
            }
            dir
        };
        let extension = format!("{}/{}", pieces::AAM_PI, pieces::AAM_PI_ENTRY);
        let half = extension.replace("extension.js", ".extension.js.quis-77");
        // Its list is written first: killed before, during and after it.
        for keep in [&[][..], &[".build.json.quis-77"], &["build.json"], &["build.json", ".quis.quis-77"], &["build.json", "quis", &half], &["build.json", "quis", &extension]] {
            let dir = copy(keep);
            std::fs::create_dir_all(&dir).unwrap();
            assert!(builds(&builds_).iter().all(|b| b.remove() == Ok(true)), "{keep:?}");
            assert!(!dir.exists(), "{keep:?}");
        }
        // A person's file in it stays, whatever it is called.
        let dir = copy(&["build.json", "quis"]);
        std::fs::write(dir.join(".notes.quis-77"), "mine").unwrap();
        assert_eq!(builds(&builds_)[0].remove(), Ok(false));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn an_app_by_the_lists_of_its_builds() {
        let t = tempfile::tempdir().unwrap();
        let builds = t.path().join("builds");
        let dir = pieces::tests::folder(&builds.join("0123456789ab"), b"quis", None);
        put(&dir, &["app/Contents/Info.plist"]);
        let list = dir.join(pieces::MANIFEST);
        let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        m["files"]["app/Contents/Info.plist"] = super::super::files::sha256(b"x").into();
        std::fs::write(&list, m.to_string()).unwrap();
        only_quiss_go(&|d| app(d, &builds, None), &["Contents/Info.plist"], &["Contents/mine.txt", "Info.plist"]);
        let there = t.path().join("Quis.app");
        put(&there, &["Contents/Info.plist"]);
        assert!(!app(&there, &builds, None).is_shared());
        put(&there, &["Contents/notes"]);
        assert!(app(&there, &builds, None).is_shared());
        // The same name, and another content: another app's.
        std::fs::write(there.join("Contents/Info.plist"), "y").unwrap();
        assert!(app(&there, &builds, None).files.is_empty());
        let library = t.path().join("Library");
        put(&library, &["Application Support/x.y/app.json", "Application Support/x.y/mine", "Preferences/x.y.plist", "Preferences/x.y.other.plist"]);
        let files: Vec<PathBuf> = of_the_app(&library, "x.y").into_iter().flat_map(|t| t.files).collect();
        assert_eq!(files, ["Application Support/x.y/app.json", "Preferences/x.y.plist"].map(|f| library.join(f)));
    }

    #[test]
    fn a_link_is_never_followed() {
        let t = tempfile::tempdir().unwrap();
        let theirs = t.path().join("theirs");
        put(&theirs, &["key", ".expiry"]);
        std::os::unix::fs::symlink(&theirs, t.path().join("memory")).unwrap();
        assert!(memory(&t.path().join("memory"), None).files.is_empty());
        put(t.path(), &["counts/live/1-2.json"]);
        std::os::unix::fs::symlink(&theirs, t.path().join("counts/days")).unwrap();
        assert_eq!(counts(&t.path().join("counts")).files.len(), 1);
        assert!(theirs.join("key").exists());
    }
}
