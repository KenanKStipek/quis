//! `judge --emit-map <fd|path>`: where an obfuscation map goes.
//!
//! The map is radioactive (docs/aam-plugin.md §6): it is never part of `--json` output and
//! never printed. A caller that needs it asks for it explicitly and names the
//! destination — a pipe on an inherited descriptor (preferred; consume it with
//! `quis restore --map-fd`) or a file, which gets mode 0600 and a warning
//! (`docs/aam-plugin.md` §8.1). One JSON object per verdict, one per line (NDJSON):
//! `{placeholder: original}`, or `{}` when nothing was obfuscated, so the consumer
//! always reads valid JSON.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use crate::exit::CliError;

pub struct MapSink {
    out: RefCell<File>,
}

impl MapSink {
    /// Open the destination. A target of only digits is a file descriptor
    /// (≥ 3); anything else is a path (write `./3` for a file named `3`).
    /// `warn` hears about a map that will land on disk.
    pub fn open(target: &str, warn: &mut dyn FnMut(&str)) -> Result<Self, CliError> {
        let file = if !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()) {
            let fd: i32 = target.parse().ok().filter(|fd| *fd >= 3).ok_or_else(|| {
                CliError::Usage("--emit-map needs a file descriptor of 3 or more, or a path".into())
            })?;
            let file = crate::fd::dup(fd)?;
            if crate::fd::is_on_disk(&file) {
                warn(&format!(
                    "warning: file descriptor {fd} is a file on the disk. It holds the real values now: \
                     delete it when you are done."
                ));
            }
            file
        } else {
            let path = Path::new(target);
            let file = create_private(path).map_err(|why| {
                CliError::Usage(format!("can't write the real values to {target}: {why}"))
            })?;
            if crate::fd::is_on_disk(&file) {
                warn(&format!(
                    "warning: {target} holds the real values now{}. Delete it when you are done.",
                    if cfg!(unix) {
                        ", and only you can read it"
                    } else {
                        ", and others may read it here: protect it yourself"
                    }
                ));
            }
            file
        };
        Ok(MapSink {
            out: RefCell::new(file),
        })
    }

    /// Write one verdict's map (or `{}`).
    pub fn write(&self, map: Option<&BTreeMap<String, String>>) -> Result<(), CliError> {
        let empty = BTreeMap::new();
        let mut line = serde_json::to_string(map.unwrap_or(&empty))
            .map_err(|_| CliError::Internal("the real values couldn't be written as JSON".into()))?;
        line.push('\n');
        let mut out = self.out.borrow_mut();
        out.write_all(line.as_bytes())
            .and_then(|_| out.flush())
            .map_err(|_| CliError::OutputClosed("the real values couldn't be written".into()))
    }
}

/// Create the map file readable by its owner only. A symbolic link is never
/// followed (a planted one could send the map anywhere), and an existing regular
/// file that group or others can touch is refused rather than reused — remove it
/// or `chmod 600` it. Special files (a pipe, `/dev/null`) are written as they are.
#[cfg(unix)]
fn create_private(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "it is a symbolic link: name the file itself".to_string(),
            _ => e.kind().to_string(),
        })?;
    let meta = file.metadata().map_err(|e| e.kind().to_string())?;
    if meta.is_file() {
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "it is there already, and others can read it (mode {:04o}): remove it, or run chmod 600 on it",
                meta.mode() & 0o7777
            ));
        }
        // Truncate only now that the file is known to be private (`O_TRUNC` on
        // open would have emptied a file we then refuse).
        file.set_len(0).map_err(|e| e.kind().to_string())?;
    }
    Ok(file)
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> Result<File, String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| e.kind().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_targets_are_usage_errors() {
        let mut warned = Vec::new();
        for target in ["0", "1", "2", "99999999999", "77"] {
            let err = MapSink::open(target, &mut |w| warned.push(w.to_string()))
                .err()
                .unwrap_or_else(|| panic!("{target} should fail"));
            assert_eq!(err.code(), crate::exit::USAGE, "{target}");
        }
        assert!(warned.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_path_target_is_0600_warned_and_holds_a_bare_map() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("map.json");
        // A private file left over from an earlier run is reused, and emptied.
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut warned = Vec::new();
        let sink =
            MapSink::open(path.to_str().unwrap(), &mut |w| warned.push(w.to_string())).unwrap();
        let mut map = BTreeMap::new();
        map.insert("SECRET_1".to_string(), "sk-test-CANARY-1".to_string());
        sink.write(Some(&map)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"SECRET_1\":\"sk-test-CANARY-1\"}\n"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(warned.len(), 1);
        assert!(warned[0].contains("real values") && !warned[0].contains("CANARY"));
    }

    #[cfg(unix)]
    #[test]
    fn a_new_file_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.json");
        MapSink::open(path.to_str().unwrap(), &mut |_| {}).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_loose_file_is_refused_and_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o602] {
            let path = dir.path().join(format!("loose-{mode:o}.json"));
            std::fs::write(&path, "keep").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = MapSink::open(path.to_str().unwrap(), &mut |_| {})
                .err()
                .unwrap_or_else(|| panic!("{mode:o} should be refused"));
            assert_eq!(err.code(), crate::exit::USAGE);
            assert!(err.message().contains("chmod 600"), "{}", err.message());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "untouched").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = MapSink::open(link.to_str().unwrap(), &mut |_| {})
            .err()
            .expect("a symlink should be refused");
        assert_eq!(err.code(), crate::exit::USAGE);
        assert!(err.message().contains("symbolic link"), "{}", err.message());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        // A dangling link must not be created through either.
        let dangling = dir.path().join("dangling.json");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
        assert!(MapSink::open(dangling.to_str().unwrap(), &mut |_| {}).is_err());
        assert!(!dir.path().join("nowhere").exists());
    }
}
