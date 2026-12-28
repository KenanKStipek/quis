//! The files a command names, read by Claude Code's hook to see whether a password or key would go with it
//! (docs/aam-plugin.md §4.5, `gate_core::carries`). The hook runs in the person's terminal, as the command itself would.
//!
//! "When a command that reaches the network names a file, quis opens that file on this computer to look for passwords and
//! keys. It keeps nothing of it and sends it nowhere." Only a regular file of at most [`MAX_FILE`], at most [`MAX_READ`] of
//! them, nothing that waits (a pipe), nothing on another computer and nothing that iCloud would have to fetch first. A link
//! counts as what it leads to.

use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The most that is read of one file, and how many are read.
pub const MAX_FILE: u64 = 1024 * 1024;
pub const MAX_READ: usize = 8;
/// The most links that are followed, one behind the other, and names of a folder that are looked at.
const MAX_LINKS: usize = 8;
const MAX_NAMES: usize = 4096;

/// What there is at a path.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Text(String),
    /// It leads to a file that holds secrets by its name or place: that one stays unread.
    Secret,
    /// Not there, or nothing that may be opened.
    Nothing,
}

/// `path` as a command names it, from the folder `from`: `~` is the home folder. `None` where a part of it isn't known.
fn whole(path: &str, from: Option<&Path>) -> Option<PathBuf> {
    if path.contains('…') || path.contains('\0') {
        return None;
    }
    let whole = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => PathBuf::from(std::env::var_os("HOME").filter(|h| !h.is_empty())?).join(rest.trim_start_matches('/')),
        Some(_) => return None,
        None if path.starts_with('/') => PathBuf::from(path),
        None => from?.join(path),
    };
    (whole.is_absolute() && here(&whole)).then_some(whole)
}

/// Whether a path is one of this computer's own disks: to look at another's would already reach it.
fn here(path: &Path) -> bool {
    let text = path.to_string_lossy().to_lowercase();
    !text.starts_with("//") && !["/net", "/network", "/volumes", "/dev", "/proc"].iter().any(|p| Path::new(&text).starts_with(p))
}

/// Where the links at `path` lead to, and what that is.
fn followed(mut path: PathBuf) -> Option<(PathBuf, Metadata, bool)> {
    for links in 0..=MAX_LINKS {
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_symlink() {
            return Some((path, meta, links > 0));
        }
        let to = std::fs::read_link(&path).ok()?;
        path = path.parent()?.join(to);
        if !here(&path) {
            return None;
        }
    }
    None
}

/// Whether iCloud holds what is in it, and would fetch it for whoever opens it.
fn is_elsewhere(meta: &Metadata) -> bool {
    // Tests only (not in release builds): nobody can set that flag.
    #[cfg(debug_assertions)]
    if std::env::var("QUIS_TEST_IN_ICLOUD").is_ok_and(|ino| ino == meta.ino().to_string()) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        const SF_DATALESS: u32 = 0x4000_0000;
        std::os::macos::fs::MetadataExt::st_flags(meta) & SF_DATALESS != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

/// What the file at `path` holds, as far as it may be opened.
pub fn read(path: &str, from: Option<&Path>) -> Seen {
    let Some((path, meta, linked)) = whole(path, from).and_then(followed) else { return Seen::Nothing };
    if linked && aam_core::holds_secrets(&path.to_string_lossy()) {
        return Seen::Secret;
    }
    let small = |m: &Metadata| m.is_file() && m.len() <= MAX_FILE && !is_elsewhere(m);
    if !small(&meta) {
        return Seen::Nothing;
    }
    // Opened without waiting, and looked at once more: it may be another one by now.
    let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(&path) else { return Seen::Nothing };
    if !file.metadata().is_ok_and(|m| small(&m) && (m.dev(), m.ino()) == (meta.dev(), meta.ino())) {
        return Seen::Nothing;
    }
    text_of(file).map_or(Seen::Nothing, Seen::Text)
}

fn text_of(file: File) -> Option<String> {
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    // Not a text.
    let text = bytes.len() as u64 <= MAX_FILE && !bytes.contains(&0);
    text.then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// The files directly in the folder at `path` that hold secrets by their name and aren't among `without`, each as the command
/// would name it.
pub fn in_folder(path: &str, from: Option<&Path>, without: &[String]) -> Vec<String> {
    let Some((folder, meta, _)) = whole(path, from).and_then(followed) else { return Vec::new() };
    if !meta.is_dir() || is_elsewhere(&meta) {
        return Vec::new();
    }
    let names = std::fs::read_dir(folder).into_iter().flatten().take(MAX_NAMES).flatten();
    let mut names: Vec<String> = names.filter_map(|e| e.file_name().into_string().ok()).collect();
    names.sort_unstable();
    let path = path.trim_end_matches('/');
    aam_core::secret_names(&names, without).into_iter().map(|name| if path == "." { name } else { format!("{path}/{name}") }).collect()
}
