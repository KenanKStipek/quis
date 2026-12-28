//! Files that hold secrets by what they are called or where they lie (docs/aam-plugin.md §4.5). Nothing is opened.
//!
//! A name may have `*`, `?` and `[…]` in it: then it counts if it could be one of the list. macOS doesn't tell large
//! letters from small ones, nor `ſ` from `s`.

use super::read::VAR;

/// Names, wherever the file lies.
const NAMES: &[&str] = &[
    ".env", ".env.local", ".env.production", ".envrc", ".dev.vars", ".netrc", "_netrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf", ".vault-token",
    ".zsh_history", ".bash_history", ".sh_history", ".zhistory", ".histfile", "fish_history", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
];
/// How names end.
const ENDS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".tfstate", ".tfstate.backup", ".tfvars", ".tfvars.json"];
/// What stands behind `.env` in a file that is there to be read by everybody.
const EXAMPLES: &[&str] = &["example", "sample", "template"];
/// Folders everything in which counts, each a path's parts one behind the other, wherever they stand.
const PLACES: &[&[&str]] = &[
    &[".aws"], &[".azure"], &[".kube"], &[".gnupg"], &[".config", "gh"], &[".config", "gcloud"], &[".config", "rclone"], &[".docker", "config.json"],
    &[".cargo", "credentials.toml"], &[".cargo", "credentials"], &[".m2", "settings.xml"], &["library", "keychains"], &[".codex", "auth.json"],
    &[".claude", ".credentials.json"], &[".pi", "agent", "auth.json"], &["library", "application support", "google", "chrome"],
    &["library", "application support", "chromium"], &["library", "application support", "firefox"], &["library", "application support", "bravesoftware"],
    &["library", "application support", "microsoft edge"], &["library", "application support", "arc"], &["library", "safari"], &["library", "cookies"],
    &[".mozilla"], &[".config", "google-chrome"], &[".config", "chromium"],
];
/// The same in a person's home folder only: a project has folders and files of these names too.
const HOME: &[&[&str]] = &[&[".npmrc"], &[".codex"], &[".claude"], &[".claude.json"], &[".pi", "agent"]];
/// What `~/.ssh` holds for everybody to read.
const SSH_OPEN: &[&str] = &["known_hosts", "known_hosts.old", "config", "authorized_keys"];

/// What stands for something else in a name.
const PATTERN: [char; 4] = ['*', '?', '[', VAR];
/// The longest pattern that is held against the names above, none of which is longer than half of that.
const MAX_PATTERN: usize = 64;

/// Whether the file or folder at `path` holds secrets by its name or place. [`VAR`] in it stands for anything.
pub(super) fn holds(path: &str) -> bool {
    let path = folded(path);
    let pattern = path.contains(PATTERN);
    let is = |part: &str, name: &str| part == name || (pattern && could_be(part, name));
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let Some(&last) = parts.last() else { return false };
    if last.len() > 255 {
        return false;
    }
    if is_env(last) || NAMES.iter().any(|n| is(last, n)) || ENDS.iter().any(|end| last.ends_with(end) && last.len() > end.len()) {
        return !EXAMPLES.iter().any(|e| last.starts_with(".env") && last.ends_with(e));
    }
    if let Some(at) = parts.iter().position(|p| is(p, ".ssh")) {
        return at + 1 == parts.len() || !(last.ends_with(".pub") || SSH_OPEN.contains(&last));
    }
    let stands = |place: &[&str], from: usize| parts.get(from..from + place.len()).is_some_and(|here| here.iter().zip(place).all(|(p, name)| is(p, name)));
    let home = match parts[..] {
        [first, ..] if first.starts_with('~') || (first == "root" && path.starts_with('/')) => Some(1),
        ["users" | "home", ..] if path.starts_with('/') => Some(2),
        _ => None,
    };
    PLACES.iter().any(|place| (0..parts.len()).any(|from| stands(place, from))) || home.is_some_and(|from| HOME.iter().any(|place| stands(place, from)))
}

/// Whether the file at `path` is there for everybody to read, whatever it holds: an example, a public key.
pub(super) fn is_open(path: &str) -> bool {
    let path = folded(path);
    let last = path.rsplit('/').next().unwrap_or("");
    let ssh = path.split('/').any(|p| p == ".ssh");
    last.ends_with(".pub") || last.starts_with("known_hosts") || (ssh && SSH_OPEN.contains(&last)) || (last.starts_with(".env") && EXAMPLES.iter().any(|e| last.ends_with(e)))
}

fn is_env(name: &str) -> bool {
    [".env.", ".env-", ".env_"].iter().any(|start| name.starts_with(start))
}

/// Which of the files `names`, all in one folder, hold secrets by their name and aren't left out by one of `without`.
pub(super) fn among(names: &[String], without: &[String]) -> Vec<String> {
    let left_out = |name: &str| {
        without.iter().take(64).any(|w| {
            let w = folded(w);
            like(w.trim_start_matches("./").trim_matches('/'), &folded(name))
        })
    };
    names.iter().filter(|name| holds(name) && !left_out(name)).cloned().collect()
}

fn folded(path: &str) -> String {
    if path.is_ascii() {
        return path.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(path.len());
    for c in path.chars().flat_map(char::to_lowercase) {
        match c {
            'ſ' => out.push('s'),
            'ß' => out.push_str("ss"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            c => out.push(c),
        }
    }
    out
}

/// Whether a part of a path is a pattern that a shell could fill in with `name`.
fn could_be(part: &str, name: &str) -> bool {
    if part.chars().next().is_some_and(|c| !PATTERN.contains(&c) && !name.starts_with(c)) || !part.contains(PATTERN) {
        return false;
    }
    // A shell's `*` doesn't stand for a first dot, and one that says nothing of the name is no reason.
    let dot = !name.starts_with('.') || part.starts_with(['.', '[']);
    dot && part.len() <= MAX_PATTERN && part.contains(|c: char| c.is_ascii_alphanumeric() || c == '.') && like(part, name)
}

/// `*`, `?`, `[…]` and [`VAR`] as a shell reads them.
fn like(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().take(256).collect(), name.chars().take(256).collect());
    let (mut i, mut j) = (0, 0);
    // The last `*`, and how far it reaches.
    let mut star: Option<(usize, usize)> = None;
    while j < n.len() {
        let next = match p.get(i) {
            Some('*') | Some(&VAR) => {
                star = Some((i, j));
                i += 1;
                continue;
            }
            Some('?') => Some(i + 1),
            Some('[') => one_of(&p[i..], n[j]).map(|len| i + len),
            Some(c) if *c == n[j] => Some(i + 1),
            _ => None,
        };
        match (next, star) {
            (Some(next), _) => (i, j) = (next, j + 1),
            (None, Some((at, reach))) => {
                star = Some((at, reach + 1));
                (i, j) = (at + 1, reach + 1);
            }
            (None, None) => return false,
        }
    }
    p[i..].iter().all(|c| matches!(c, '*' | &VAR))
}

/// How long the `[…]` at `p[0]` is, if `c` is in it.
fn one_of(p: &[char], c: char) -> Option<usize> {
    let not = matches!(p.get(1), Some('!' | '^'));
    let from = 1 + usize::from(not);
    let end = from + 1 + p.get(from + 1..)?.iter().position(|c| *c == ']')?;
    let set = &p[from..end];
    let within = set.contains(&c) || set.windows(3).any(|w| w[1] == '-' && (w[0]..=w[2]).contains(&c));
    (within != not).then_some(end + 1)
}
