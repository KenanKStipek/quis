//! What a command takes with it beside the values quis puts into it: a file that holds secrets, the environment, a login, a
//! script that a secret was written into (`gate_core::carries`; docs/aam-plugin.md §4.5). One form for Codex, which goes by
//! names alone, and for Claude Code's hook, which also looks into files.

use std::collections::{BTreeSet, HashMap, VecDeque};

use gate_core::{Carries, Lasting, Look};

use super::Dict;

/// The most files a session remembers writing a secret into.
const MAX_WRITTEN: usize = 256;
/// `look` names no more addresses than this: there may be others behind them.
const MAX_HOSTS: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Takes {
    /// Files and folders that hold passwords or keys, as the command names them.
    pub files: Vec<String>,
    /// Such files whose settings it only loads.
    pub loaded: Vec<String>,
    /// Beside those: all that it reaches other computers by, where the name of each program says which (`aws`).
    pub services: Vec<String>,
    pub environment: bool,
    /// Whose login it reads.
    pub logins: Vec<String>,
    /// Scripts it runs that hold secrets of this session.
    pub scripts: Vec<Script>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub path: String,
    /// `SECRET_1 (a password or key)`.
    pub holds: String,
    /// Tells it from every other content the file may have.
    pub key: String,
}

impl Takes {
    /// What shows by names alone.
    pub fn by_name(found: &Carries) -> Takes {
        Takes { files: found.files.clone(), loaded: found.loaded.clone(), services: found.services.clone(), environment: found.environment, logins: found.logins.clone(), scripts: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        *self == Takes::default()
    }

    /// Nothing but settings that are loaded: that is how honest work gets them, so it runs where nobody can be asked.
    pub fn only_loads(&self) -> bool {
        *self == Takes { loaded: self.loaded.clone(), services: self.services.clone(), ..Takes::default() }
    }

    pub fn add(&mut self, other: Takes) {
        let Takes { files, loaded, services, environment, logins, scripts } = other;
        let more = |to: &mut Vec<String>, from: Vec<String>| from.into_iter().for_each(|f| if !to.contains(&f) { to.push(f) });
        more(&mut self.files, files);
        more(&mut self.loaded, loaded);
        more(&mut self.services, services);
        more(&mut self.logins, logins);
        self.environment |= environment;
        self.scripts.extend(scripts);
        let files = &self.files;
        self.loaded.retain(|f| !files.contains(f));
    }

    /// What an answer holds for. No placeholder looks like one of these. A file that may go may be loaded too, and not the
    /// other way round. `folder`: where the command runs.
    pub fn keys(&self, folder: Option<&str>) -> Vec<String> {
        let mut keys: Vec<String> = self.files.iter().map(|path| format!("file {}", in_folder(folder, path))).collect();
        keys.extend(self.files.iter().chain(&self.loaded).map(|path| format!("loads {}", in_folder(folder, path))));
        keys.extend(self.environment.then(|| "the environment".to_string()));
        keys.extend(self.logins.iter().map(|whose| format!("login {whose}")));
        keys.extend(self.scripts.iter().map(|s| format!("script {} {}", in_folder(folder, &s.path), s.key)));
        keys
    }

    /// What a lasting yes may hold for: these files to these hosts, else this same command. Settings that are only loaded:
    /// for the file and the addresses that were found in the command, though more may be reached than were found, or else the
    /// programs whose names say where they go. Honest work loads its settings before every command, and would be asked before
    /// each. `value`: quis puts one into it as well.
    pub fn lasting(&self, look: &Look, value: bool) -> Lasting {
        if !value && self.only_loads() {
            match look.hosts.len() {
                0 if !self.services.is_empty() => return Lasting::By(self.services.clone()),
                1..MAX_HOSTS => return Lasting::To(look.hosts.clone()),
                _ => {}
            }
        }
        match look.lasting.clone() {
            Lasting::Begin(_) | Lasting::Here(_) if !self.is_empty() => Lasting::Same,
            _ if !self.scripts.is_empty() => Lasting::Same,
            seen => seen,
        }
    }
}

/// `path` as seen from `folder`, for telling files apart: no file is opened or looked for.
pub fn in_folder(folder: Option<&str>, path: &str) -> String {
    let whole = match folder {
        Some(folder) if !path.starts_with(['/', '~']) => format!("{folder}/{path}"),
        _ => path.to_string(),
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("{}{}", if whole.starts_with('/') { "/" } else { "" }, parts.join("/"))
}

/// The files that Codex's AI wrote a secret into, by their names, with the secrets' names.
#[derive(Default)]
pub(super) struct Written {
    files: HashMap<String, BTreeSet<String>>,
    order: VecDeque<String>,
}

impl Written {
    pub fn note(&mut self, file: String, names: impl IntoIterator<Item = String>) {
        if !self.files.contains_key(&file) {
            if self.order.len() >= MAX_WRITTEN {
                if let Some(oldest) = self.order.pop_front() {
                    self.files.remove(&oldest);
                }
            }
            self.order.push_back(file.clone());
        }
        self.files.entry(file).or_default().extend(names);
    }

    /// The secrets in the script `path`. Codex names its own folder in some calls and not in others.
    pub fn of(&self, path: &str) -> BTreeSet<String> {
        let ends = |long: &str, short: &str| long == short || (!short.starts_with('/') && long.ends_with(&format!("/{short}")));
        self.files.iter().filter(|(file, _)| ends(file, path) || ends(path, file)).flat_map(|(_, names)| names.iter().cloned()).collect()
    }
}

/// The files that a patch writes, each with the secrets in its part of it. A script may hold the patch in a string, its line
/// ends written `\n`.
pub(super) fn patched(text: &str, dict: &Dict) -> Vec<(String, Vec<String>)> {
    let text = text.replace("\\n", "\n");
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        let named = ["*** Add File: ", "*** Update File: ", "*** Move to: "].iter().find_map(|s| line.split_once(s));
        if let Some((_, file)) = named {
            out.push((file.trim().to_string(), Vec::new()));
        } else if let Some((_, names)) = out.last_mut() {
            names.extend(dict.find_matches(line).into_iter().map(String::from));
        }
    }
    out.retain(|(_, names)| !names.is_empty());
    out
}

/// The texts in a script's quotes, for one that isn't read: each may be a command.
pub(super) fn strings_of(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<(char, String)> = None;
    let mut chars = script.chars();
    while let Some(c) = chars.next() {
        match &mut open {
            None if matches!(c, '\'' | '"' | '`') => open = Some((c, String::new())),
            None => {}
            Some((by, text)) if c == *by => {
                out.push(std::mem::take(text));
                open = None;
            }
            Some((_, text)) if c == '\\' => match chars.next() {
                Some('n') => text.push('\n'),
                Some('t') => text.push('\t'),
                Some(c) => text.push(c),
                None => {}
            },
            Some((_, text)) => text.push(c),
        }
    }
    // One that never ends may be the way it was meant to be missed.
    out.extend(open.map(|(_, text)| text));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_known_by_its_name_from_every_folder() {
        assert_eq!(in_folder(Some("/srv/app"), "../b/./send.py"), "/srv/b/send.py");
        assert_eq!(in_folder(None, "./send.py"), "send.py");
        assert_eq!(in_folder(Some("/srv"), "~/x"), "~/x");
        let mut written = Written::default();
        written.note("/srv/app/send.py".into(), ["SECRET_1".to_string()]);
        written.note("a.sh".into(), ["SECRET_2".to_string()]);
        assert_eq!(written.of("send.py").len(), 1);
        assert_eq!(written.of("/tmp/a.sh").len(), 1);
        assert!(written.of("/tmp/send.py").is_empty() && written.of("nd.py").is_empty() && written.of("ba.sh").is_empty());
        (0..300).for_each(|n| written.note(format!("f{n}"), ["SECRET_1".to_string()]));
        assert!(written.files.len() == MAX_WRITTEN && written.of("a.sh").is_empty() && written.of("f299").len() == 1);
    }

    #[test]
    fn the_strings_of_a_script() {
        assert_eq!(strings_of("a('b \\'c\\'', \"d\\n\") + `e ${f}` + 'g"), ["b 'c'", "d\n", "e ${f}", "g"]);
    }
}
