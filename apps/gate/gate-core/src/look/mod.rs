//! What a shell command does with what stands in it (docs/aam-plugin.md §4.5): whether it all stays on this
//! computer, which other computers it names, and what a lasting yes to it may hold for. One reader for quis, the
//! Claude Code hook and, through the engine's WebAssembly, pi.
//!
//! [`look`] never says that a command is safe to run, only that it sends nothing away, and it says so only when it
//! has read the whole command and knows every program, option and variable in it. Each list below is one of what is
//! known to be harmless. What isn't on it is a no: a question too many is cheaper than a key too few.
//!
//! The command is read as it will run, with the real values in it: a value that holds a `$(` changes what runs.

mod address;
mod beginning;
mod carries;
mod databases;
mod loose;
mod programs;
mod read;
mod secret_files;

use serde::Serialize;

pub use carries::{carries, holds_secrets, secret_names, written_files, Carries};

use programs::{Inside, Place};
use read::{Input, Simple};

/// The longest command that is read. A longer one doesn't stay here.
const MAX_COMMAND: usize = 1024 * 1024;
/// How deep a command may stand in another (`sudo sh -c '…'`).
const MAX_DEPTH: usize = 3;
/// The most hosts that are named.
const MAX_HOSTS: usize = 16;

/// What [`look`] sees in a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Look {
    /// It sends nothing away: quis has read all of it and knows every program in it.
    pub stays: bool,
    /// The other computers it names, in order, as far as quis finds them. For a person to read. A name that isn't
    /// plain ASCII is written `xn--…`. Where quis knows where every program sends things ([`Lasting::To`]) these are
    /// they, and no other: not an address that stands in the data.
    pub hosts: Vec<String>,
    pub lasting: Lasting,
}

/// What a yes for the rest of a session may hold for, beside the value it was given for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lasting {
    /// Whatever sends it to these hosts: quis knows where every program in the command sends things.
    To(Vec<String>),
    /// Commands that begin with these words.
    Begin(String),
    /// This program of a database's (`pg_dump`), as long as it works on this computer.
    Here(String),
    /// These programs, each of which goes where its name says (`aws`), and nothing beside them. [`look`] never says it: it is
    /// for settings that are only loaded ([`Carries::services`]).
    By(Vec<String>),
    /// This command, to the letter.
    Same,
}

/// Look at `command` as it will run: one a POSIX shell, bash or zsh gets (not PowerShell's).
pub fn look(command: &str) -> Look {
    let read = (command.len() <= MAX_COMMAND).then(|| read::read(command)).flatten();
    let mut to = Vec::new();
    let known = read.as_deref().is_some_and(|all| all_known(all, &Place::default(), &mut to));
    if known && to.is_empty() {
        return Look { stays: true, hosts: to, lasting: Lasting::Same };
    }
    if known && to.len() <= MAX_HOSTS {
        return Look { stays: false, hosts: to.clone(), lasting: Lasting::To(to) };
    }
    to.truncate(MAX_HOSTS);
    let mut hosts = if known { to } else { Vec::new() };
    address::named_in(command, &mut hosts);
    let lasting = match read.as_deref() {
        Some(all) if hosts.is_empty() => beginning::beginning(all),
        _ => Lasting::Same,
    };
    Look { stays: false, hosts, lasting }
}

/// Whether a command may run in `folder` as in any other: what it writes there by a plain name stays on this computer, and
/// doesn't run by itself (`> config` in `~/.ssh` is as good as its folder).
pub fn is_plain_folder(folder: &str) -> bool {
    let word = read::Word { text: folder.into(), ..Default::default() };
    !folder.trim_matches('/').is_empty() && !folder.contains(char::is_control) && programs::file_ok(&word, &Place::default())
}

/// Whether quis knows where every one of `all` sends things; the hosts that aren't this computer go into `to`.
fn all_known(all: &[Simple], place: &Place, to: &mut Vec<String>) -> bool {
    let climbs = place.climbs || programs::climbs(all);
    all.iter().all(|one| {
        let place = Place { climbs, input: if one.input == Input::Nothing { place.input } else { &one.input }, ..*place };
        programs::known(one, &place, to)
    })
}

/// [`all_known`] of the command in `text`, which another one runs.
fn inner_known(text: &str, place: &Place, inside: Option<Inside>, to: &mut Vec<String>) -> bool {
    place.depth < MAX_DEPTH
        && read::read(text).is_some_and(|all| !all.is_empty() && all_known(&all, &Place { depth: place.depth + 1, inside, ..*place }, to))
}

#[cfg(test)]
mod tests;
