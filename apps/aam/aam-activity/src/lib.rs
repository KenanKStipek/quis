//! What quis counts about its own work on this machine, so that `quis activity` and the desktop app
//! can show it: how many texts were checked, how many values of which kind were masked, what was cut,
//! blocked and stopped, and whether each running session is protected right now.
//!
//! **Counts and types only.** Never text, a value, a placeholder with its number, a file name, a path,
//! a command, a URL, a session or account id, a custom term, or the name of a custom category (recorded
//! as `CUSTOM`). The writing side takes closed sets of names ([`format`]), so there is no field a text
//! could go into. On this machine only, deleted after 30 days ([`sys::Files::sweep`], at every start of a
//! process that could record, whether it does or not).
//!
//! - `live/<pid>-<start>.json`: one small file per process that judges, now.
//! - `days/<YYYY-MM-DD>/<pid>-<start>.jsonl`: one line per event, by UTC day.
//!
//! The parts: [`format`] (the names, and how a judgment's outcome becomes a count), [`read`] (the
//! reader and the sums), [`book`] (what a process has to write, as plain data), [`record`] (the
//! recorder: a thread of its own does all the disk work, so a judgment never waits for one), and
//! [`sys`], everything that differs by system.
//!
//! `conformance/aam/activity.json` pins the bytes; the TypeScript recorder writes the same.

pub mod book;
pub mod format;
pub mod read;
pub mod record;
pub mod sys;
pub mod time;

pub use book::{Lasting, Note};
pub use read::{sums, Event, Folder, Live, Sums};
pub use record::Recorder;
