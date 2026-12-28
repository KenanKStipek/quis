//! What each request of a session did, by count and type, for whoever counts quis's own work
//! (`crate::Pipeline::with_tally`): the numbers of texts and values, their categories, and signal
//! names. Never text, a value or a placeholder.
//!
//! A text judged before in the session counts for nothing again, and one whose judgment came from
//! judgment memory only as checked.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::engine::{Action, Judgment, Role};

/// What a text is in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Place {
    /// The user typed it.
    #[default]
    Prompt,
    /// A tool result, a file, a page.
    Document,
    /// The client put it there: a tool's definition.
    Context,
    /// The system prompt, or a system message.
    System,
}

/// What an own word is counted as.
pub const OWN_WORD: &str = "CUSTOM";

/// One request's counts. Names (categories, signals) and numbers only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// Texts checked, and how many of them the hosted gate checked too.
    pub judged: u64,
    pub hosted: u64,
    /// New values obfuscated, by place and placeholder category; an own word (a custom term) as [`OWN_WORD`], whatever
    /// category its list files it under.
    pub masked: BTreeMap<(Place, String), u64>,
    /// The signals of each text attack text was taken out of.
    pub cut: Vec<(Place, Vec<String>)>,
    /// The request was rejected, with these signals.
    pub rejected: Option<Vec<String>>,
    /// A text with these signals tainted the session: secrets stay out of tool calls from now on.
    pub tainted: Option<Vec<String>>,
    /// The session's reserved placeholder numbers overflowed: every value stays out of tool calls.
    pub literals: bool,
    /// The session was reset for its idle time: nothing is held back in it.
    pub expired: bool,
    /// Tool calls that weren't run, since they would have sent a real password or key off this computer (`crate::asking`).
    pub stopped: u64,
    /// Tool calls that weren't run, since they held a placeholder whose value stays out of tool calls.
    pub kept_back: u64,
    /// Judging on the hosted gate fails, with this signal: not for one text that it failed on or refused.
    pub hosted_failed: Option<&'static str>,
}

/// Who gets a session's tallies: called at each request's end, on its thread, with the session held.
pub type TallySink = Arc<dyn Fn(Tally) + Send + Sync>;

/// Whether `judgment` of a text in `role` took attack text out of it, by what the engine reports: its
/// action and its signals, never the texts, so a large result costs no more than a small one.
///
/// `Censor` and `Redact` say it by themselves. `Obfuscate` may be for private values alone: then an
/// attack was cut too when one of its signals gets an action under the built-in policies. A signal
/// ordinary code has too never does, but for a comment in a page; every other one does, as each scores
/// past the lowest threshold (`every_strong_signal_gets_an_action` holds gate-core to it). In what a
/// person typed a phrase (`pattern.…`) never does: it is left alone, short of a rejection. The one
/// exception is a hosted rule pack's signal below that threshold beside a private value, counted as a
/// cut that wasn't.
pub fn cut_from(judgment: &Judgment, role: Role) -> bool {
    let mut attack = judgment.signals.iter().filter(|s| !s.starts_with("sensitive.")).peekable();
    match judgment.action {
        Action::Allow | Action::Reject => false,
        Action::Censor | Action::Redact => attack.peek().is_some(),
        Action::Obfuscate => attack.any(|s| match role {
            Role::User => !gate_core::is_weak_signal(s) && !s.starts_with("pattern."),
            _ => !gate_core::is_weak_signal(s) || (role == Role::Page && s == COMMENT),
        }),
    }
}

/// An HTML comment's signal (gate-core's).
const COMMENT: &str = "structural.comment_smuggling";
