//! What a person reads of their team, and once: that the numbers are on, what changed, that this computer was taken out.
//! Counts, never a word.

use std::collections::HashSet;

use aam_core::team::{PiiKind, TeamRules};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::document::{BadCopy, Document};

/// Where a quis carries no key that a team's guardrails could be signed with: no update brings one yet.
pub const NONE_TO_JOIN: &str = "This computer is in no team, and there is none to join yet.";

/// What has to be read here before a count leaves (`team.json`, `numbers_sentence`).
pub const NUMBERS: &str = "Your team sees how many texts quis checks here and how many things it catches, by kind, added up with everyone's, never the text itself. To say no: quis team numbers off.";
/// The gate said that this computer is in its team no more.
pub const REMOVED: &str = "This computer was taken out of your team. quis deleted the team's guardrails and words here, and goes on with your own settings.";

/// What quis kept of the team is gone, and nobody left it here.
pub const GONE: &str = "This computer was in a team and isn't any more. If that wasn't you, tell your admin.";

/// One thing to say, by the id that marks it as said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Say {
    pub id: String,
    pub text: String,
}

pub const NUMBERS_ID: &str = "numbers";
pub const REMOVED_ID: &str = "removed";
pub const JOINED_ID: &str = "joined";
pub const GONE_ID: &str = "gone";

impl Say {
    pub fn numbers() -> Say {
        Say { id: NUMBERS_ID.into(), text: NUMBERS.into() }
    }

    pub fn gone() -> Say {
        Say { id: GONE_ID.into(), text: GONE.into() }
    }

    /// This computer was joined as `name` on the day `on`, and no person typed a yes to it.
    pub fn joined(name: &str, on: &str, today: &str) -> Say {
        Say { id: JOINED_ID.into(), text: format!("This computer is in a team since {}, as \"{name}\". To take it out: quis team leave.", day_in_words(on, today)) }
    }

    pub fn json(&self) -> Value {
        json!({"id": self.id, "text": self.text})
    }
}

/// Why no prompt is sent: one sentence that says what to do.
pub fn refusal(why: BadCopy) -> &'static str {
    match why {
        BadCopy::Missing => "Nothing is sent until you run quis team: this computer has lost its copy of your team's guardrails.",
        BadCopy::Bad => "Nothing is sent until you run quis team: this computer's copy of your team's guardrails is damaged.",
        BadCopy::NeedsUpdate => "Nothing is sent until you update quis: your team's guardrails need a newer one.",
    }
}

/// Whether these problems are the team's: one of [`refusal`]'s sentences.
pub fn is_refusal(problems: &[String]) -> bool {
    matches!(problems, [one] if [BadCopy::Missing, BadCopy::Bad, BadCopy::NeedsUpdate].iter().any(|why| refusal(*why) == one))
}

/// The answer to a prompt while quis can't check any.
pub fn invalid_text(problems: &[String]) -> String {
    if is_refusal(problems) {
        format!("Archangel Michael blocked this prompt. It never reached the model.\n{}", problems[0])
    } else {
        aam_core::pipeline::config_invalid_text(problems)
    }
}

/// The kinds that these ids name.
pub fn kinds(ids: &[String]) -> Vec<PiiKind> {
    PiiKind::ALL.into_iter().filter(|k| ids.iter().any(|id| id == k.id())).collect()
}

pub fn ids(kinds: &[PiiKind]) -> Vec<String> {
    kinds.iter().map(|k| k.id().to_string()).collect()
}

/// How things were when the person last heard of them, so that what they read next holds all that changed since. The words
/// are counts: a deleted word stays nowhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Before {
    pii: Vec<String>,
    hold_when_failing: bool,
    numbers: bool,
    /// What they had turned off here when the team took it back.
    off: Vec<String>,
    /// How many words came and went.
    came: usize,
    went: usize,
}

impl Before {
    pub fn of(now: &Document) -> Before {
        Before { pii: ids(&now.rules.pii), hold_when_failing: now.rules.hold_when_failing, numbers: now.numbers, off: Vec::new(), came: 0, went: 0 }
    }

    /// With what a change from `old` to `new` leaves no trace of afterwards: the words that came and went, and what of `off`,
    /// the person's own choices until now, the team took back.
    pub fn and(mut self, old: &TeamRules, new: &TeamRules, off: &[PiiKind]) -> Before {
        for id in off.iter().filter(|k| new.pii.contains(k)).map(|k| k.id()) {
            if !self.off.iter().any(|o| o == id) {
                self.off.push(id.into());
            }
        }
        let values = |rules: &TeamRules| rules.words.iter().map(|w| w.value.clone()).collect::<HashSet<_>>();
        let (was, now) = (values(old), values(new));
        self.came += now.difference(&was).count();
        self.went += was.difference(&now).count();
        self
    }

    /// The one line that says what changed until `new`; `None`: nothing a person sees. That the numbers were turned on isn't
    /// in it: [`NUMBERS`] says that, on its own.
    pub fn changed(&self, new: &Document) -> Option<String> {
        let (was, off) = (kinds(&self.pii), kinds(&self.off));
        let mut says = Vec::new();
        let on: Vec<PiiKind> = new.rules.pii.iter().copied().filter(|k| !was.contains(k)).collect();
        let free: Vec<PiiKind> = was.iter().copied().filter(|k| !new.rules.pii.contains(k)).collect();
        let back: Vec<PiiKind> = on.iter().copied().filter(|k| off.contains(k)).collect();
        if !on.is_empty() {
            says.push(format!("{} are on for everyone now.", capital(&listed(&on))));
        }
        if !back.is_empty() {
            says.push(format!("{} are masked here again.", capital(&listed(&back))));
        }
        if !free.is_empty() {
            says.push(format!("Each person decides about {} now: masked here until you turn that off.", listed(&free)));
        }
        if new.rules.hold_when_failing != self.hold_when_failing {
            says.push(if new.rules.hold_when_failing { "When a check fails, nothing is sent, for everyone." } else { "Each person decides now what happens when a check fails." }.into());
        }
        if self.came > 0 {
            says.push(format!("{} added to the team's list.", words_were(self.came)));
        }
        if self.went > 0 {
            says.push(format!("{} taken off the team's list.", words_were(self.went)));
        }
        if self.numbers && !new.numbers {
            says.push("Your team no longer sees numbers from here.".into());
        }
        (!says.is_empty()).then(|| format!("Your team changed the guardrails. {}", says.join(" ")))
    }
}

/// `25 December`, with the year where it isn't this one's.
fn day_in_words(day: &str, today: &str) -> String {
    const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let parts: Vec<&str> = day.split('-').collect();
    let [year, month, date] = parts[..] else { return day.into() };
    let Some(month) = month.parse::<usize>().ok().and_then(|m| MONTHS.get(m.checked_sub(1)?)) else { return day.into() };
    let year = if today.starts_with(year) { String::new() } else { format!(" {year}") };
    format!("{} {month}{year}", date.trim_start_matches('0'))
}

/// `emails, phone numbers and card numbers`.
pub fn listed(kinds: &[PiiKind]) -> String {
    let names: Vec<&str> = kinds.iter().map(|k| k.name()).collect();
    match names.split_last() {
        None => String::new(),
        Some((one, [])) => one.to_string(),
        Some((last, rest)) => format!("{}{}{last}", rest.join(", "), if names.iter().any(|n| n.contains(" and ")) { ", and " } else { " and " }),
    }
}

pub fn capital(text: &str) -> String {
    let mut all = text.chars();
    all.next().map(|c| c.to_uppercase().chain(all).collect()).unwrap_or_default()
}

fn words_were(n: usize) -> String {
    if n == 1 { "1 word was".into() } else { format!("{n} words were") }
}
