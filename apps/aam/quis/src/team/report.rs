//! What goes up: the state, and a finished day's sums (`team.json`: `state_cases`, `report_cases`, `sync_cases`,
//! `due_cases`). Closed names and counts: there is no place here for a text.

use std::collections::BTreeMap;

use aam_activity::{time, Sums};
use aam_core::team::PiiKind;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_CHECKED: u64 = 1_000_000;
pub const MAX_COUNT: u64 = 100_000;
/// How many days are kept and may be reported.
const KEPT_DAYS: i64 = 30;
/// A day is finished this long after its midnight (UTC): a running tool writes its last minute late.
pub const SETTLE_SECONDS: i64 = 600;
/// A pause, or that nothing can be checked, is told once it has lasted this long.
const STATE_AFTER_SECONDS: i64 = 86_400;

/// Whether quis is on here.
pub fn state(now: i64, failing_since: Option<i64>, paused_since: Option<i64>, folders_off: bool) -> &'static str {
    let long = |since: Option<i64>| since.is_some_and(|s| now - s >= STATE_AFTER_SECONDS);
    if long(failing_since) {
        "failing"
    } else if long(paused_since) {
        "paused"
    } else if folders_off {
        "partly"
    } else {
        "on"
    }
}

/// One finished day, as it is sent and shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayReport {
    pub day: String,
    pub checked: u64,
    #[serde(with = "in_order")]
    pub masked: Vec<(String, u64)>,
    pub removed: u64,
    pub blocked: u64,
}

/// `masked` as an object whose names keep their order.
mod in_order {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(all: &[(String, u64)], s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(all.iter().map(|(k, n)| (k, n)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, u64)>, D::Error> {
        let map = serde_json::Map::deserialize(d)?;
        Ok(map.into_iter().filter_map(|(k, n)| Some((k, n.as_u64()?))).collect())
    }
}

/// The names a report has for what was masked, in its order, each with the categories quis counts it under.
fn groups() -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    const SECRETS: &[&str] = &["SECRET"];
    const NAMES: &[&str] = &["PERSON"];
    std::iter::once(("secrets", SECRETS)).chain(PiiKind::ALL.into_iter().map(|k| (k.id(), k.categories()))).chain([("names", NAMES)])
}

fn total(counts: &BTreeMap<String, u64>, of: &[&str]) -> u64 {
    of.iter().filter_map(|c| counts.get(*c)).fold(0, |sum, n| sum.saturating_add(*n))
}

impl DayReport {
    /// A day's report from its sums; `None` when nothing was checked. An own word is nowhere in it: not as a kind, and not as
    /// the reason of a block.
    pub fn of(day: &str, sums: &Sums) -> Option<DayReport> {
        (sums.judged > 0).then(|| DayReport {
            day: day.into(),
            checked: sums.judged.min(MAX_CHECKED),
            masked: groups().map(|(name, categories)| (name.to_string(), total(&sums.masked, categories).min(MAX_COUNT))).filter(|(_, n)| *n > 0).collect(),
            removed: Sums::total(&sums.cut).min(MAX_COUNT),
            blocked: total(&sums.blocked, &["attack", "sensitive"]).min(MAX_COUNT),
        })
    }

    pub fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or_default()
    }
}

/// A sync's body.
pub fn sync_body(have: u64, quis: &str, state: &str, counts: Option<&DayReport>) -> String {
    let mut body = json!({"have": have, "quis": quis, "state": state});
    if let Some(counts) = counts {
        body["counts"] = counts.json();
    }
    body.to_string()
}

/// The report that goes with the next sync: the oldest finished day (UTC) after the day this computer showed the sentence
/// (`told_on`) and after the last one counted. `checked`: a day's sums, asked only for the days that may count.
pub fn due(now: i64, told_on: Option<&str>, counted_through: Option<&str>, sums: &mut dyn FnMut(&str) -> Sums) -> Option<DayReport> {
    let after = |day: &str| time::parse_day(day).map(|d| d / time::DAY + 1);
    let told = after(told_on?)?;
    let counted = match counted_through {
        Some(day) => after(day)?,
        None => i64::MIN,
    };
    let oldest = now.div_euclid(time::DAY) - (KEPT_DAYS - 1);
    let running = (now - SETTLE_SECONDS).div_euclid(time::DAY);
    (told.max(counted).max(oldest)..running).map(|d| time::day(d * time::DAY)).find_map(|day| DayReport::of(&day, &sums(&day)))
}
