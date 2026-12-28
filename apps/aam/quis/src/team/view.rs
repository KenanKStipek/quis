//! How this computer stands to its team, for a program and for a person (`team.json`, `commands`).

use aam_core::pipeline::{FailMode, JudgeTools};
use aam_core::team::{Own, PiiKind};
use serde_json::{json, Value};

use super::document::BadCopy;
use super::follow;
use super::says::{self, Say};
use super::store::{Folder, InTheWay, Standing, State};
use super::sync;
use crate::config::{Config, Overrides};

const FORMAT: u64 = 1;
/// The protocol of `quis team engine`: aam-pi looks for this name in a quis before it asks it.
pub const ENGINE_PROTOCOL: &str = "aam-team/1";

/// Everything the commands print.
pub struct View {
    pub standing: Standing,
    pub state: State,
    pub own: Own,
    /// Whether quis is on here, as the team hears it.
    pub on: &'static str,
    /// Why there is no copy that can be used, where that lies with the folder.
    pub in_the_way: Option<InTheWay>,
}

impl View {
    pub fn read(folder: &Folder, overrides: &Overrides) -> View {
        let own = Config::load(overrides).map(|c| follow::own(&c)).unwrap_or_default();
        let standing = folder.standing();
        let in_the_way = if matches!(standing, Standing::Refuses(..)) { folder.in_the_way() } else { None };
        View { standing, state: folder.state(), own, on: sync::state_now(overrides, sync::now()), in_the_way }
    }

    pub fn say(&self) -> Vec<Say> {
        self.state.to_say(self.standing.joined(), self.standing.document())
    }

    /// What is wrong, by its stable word.
    pub fn problem(&self) -> Option<&str> {
        let of_the_last_try = || self.state.again.as_ref().and_then(|t| t.problem.as_deref());
        match &self.standing {
            Standing::NoTeam => None,
            Standing::Refuses(why, _) => Some(code(*why)),
            Standing::Holds(here) if here.now.document.update => Some(code(BadCopy::NeedsUpdate)),
            Standing::Holds(_) => of_the_last_try(),
        }
    }

    /// Each kind of PII: whether it is masked, and who says so.
    pub fn rows(&self) -> Vec<(PiiKind, bool, &'static str)> {
        let Standing::Holds(here) = &self.standing else { return Vec::new() };
        let off = here.joined.off();
        let row = |kind: PiiKind| match () {
            () if here.now.document.rules.pii.contains(&kind) => (kind, true, "team"),
            // With our cloud in it all of it stays masked.
            () if off.contains(&kind) && !self.own.hybrid => (kind, false, "you"),
            () => (kind, true, "quis"),
        };
        PiiKind::ALL.into_iter().map(row).collect()
    }

    /// Whether nothing is sent when a check fails, and who says so.
    pub fn hold(&self) -> Option<(bool, &'static str)> {
        let document = self.standing.document()?;
        Some(match (document.rules.hold_when_failing, self.own.fail_mode) {
            (true, _) => (true, "team"),
            (false, FailMode::Closed) => (true, "quis"),
            (false, FailMode::Open) => (false, "you"),
        })
    }

    /// `quis team --json`.
    pub fn json(&self) -> Value {
        let Some((name, numbers_here)) = self.name() else {
            let mut none = json!({"v": FORMAT, "joined": false});
            let say = self.say();
            if !say.is_empty() {
                none["say"] = say.iter().map(Say::json).collect();
            }
            return none;
        };
        let document = self.standing.document();
        json!({
            "v": FORMAT,
            "joined": true,
            "name": name,
            "version": document.map(|d| d.version),
            "heard_at": self.state.heard_at,
            "problem": self.problem(),
            "always": ["secrets", "attacks"],
            "pii": self.rows().iter().map(|(kind, on, by)| json!({"kind": kind.id(), "on": on, "by": by})).collect::<Vec<_>>(),
            "hold_when_failing": self.hold().map(|(on, by)| json!({"on": on, "by": by})),
            "team_words": document.map(|d| d.rules.words.len()),
            "numbers": {
                "team": document.is_some_and(|d| d.numbers),
                "here": numbers_here,
                "told_on": self.state.told_on,
                "last": self.state.last.as_ref().map(|r| r.json()),
            },
            "state": self.on,
            "say": self.say().iter().map(Say::json).collect::<Vec<_>>(),
        })
    }

    /// The computer's name in its team, and whether numbers may go; `None`: in no team.
    fn name(&self) -> Option<(&str, bool)> {
        match &self.standing {
            Standing::NoTeam => None,
            other => Some(other.joined().map_or(("", true), |j| (j.name.as_str(), j.numbers))),
        }
    }

    /// `quis team engine`: what a program that checks prompts by itself has to keep.
    pub fn engine_json(&self) -> Value {
        let tools = |t: JudgeTools| match t {
            JudgeTools::None => "none",
            JudgeTools::Mcp => "mcp",
            JudgeTools::All => "all",
        };
        let line = |version: Option<u64>, prompts: &str, signals_off: &[&str], open: bool, judge_tools: JudgeTools, words: Vec<Value>| {
            json!({
                "v": FORMAT, "joined": true, "version": version, "problem": self.problem(), "prompts": prompts, "signals_off": signals_off,
                "fail_mode": if open { "open" } else { "closed" }, "judge_tools": tools(judge_tools), "words": words,
                "say": self.say().iter().map(Say::json).collect::<Vec<_>>(),
            })
        };
        match &self.standing {
            Standing::NoTeam => self.json(),
            Standing::Holds(here) => {
                let rules = follow::rules(here, &self.own);
                let words = here.now.document.rules.words.iter().map(|w| json!({"value": w.value, "category": w.category})).collect();
                line(Some(here.now.document.version), "checked", &rules.signals_off, rules.fail_mode == FailMode::Open, rules.judge_tools, words)
            }
            Standing::Refuses(why, _) => {
                let mut line = line(None, "refused", &[], false, JudgeTools::Mcp, Vec::new());
                line["reason"] = says::refusal(*why).into();
                line
            }
        }
    }

    /// The same for a person, without what is said once ([`View::say`]).
    pub fn words(&self) -> String {
        let mut lines = Vec::new();
        let when = |text: &String| aam_activity::time::parse(text).map(aam_activity::sys::local_time);
        let heard = self.state.heard_at.as_ref().and_then(when);
        // Not ours: it has this computer's key, and says what is masked here.
        let elsewhere = self.standing.joined().map(|j| j.url.as_str()).filter(|url| !quis_cli::config::same_url(url, quis_cli::config::DEFAULT_API_URL));
        let elsewhere = elsewhere.map(|url| format!("  Its guardrails come from {url}, not from our cloud. If you don't know that address, run quis team leave."));
        match &self.standing {
            Standing::NoTeam if !super::keys::any() => return says::NONE_TO_JOIN.into(),
            Standing::NoTeam => return "This computer is in no team. To add it, get a code in the console and run quis team join.".into(),
            Standing::Refuses(why, joined) => {
                lines.push(self.title());
                lines.extend(elsewhere);
                lines.push(format!("  {}", says::refusal(*why)));
                lines.push(match &self.in_the_way {
                    Some(way) => format!("  {}", way.says().trim_end()),
                    None => format!("  {}", self.mend(*why, joined.is_some())),
                });
                return lines.join("\n");
            }
            Standing::Holds(_) => {
                lines.push(self.title());
                lines.extend(elsewhere);
            }
        }
        lines.push(format!("  Last heard from your team: {}", heard.unwrap_or_else(|| "not since it joined".into())));
        if let Some(text) = self.problem().and_then(trouble) {
            lines.push(format!("  {text}"));
        }
        let mut row = |what: &str, how: String| lines.push(format!("  {what:<40}{how}"));
        row("API keys and secrets", "masked, always".into());
        row("Known attack phrases", "removed or blocked, always".into());
        for (kind, on, by) in self.rows() {
            row(&says::capital(kind.name()), by_whom(if on { "masked" } else { "not masked" }, by));
        }
        if let Some((on, by)) = self.hold() {
            row("When a check fails", by_whom(if on { "nothing is sent" } else { "prompts are sent" }, by));
        }
        if let Some(document) = self.standing.document() {
            row("Your team's own words", if document.rules.words.is_empty() { "none".into() } else { format!("{}, masked", document.rules.words.len()) });
            row("Numbers", self.numbers_in_words(document.numbers));
        }
        if let Some(last) = &self.state.last {
            lines.push(format!("  The last report, word for word: {}", last.json()));
        }
        lines.join("\n")
    }

    fn title(&self) -> String {
        let name = self.name().map(|(n, _)| n).filter(|n| !n.is_empty()).map(|n| format!(" as \"{n}\"")).unwrap_or_default();
        format!("This computer is in your team{name}.")
    }

    fn numbers_in_words(&self, team: bool) -> String {
        let here = self.name().is_none_or(|(_, here)| here);
        match (team, here) {
            (false, _) => "your team doesn't ask for them".into(),
            (true, true) if self.problem() == Some("no_plan") => "none while your team has no plan".into(),
            (true, false) => "none go to your team: you turned them off".into(),
            (true, true) => match &self.state.told_on {
                Some(day) => format!("one report a day, for the days after {day}. To say no: quis team numbers off"),
                None => "none yet: they start once this computer has told you".into(),
            },
        }
    }

    /// What to do about a copy that doesn't hold, after quis has just tried by itself.
    fn mend(&self, why: BadCopy, known: bool) -> &'static str {
        match (why, known, self.state.again.as_ref().and_then(|t| t.problem.as_deref())) {
            (BadCopy::NeedsUpdate, ..) => "quis can't read what your team's guardrails say now. Update it with quis update, or leave the team with quis team leave.",
            (_, false, _) | (_, _, Some("unknown_computer" | "key_bad")) => "quis can't get them again by itself. Run quis team leave, then quis team join with a new code.",
            (_, _, Some("no_plan")) => "Your team's plan has ended, so quis can't get them again. Ask your admin, or run quis team leave.",
            (_, _, Some("bad_answer")) => "quis asked for them again and couldn't use what came. Run quis team again later, or leave the team with quis team leave.",
            _ => "quis asked for them again and got no answer yet. Check your network and run quis team once more, or leave the team with quis team leave.",
        }
    }
}

fn code(why: BadCopy) -> &'static str {
    match why {
        BadCopy::Missing => "copy_missing",
        BadCopy::Bad => "copy_bad",
        BadCopy::NeedsUpdate => "update_quis",
    }
}

/// A trouble that leaves the guardrails in force.
fn trouble(problem: &str) -> Option<&'static str> {
    Some(match problem {
        "update_quis" => "Your team asks for something this quis doesn't know yet. Update quis; until then the rest holds.",
        "unknown_computer" => "Our cloud doesn't know this computer any more. What is below still holds. To follow changes again, run quis team leave, then quis team join with a new code.",
        "key_bad" => "quis can't read the key any more that your team gave this computer. What is below still holds. To follow changes again, run quis team leave, then quis team join with a new code.",
        "no_plan" => "Your team's plan has ended. What is below still holds, and no numbers go out.",
        "bad_answer" => "quis couldn't use what our cloud answered the last time. What is below still holds, and quis tries again by itself. If it stays like this, tell your admin.",
        "unreachable" => "Our cloud didn't answer the last time. What is below still holds, and quis tries again by itself.",
        _ => return None,
    })
}

fn by_whom(what: &str, by: &str) -> String {
    match by {
        "team" => format!("{what} (your team)"),
        "you" => format!("{what} (you)"),
        _ => what.into(),
    }
}

/// These were shown to the person here. A failure is silent: then they are shown again.
pub fn told(ids: &[String]) {
    let Some(folder) = Folder::of_this_user().filter(|_| !ids.is_empty()) else { return };
    let _ = folder.change_state(|state, standing| {
        for id in ids {
            state.told(id, sync::now(), standing.joined(), standing.document());
        }
    });
}
