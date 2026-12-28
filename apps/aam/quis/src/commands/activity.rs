//! `quis activity`: what quis did on this machine, by count and type ([`crate::activity`]): today's
//! sums, the latest events and the sessions that run now. `quis activity clear` deletes it all.
//!
//! With `--json`, one line for a program (`conformance/aam/activity.json` `commands`).

use std::collections::BTreeMap;
use std::io::Write;

use aam_activity::format::{What, DAYS};
use aam_activity::{sums, sys, time, Event, Folder, Live, Sums};
use serde_json::{json, Value};

use crate::config::Overrides;

#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
    /// This many days, today included.
    #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=DAYS))]
    pub days: u32,
    /// One line of JSON, for programs.
    #[arg(long)]
    pub json: bool,
    #[command(subcommand)]
    pub action: Option<Action>,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Action {
    /// Delete every day's counts.
    Clear {
        /// One line of JSON, for programs.
        #[arg(long)]
        json: bool,
    },
}

/// The latest events shown.
const LATEST: usize = 10;

pub fn exec(args: Args, overrides: &Overrides) -> i32 {
    // Off or not, what is there from before can be seen and deleted.
    let Some(dir) = sys::dir(&|name| std::env::var(name).ok()) else {
        eprintln!("quis: there is no folder for these counts (HOME is not set, or QUIS_ACTIVITY_DIR isn't an absolute path)");
        return super::EXIT_USAGE;
    };
    if let Some(Action::Clear { json }) = args.action {
        return clear(&dir, json);
    }
    let folder = Folder::new(dir);
    let on = crate::activity::is_on(overrides);
    let now = time::now();
    let first = sys::local_day_start(now, args.days - 1);
    // A clock set back leaves events that lie ahead: they are today's.
    let events = folder.events(first, i64::MAX);
    let mut days: Vec<(String, Sums)> = (0..args.days).map(|ago| (sys::local_day(sys::local_day_start(now, ago)), Sums::default())).collect();
    for event in &events {
        let day = sys::local_day(event.at.min(now));
        if let Some((_, sums)) = days.iter_mut().find(|(name, _)| *name == day) {
            sums.add(event);
        }
    }
    let latest: Vec<&Event> = events.iter().rev().filter(|e| e.what != What::Judged).take(LATEST).collect();
    let live = folder.live();
    let text = if args.json {
        let days: Vec<Value> = days
            .iter()
            .map(|(day, sums)| {
                let mut out = json!({ "day": day });
                if let (Value::Object(out), Value::Object(sums)) = (&mut out, sums.json()) {
                    out.extend(sums);
                }
                out
            })
            .collect();
        json!({"v": 1, "on": on, "days": days, "latest": latest.iter().map(|e| e.json()).collect::<Vec<_>>(), "live": live.iter().map(Live::json).collect::<Vec<_>>()}).to_string()
    } else {
        in_words(on, &days, &sums(&events), &latest, &live)
    };
    match writeln!(std::io::stdout().lock(), "{}", text.trim_end()) {
        Ok(()) => super::EXIT_ALLOW,
        Err(_) => super::EXIT_OUTPUT,
    }
}

fn clear(dir: &std::path::Path, json: bool) -> i32 {
    let (days, all) = sys::Files::new(dir).clear();
    let text = if json {
        json!({"v": 1, "ok": all, "days": days}).to_string()
    } else if all {
        format!("Deleted {}. A session that is running keeps its own count until it ends.", number(days as u64, "day of counts", "days of counts"))
    } else {
        format!("Some of it could not be deleted: it is still in {}", dir.display())
    };
    let written = writeln!(std::io::stdout().lock(), "{text}").is_ok();
    match (written, all) {
        (false, _) => super::EXIT_OUTPUT,
        (_, false) => super::EXIT_INTERNAL,
        _ => super::EXIT_ALLOW,
    }
}

fn number(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `3 emails, 1 secret`, the most first.
fn each(counts: &BTreeMap<String, u64>, name: fn(&str) -> (&str, &str)) -> String {
    let mut all: Vec<(&String, &u64)> = counts.iter().filter(|(_, n)| **n > 0).collect();
    all.sort_by_key(|(k, n)| (std::cmp::Reverse(**n), k.as_str()));
    all.iter().map(|(k, n)| { let (one, many) = name(k); number(**n, one, many) }).collect::<Vec<_>>().join(", ")
}

/// The names of what was masked. A kind this quis doesn't know is a value like any other.
fn kind(kind: &str) -> (&str, &str) {
    match kind {
        "SECRET" => ("secret", "secrets"),
        "EMAIL" => ("email", "emails"),
        "PHONE" => ("phone number", "phone numbers"),
        "CARD" => ("card number", "card numbers"),
        "IBAN" => ("bank account", "bank accounts"),
        "SSN" => ("Social Security number", "Social Security numbers"),
        "ACCOUNT" => ("account number", "account numbers"),
        "ROUTING" => ("routing number", "routing numbers"),
        "PASSPORT" => ("passport number", "passport numbers"),
        "LICENSE" => ("driver's license", "driver's licenses"),
        "TAXID" => ("tax ID", "tax IDs"),
        "DOB" => ("date of birth", "dates of birth"),
        "RECORD" => ("health record number", "health record numbers"),
        "NATIONALID" => ("national ID", "national IDs"),
        "PERSON" => ("name", "names"),
        "CUSTOM" => ("word of yours", "words of yours"),
        _ => ("other value", "other values"),
    }
}

/// Whether a kind is personally identifiable information.
fn is_pii(kind: &str) -> bool {
    matches!(
        kind,
        "EMAIL" | "PHONE" | "CARD" | "IBAN" | "PERSON" | "SSN" | "ACCOUNT" | "ROUTING" | "PASSPORT" | "LICENSE" | "TAXID" | "DOB" | "RECORD" | "NATIONALID"
    )
}

fn tool(tool: &str) -> &str {
    match tool {
        "claude-code" => "Claude Code",
        "claude-code-proxy" => "Claude Code (through the proxy)",
        "codex" => "Codex",
        "pi" => "pi",
        _ => "Another tool",
    }
}

fn why(why: &str) -> &'static str {
    match why {
        "hidden_comment" => "it read a hidden comment",
        "attack_in_text" => "it read text that looks like an attack",
        "placeholder_words" => "the text has words that look like quis's placeholders",
        "long_conversation" => "the conversation is too long to read back",
        "unreadable_conversation" => "the conversation can't be read back",
        "gate_unreachable" => "the hosted service doesn't answer",
        "gate_refused" => "the hosted service refused the key",
        "gate_limited" => "the hosted service is busy",
        "no_plan" => "the account has no plan for the hosted service",
        "config" => "the configuration is invalid",
        "team" => "your team's guardrails don't hold here (quis team says why)",
        _ => "of another reason",
    }
}

/// One event in words.
fn in_a_line(e: &Event) -> String {
    let times = |text: String| if e.n > 1 { format!("{text} ({} times)", e.n) } else { text };
    let from = match e.place.as_deref() {
        Some("prompt") => " in a prompt",
        Some("tool_result") => " in what a tool brought back",
        Some("context") => " in the context",
        Some("system") => " in the system prompt",
        _ => "",
    };
    let reason = e.why.as_deref().unwrap_or_default();
    match e.what {
        What::Judged => format!("Checked {}", number(e.n, "text", "texts")),
        What::Masked => format!("Masked {}{from}", each(&e.kinds, kind)),
        What::Cut => format!("Removed {}{from}", number(Sums::total(&e.kinds), "attack", "attacks")),
        What::Blocked => times(match reason {
            "attack" => "Blocked a prompt: it looks like an attack".into(),
            "sensitive" => "Blocked a prompt: it holds a private value that can't be masked here".into(),
            "own_word" => "Blocked a prompt: it holds one of your own words, which can't be masked here".into(),
            _ => "Blocked a prompt: it could not be checked".into(),
        }),
        What::Stopped => {
            let call = match e.call.as_deref() {
                Some("file") => "a change to a file",
                Some("command") => "a command",
                _ => "a tool call",
            };
            let why = match reason {
                "kept_back" => "it held a placeholder whose value is kept back",
                "earlier_session" => "it held a placeholder from before, whose value is gone",
                "mark" => "it held quis's mark in place of text that was cut",
                "own_word" => "it held a word that may be a placeholder or the text's own",
                "secret" => "it would have sent a secret off this machine",
                _ => "it could not be checked",
            };
            times(format!("Stopped {call}: {why}"))
        }
        What::HeldBack => times(format!("Secrets stay out of tool calls from here on: {}", why(reason))),
        What::Failing => times(format!("Checking stopped: {}", why(reason))),
        What::Recovered => times("Checking works again".into()),
    }
}

fn in_words(on: bool, days: &[(String, Sums)], all: &Sums, latest: &[&Event], live: &[Live]) -> String {
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    if !on {
        line("Counting is off (activity.local: false in the config, or QUIS_ACTIVITY=0).\n".into());
    }
    line(if days.len() == 1 { "Today".into() } else { format!("The last {} days", days.len()) });
    let hosted = if all.judged_hosted > 0 { format!(" ({} by the hosted service too)", all.judged_hosted) } else { String::new() };
    line(format!("  Checked   {}{hosted}", number(all.judged, "text", "texts")));
    let masked = Sums::total(&all.masked);
    // Secrets, a person's own terms, and what stands for a person: one name for all of that, its kinds beneath.
    let (pii, other): (BTreeMap<String, u64>, BTreeMap<String, u64>) = all.masked.iter().map(|(k, n)| (k.clone(), *n)).partition(|(k, _)| is_pii(k));
    let sum = Sums::total(&pii);
    let kinds = [each(&other, kind), if sum > 0 { format!("{sum} PII") } else { String::new() }].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ");
    line(format!("  Masked    {}{}", number(masked, "value", "values"), if masked > 0 { format!(": {kinds}") } else { String::new() }));
    if sum > 0 {
        line(format!("            PII: {}", each(&pii, kind)));
    }
    line(format!("  Removed   {}", number(Sums::total(&all.cut), "attack", "attacks")));
    line(format!("  Blocked   {}", number(Sums::total(&all.blocked), "prompt", "prompts")));
    line(format!("  Stopped   {}", number(Sums::total(&all.stopped), "tool call", "tool calls")));
    if days.len() > 1 {
        line("\nBy day".into());
        for (day, s) in days {
            line(format!("  {day}  {:>6} checked {:>5} masked {:>4} removed {:>4} blocked {:>4} stopped", s.judged, Sums::total(&s.masked), Sums::total(&s.cut), Sums::total(&s.blocked), Sums::total(&s.stopped)));
        }
    }
    if !latest.is_empty() {
        line("\nLatest".into());
        for e in latest {
            line(format!("  {}  {}", sys::local_time(e.at), in_a_line(e)));
        }
    }
    line("\nRunning now".into());
    if live.is_empty() {
        line("  No session that quis checks.".into());
    }
    for l in live {
        let state = match l.state.name() {
            "protected" => "protected".to_string(),
            "held_back" => format!("protected; secrets stay out of tool calls: {}", why(l.why.as_deref().unwrap_or_default())),
            _ => format!("NOT CHECKED: {}", why(l.why.as_deref().unwrap_or_default())),
        };
        line(format!("  {}, process {}: {state}", tool(&l.tool), l.pid));
    }
    out
}
