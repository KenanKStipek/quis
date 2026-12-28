//! One sync: this computer's state up, the newest guardrails down, and a finished day's report when one is due.
//!
//! - **One program at a time, for all of them:** whoever holds the key's file syncs, and when the next one is due stands in
//!   the state, a try that fails included. So fifty sessions are one computer to the gate.
//! - **A report goes in a call of its own,** after one that brought the newest guardrails and the gate's clock: once an admin
//!   has turned the numbers off nothing leaves any more, nor while something newer came that can't be read here; and a clock
//!   that jumps neither reports a day that isn't over nor one from before the person was told.
//! - **Nothing is reported that can't be noted:** where the folder takes no file, nothing is asked at all.

use std::time::Duration;

use aam_activity::{sums, time, Folder as Counts};

use super::document::{self, Document, InForceNow};
use super::gate::{means, Answer, Gate, Means, Problem};
use super::report::{self, DayReport, SETTLE_SECONDS};
use super::says::{ids, Before, Say, REMOVED, REMOVED_ID};
use super::store::{Folder, Held, Joined, Standing, State, Try, Turn, Unread};
use crate::config::{Config, Overrides};

/// How old what was heard may be. With the looks of a session that runs ([`super::follow::LOOK`]) a change is here within the
/// 300 seconds of `team.json`.
const DUE_AFTER: i64 = 280;
/// How long the others wait while one asks.
const WHILE_ASKING: i64 = 60;
/// A next try further off than any wait: the clock was set back.
const NEVER_SO_LONG: i64 = 12 * 3600;

/// What a sync came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    /// In no team, not due, or another program's turn.
    Nothing,
    Synced,
    Removed,
    Failed(Problem),
    /// The folder takes no file.
    NotWritten,
}

/// Now, in seconds since 1970.
pub fn now() -> i64 {
    time::now()
}

/// Who wants a sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// A program, when it is time to.
    Itself,
    /// A person, by a command of theirs. While no prompt can be sent, they don't wait for the next try after one that got no
    /// answer, or none that could be used.
    Person,
}

/// Whether it is time to ask.
pub fn is_due(now: i64, state: &State, standing: &Standing, by: By) -> bool {
    let at = |text: Option<&String>| text.and_then(|t| time::parse(t));
    let waits = at(state.again.as_ref().map(|t| &t.next)).is_some_and(|next| now < next && next - now <= NEVER_SO_LONG);
    let no_answer = state.again.as_ref().is_some_and(|t| [Problem::Unreachable, Problem::BadAnswer].iter().any(|p| t.problem.as_deref() == Some(p.code())));
    let fresh = at(state.heard_at.as_ref()).is_some_and(|heard| (heard - 60..heard + DUE_AFTER).contains(&now));
    match standing {
        Standing::NoTeam | Standing::Refuses(_, None) => false,
        Standing::Refuses(_, Some(_)) => !waits || (by == By::Person && no_answer),
        Standing::Holds(_) => !waits && !fresh,
    }
}

/// A number below `most`, another each time.
fn some(most: u64) -> i64 {
    use std::hash::BuildHasher;
    let n = std::collections::hash_map::RandomState::new().hash_one(std::time::Instant::now());
    i64::try_from(n % most.max(1)).unwrap_or(0)
}

/// How long to wait after a try that failed, spread, so that those who failed together don't come back together.
fn wait(problem: Problem, tries: u32, retry_after: Option<u64>) -> i64 {
    let (least, spread) = match (problem, retry_after) {
        // It counts as a failed sign-in for the whole office's address, and only a person can mend it.
        (Problem::UnknownComputer, _) => (6 * 3600, 2 * 3600),
        (Problem::NoPlan, _) => (3600, 1200),
        (Problem::UpdateQuis | Problem::KeyBad, _) => (DUE_AFTER, 60),
        (Problem::Unreachable, Some(asked)) => {
            let asked = i64::try_from(asked.clamp(1, 3600)).unwrap_or(3600);
            (asked, asked)
        }
        (Problem::Unreachable, None) | (Problem::BadAnswer, _) => {
            let least = (30i64 << tries.min(4)).min(DUE_AFTER);
            (least, least / 4)
        }
    };
    least + some(spread as u64 + 1)
}

/// Whether quis is on here, as the team hears it.
pub fn state_now(overrides: &Overrides, now: i64) -> &'static str {
    let folders_off = Config::load(overrides).is_ok_and(|c| !c.claude_code_exclude_dirs.is_empty());
    let marker = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| crate::stand_aside::pause_marker(std::path::Path::new(&h)));
    let paused = marker.and_then(|m| std::fs::symlink_metadata(m).ok()).filter(|m| m.is_file()).and_then(|m| m.modified().ok());
    let paused = paused.and_then(|t| i64::try_from(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs()).ok());
    report::state(now, failing_since(), paused, folders_off)
}

/// Since when no session that runs can check anything.
fn failing_since() -> Option<i64> {
    let live = crate::activity::counts()?.live();
    let since = |l: &aam_activity::Live| (l.state == aam_activity::format::State::Failing).then(|| time::parse(&l.since)).flatten();
    live.iter().map(since).collect::<Option<Vec<i64>>>()?.into_iter().min()
}

/// The report that is due, by the gate's clock.
fn due_report(now: i64, state: &State, counts: Option<&Counts>) -> Option<DayReport> {
    let counts = counts?;
    let mut of = |day: &str| {
        let from = time::parse_day(day).unwrap_or(i64::MAX - time::DAY);
        sums(&counts.events(from, from + time::DAY))
    };
    report::due(now, state.told_on.as_deref(), state.counted_through.as_deref(), &mut of)
}

/// Sync if it is due and nobody else does.
pub fn round(folder: &Folder, overrides: &Overrides, by: By) -> Done {
    folder.sweep();
    if !is_due(now(), &folder.state(), &folder.standing(), by) {
        return Done::Nothing;
    }
    let (_turn, key) = match folder.sync_turn() {
        Turn::Mine(file, key) => (file, key),
        Turn::Anothers => return Done::Nothing,
        Turn::NoKey => return note_failure(folder, None, Problem::KeyBad, None),
    };
    // Noted before anything is asked: a program that ends meanwhile doesn't set all others off.
    let begun = folder.change_state(|state, standing| {
        let joined = standing.joined().filter(|_| is_due(now(), state, standing, by)).cloned();
        if joined.is_some() {
            let failed = state.again.take().unwrap_or_default();
            state.again = Some(Try { next: time::text(now() + WHILE_ASKING), ..failed });
        }
        joined
    });
    let joined = match begun {
        Ok(Some(Some(joined))) => joined,
        Ok(_) => return Done::Nothing,
        Err(why) => {
            tracing::debug!(why = why.0, "no sync with the team: nothing can be noted");
            return Done::NotWritten;
        }
    };
    let ask = Ask { folder, joined, key, gate_now: std::cell::Cell::new(None) };
    let done = ask.once(state_now(overrides, now()), None);
    if done != Done::Synced {
        return done;
    }
    let (state, standing) = (folder.state(), folder.standing());
    if state.again.is_some() {
        // Something newer came that can't be read here: it may have turned the numbers off.
        return done;
    }
    let wants = standing.document().is_some_and(|d| d.numbers) && standing.joined().is_some_and(|j| j.numbers);
    // While this computer's clock is wrong, the day it was read moves on with every sync ([`Ask::take`]): no day is due then.
    let gate_now = ask.gate_now.get().unwrap_or_else(now);
    let report = if wants { due_report(gate_now, &state, crate::activity::counts().as_ref()) } else { None };
    match report {
        Some(report) => ask.once(state_now(overrides, now()), Some(&report)),
        None => done,
    }
}

/// One round's calls.
struct Ask<'a> {
    folder: &'a Folder,
    joined: Joined,
    key: String,
    gate_now: std::cell::Cell<Option<i64>>,
}

impl Ask<'_> {
    fn once(&self, state: &str, counts: Option<&DayReport>) -> Done {
        let have = self.folder.standing().document().map_or(0, |d| d.version);
        let answer = Gate::new(&self.joined.url).sync(&self.key, have, state, counts);
        self.gate_now.set(answer.date);
        let taken = match means(answer.status, answer.code()) {
            Means::Take => self.take(&answer, counts),
            Means::Leave => return self.removed(),
            Means::Keep(problem) => Ok(Err(problem)),
        };
        match taken {
            Ok(Ok(())) => Done::Synced,
            Ok(Err(problem)) => note_failure(self.folder, Some(&self.joined), problem, answer.retry_after),
            Err(NothingToTakeItFor) => Done::Nothing,
        }
    }

    /// The folder, held, if this computer is still what asked.
    fn held(&self) -> Option<Held> {
        let held = self.folder.hold().ok()?;
        let same = held.standing().joined().is_some_and(|j| j.computer_id == self.joined.computer_id);
        same.then_some(held)
    }

    fn take(&self, answer: &Answer, sent: Option<&DayReport>) -> Result<Result<(), Problem>, NothingToTakeItFor> {
        // A page that isn't the gate's has no such field.
        let Some(guardrails) = answer.body.get("guardrails") else { return Ok(Err(Problem::Unreachable)) };
        let held = self.held().ok_or(NothingToTakeItFor)?;
        let (mut state, standing) = (held.state(), held.standing());
        let have = if let Standing::Holds(here) = &standing { Some(&here.now) } else { None };
        let mut update = false;
        if !guardrails.is_null() {
            match document::take(&self.joined.team, have, guardrails, answer.date.unwrap_or_else(now).saturating_mul(1000)) {
                Ok(Some(new)) => apply(&held, &mut state, &standing, have, &new, &document::copy_of(guardrails)).map_err(|_| NothingToTakeItFor)?,
                Ok(None) => {}
                Err(why) if why.needs_an_update() => update = true,
                Err(why) => {
                    tracing::warn!(why = why.code(), "the team's guardrails that came weren't taken; those that are here hold");
                    return Ok(Err(Problem::BadAnswer));
                }
            }
        }
        forget(&held).map_err(|_| NothingToTakeItFor)?;
        let at = now();
        let gate_day = time::day(answer.date.unwrap_or(at));
        // The day it was read, once the gate says what day it is. While its clock and this computer's differ, one of them is
        // wrong and nobody knows which: then the later day stands, and it only moves back once both agree.
        if let Some((told, gate)) = state.told_on.clone().zip(answer.date) {
            let agree = (gate - at).abs() <= SETTLE_SECONDS;
            state.told_on = Some(if agree { told.min(gate_day.clone()) } else { told.max(gate_day.clone()) });
        }
        if let Some(sent) = sent {
            let fate = answer.body["counts"].as_str();
            if matches!(fate, Some("taken" | "already" | "refused")) {
                let theirs = answer.body["counted_through"].as_str().filter(|d| time::parse_day(d).is_some() && **d < *gate_day);
                state.counted_through = theirs.into_iter().chain([sent.day.as_str()]).max().map(str::to_string);
            }
            if fate == Some("taken") {
                state.last = Some(sent.clone());
            }
        }
        state.heard_at = Some(time::text(at));
        state.again = update.then(|| Try { next: time::text(at + wait(Problem::UpdateQuis, 0, None)), tries: 0, problem: Some(Problem::UpdateQuis.code().into()) });
        held.write_state(&state).map_err(|_| NothingToTakeItFor)?;
        held.mark();
        Ok(Ok(()))
    }

    /// The gate itself says so: everything of the team goes.
    fn removed(&self) -> Done {
        let Some(held) = self.held() else { return Done::Nothing };
        match held.clear(Some(Say { id: REMOVED_ID.into(), text: REMOVED.into() })) {
            Ok(()) => Done::Removed,
            Err(_) => Done::NotWritten,
        }
    }
}

/// The person left the team while the gate was asked, or the disk took nothing.
struct NothingToTakeItFor;

/// Put `new` in force. What there is to say is noted first, and that the numbers were turned off, so that neither is lost when
/// this ends in the middle; then comes the copy. ([`forget`] what the person had turned off comes last: what is said is made
/// from it.)
fn apply(held: &Held, state: &mut State, standing: &Standing, have: Option<&InForceNow>, new: &InForceNow, copy: &str) -> Result<(), super::store::NotWritten> {
    let document: &Document = &new.document;
    let off = standing.joined().map(Joined::off).unwrap_or_default();
    if !document.numbers {
        state.told_on = None;
    }
    // Without the one before, nobody can say what changed.
    if let Some(old) = have {
        // One that was noted and never came into force counts for nothing.
        let unread = state.changed.take().and_then(|c| if c.of > old.document.version { c.until } else { c.before });
        let until = unread.unwrap_or_else(|| Before::of(&old.document));
        let before = until.clone().and(&old.document.rules, &document.rules, &off);
        state.changed = before.changed(document).map(|text| Unread { id: format!("changed-{}", document.version), text, before: Some(before), until: Some(until), of: document.version });
    }
    held.write_state(state)?;
    held.write_copy(copy)
}

/// What the person had turned off and the team asks for is no choice of theirs any more: should the team let go of it again, it
/// stays masked.
fn forget(held: &Held) -> Result<(), super::store::NotWritten> {
    let Standing::Holds(here) = held.standing() else { return Ok(()) };
    let (asked, off) = (&here.now.document.rules.pii, here.joined.off());
    if !off.iter().any(|k| asked.contains(k)) {
        return Ok(());
    }
    let left: Vec<_> = off.into_iter().filter(|k| !asked.contains(k)).collect();
    held.write_joined(&Joined { off: ids(&left), ..here.joined })
}

fn note_failure(folder: &Folder, joined: Option<&Joined>, problem: Problem, retry_after: Option<u64>) -> Done {
    let noted = folder.change_state(|state, standing| {
        if joined.is_some_and(|j| standing.joined().is_none_or(|now| now.computer_id != j.computer_id)) {
            return;
        }
        let tries = state.again.as_ref().map_or(0, |t| t.tries);
        state.again = Some(Try { next: time::text(now() + wait(problem, tries, retry_after)), tries: tries.saturating_add(1), problem: Some(problem.code().into()) });
    });
    if noted.is_err() { Done::NotWritten } else { Done::Failed(problem) }
}

/// Start a sync that goes on after this program: a hook answers without it. Nothing when none is due.
pub fn start_detached(overrides: &Overrides, by: By) -> Option<std::process::Child> {
    use std::os::unix::process::CommandExt;
    let folder = Folder::of_this_user()?;
    if !is_due(now(), &folder.state(), &folder.standing(), by) {
        return None;
    }
    let mut command = std::process::Command::new(std::env::current_exe().ok()?);
    command.args(["team", "sync"]);
    if by == By::Person {
        command.arg("--now");
    }
    if let Some(config) = &overrides.config_path {
        command.arg("--config").arg(config);
    }
    command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    // SAFETY: setsid is async-signal-safe, and touches nothing of the parent's.
    unsafe {
        command.pre_exec(|| {
            // What ends the hook's group doesn't end the sync.
            libc::setsid();
            Ok(())
        });
    }
    command.spawn().ok()
}

/// The same, waited for up to `most`: what is said then is new if the gate is quick.
pub fn start_and_wait(overrides: &Overrides, by: By, most: Duration) {
    let Some(mut child) = start_detached(overrides, by) else { return };
    let started = std::time::Instant::now();
    while started.elapsed() < most && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Before a program that a person starts: where no copy holds, one try to get it, so that they don't have to.
pub fn mend(overrides: &Overrides) {
    let Some(folder) = Folder::of_this_user() else { return };
    if matches!(folder.standing(), Standing::Refuses(..)) {
        round(&folder, overrides, By::Person);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session looks at the folder, asks when it is due, and has the change: within the time that the contract gives it.
    #[test]
    fn a_change_is_here_within_the_contracts_time() {
        let most = crate::team::tests::vectors()["limits"]["sync_seconds"].as_i64().unwrap();
        assert!(DUE_AFTER + super::super::follow::LOOK.as_secs() as i64 <= most);
    }

    #[test]
    fn those_who_failed_together_do_not_come_back_together() {
        let waits = |problem, tries, asked: Option<u64>| (0..200).map(|_| wait(problem, tries, asked)).collect::<std::collections::BTreeSet<i64>>();
        for (all, least, most) in [
            (waits(Problem::Unreachable, 0, Some(100)), 100, 200),
            (waits(Problem::Unreachable, 0, Some(9_999_999)), 3600, 7200),
            (waits(Problem::Unreachable, 0, None), 30, 37),
            (waits(Problem::Unreachable, 9, None), 280, 350),
            (waits(Problem::BadAnswer, 9, Some(1)), 280, 350),
            (waits(Problem::NoPlan, 0, Some(1)), 3600, 4800),
            (waits(Problem::UnknownComputer, 0, Some(1)), 6 * 3600, 8 * 3600),
        ] {
            assert!(all.len() > 5 && *all.first().unwrap() >= least && *all.last().unwrap() <= most, "{least}: {all:?}");
        }
        assert_eq!(waits(Problem::Unreachable, 0, Some(0)).last(), Some(&2), "at least a second");
    }
}
