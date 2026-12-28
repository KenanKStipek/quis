//! What holds in this process: the stricter of the team's and the person's own settings ([`aam_core::team`]), from the copy in
//! the folder. A program that runs on looks at the folder every few seconds and puts a change in force in its sessions; one
//! of them all asks the gate ([`super::sync`]).
//!
//! **Without a copy that holds no prompt is sent.** A program that only starts says so and ends. One that runs on (the proxy,
//! the sidecar) refuses each prompt until there is one ([`refusing`]). A session that has the team's guardrails in memory
//! keeps them when the copy breaks under it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use aam_core::team::{in_force, InForce, Own};
use aam_core::Engine;

use super::document::BadCopy;
use super::says;
use super::store::{Folder, Here, Stamps, Standing};
use super::sync;
use crate::config::{Config, Overrides};

/// How often a program that runs on looks at the folder.
pub const LOOK: Duration = Duration::from_secs(10);

/// How a command stands to the team.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Use {
    /// It reads the copy at its start, and doesn't start without one that holds.
    #[default]
    AtStart,
    /// The same, and it follows changes while it runs.
    Follows,
    /// It follows, and starts without a copy too: it refuses prompts until there is one.
    Waits,
    /// The same, for a service that is there all day: it asks the gate only while it is used, so a day on which nobody
    /// used it isn't one on which this computer was seen.
    Serves,
    /// It isn't a person's computer that runs this (`quis gateway`), or nothing is sent.
    Never,
}

/// Why this process sends no prompt now.
static REFUSING: RwLock<Option<BadCopy>> = RwLock::new(None);
/// The person's own settings, as this process was started with them.
static OWN: OnceLock<Own> = OnceLock::new();
/// Whether a prompt came since the last sync ([`Use::Serves`]).
static USED: AtomicBool = AtomicBool::new(false);

/// The sentence that says why no prompt is sent from here; `None` while they are.
pub fn refusing() -> Option<&'static str> {
    REFUSING.read().unwrap_or_else(|e| e.into_inner()).map(says::refusal)
}

fn refuse(why: Option<BadCopy>) {
    *REFUSING.write().unwrap_or_else(|e| e.into_inner()) = why;
}

/// A prompt came.
pub fn used() {
    USED.store(true, Ordering::Relaxed);
}

/// The person's own settings, after flags, environment and file.
pub fn own(config: &Config) -> Own {
    Own {
        user: config.user_policy.clone(),
        document: config.document_policy.clone(),
        fail_mode: config.fail_mode,
        judge_tools: config.judge_tools,
        names: config.names,
        hybrid: config.remote_url.is_some(),
        words: config.custom_terms.clone(),
        off: Vec::new(),
    }
}

/// What holds in a team.
pub fn rules(here: &Here, own: &Own) -> InForce {
    in_force(Some(&here.now.document.rules), &Own { off: here.joined.off(), ..own.clone() })
}

/// Put the team's guardrails in force as a program starts: in `engine`, and in `config`, which what is set up next reads.
/// `Err`: the one sentence that says why nothing starts.
pub fn begin(config: &mut Config, engine: &Engine, used_for: Use) -> Result<(), String> {
    if used_for == Use::Never {
        return Ok(());
    }
    let own = OWN.get_or_init(|| own(config)).clone();
    let Some(folder) = Folder::of_this_user() else { return Ok(()) };
    let why = match at_the_start(&folder.standing(), &own, engine) {
        Ok(rules) => {
            rules.iter().for_each(|r| config.is_now(r));
            return Ok(());
        }
        Err(why) => why,
    };
    if matches!(used_for, Use::Waits | Use::Serves) {
        refuse(Some(why));
        return Ok(());
    }
    Err(says::refusal(why).into())
}

/// What a program puts in force as it starts; `Ok(None)`: this computer is in no team.
fn at_the_start(standing: &Standing, own: &Own, engine: &Engine) -> Result<Option<InForce>, BadCopy> {
    match standing {
        Standing::NoTeam => Ok(None),
        Standing::Holds(here) => {
            let rules = rules(here, own);
            apply(engine, &rules)?;
            Ok(Some(rules))
        }
        Standing::Refuses(why, _) => Err(*why),
    }
}

/// `Err`: rules that can't be judged by. Then the ones before them would stay, at a start the person's own: it is as if the
/// copy couldn't be read, and no prompt is sent.
fn apply(engine: &Engine, rules: &InForce) -> Result<(), BadCopy> {
    engine.apply_team(rules).map_err(|_| BadCopy::Bad)?;
    crate::activity::prompts_without_gate(rules.fail_mode);
    Ok(())
}

/// Follow the team for the life of this process, in every session on `engine`.
pub fn keep(engine: Arc<Engine>, overrides: &Overrides) {
    if matches!(overrides.team, Use::AtStart | Use::Never) {
        return;
    }
    let Some((folder, own)) = Folder::of_this_user().zip(OWN.get().cloned()) else { return };
    let overrides = overrides.clone();
    let mut follower = Follower { engine, own, folder, seen: None, team: None };
    let spawned = std::thread::Builder::new().name("quis-team".into()).spawn(move || loop {
        follower.look().iter().for_each(|why| refuse(*why));
        // A service that nobody uses doesn't ask, whatever it has.
        if overrides.team != Use::Serves || USED.load(Ordering::Relaxed) {
            if sync::round(&follower.folder, &overrides, sync::By::Itself) != sync::Done::Nothing {
                USED.store(false, Ordering::Relaxed);
            }
            follower.look().iter().for_each(|why| refuse(*why));
        }
        std::thread::sleep(pause());
    });
    if spawned.is_err() {
        tracing::warn!("could not start following the team; the guardrails of the start stand");
    }
}

fn pause() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("QUIS_TEST_TEAM_LOOK_MS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_millis(ms);
    }
    LOOK
}

struct Follower {
    engine: Arc<Engine>,
    own: Own,
    folder: Folder,
    /// The files as they were at the last look.
    seen: Option<Stamps>,
    /// The team whose guardrails are in force in this process.
    team: Option<String>,
}

impl Follower {
    /// Put what the folder says in force, if it says something new. Then: why no prompt is to be sent, or that they are.
    fn look(&mut self) -> Option<Option<BadCopy>> {
        let now = self.folder.stamps();
        if self.seen == Some(now) {
            return None;
        }
        let why = match self.folder.standing() {
            Standing::NoTeam => {
                // Out of the team: the person's own settings again. In none they hold already, and it changes nothing.
                self.team = None;
                apply(&self.engine, &in_force(None, &self.own)).err()
            }
            Standing::Holds(here) => match apply(&self.engine, &rules(&here, &self.own)) {
                Ok(()) => {
                    self.team = Some(here.joined.team.clone());
                    None
                }
                Err(why) => Some(why),
            },
            // What this process has in force holds on, unless it is another team's.
            Standing::Refuses(why, joined) => (self.team.is_none() || joined.is_some_and(|j| Some(&j.team) != self.team.as_ref())).then_some(why),
        };
        self.seen = Some(now);
        Some(why)
    }
}

// A release trusts no test key, so nothing verifies there.
#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use crate::team::store::{Joined, State};
    use crate::team::tests::vectors;
    use aam_core::engine::CustomTerm;
    use aam_core::{EngineConfig, Role};

    /// A folder in which the contract's own copy holds.
    fn in_a_team() -> (tempfile::TempDir, Folder) {
        let v = vectors();
        let answer = &v["document_cases"][2]["answer"];
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::new(dir.path().join("team"));
        let joined = Joined::new("c", v["team"].as_str().unwrap(), "n", "https://x.example", "2026-12-19");
        folder.make().ok().unwrap().write_all(&"k".repeat(20), &super::super::document::copy_of(answer), &State::default(), &joined).unwrap();
        (dir, folder)
    }

    /// The engine refuses such rules, and keeps the ones it had: at a start the person's own.
    #[test]
    fn rules_that_the_engine_does_not_take_hold_every_prompt() {
        let (_dir, folder) = in_a_team();
        let engine = Arc::new(Engine::new(&EngineConfig::default()).unwrap());
        let odd = Own { words: vec![CustomTerm { value: "x".into(), category: "C".repeat(300) }], ..Own::default() };
        assert_eq!(at_the_start(&folder.standing(), &odd, &engine).err(), Some(BadCopy::Bad));
        let mut f = Follower { engine: engine.clone(), own: odd, folder, seen: None, team: None };
        assert_eq!(f.look(), Some(Some(BadCopy::Bad)));
        assert_eq!(f.look(), None, "nothing new");
        // With settings that can be judged by it holds, and prompts go.
        (f.own, f.seen) = (Own::default(), None);
        assert_eq!(f.look(), Some(None));
        assert_eq!(engine.judge("on Project Falcon", Role::User).unwrap().output, "on CODENAME_1");
        assert!(at_the_start(&f.folder.standing(), &Own::default(), &engine).unwrap().is_some());
    }

    /// Only what follows a team is changed by one: a gateway and a program that is soon over start nothing.
    #[test]
    fn what_follows_no_team_is_left_alone() {
        let mut config = Config::resolve(&Overrides::default(), &Default::default()).unwrap();
        let engine = Engine::new(&config.engine_config()).unwrap();
        let before = engine.policies().terms_rev;
        assert_eq!(begin(&mut config, &engine, Use::Never), Ok(()));
        assert_eq!((engine.policies().terms_rev, engine.policies().fail_mode), (before, None));
    }
}
