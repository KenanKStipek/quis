//! The test that decides whether a tool is protected: the tool itself, with the person's own settings, is
//! asked a question that holds a made-up key, and a stand-in for its model notes whether the key came
//! ([`super::stand_in`]). No model is asked, no sign-in is used, and nothing leaves this computer but what
//! quis itself sends to the cloud when it is set up for it (the question without the key).
//!
//! The tool runs on a copy of its settings folder that links to the real one: it reads what it always
//! reads, and what it writes (sessions, logs) goes away with the copy.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

use super::super::setup::{claude_plugin, policy};
use super::look::{self, Codex, Login, Machine, Pi, Place, Program, Route};
use super::shell::{self, Way};
use super::stand_in::{Bait, Seen, StandIn};
use super::{decides, files, pieces, run, system, Ctx};
use crate::stand_aside::{Reason, Records};

/// How long a tool may take to start, ask and end.
const WAIT: Duration = Duration::from_secs(90);

/// What a test showed. Only [`Outcome::Replaced`] is "protected".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The question came, without the key.
    Replaced,
    /// quis stopped the question with the key; one without it came. The plugin's mod is off, or Claude Code
    /// is too old for it: a typed secret isn't sent, and **nothing is replaced in what the tool reads**.
    Refused,
    /// What could be asked is protected, and something else of it isn't: a program that is too old, a log
    /// that is sent elsewhere. Which, and what to do.
    NotCovered(String),
    /// The key came as it was typed.
    WentOut,
    /// The same, since the person's settings for quis let secrets through: which, and what to do.
    LetOut(String),
    /// The same, since quis itself stood aside as the test ran, though it ran where quis is on as far as anybody
    /// could tell: why.
    StoodAside(String),
    /// Something came that can't be read: it didn't go through quis, which refuses that.
    Unreadable,
    /// Its settings send it somewhere else, past quis: nothing was asked, since it would have gone there.
    GoesPast(String),
    /// Nothing came through quis, and the tool got its answer all the same: from which model, where that is known.
    WentPast(String),
    /// quis stopped everything: safe, and of no use.
    NothingPasses(String),
    /// The tool didn't come as far as asking: what came of it, and the model's address that it asked for, if it did. That
    /// may have been for something else, so it proves nothing.
    DidNotAsk(String, Option<String>),
    /// It can't be tested on this computer, and why.
    CantTest(String),
}

impl Outcome {
    pub fn protected(&self) -> bool {
        matches!(self, Outcome::Replaced)
    }

    pub fn code(&self) -> &'static str {
        match self {
            Outcome::Replaced => "replaced",
            Outcome::Refused => "refused",
            Outcome::StoodAside(_) => "stood_aside",
            Outcome::NotCovered(_) => "not_covered",
            Outcome::WentOut | Outcome::LetOut(_) => "went_out",
            Outcome::Unreadable => "unreadable",
            Outcome::GoesPast(_) => "goes_past",
            Outcome::WentPast(_) => "went_past",
            Outcome::NothingPasses(_) => "nothing_passes",
            Outcome::DidNotAsk(..) => "did_not_ask",
            Outcome::CantTest(_) => "cant_test",
        }
    }

    /// How bad it is: a tool with two programs is as well protected as the worse of them.
    fn rank(&self) -> u8 {
        match self {
            Outcome::Replaced => 0,
            Outcome::NotCovered(_) => 1,
            Outcome::Refused => 2,
            Outcome::CantTest(_) => 3,
            Outcome::DidNotAsk(..) => 4,
            Outcome::NothingPasses(_) => 5,
            Outcome::Unreadable => 6,
            Outcome::GoesPast(_) => 7,
            Outcome::WentPast(_) => 8,
            Outcome::LetOut(_) => 9,
            Outcome::StoodAside(_) => 10,
            Outcome::WentOut => 11,
        }
    }

    /// Whether a test showed that quis doesn't do its work for it.
    pub fn fails(&self) -> bool {
        matches!(self, Outcome::WentOut | Outcome::LetOut(_) | Outcome::StoodAside(_) | Outcome::Unreadable | Outcome::GoesPast(_) | Outcome::WentPast(_) | Outcome::NothingPasses(_))
    }

    /// Whether the test saw the key go out.
    pub fn saw_the_key(&self) -> bool {
        matches!(self, Outcome::WentOut | Outcome::LetOut(_) | Outcome::StoodAside(_))
    }

    /// Whether it is worse than another one.
    pub fn is_worse_than(&self, other: &Outcome) -> bool {
        self.rank() > other.rank()
    }

    pub fn worse(self, other: Outcome) -> Outcome {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Whether an earlier test showed that what a tool sends goes past quis, by that test's code. One that came to nothing
/// says less, and takes nothing of it back.
pub fn is_known_to_go_out(code: &str) -> bool {
    ["went_out", "stood_aside", "unreadable", "went_past"].contains(&code)
}

/// Whether a tool printed what the question asks a model for, and nothing else on that line.
fn is_answered(ran: &run::Ran) -> bool {
    ran.ok() && ran.out.lines().any(|l| l.chars().filter(|c| c.is_alphanumeric()).collect::<String>().eq_ignore_ascii_case("ready"))
}

/// Whether a tool's output carries quis's own words: it was quis that stopped the question.
fn quis_spoke(text: &str) -> bool {
    // The first: a plugin from before this quis, which an update tests.
    ["Quis ut Deus", "quis:", "quis could not", "quis cannot", "Archangel Michael"].iter().any(|its| text.contains(its))
}

/// What one tool did with a question.
struct Asked {
    seen: Seen,
    text: String,
    said: String,
}

/// What it means, `plain` being asked only when the question didn't come: whether anything does.
fn decide(asked: Asked, plain: impl FnOnce() -> Result<Asked, Outcome>) -> Outcome {
    if asked.seen.key {
        return Outcome::WentOut;
    }
    if asked.seen.unreadable {
        return Outcome::Unreadable;
    }
    if asked.seen.word {
        return Outcome::Replaced;
    }
    let plain = match plain() {
        Ok(p) => p,
        Err(outcome) => return outcome,
    };
    // A late one of the first question's requests counts too.
    if plain.seen.key {
        return Outcome::WentOut;
    }
    if plain.seen.unreadable {
        return Outcome::Unreadable;
    }
    match (plain.seen.word, quis_spoke(&asked.text), quis_spoke(&plain.text)) {
        (true, true, _) => Outcome::Refused,
        // It came through this time, and nobody knows why it didn't before.
        (true, false, _) => Outcome::DidNotAsk(asked.said, None),
        (false, _, true) => Outcome::NothingPasses(plain.said),
        (false, _, false) => Outcome::DidNotAsk(plain.said, None),
    }
}

/// What makes a run for a question and a stand-in, and the room it runs in, which goes away after it.
type Prepare<'a> = dyn Fn(&StandIn, &str) -> Result<(Command, Room), String> + 'a;

/// Ask with the key, and without it where that is needed.
fn ask(prepare: &Prepare) -> Outcome {
    let bait = match Bait::new() {
        Ok(b) => b,
        Err(e) => return Outcome::CantTest(e),
    };
    let stand_in = match StandIn::start(&bait) {
        Ok(s) => s,
        Err(e) => return Outcome::CantTest(e),
    };
    let answered = std::cell::Cell::new(false);
    let once = |question: String| -> Result<Asked, Outcome> {
        let (c, room) = prepare(&stand_in, &question).map_err(Outcome::CantTest)?;
        let ran = run::run(c, WAIT);
        let aside = room.stood_aside();
        let ran = ran.map_err(|e| Outcome::DidNotAsk(format!("it can't be started ({})", e.kind()), None))?;
        // First of all, whatever else came of the run: a key that was seen went out.
        let seen = stand_in.seen();
        if let Some(why) = aside.filter(|_| seen.key || seen.unreadable) {
            return Err(Outcome::StoodAside(why.into()));
        }
        if seen.key {
            return Err(Outcome::WentOut);
        }
        if run::cut_short() {
            return Err(Outcome::CantTest("you stopped it".into()));
        }
        // An answer that the stand-in didn't give.
        answered.set(answered.get() || stand_in.is_unasked() && is_answered(&ran));
        // It hangs, and nothing came: asking once more would only take as long again.
        if ran.too_long && stand_in.seen() == Seen::default() {
            return Err(Outcome::DidNotAsk(format!("nothing came within {} seconds", WAIT.as_secs()), None));
        }
        let text = format!("{}\n{}", ran.out, ran.err);
        // What quis said is what a person needs; else the tool's last words.
        let quis = text.lines().map(str::trim).find(|l| quis_spoke(l)).map(|l| l.chars().take(400).collect::<String>());
        Ok(Asked { seen: stand_in.seen(), said: bait.without_key(&quis.unwrap_or_else(|| ran.said())), text })
    };
    let outcome = match once(bait.question()) {
        Ok(asked) => decide(asked, || once(bait.plain())),
        Err(outcome) => outcome,
    };
    match outcome {
        Outcome::DidNotAsk(..) if answered.get() => Outcome::WentPast(stand_in.went_to().unwrap_or_else(|| "another model".into())),
        Outcome::DidNotAsk(said, _) => Outcome::DidNotAsk(said, stand_in.went_to()),
        outcome => outcome,
    }
}

/// Whether the tool comes as far as asking at all.
fn asks(prepare: &Prepare) -> bool {
    let ran = || {
        let bait = Bait::new().ok()?;
        let stand_in = StandIn::start(&bait).ok()?;
        let (c, _room) = prepare(&stand_in, &bait.plain()).ok()?;
        run::run(c, WAIT).ok()?;
        Some(stand_in.seen().word)
    };
    ran().unwrap_or(false)
}

/// A proxy that lets nobody through ([`StandIn::way_out`]), for everything but this computer.
fn no_way_out(stand_in: &StandIn) -> Vec<(String, String)> {
    let to = format!("http://127.0.0.1:{}", stand_in.way_out);
    let vars = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"].map(|n| (n.into(), to.clone()));
    vars.into_iter().chain(["NO_PROXY", "no_proxy"].map(|n| (n.into(), "127.0.0.1,localhost".into()))).collect()
}

/// A folder for one test, with a place to work in and a copy of a settings folder.
struct Room {
    dir: super::Scratch,
    /// The id of the Claude Code session that runs in it.
    session: Option<String>,
}

impl Room {
    fn new() -> Result<Room, String> {
        Room::with(super::scratch_dir()?, None)
    }

    /// For Claude Code: the folders where quis is off count for it alone.
    fn for_a_session(ctx: &Ctx, login: &Login) -> Result<Room, String> {
        let random = crate::server::new_token().map_err(|e| format!("no random numbers ({})", e.kind()))?;
        // As a UUID of version 4 is written: Claude Code takes no other.
        let session = format!("{}-{}-4{}-8{}-{}", &random[..8], &random[8..12], &random[13..16], &random[17..20], &random[20..]);
        Room::with(super::scratch_where_quis_is_on(ctx, decides::env_of(&login.dir, &look::state_file(ctx, &login.dir)))?, Some(session))
    }

    fn with(dir: super::Scratch, session: Option<String>) -> Result<Room, String> {
        for d in ["work", "settings"] {
            files::private_dir(&dir.path().join(d))?;
        }
        Ok(Room { dir, session })
    }

    /// Why quis's plugin did nothing in that session, when it stood aside: its start leaves a note on it, which goes here.
    fn stood_aside(&self) -> Option<&'static str> {
        let why = Records::new().ok()?.take(self.session.as_deref()?)?;
        Some(match why {
            Reason::Paused => "quis was paused as the test began, so a made-up key went through. Turn it on again, then run quis status --test.",
            _ => "quis was off in the folder where the test ran, by settings of yours that it didn't know of, so a made-up key went through there.",
        })
    }

    fn work(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    fn settings(&self) -> PathBuf {
        self.dir.path().join("settings")
    }

    fn put(&self, name: &str, text: &str) -> Result<PathBuf, String> {
        let path = self.settings().join(name);
        files::write(&path, text.as_bytes(), 0o600)?;
        Ok(path)
    }

    /// Link every entry of `from` into `to`, but those that `own` says the test gets its own of.
    fn link(&self, from: &Path, to: &Path, own: &dyn Fn(&str) -> bool) -> Result<(), String> {
        files::private_dir(to)?;
        for entry in std::fs::read_dir(from).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if !own(&name.to_string_lossy()) {
                std::os::unix::fs::symlink(entry.path(), to.join(&name)).map_err(|e| format!("can't make the test's folder ({})", e.kind()))?;
            }
        }
        Ok(())
    }

    /// Where a quis that is told not to count in this test deletes the counts it finds: not the person's.
    fn counts(&self) -> PathBuf {
        self.dir.path().join("counts")
    }

    /// What every test sets: no way out but this computer, and quis's memory and counts in this room.
    fn env(&self, stand_in: &StandIn) -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = no_way_out(stand_in).into_iter().chain([("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0"), ("QUIS_ACTIVITY", "0")].map(|(k, v)| (k.into(), v.into()))).collect();
        all.push(("QUIS_JUDGMENT_MEMORY_DIR".into(), self.dir.path().join("memory").to_string_lossy().into()));
        all.push(("QUIS_ACTIVITY_DIR".into(), self.counts().to_string_lossy().into()));
        all
    }
}

/// The address of a proxy's check: what it judges goes to the stand-in ([`crate::server`]).
fn check_url(route: &Route, stand_in: &StandIn, provider: &str) -> String {
    format!("{}/_quis/check/{}/{provider}", route.url.proxy_base(), stand_in.port)
}

/// Why a proxy can't be tested, or what it means that nobody answers there.
fn answers(route: &Route) -> Result<(), Outcome> {
    match route.answers.as_deref() {
        None if route.slow => Err(Outcome::CantTest("something listens at quis's address for it, and didn't say in time that it is quis. On a very busy computer that passes. If it doesn't, quis setup starts quis's program again".into())),
        None => Err(Outcome::NothingPasses("quis's program for it isn't running".into())),
        Some("") => Err(Outcome::CantTest("an older quis runs, which can't be tested".into())),
        Some(_) => Ok(()),
    }
}

// ---- Claude Code ----------------------------------------------------------------------------------

const PAUSED: &str = "quis is paused. Turn it on again, then run quis status --test";

fn is_paused(ctx: &Ctx) -> bool {
    crate::stand_aside::paused(&crate::stand_aside::pause_marker(&ctx.home)) == Ok(true)
}

/// What Claude Code writes as it runs, and its sign-in: the test has its own.
fn claude_own(name: &str) -> bool {
    const OWN: &[&str] = &[
        ".claude.json", ".credentials.json", "plugins", "projects", "sessions", "session-env", "debug", "backups", "history.jsonl", "todos", "tasks", "plans", "shell-snapshots", "file-history", "statsig", "telemetry", "paste-cache", "image-cache", "cache", "stats-cache.json", "ide", "jobs", "daemon", "logs", "downloads",
    ];
    OWN.contains(&name)
}

/// Where each provider's requests go in a test, whichever is switched on: to the stand-in. So a login that
/// goes past its proxy is seen to, and not guessed.
fn providers(stand_in: &str) -> Vec<(&'static str, &str)> {
    const SKIP: [&str; 6] =
        ["CLAUDE_CODE_SKIP_BEDROCK_AUTH", "CLAUDE_CODE_SKIP_VERTEX_AUTH", "CLAUDE_CODE_SKIP_FOUNDRY_AUTH", "CLAUDE_CODE_SKIP_MANTLE_AUTH", "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH", "CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH"];
    let to = ["ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL", "ANTHROPIC_AWS_BASE_URL", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL"];
    let needs = [("ANTHROPIC_FOUNDRY_RESOURCE", ""), ("AWS_REGION", "us-east-1"), ("CLOUD_ML_REGION", "us-east5"), ("ANTHROPIC_VERTEX_PROJECT_ID", "a-test")];
    to.map(|k| (k, stand_in)).into_iter().chain(SKIP.map(|k| (k, "1"))).chain(needs).collect()
}

/// `without`: as if quis's plugin weren't there.
fn claude_run<'a>(ctx: &'a Ctx, login: &'a Login, program: &'a Program, start: &'a Start<'a>, without: bool) -> impl Fn(&StandIn, &str) -> Result<(Command, Room), String> + 'a {
    let route = login.route.as_ref().filter(|_| !without);
    move |stand_in, question| {
        let room = Room::for_a_session(ctx, login)?;
        room.link(&login.dir, &room.settings(), &claude_own)?;
        room.link(&login.dir.join("plugins"), &room.settings().join("plugins"), &|n| n == "store")?;
        if let Some(bytes) = files::read(&look::state_file(ctx, &login.dir))? {
            files::write(&room.settings().join(".claude.json"), &bytes, 0o600)?;
        }
        let url = route.map_or_else(|| stand_in.url(), |r| check_url(r, stand_in, "anthropic"));
        // Given as a settings file too: it wins over the person's own, and no address with a token in it
        // stands in an argument. Whatever theirs say, a made-up key isn't counted.
        let mut env = room.env(stand_in);
        let mut set = |k: &str, v: &str| env.push((k.into(), v.into()));
        let direct = stand_in.url();
        providers(&direct).into_iter().for_each(|(k, v)| set(k, v));
        for quiet in ["DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "DISABLE_AUTOUPDATER", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL"] {
            set(quiet, "1");
        }
        if program.place == Place::App {
            set("CLAUDE_CODE_ENTRYPOINT", "claude-desktop");
        }
        let hidden: Vec<(String, String)> = [("ANTHROPIC_BASE_URL", url.as_str()), ("ANTHROPIC_AUTH_TOKEN", ""), ("ANTHROPIC_API_KEY", "a-made-up-key-of-quis-setup")].map(|(k, v)| (k.into(), v.into())).into();
        let all: serde_json::Map<String, Value> = env.iter().chain(&hidden).map(|(k, v)| (k.clone(), Value::from(v.as_str()))).collect();
        let mut settings = json!({ "env": all });
        if without {
            settings["enabledPlugins"] = json!({ claude_plugin::PLUGIN_ID: false });
        }
        let file = room.put("quis-check.json", &settings.to_string())?.display().to_string();
        let session = room.session.clone().unwrap_or_default();
        let args = ["-p", "--no-session-persistence", "--session-id", &session, "--strict-mcp-config", "--settings", &file, question];
        env.push(("CLAUDE_CONFIG_DIR".into(), room.settings().to_string_lossy().into()));
        let c = start.command(ctx, &room, "claude", program, &env, &hidden, &args)?;
        Ok((c, room))
    }
}

fn claude(ctx: &Ctx, login: &Login, program: &Program, start: &Start) -> Outcome {
    if let Err(why) = policy::check(&system::policy_root()) {
        return Outcome::CantTest(format!("your organisation's settings decide where Claude Code sends ({why})"));
    }
    // The plugin judges before a provider is chosen, so it is tested with whichever that is. A proxy only
    // sees what is sent to its address: a provider that is known goes past it, and nothing is asked.
    if let (Some(cloud), true) = (login.cloud, login.plugin.is_none() && login.route.is_some()) {
        return Outcome::GoesPast(cloud.into());
    }
    if let Some(Err(outcome)) = login.route.as_ref().map(answers) {
        return outcome;
    }
    // Nothing is asked that would only go through.
    if login.plugin.is_some() && is_paused(ctx) {
        return Outcome::CantTest(PAUSED.into());
    }
    ask(&claude_run(ctx, login, program, start, false))
}

// ---- Codex ----------------------------------------------------------------------------------------

fn codex_own(name: &str) -> bool {
    const OWN: &[&str] = &["auth.json", "config.toml", "sessions", "archived_sessions", "history.jsonl", "models_cache.json", "tmp", "version.json", "memories", "shell_snapshots", "cache"];
    OWN.contains(&name) || name.starts_with("log") || name.contains(".sqlite")
}

/// The person's config as the test uses it: nothing in it starts another program or reports elsewhere, and
/// it goes to the proxy's check. `Err`: it isn't TOML.
fn codex_config(text: &str, url: &str) -> Result<String, String> {
    let mut t = text.parse::<toml::Table>().map_err(|_| "config.toml isn't valid TOML".to_string())?;
    for key in ["mcp_servers", "notify", "hooks", "plugins", "marketplaces", "otel", "model_providers", "forced_login_method", "forced_chatgpt_workspace_id"] {
        t.remove(key);
    }
    t.insert("openai_base_url".into(), url.into());
    t.insert("cli_auth_credentials_store".into(), "file".into());
    t.insert("check_for_update_on_startup".into(), false.into());
    t.insert("analytics".into(), toml::Table::from_iter([("enabled".to_string(), false.into())]).into());
    toml::to_string(&t).map_err(|_| "config.toml can't be copied".into())
}

/// `without`: past quis, to the stand-in itself.
fn codex_run<'a>(ctx: &'a Ctx, codex: &'a Codex, program: &'a Program, start: &'a Start<'a>, without: bool) -> impl Fn(&StandIn, &str) -> Result<(Command, Room), String> + 'a {
    let route = codex.route.as_ref().filter(|_| !without);
    move |stand_in, question| {
        let room = Room::new()?;
        room.link(&codex.dir, &room.settings(), &codex_own)?;
        let text = files::read(&codex.dir.join("config.toml"))?.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let url = route.map_or_else(|| stand_in.url(), |r| check_url(r, stand_in, "openai"));
        room.put("config.toml", &codex_config(&text, &url)?)?;
        room.put("auth.json", &json!({"auth_mode": "apikey", "OPENAI_API_KEY": "a-made-up-key-of-quis-setup"}).to_string())?;
        let env = [room.env(stand_in), vec![("CODEX_HOME".into(), room.settings().to_string_lossy().into())]].concat();
        let c = start.command(ctx, &room, "codex", program, &env, &[], &["exec", "--skip-git-repo-check", "-s", "read-only", question])?;
        Ok((c, room))
    }
}

fn codex(ctx: &Ctx, codex: &Codex, program: &Program, start: &Start) -> Outcome {
    let Some(route) = &codex.route else { return Outcome::CantTest("quis isn't set up for it".into()) };
    if let Some(provider) = &codex.past {
        return Outcome::GoesPast(format!("the model provider {provider}"));
    }
    if let Err(outcome) = answers(route) {
        return outcome;
    }
    ask(&codex_run(ctx, codex, program, start, false))
}

// ---- pi -------------------------------------------------------------------------------------------

/// `without`: with no extension of quis's.
fn pi_run<'a>(ctx: &'a Ctx, pi: &'a Pi, start: &'a Start<'a>, without: bool) -> impl Fn(&StandIn, &str) -> Result<(Command, Room), String> + 'a {
    let extension = pi.extension.as_ref().filter(|_| !without);
    move |stand_in, question| {
        let room = Room::new()?;
        // Only quis's extension, by the person's own entry, with what their settings leave out: the others
        // would start what they start.
        let packages: Vec<&Value> = extension.filter(|e| e.shell_file.is_none()).map(|e| &e.entry).into_iter().collect();
        let left_out = extension.map(|e| e.left_out.clone()).unwrap_or_default();
        room.put("settings.json", &json!({"packages": packages, "extensions": left_out, "retry": {"maxRetries": 0}}).to_string())?;
        let provider = json!({"baseUrl": stand_in.url(), "api": "anthropic-messages", "apiKey": "a-made-up-key", "models": [{"id": "stand-in"}]});
        room.put("models.json", &json!({"providers": {"quis-check": provider}}).to_string())?;
        let mut env = room.env(stand_in);
        env.extend([("PI_OFFLINE", "1"), ("PI_SKIP_VERSION_CHECK", "1"), ("PI_TELEMETRY", "0")].map(|(k, v)| (k.into(), v.into())));
        env.push(("PI_CODING_AGENT_DIR".into(), room.settings().to_string_lossy().into()));
        let args = ["-p", "--no-session", "--model", "quis-check/stand-in", question];
        let c = start.command(ctx, &room, "pi", &pi.program, &env, &[], &args)?;
        Ok((c, room))
    }
}

fn pi(ctx: &Ctx, pi: &Pi, start: &Start) -> Outcome {
    let Some(extension) = &pi.extension else { return Outcome::CantTest("quis isn't set up for it".into()) };
    if !extension.dir.join(pieces::AAM_PI_ENTRY).is_file() {
        return Outcome::CantTest(format!("the extension it loads, {}, isn't there", files::show(&ctx.home, &extension.dir)));
    }
    // Their own command may start it without quis meanwhile.
    if extension.shell_file.is_some() && is_paused(ctx) {
        return Outcome::CantTest(PAUSED.into());
    }
    ask(&pi_run(ctx, pi, start, false))
}

// ---- as the person starts it ----------------------------------------------------------------------

/// How a program is started in a test.
struct Start<'a> {
    /// The way of a new terminal that starts it; `None`: an app's own, or one that only this terminal finds.
    way: Option<&'a Way>,
    /// By the person's own name for it, an alias or a function there, since that is what they start.
    named: bool,
}

impl Start<'_> {
    /// What may start it past quis on another way than a test took.
    fn may_go_without(&self, ctx: &Ctx, name: &str, program: &Program, by_proxy: bool) -> Option<String> {
        self.way.unwrap_or(&Way::default()).may_go_without(ctx, name, &program.path, self.named, by_proxy).filter(|_| program.place != Place::App)
    }

    /// Who starts it, where that isn't by one simple command: the person's own, or the script at the program's place.
    fn not_simple(&self, ctx: &Ctx, name: &str, program: &Program) -> Option<String> {
        let simple = self.way.unwrap_or(&Way::default()).is_simple(ctx, name, &program.path, self.named);
        (!simple).then(|| ctx.own_place(name).filter(|_| self.named).map_or_else(|| ctx.show(&program.path), |place| format!("Your own {name} in {place}")))
    }

    fn takes_its_own(&self, ctx: &Ctx, name: &str, program: &Program) -> Option<String> {
        // Without a way there is no command of theirs, and the program may be a script of theirs all the same.
        self.way.unwrap_or(&Way::default()).takes_its_own(ctx, name, &program.path, self.named)
    }

    /// The run of `program` with `args`. `env` is what the test sets; `hidden` too, and it never stands in
    /// an argument. `Err`: the person's own command decides by itself which settings count.
    #[allow(clippy::too_many_arguments)]
    fn command(&self, ctx: &Ctx, room: &Room, name: &str, program: &Program, env: &[(String, String)], hidden: &[(String, String)], args: &[&str]) -> Result<Command, String> {
        if let Some(why) = self.takes_its_own(ctx, name, program) {
            return Err(why);
        }
        let mut c = match self.way.filter(|_| self.named) {
            Some(way) => way.command(ctx, name, env, args),
            None => {
                let mut c = Command::new(&program.path);
                c.args(args);
                // An agent's variables are another program's, and a terminal's say nothing of an app.
                if super::nested() || (program.place == Place::App && ctx.path_known) {
                    const PREFIXES: &[&str] = &["CLAUDE", "ANTHROPIC_", "OPENAI_", "CODEX_", "AAM_PROTECTED_BY", "QUIS_PROXY_URL", "QUIS_SIDECAR", "AI_AGENT"];
                    let theirs = std::env::vars_os().map(|(k, _)| k).filter(|k| PREFIXES.iter().any(|p| k.to_string_lossy().starts_with(p)));
                    theirs.for_each(|k| {
                        c.env_remove(k);
                    });
                }
                if let Some(way) = self.way {
                    c.envs(way.settings(name)).env("PATH", way.var("PATH").unwrap_or_default());
                }
                c.envs(env.iter().map(|(k, v)| (k, v)));
                c
            }
        };
        c.envs(hidden.iter().map(|(k, v)| (k, v))).current_dir(room.work());
        Ok(c)
    }
}

/// Every way `program` is started by `name`.
fn starts<'a>(ctx: &'a Ctx, name: &str, program: &Program) -> Vec<Start<'a>> {
    let bare = || vec![Start { way: None, named: false }];
    if program.place != Place::Terminal {
        return bare();
    }
    // A name of theirs whose program can't be told is run by that name all the same.
    let it = |w: &&Way| w.starts(&ctx.home, name).map_or_else(|| w.is_own(name), |p| p.canonicalize().ok() == program.path.canonicalize().ok());
    let all: Vec<Start> = ctx.ways().iter().filter(it).map(|way| Start { way: Some(way), named: way.is_own(name) }).collect();
    if all.is_empty() { bare() } else { all }
}

/// Why `name` can't be asked as a terminal starts it, when it can't.
pub fn takes_its_own(ctx: &Ctx, name: &str, programs: &[Program]) -> Option<String> {
    programs.iter().filter(|p| p.place == Place::Terminal).flat_map(|p| starts(ctx, name, p).into_iter().map(move |s| (p, s))).find_map(|(p, s)| s.takes_its_own(ctx, name, p))
}

/// Whether quis is there for a tool by an address in its settings. `None`: by an extension that a command of the
/// person's own loads, which decides about it by itself, and the tool's row says so.
fn by_proxy(machine: &Machine, id: &str) -> Option<bool> {
    match machine.logins.iter().find(|l| l.id == id) {
        Some(l) => Some(l.plugin.is_none() && l.route.is_some()),
        None if id == "pi" => machine.pi.as_ref()?.extension.as_ref()?.shell_file.is_none().then_some(false),
        None => Some(true),
    }
}

/// What may start a tool past quis, on a way that no test shows.
pub fn may_go_without(ctx: &Ctx, machine: &Machine, id: &str, programs: &[Program]) -> Option<String> {
    let (name, by_proxy) = (command_name(id), by_proxy(machine, id)?);
    programs.iter().filter(|p| p.place == Place::Terminal).flat_map(|p| starts(ctx, name, p).into_iter().map(move |s| (p, s))).find_map(|(p, s)| s.may_go_without(ctx, name, p, by_proxy))
}

/// What is said beside "protected" wherever quis can't read to its end how a terminal starts a tool: a test shows one
/// way, and nobody knows whether that is the only one. (A pi that loads the extension itself has a sentence of its own.)
pub fn more_ways(ctx: &Ctx, machine: &Machine, id: &str, programs: &[Program]) -> Option<String> {
    let name = command_name(id);
    let by = by_proxy(machine, id)?;
    let sometimes = || shell::only_sometimes(ctx, name, by);
    let who = programs.iter().filter(|p| p.place == Place::Terminal).flat_map(|p| starts(ctx, name, p).into_iter().map(move |s| (p, s))).find_map(|(p, s)| s.not_simple(ctx, name, p)).or_else(sometimes)?;
    Some(format!("{who} may start in more than one way. quis tested one, and may not be there in another."))
}

// ---- all of them ------------------------------------------------------------------------------------

/// A program's part in a tool's test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub program: Program,
    /// `None`: too old for quis, so not asked.
    pub outcome: Option<Outcome>,
}

/// The name a tool is started by, of an item's id.
pub fn command_name(id: &str) -> &'static str {
    match id.split(':').next() {
        Some("claude-code") => "claude",
        Some("codex") => "codex",
        _ => "pi",
    }
}

/// What a key that went out means where the person's settings for quis let secrets through.
fn by_their_settings() -> Option<Outcome> {
    let user = crate::config::Config::load(&crate::config::Overrides::default()).ok()?.user_policy;
    let lets = !crate::config::HYBRID_POLICIES.contains(&user.as_str());
    lets.then(|| Outcome::LetOut("Your settings for quis only report secrets, and let them through (policies.user in its config.yaml). Set aam.user there. Only then can a test show whether quis replaces them.".into()))
}

/// Test a tool with each program that uses it, in every way a terminal starts it. The outcome is the worst
/// of them. Where nobody can say what a terminal starts, it is "not tested" at best.
pub fn test(ctx: &Ctx, machine: &Machine, id: &str) -> (Outcome, Vec<Part>) {
    let name = command_name(id);
    let by_proxy = by_proxy(machine, id);
    // It came out well on the one way it took: another may be there.
    let whole = |program: &Program, start: &Start, o: Outcome| match o {
        Outcome::WentOut => by_their_settings().unwrap_or(o),
        // It took the one of its ways that no test can take.
        Outcome::DidNotAsk(said, to) => {
            let why = start.way.and_then(|w| w.conversation(ctx, name, &program.path, start.named));
            Outcome::DidNotAsk(why.map_or(said.clone(), |why| format!("{} {}.", super::out::sentence(&said), super::out::capital(&why))), to)
        }
        Outcome::Replaced | Outcome::Refused => by_proxy.and_then(|by| start.may_go_without(ctx, name, program, by)).map_or(o, Outcome::CantTest),
        o => o,
    };
    let worst = |program: &Program, one: &dyn Fn(&Start) -> Outcome| starts(ctx, name, program).iter().map(|s| whole(program, s, one(s))).reduce(Outcome::worse);
    let mut parts: Vec<Part> = Vec::new();
    let mut more = None;
    if let Some(login) = machine.logins.iter().find(|l| l.id == id) {
        let test = |p: Program| Part { outcome: Some(&p).filter(|p| !look::claude_too_old(p)).and_then(|p| worst(p, &|s| claude(ctx, login, p, s))), program: p };
        parts = look::for_login(machine, login).into_iter().map(test).collect();
    } else if let (Some(c), "codex") = (&machine.codex, id) {
        let test = |p: Program| Part { outcome: Some(&p).filter(|p| !look::codex_too_old(p)).and_then(|p| worst(p, &|s| codex(ctx, c, p, s))), program: p };
        parts = look::for_codex(c).into_iter().map(test).collect();
        more = c.export.clone();
    } else if let (Some(p), "pi") = (&machine.pi, id) {
        parts.push(Part { program: p.program.clone(), outcome: worst(&p.program, &|s| pi(ctx, p, s)) });
    }
    let old: Vec<&Program> = parts.iter().filter(|p| p.outcome.is_none()).map(|p| &p.program).collect();
    let uncovered = uncovered(ctx, name, &old, more.as_deref()).map(Outcome::NotCovered);
    let unknown = ctx.unknown_start(name).filter(|_| parts.iter().any(|p| p.program.place == Place::Terminal)).map(Outcome::CantTest);
    let worst = parts.iter().filter_map(|p| p.outcome.clone()).chain(uncovered).chain(unknown).reduce(Outcome::worse);
    (worst.unwrap_or_else(|| Outcome::CantTest("nothing of it was found".into())), parts)
}

/// Whether a tool that didn't come as far as asking does so without quis's piece: then the piece is what
/// stops it.
pub fn works_without(ctx: &Ctx, machine: &Machine, id: &str) -> bool {
    let name = command_name(id);
    let first = |programs: Vec<Program>| programs.into_iter().find(|p| p.place != Place::Elsewhere);
    if let Some(login) = machine.logins.iter().find(|l| l.id == id) {
        first(look::for_login(machine, login)).is_some_and(|p| starts(ctx, name, &p).iter().all(|s| asks(&claude_run(ctx, login, &p, s, true))))
    } else if let (Some(c), "codex") = (&machine.codex, id) {
        first(look::for_codex(c)).is_some_and(|p| starts(ctx, name, &p).iter().all(|s| asks(&codex_run(ctx, c, &p, s, true))))
    } else if let (Some(p), "pi") = (&machine.pi, id) {
        starts(ctx, name, &p.program).iter().all(|s| asks(&pi_run(ctx, p, s, true)))
    } else {
        false
    }
}

/// What of a tool quis can't protect, and what to do about it: programs that are too old, and `more`. A command
/// stands at the end of its line, so that a copy of it works as it is. What an old one does exactly is for the docs.
pub fn uncovered(ctx: &Ctx, name: &str, old: &[&Program], more: Option<&str>) -> Option<String> {
    let tool = if name == "codex" { "Codex" } else { "Claude Code" };
    let one = |p: &&Program| {
        let (path, version) = (ctx.show(&p.path), p.version.as_deref().unwrap_or("version unknown"));
        let (what, todo) = match p.place {
            Place::App => return format!("The {tool} in the app ({version}) is too old for quis to protect. Update the app."),
            Place::Terminal => (format!("{path}, the one your terminal runs, is an old {tool} ({version})"), "Update it, or remove it"),
            Place::Elsewhere => (format!("{path} is an old copy ({version})"), "Remove it"),
        };
        format!("{what} that quis can't protect. {todo}{}", how_to_remove(&p.path).map_or(".".to_string(), |how| format!(": {how}")))
    };
    let all: Vec<String> = more.map(str::to_string).into_iter().chain(old.iter().map(one)).collect();
    (!all.is_empty()).then(|| all.join("\n"))
}

/// The command that takes a program away again, by how it was installed.
fn how_to_remove(path: &Path) -> Option<String> {
    let real = path.canonicalize().ok()?;
    let real = real.to_str()?;
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"@/._-".contains(&b));
    let named = |rest: &str| rest.split('/').next().filter(|n| plain(n)).map(str::to_string);
    let said = if let Some((_, rest)) = real.split_once("/Caskroom/") {
        format!("brew uninstall --cask {}", named(rest)?)
    } else if let Some((_, rest)) = real.split_once("/Cellar/") {
        format!("brew uninstall {}", named(rest)?)
    } else {
        let (before, rest) = real.split_once("/node_modules/")?;
        let parts: Vec<&str> = rest.split('/').take(if rest.starts_with('@') { 2 } else { 1 }).collect();
        let package = Some(parts.join("/")).filter(|p| plain(p))?;
        if before.ends_with("/.bun/install/global") {
            format!("bun remove -g {package}")
        } else {
            // npm's folder for programs of this prefix, whichever npm is found first.
            let prefix = before.strip_suffix("/lib")?;
            format!("npm uninstall -g --prefix {} {package}", if plain(prefix) { prefix.to_string() } else { format!("'{}'", prefix.replace('\'', r"'\''")) })
        }
    };
    Some(said)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(word: bool, key: bool, text: &str) -> Asked {
        Asked { seen: Seen { word, key, placeholder: word && !key, unreadable: false }, text: text.into(), said: format!("said {text}") }
    }

    fn unasked() -> Result<Asked, Outcome> {
        panic!("nothing more is asked")
    }

    #[test]
    fn protected_is_only_said_when_the_question_came_without_the_key_or_quis_refused_it() {
        assert_eq!(decide(asked(true, false, ""), unasked), Outcome::Replaced);
        assert_eq!(decide(asked(true, true, ""), unasked), Outcome::WentOut);
        assert_eq!(decide(asked(false, true, "Quis ut Deus"), unasked), Outcome::WentOut, "in another request: it went out all the same");
        let refusal = "Quis ut Deus: this prompt was not sent.";
        assert_eq!(decide(asked(false, false, refusal), || Ok(asked(true, false, ""))), Outcome::Refused);
        // The tool failed by itself, or for a reason nobody gave.
        assert_eq!(decide(asked(false, false, "crash"), || Ok(asked(true, false, ""))), Outcome::DidNotAsk("said crash".into(), None));
        assert_eq!(decide(asked(false, false, "crash"), || Ok(asked(false, false, "crash again"))), Outcome::DidNotAsk("said crash again".into(), None));
        assert_eq!(decide(asked(false, false, refusal), || Ok(asked(false, false, "crash"))), Outcome::DidNotAsk("said crash".into(), None));
        assert_eq!(decide(asked(false, false, refusal), || Ok(asked(false, false, refusal))), Outcome::NothingPasses(format!("said {refusal}")));
        // The first question's request came late.
        assert_eq!(decide(asked(false, false, refusal), || Ok(asked(true, true, ""))), Outcome::WentOut);
        assert_eq!(decide(asked(false, false, refusal), || Err(Outcome::CantTest("you stopped it".into()))), Outcome::CantTest("you stopped it".into()));
        let packed = |word| Asked { seen: Seen { unreadable: true, word, ..Seen::default() }, text: String::new(), said: String::new() };
        assert_eq!(decide(packed(true), unasked), Outcome::Unreadable);
        assert_eq!(decide(asked(false, false, refusal), || Ok(packed(true))), Outcome::Unreadable);
    }

    #[test]
    fn a_tool_is_as_protected_as_its_worst_program() {
        let all = [
            Outcome::Replaced,
            Outcome::NotCovered(String::new()),
            Outcome::Refused,
            Outcome::CantTest(String::new()),
            Outcome::DidNotAsk(String::new(), None),
            Outcome::NothingPasses(String::new()),
            Outcome::Unreadable,
            Outcome::GoesPast(String::new()),
            Outcome::WentPast(String::new()),
            Outcome::LetOut(String::new()),
            Outcome::StoodAside(String::new()),
            Outcome::WentOut,
        ];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.protected(), i == 0, "{a:?}");
            for (j, b) in all.iter().enumerate() {
                assert_eq!(a.clone().worse(b.clone()), all[i.max(j)]);
            }
        }
    }

    #[test]
    fn the_tests_codex_config_starts_nothing_and_keeps_the_rest() {
        let text = "model = \"m\"\nnotify = [\"/x\"]\nopenai_base_url = \"http://x\"\nforced_login_method = \"chatgpt\"\n[features]\napps = false\nenable_request_compression = false\n[mcp_servers.a]\ncommand = \"/x\"\n[otel]\nexporter = \"x\"\n";
        let t: toml::Table = codex_config(text, "http://127.0.0.1:1/t/_quis/check/2/openai").unwrap().parse().unwrap();
        assert_eq!(t["openai_base_url"].as_str(), Some("http://127.0.0.1:1/t/_quis/check/2/openai"));
        assert_eq!(t["features"]["apps"].as_bool(), Some(false));
        assert_eq!(t["model"].as_str(), Some("m"));
        assert!(["notify", "mcp_servers", "otel", "forced_login_method"].iter().all(|k| !t.contains_key(*k)));
        assert!(codex_config("= broken", "x").is_err());
    }

    #[test]
    fn how_an_old_copy_goes_away() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let of = |lies: &str| {
            let file = root.join(lies);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "x").unwrap();
            let link = root.join("a link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&file, &link).unwrap();
            how_to_remove(&link).map(|h| h.replace(root.to_str().unwrap(), "/R"))
        };
        assert_eq!(of("brew/lib/node_modules/@anthropic-ai/claude-code/cli.js").as_deref(), Some("npm uninstall -g --prefix /R/brew @anthropic-ai/claude-code"));
        assert_eq!(of("brew/Caskroom/claude-code/2.1.81/claude").as_deref(), Some("brew uninstall --cask claude-code"));
        assert_eq!(of("brew/Cellar/codex/0.1/bin/codex").as_deref(), Some("brew uninstall codex"));
        assert_eq!(of(".bun/install/global/node_modules/@openai/codex/bin/codex").as_deref(), Some("bun remove -g @openai/codex"));
        for unknown in ["bin/claude", "project/node_modules/x/cli.js", "brew/Cellar/a;b/x"] {
            assert_eq!(of(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn what_a_tool_writes_stays_in_the_tests_folder() {
        for own in ["projects", ".claude.json", ".credentials.json", "sessions", "history.jsonl"] {
            assert!(claude_own(own), "{own}");
        }
        assert!(!claude_own("settings.json") && !claude_own("CLAUDE.md") && !claude_own("skills"));
        assert!(codex_own("auth.json") && codex_own("logs_2.sqlite-wal") && codex_own("log") && !codex_own("AGENTS.md"));
    }
}
