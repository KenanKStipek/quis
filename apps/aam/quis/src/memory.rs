//! Judgment memory in quis (`aam_core::memory`, `docs/aam-plugin.md` §6): what was judged
//! is remembered across restarts as keyed fingerprints, so a restarted proxy, a resumed Claude
//! Code session or a new hook process judges only what's new.
//!
//! - **On by default** for `quis proxy` and `quis run` (Codex conversations by `session-id`,
//!   Claude Code's by `x-claude-code-session-id`; never the `default` session), the Claude Code
//!   hook (`session_id`) and the sidecar (the session `begin` names). Never for the gateway.
//!   `judgment_memory.enabled: false` turns it off.
//! - **Where:** `QUIS_JUDGMENT_MEMORY_DIR`, else `judgment_memory.dir`, else
//!   `~/Library/Caches/app.archangelmichael/judgments/` on macOS and
//!   `$XDG_CACHE_HOME/quis/judgments/` (default `~/.cache/quis/judgments/`) elsewhere. The home is
//!   `HOME` only: without one, memory is off.
//! - **The key:** the login Keychain on macOS (through `/usr/bin/security`), else a 0600 file in
//!   the directory. The Keychain only when it can be used without any dialog (a default keychain
//!   of this user's, unlocked: `aam_core::memory::key`), else the file, silently;
//!   `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` ([`KEYCHAIN_ENV`]) keeps any build on the file.
//! - **Test seam (debug builds only):** the real Keychain item is never used; the key is the file
//!   unless `QUIS_TEST_SECURITY_PROGRAM` names a stub `security` (then a test-only service). And a
//!   debug build never defaults into the real home's cache: with `HOME` the user database's home
//!   and no directory set, memory is off. Release builds have neither seam.
//! - Nothing derived from it ever leaves the machine; `quis memory clear` deletes it, and
//!   `quis setup … --undo` deletes the integration's conversations.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aam_core::memory::{Conversation, KeySource, Memory, Options};
use aam_core::SessionKey;

use crate::config::{Config, MemorySettings};

/// The integration name of Codex conversations (`quis proxy`, by `session-id`).
pub const CODEX: &str = "codex";
/// The integration name of Claude Code sessions (`quis proxy`/`run`, the hook, the sidecar).
pub const CLAUDE_CODE: &str = "claude-code";
/// How long the hook may take to open its store before it judges as without one.
pub const HOOK_OPEN_BUDGET: Duration = Duration::from_millis(50);
/// The same when the key is in a usable keychain, which takes the in-process check (about 5 to
/// 10 ms) and a `security find-generic-password -w` run (10 to 30 ms) before the store loads.
/// Measured, that open took p50 30 ms, p90 40 ms and at most 59 ms (scratch keychain, load 14 to
/// 19), with 2 of 30 hooks past 50 ms judging again. 120 ms is twice the worst seen, well inside
/// the hook's 5 s deadline, and far below a judgment done again (a hosted gate's round trip).
pub const HOOK_KEYCHAIN_BUDGET: Duration = Duration::from_millis(120);
/// The service a debug build names with a stub `security` (never the real item's).
pub const TEST_SERVICE: &str = "app.archangelmichael.judgment-memory.test";

/// The settings of this process's configuration, set when it is loaded (`commands::load_local`).
static SETTINGS: OnceLock<MemorySettings> = OnceLock::new();
/// This process's memory, opened at most once.
static OPENED: OnceLock<Option<Arc<Memory>>> = OnceLock::new();

/// Note the configuration's memory settings (the first configuration a process loads).
pub fn note(config: &Config) {
    let _ = SETTINGS.set(config.judgment_memory.clone());
}

/// The store's directory under `settings`: the one set, else the platform's cache directory
/// under `HOME` (from `env` only). `None`: no directory (no home, or a debug build whose `HOME` is
/// the real one with none set).
pub fn dir(settings: &MemorySettings, env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(dir) = &settings.dir {
        return Some(dir.clone());
    }
    let home = env("HOME").filter(|h| !h.is_empty()).map(PathBuf::from)?;
    if cfg!(debug_assertions) && crate::config::passwd_home().is_some_and(|real| real == home) {
        return None;
    }
    if cfg!(target_os = "macos") {
        return Some(home.join("Library/Caches/app.archangelmichael/judgments"));
    }
    match env("XDG_CACHE_HOME").filter(|x| x.starts_with('/')) {
        Some(cache) => Some(Path::new(&cache).join("quis/judgments")),
        None => Some(home.join(".cache/quis/judgments")),
    }
}

/// The environment variable that keeps the key out of the Keychain, in every build: tests,
/// automation and harnesses set it to `0`. Unset, empty, `1`, `true`, `on` or `yes`: the default
/// (the login Keychain on macOS when it can be used without a dialog); any other value: the 0600
/// file. Never put in the user's configuration.
pub const KEYCHAIN_ENV: &str = "QUIS_JUDGMENT_MEMORY_KEYCHAIN";

/// The value of [`KEYCHAIN_ENV`] when it turns the Keychain off.
pub fn keychain_off(env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let value = env(KEYCHAIN_ENV)?.trim().to_string();
    let on = value.is_empty() || ["1", "true", "on", "yes"].iter().any(|v| value.eq_ignore_ascii_case(v));
    (!on).then_some(value)
}

/// Where the key comes from for a store in `dir`.
pub fn key_source(dir: &Path, env: &dyn Fn(&str) -> Option<String>) -> KeySource {
    key_source_for(cfg!(debug_assertions), cfg!(target_os = "macos"), dir, env)
}

/// [`key_source`] for a build that is `debug` (or not) on macOS (or not), so tests can pin a
/// release build's choice too.
fn key_source_for(debug: bool, macos: bool, dir: &Path, env: &dyn Fn(&str) -> Option<String>) -> KeySource {
    let file = dir.join(aam_core::memory::key::KEY_FILE);
    if keychain_off(env).is_some() {
        return KeySource::File(file);
    }
    if debug {
        return match env("QUIS_TEST_SECURITY_PROGRAM").filter(|p| !p.is_empty()) {
            Some(program) => KeySource::Keychain { program: PathBuf::from(program), service: TEST_SERVICE.into(), file },
            None => KeySource::File(file),
        };
    }
    if macos {
        KeySource::keychain(file)
    } else {
        KeySource::File(file)
    }
}

/// The options for `settings`, or `None` without a directory.
pub fn options(settings: &MemorySettings, env: &dyn Fn(&str) -> Option<String>) -> Option<Options> {
    let dir = dir(settings, env)?;
    let key = key_source(&dir, env);
    Some(Options {
        ttl: Duration::from_secs(u64::from(settings.ttl_days) * 86_400),
        max_bytes: settings.max_bytes,
        ..Options::new(dir, key)
    })
}

fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Whether memory is on for an integration whose default is `default_on`, under this process's
/// configuration.
pub fn enabled(default_on: bool) -> bool {
    SETTINGS.get().is_some_and(|s| s.enabled.unwrap_or(default_on))
}

fn open_now(settings: &MemorySettings) -> Option<Arc<Memory>> {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("QUIS_TEST_MEMORY_DELAY_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    let Some(options) = options(settings, &process_env) else {
        tracing::warn!("judgment memory is off: there is no home directory to keep it in (HOME), and none is set");
        return None;
    };
    match Memory::open(&options) {
        Ok(m) => {
            tracing::debug!(key = ?m.key_place(), "judgment memory open");
            Some(m)
        }
        Err(e) => {
            tracing::warn!("judgment memory is off: {e}");
            None
        }
    }
}

/// This process's memory, for an integration whose default is `default_on`: opened once.
pub fn open(default_on: bool) -> Option<Arc<Memory>> {
    if !enabled(default_on) {
        return None;
    }
    OPENED.get_or_init(|| open_now(SETTINGS.get()?)).clone()
}

/// [`open`] and `conversation`'s store, loaded, within `budget` (the hook: if it can't be had in
/// time, it judges as without one; the opening goes on in the background and is dropped).
pub fn open_within(default_on: bool, integration: &'static str, conversation: String, budget: Duration) -> Option<Arc<Conversation>> {
    if !enabled(default_on) {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let c = open(default_on).and_then(|m| m.conversation(integration, &conversation));
        if let Some(c) = &c {
            c.load();
        }
        let _ = tx.send(c);
    });
    let started = std::time::Instant::now();
    let opened = match rx.recv_timeout(budget) {
        // The key is in a usable keychain: opening it takes a `security` run, so it may take up to
        // HOOK_KEYCHAIN_BUDGET in all. Without one the budget stays as it was.
        Err(_) if aam_core::memory::key::keychain_in_use() && budget < HOOK_KEYCHAIN_BUDGET => {
            rx.recv_timeout(HOOK_KEYCHAIN_BUDGET.saturating_sub(started.elapsed())).map_err(|_| HOOK_KEYCHAIN_BUDGET)
        }
        Err(_) => Err(budget),
        Ok(c) => Ok(c),
    };
    match opened {
        Ok(c) => c,
        Err(budget) => {
            // The opening is given up: its `security` runs go now, with their children, rather than
            // outlive this process (an orphan waiting on a keychain prompt).
            aam_core::memory::key::abandon();
            tracing::warn!(budget_ms = budget.as_millis() as u64, "judgment memory not opened in time; judging without it");
            None
        }
    }
}

/// Whether `id` may name a conversation: 1–128 visible ASCII characters (as the session headers).
pub fn conversation_id_ok(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

/// The proxy's conversation store for a session key ([`crate::server::session_key`]): a Codex
/// conversation by its `session-id`, a Claude Code session by its header; none for the
/// `default` session (no conversation id).
pub fn for_session(memory: &Arc<Memory>, key: &SessionKey) -> Option<Arc<Conversation>> {
    let id = key.session_id();
    if id == crate::server::DEFAULT_SESSION {
        return None;
    }
    match id.strip_prefix("codex ") {
        Some(codex) => memory.conversation(CODEX, codex),
        None => memory.conversation(CLAUDE_CODE, id),
    }
}

/// The store's directory as this machine's configuration names it, for `quis memory` and
/// `quis setup … --undo`: the configuration's settings when it loads, else the defaults (with
/// `QUIS_JUDGMENT_MEMORY_DIR`), so a broken configuration never keeps the user from deleting
/// what is remembered. The second value says whether the configuration was read.
pub fn configured_dir(overrides: &crate::config::Overrides) -> Option<(MemorySettings, PathBuf, bool)> {
    let (settings, read) = match Config::load(overrides) {
        Ok(c) => (c.judgment_memory, true),
        Err(_) => (
            MemorySettings {
                dir: std::env::var("QUIS_JUDGMENT_MEMORY_DIR").ok().filter(|d| d.starts_with('/')).map(PathBuf::from),
                ..MemorySettings::default()
            },
            false,
        ),
    };
    let dir = dir(&settings, &process_env)?;
    Some((settings, dir, read))
}

/// Say what a deletion left behind, by count and kind (never a name); `false` when something is
/// still there.
pub fn report_removal(what: &str, removal: &aam_core::memory::Removal, dir: &Path) -> bool {
    if removal.failed == 0 {
        return true;
    }
    eprintln!(
        "quis: {} {} of {what} could not be deleted ({}); {} still in {}",
        removal.failed,
        if removal.failed == 1 { "entry" } else { "entries" },
        removal.first_error.map_or_else(|| "unknown".to_string(), |k| k.to_string()),
        if removal.failed == 1 { "it is" } else { "they are" },
        dir.display()
    );
    false
}

/// What [`forget_integration`] found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forgot {
    /// Whether there was any of the integration's memory (deleted, left, or with `dry_run` to delete).
    pub found: bool,
    /// `false` when some of it could not be deleted (all of it was tried).
    pub ok: bool,
}

/// Delete `integration`'s conversations (`quis setup … --undo`); says what it did. With
/// `dry_run`, only says what it would do; `also` when setup's own undo said what it will do first.
pub fn forget_integration(overrides: &crate::config::Overrides, integration: &str, dry_run: bool, also: bool) -> Forgot {
    let Some((_, dir, _)) = configured_dir(overrides) else { return Forgot { found: false, ok: true } };
    if dry_run {
        let n = aam_core::memory::status(&dir).integrations.get(integration).map_or(0, |e| e.0);
        if n > 0 {
            let what = format!("what quis remembers of {n} {integration} {} (fingerprints only)", plural(n));
            if also {
                println!("It would also delete {what}.");
            } else {
                println!("It would delete {what}. Nothing was changed.");
            }
        }
        return Forgot { found: n > 0, ok: true };
    }
    let removal = aam_core::memory::clear_integration(&dir, integration);
    if removal.conversations > 0 {
        println!(
            "Deleted what quis remembered of {} {integration} {} (fingerprints only).",
            removal.conversations,
            plural(removal.conversations as u64)
        );
    }
    let found = removal.conversations > 0 || removal.failed > 0;
    Forgot { found, ok: report_removal(&format!("what quis remembers for {integration}"), &removal, &dir) }
}

fn plural(n: u64) -> &'static str {
    if n == 1 {
        "conversation"
    } else {
        "conversations"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    }

    /// Every record quis keeps names its client build, `aam_core::BUILD_ID`: the build that holds
    /// the compiler (`$RUSTC -vV`, which gate-core's own id beside it lacks) and quis-cli's reading
    /// of the gate's answers (`parse_result`), so a new compiler or a parse fix judges again.
    /// Never another value.
    #[test]
    fn quis_names_the_client_build_with_the_compiler_and_the_wire_parse() {
        let settings = MemorySettings { dir: Some(PathBuf::from("/tmp/am-jm-options")), ..MemorySettings::default() };
        let env = env_of(&[(KEYCHAIN_ENV, "0")]);
        let options = options(&settings, &env).expect("a directory");
        // aam-core's own tests hold what its id covers (`build_id::tests`).
        assert_eq!(options.client_build, aam_core::BUILD_ID);
    }

    /// `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` keeps every build on the key file, a release build on
    /// macOS included (the mod's scenarios ran a release quis: 2026-11-17), and a stub too.
    #[test]
    fn the_off_switch_keeps_every_build_on_the_file() {
        let dir = Path::new("/tmp/jm");
        let file = KeySource::File(dir.join("key"));
        for value in ["0", "false", "off", "no", "OFF", " 0 ", "anything else"] {
            let pairs: &'static [(&'static str, &'static str)] =
                Box::leak(vec![(KEYCHAIN_ENV, value), ("QUIS_TEST_SECURITY_PROGRAM", "/tmp/stub")].into_boxed_slice());
            let env = env_of(pairs);
            for (debug, macos) in [(false, true), (true, true), (false, false), (true, false)] {
                assert_eq!(key_source_for(debug, macos, dir, &env), file, "{value:?} debug={debug} macos={macos}");
            }
            assert_eq!(keychain_off(&env), Some(value.trim().to_string()), "{value:?}");
        }
        // Unset, empty or on: the platform's default.
        for pairs in [&[][..], &[(KEYCHAIN_ENV, "")][..], &[(KEYCHAIN_ENV, "1")][..], &[(KEYCHAIN_ENV, "true")][..], &[(KEYCHAIN_ENV, "on")][..]] {
            let env = env_of(pairs);
            assert_eq!(keychain_off(&env), None, "{pairs:?}");
            assert_eq!(key_source_for(false, true, dir, &env), KeySource::keychain(dir.join("key")), "{pairs:?}");
            assert_eq!(key_source_for(false, false, dir, &env), file);
            assert_eq!(key_source_for(true, true, dir, &env), file, "a debug build without a stub");
        }
    }
}
