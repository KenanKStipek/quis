//! Hybrid mode in quis (docs/aam-plugin.md §1): with `remote.url` set, every
//! judging command — `run`, `proxy`, `pipe`, `sidecar`, `hook` and `gateway` —
//! judges locally first, then on the hosted gate. This module builds the
//! hosted client from the configuration and keeps the account's custom terms
//! synced (`remote.sync`).
//!
//! - **The key:** the variable `remote.api_key_env` names (default
//!   `QUIS_API_KEY`), else the key `quis login` stored for this same URL. Never
//!   in argv, a log or an error.
//! - **Sync:** `GET /v1/terms` (with the last ETag) on start and periodically;
//!   the terms apply locally, before anything leaves, and live in memory only.
//!   `GET /v1/policies` is read for the log (counts) and never applied. Nothing
//!   is ever uploaded. A key without the `sync` scope (403) is a configuration
//!   problem; a transient failure, or a list over the hosted API's limits,
//!   keeps the last copy. With no usable copy, closed judging sends nothing;
//!   open judging goes on on the hosted gate with the terms in force
//!   (aam-core's [`TermsSync`]), with a warning when the state changes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aam_core::engine::TermsSync;
use aam_core::hosted::HostedError;
use aam_core::pipeline::FailMode;
use aam_core::Engine;
use quis_cli::hosted::{HostedClient, TermsFetch};

use crate::config::{Config, Overrides};

/// How often a long-running quis re-syncs the account's terms once synced…
pub const SYNC_INTERVAL: Duration = Duration::from_secs(300);
/// …and while it has no usable copy (closed judging waits for one).
pub const SYNC_RETRY: Duration = Duration::from_secs(15);
/// …after these first waits (a first sync lost to a rate limit
/// is tried again soon).
pub const SYNC_BACKOFF: [Duration; 4] =
    [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4), Duration::from_secs(8)];

/// The wait before the next sync after `misses` syncs in a row without a
/// usable copy.
pub fn sync_retry_after(misses: usize) -> Duration {
    SYNC_BACKOFF.get(misses).copied().unwrap_or(SYNC_RETRY)
}

/// The wait before the next sync: [`SYNC_INTERVAL`] once synced (the backoff
/// restarts), [`SYNC_RETRY`] for a failure that needs the user (a refused key,
/// no `sync` scope, paused), else the backoff, `misses` counting its steps.
pub fn next_sync_wait(synced: bool, problem: Option<HostedError>, misses: &mut usize) -> Duration {
    if synced {
        *misses = 0;
        return SYNC_INTERVAL;
    }
    if matches!(
        problem,
        Some(HostedError::Unauthorized | HostedError::SyncForbidden | HostedError::Blocked | HostedError::Paused | HostedError::NoPlan)
    ) {
        return SYNC_RETRY;
    }
    *misses += 1;
    sync_retry_after(*misses - 1)
}

/// The API key for `config.remote_url`: the variable `remote.api_key_env`
/// names, else the stored login when it was made for this URL (or for the
/// default URL, when the login named none). `env` is the process environment.
pub fn api_key(config: &Config, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let url = config.remote_url.as_deref()?;
    if let Some(key) = env(&config.remote_api_key_env).filter(|k| !k.trim().is_empty()) {
        return Some(key.trim().to_string());
    }
    let path = quis_cli::config::credentials_path(env).ok()?;
    let stored = quis_cli::config::load_file(&path).ok()?;
    let home = stored.api_url.clone().unwrap_or_else(|| quis_cli::config::DEFAULT_API_URL.to_string());
    stored
        .api_key
        .filter(|k| !k.trim().is_empty() && quis_cli::config::same_url(&home, url))
}

/// The problem when `remote.url` is set but no key is found. Names the
/// variable (the user's setting), never a value.
pub fn missing_key_problem(config: &Config) -> String {
    format!(
        "remote.url is set, but there is no API key for it: set {} (the variable remote.api_key_env names) or run \
         quis login for that URL",
        config.remote_api_key_env
    )
}

/// The client for the configured hosted gate, through the proxy and with the
/// extra trust roots the command was given (the gateway's `upstream.proxy`
/// and `upstream.ca_bundle`), never from the environment; and with the
/// process's cap on stream calls, unless the command gives its own (the
/// gateway's `limits.hosted_streams`). `Err`: a problem naming the setting.
pub fn client(config: &Config, key: &str, overrides: &Overrides) -> Result<Arc<HostedClient>, String> {
    let url = config.remote_url.as_deref().ok_or_else(|| "remote.url is not set".to_string())?;
    let ca_bundle_pem = match &overrides.remote_ca_bundle {
        Some(path) => Some(std::fs::read(path).map_err(|e| format!("upstream.ca_bundle cannot be read ({})", e.kind()))?),
        None => None,
    };
    let network = quis_cli::hosted::Network {
        proxy: overrides.remote_proxy.clone(),
        ca_bundle_pem,
        deadline: overrides.remote_deadline.clone(),
    };
    HostedClient::with_network(url, key, config.remote_timeout, &network)
        .map(|c| match overrides.remote_max_streams {
            Some(n) => c.with_slots(quis_cli::hosted::Slots::new(n)),
            None => c,
        })
        .map(Arc::new)
        .map_err(|problem| format!("{problem} (upstream.proxy, upstream.ca_bundle)"))
}

/// Keeps one engine's synced terms current. Holds the client (and its key)
/// and the last ETag; no `Debug`.
pub struct Syncer {
    client: Arc<HostedClient>,
    etag: Mutex<Option<String>>,
    fail_mode: FailMode,
    /// Read `GET /v1/policies` for the log after a sync (long-running
    /// commands only: a short-lived one makes no call it does not need).
    read_policies: bool,
    /// The last sync problem warned about, so the warning comes when the
    /// state changes, not on every sync.
    warned: Mutex<Option<HostedError>>,
}

/// What one sync did, for the caller: whether it needs the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Synced {
    /// Terms are current (fetched, or not modified).
    Current,
    /// A transient failure: the last copy stands, or judging waits for one.
    Retry(HostedError),
    /// A failure that needs the user: a key without the `sync` scope, or a
    /// refused key.
    Problem(HostedError),
}

impl Syncer {
    pub fn new(client: Arc<HostedClient>, fail_mode: FailMode) -> Self {
        Syncer {
            client,
            etag: Mutex::new(None),
            fail_mode,
            read_policies: true,
            warned: Mutex::new(None),
        }
    }

    /// A syncer for a short-lived command (`hook`, `pipe`): no policies read.
    pub fn short_lived(mut self) -> Self {
        self.read_policies = false;
        self
    }

    /// `fail_mode` as it is in force: a team's guardrails can change it while quis runs.
    fn fail_mode_now(&self, engine: &Engine) -> FailMode {
        engine.policies().fail_mode.unwrap_or(self.fail_mode)
    }

    /// Warn when the sync state changes (a problem appears, changes or
    /// clears), never on every sync or request. Kinds only.
    fn note(&self, engine: &Engine) {
        let problem = engine.policies().sync_problem();
        let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        if *warned == problem {
            return;
        }
        match problem {
            Some(e) => tracing::warn!(
                signal = e.signal(),
                fail_mode = ?self.fail_mode_now(engine),
                "the account's custom terms are not synced; closed judging refuses, open judging goes on on the \
                 hosted gate with the terms in force"
            ),
            None if warned.is_some() => tracing::info!("the account's custom terms are synced again"),
            None => {}
        }
        *warned = problem;
    }

    /// Fetch the account's terms once and apply them to `engine`.
    pub fn sync_once(&self, engine: &Engine) -> Synced {
        let etag = self.etag.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let had_copy = engine.policies().terms_version.is_some();
        let outcome = match self.client.fetch_terms(etag.as_deref().filter(|_| had_copy)) {
            Ok(TermsFetch::NotModified) => {
                engine.synced_terms_current();
                Synced::Current
            }
            Ok(TermsFetch::Terms { terms_version, terms, etag }) => {
                let count = terms.len();
                match engine.apply_synced_terms(terms_version, terms) {
                    Ok(changed) => {
                        *self.etag.lock().unwrap_or_else(|e| e.into_inner()) = etag;
                        // Counts only: never a term's value or category.
                        tracing::info!(terms = count, terms_version, changed, "synced the account's custom terms");
                        Synced::Current
                    }
                    // A list the hosted API could not have sent: nothing of it
                    // applies, the last copy stays, and the ETag is not kept.
                    Err(e) => {
                        engine.sync_read_failed(e);
                        tracing::warn!(terms = count, kept_last_copy = had_copy, "the account's term list is over the hosted API's limits; not applied");
                        Synced::Retry(e)
                    }
                }
            }
            Err(e @ (HostedError::SyncForbidden | HostedError::Unauthorized | HostedError::Blocked)) => {
                engine.sync_read_failed(e);
                Synced::Problem(e)
            }
            // 402 hosted_paused (a trial used up) or plan_required (no plan and
            // no trial): hosted judging is refused for the account, whatever
            // copy there is. Closed refuses with its advice; the sync retries,
            // so a subscription resumes it.
            Err(e @ (HostedError::Paused | HostedError::NoPlan)) => {
                engine.sync_read_failed(e);
                tracing::warn!(signal = e.signal(), "hosted judging is refused for this account");
                Synced::Retry(e)
            }
            // A first sync lost to the rate limit names it (hosted.rate_limited), any
            // other transient failure hosted.sync_unavailable; a copy stands.
            Err(e) => {
                engine.sync_read_failed(e);
                tracing::warn!(
                    error = e.signal(),
                    kept_last_copy = had_copy,
                    "could not sync the account's custom terms"
                );
                Synced::Retry(e)
            }
        };
        if outcome == Synced::Current && self.read_policies {
            match self.client.fetch_policies() {
                // For the log only: synced policies never change local judging.
                Ok(policies) => tracing::debug!(
                    policies = policies.len(),
                    published = policies.iter().filter(|p| p.published_version.is_some()).count(),
                    "read the account's policies (not applied locally)"
                ),
                Err(e) => tracing::debug!(error = e.signal(), "could not read the account's policies"),
            }
        }
        outcome
    }

    /// The first sync, before anything is judged. `Err`: a problem the user
    /// must fix, under `fail_mode: closed` (the caller refuses to start, or
    /// starts blocked); under open it is a warning and judging goes on on the
    /// hosted gate with the terms in force.
    pub fn first_sync(&self, engine: &Engine) -> Result<(), String> {
        let outcome = self.sync_once(engine);
        let fail_mode = self.fail_mode_now(engine);
        // This start message is the warning for the state it leaves.
        *self.warned.lock().unwrap_or_else(|e| e.into_inner()) = engine.policies().sync_problem();
        match outcome {
            Synced::Problem(e) if fail_mode == FailMode::Closed => Err(sync_problem(e)),
            Synced::Problem(e) => {
                eprintln!(
                    "quis: warning: {} (fail_mode: open, so the hosted service checks with this computer's custom terms)",
                    sync_problem(e)
                );
                Ok(())
            }
            Synced::Retry(e @ (HostedError::Paused | HostedError::NoPlan)) => {
                eprintln!("quis: warning: {} ({})", aam_core::hosted::advice(e), e.signal());
                Ok(())
            }
            Synced::Retry(e) if fail_mode == FailMode::Open => {
                eprintln!(
                    "quis: warning: could not sync the account's custom terms ({}); fail_mode: open, so the hosted \
                     service checks with this computer's until a sync succeeds",
                    e.signal()
                );
                Ok(())
            }
            Synced::Retry(e) => {
                eprintln!(
                    "quis: could not sync the account's custom terms ({}); nothing is checked or sent until a sync succeeds \
                     (fail_mode: closed)",
                    e.signal()
                );
                Ok(())
            }
            Synced::Current => Ok(()),
        }
    }

    /// Re-sync for the life of the process: every [`SYNC_INTERVAL`], or, while
    /// there is no usable copy, after [`SYNC_BACKOFF`] and then every
    /// [`SYNC_RETRY`].
    pub fn keep_synced(self: Arc<Self>, engine: Arc<Engine>) {
        let mut misses = 0;
        let spawned = std::thread::Builder::new().name("quis-sync".into()).spawn(move || loop {
            let wait = next_sync_wait(engine.sync_state() == TermsSync::Synced, engine.policies().sync_problem(), &mut misses);
            std::thread::sleep(wait);
            self.sync_once(&engine);
            self.note(&engine);
        });
        if spawned.is_err() {
            tracing::warn!("could not start the terms sync thread; the first sync's terms stand");
        }
    }
}

/// The configuration problem for a sync failure that needs the user.
pub fn sync_problem(e: HostedError) -> String {
    match e {
        HostedError::SyncForbidden => "remote.sync is on, but the API key may not sync the account's custom terms: \
                                       create a key with policy sync allowed, or set remote.sync: false"
            .into(),
        // An HTTP 403 the gate did not write (an edge's HTML page).
        HostedError::Blocked => "something between this computer and the hosted service refused the sync of the account's \
                                 custom terms (an HTTP 403 that is not the service's own answer: a proxy, a firewall, or \
                                 an IP allowlist); the API key was not refused: check the network and remote.url"
            .into(),
        _ => "the hosted service refused the API key while syncing the account's custom terms: check the key in the \
              variable remote.api_key_env names, or run quis login"
            .into(),
    }
}

/// Hybrid mode for `engine`, from `config`: `Ok(None)` without `remote.url`;
/// else the engine with its hosted gate (terms synced once when
/// `remote.sync`) and the syncer that keeps them current. `Err`: configuration
/// problems (no key; a sync the user must fix, under `fail_mode: closed`).
pub fn attach(
    config: &Config,
    engine: Engine,
    env: &dyn Fn(&str) -> Option<String>,
    overrides: &Overrides,
) -> Result<(Engine, Option<Arc<Syncer>>), Vec<String>> {
    if config.remote_url.is_none() {
        return Ok((engine, None));
    }
    let Some(key) = api_key(config, env) else {
        return Err(vec![missing_key_problem(config)]);
    };
    let client = client(config, &key, overrides).map_err(|p| vec![p])?;
    let engine = engine.with_hosted(client.clone(), config.remote_sync);
    tracing::debug!(sync = config.remote_sync, timeout_ms = config.remote_timeout.as_millis() as u64, "hybrid mode");
    if !config.remote_sync {
        return Ok((engine, None));
    }
    let syncer = Syncer::new(client, config.fail_mode);
    let syncer = Arc::new(if overrides.short_lived { syncer.short_lived() } else { syncer });
    syncer.first_sync(&engine).map_err(|p| vec![p])?;
    Ok((engine, Some(syncer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A first sync lost to a rate limit is tried again soon, not in 15 s.
    #[test]
    fn without_a_copy_the_sync_retries_after_1_2_4_and_8_s_then_every_15() {
        let waits: Vec<u64> = (0..7).map(|n| sync_retry_after(n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 15, 15, 15]);
    }

    /// The backoff restarts once synced, and a key that needs the user (401, 403, 402, an edge's 403) is asked
    /// again every 15 s, never on the fast backoff.
    #[test]
    fn the_sync_backoff_restarts_once_synced_and_a_refused_key_waits_15_s() {
        let mut misses = 0;
        let mut next = |synced: bool, problem: Option<HostedError>| next_sync_wait(synced, problem, &mut misses).as_secs();
        let unsynced = Some(HostedError::SyncUnavailable);
        let waits = [
            next(false, unsynced),
            next(false, unsynced),
            next(true, None),
            next(false, Some(HostedError::Unauthorized)),
            next(false, Some(HostedError::SyncForbidden)),
            next(false, Some(HostedError::Paused)),
            next(false, Some(HostedError::NoPlan)),
            next(false, Some(HostedError::Blocked)),
            next(false, unsynced),
            next(false, unsynced),
        ];
        assert_eq!(waits, [1, 2, SYNC_INTERVAL.as_secs(), 15, 15, 15, 15, 15, 1, 2]);
    }
}
