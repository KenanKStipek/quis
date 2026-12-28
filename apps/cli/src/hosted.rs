//! Hybrid mode's transport (docs/aam-plugin.md §1): the hosted gate as
//! `aam_core::hosted::HostedGate`, over `POST /v1/process` (one text) and
//! `POST /v1/process/stream` (several, NDJSON in, SSE out), policy sync
//! over `GET /v1/terms` and `GET /v1/policies`, and the judging version over
//! `GET /v1/judging-version` (judgment memory's; normal judging never asks).
//!
//! A call asks again after a transient refusal — 429, 503, a stream item's
//! `rate_limited` or `not_ready`, a connection reset before any answer — as
//! `Retry-After` asks or with a backoff, within its deadline
//! ([`aam_core::hosted::with_retries`], decided 2026-11-14); one process has
//! at most [`aam_core::hosted::MAX_CONCURRENT_STREAMS`] stream calls in flight
//! ([`Slots`]; one-text calls and sync reads are not capped).
//!
//! Errors carry a kind only ([`HostedError`]): never a URL, a body, a header
//! or the key. The key goes only to the URL the user configured — redirects
//! are never followed — and the ambient proxy variables are not read: a proxy
//! and extra trust roots come only from [`Network`] (the gateway passes its
//! `upstream.proxy` and `upstream.ca_bundle`).

use std::io::{BufReader, Read};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aam_core::engine::CustomTerm;
pub use aam_core::hosted::{classify_response, classify_status, error_for_code, MAX_ERROR_BODY_BYTES};
use aam_core::hosted::{
    retry_after_ms, retry_request, size_allowance_ms, transient_code, BatchSpec, transient_status, Attempt, Failed, HostedError, HostedGate, HostedItem,
    HostedVerdict, RetryClock, MAX_CONCURRENT_STREAMS, RETRY_ROOM_MS,
};
use serde::Deserialize;

use crate::sse::EventReader;
use crate::wire;
pub use crate::wire::parse_result;

/// Most items in one stream call, and most bytes of prompts (a lone larger
/// item goes alone): a long request goes in several calls, each with its own
/// deadline (aam-core's).
pub use aam_core::hosted::{BATCH_BYTES, BATCH_ITEMS};

/// The largest answer read from the gate (a verdict carries the prompt back).
const MAX_ANSWER_BYTES: u64 = 64 * 1024 * 1024;

/// The hosted gate at `base`, with an API key. No `Debug`: it holds the key.
pub struct HostedClient {
    agent: ureq::Agent,
    base: String,
    authorization: String,
    timeout: Duration,
    deadline: Option<CallDeadline>,
    slots: Arc<Slots>,
}

/// `/v1/process/stream` calls in flight at once: [`Slots::process`] is the
/// process's, so one quis never holds many of the account's concurrent
/// streams (the gate's limit). A slot is held for one stream attempt, never
/// during a retry's wait; one-text `/v1/process` calls and sync reads take
/// none.
#[derive(Debug)]
pub struct Slots {
    max: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

struct Slot<'a>(&'a Slots);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.used.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0.freed.notify_one();
    }
}

impl Slots {
    pub fn new(max: usize) -> Arc<Slots> {
        Arc::new(Slots { max: max.max(1), used: Mutex::new(0), freed: Condvar::new() })
    }

    /// The process's slots, [`MAX_CONCURRENT_STREAMS`] of them, shared by every
    /// client that was given no slots of its own.
    pub fn process() -> Arc<Slots> {
        static PROCESS: OnceLock<Arc<Slots>> = OnceLock::new();
        PROCESS.get_or_init(|| Slots::new(MAX_CONCURRENT_STREAMS)).clone()
    }

    /// A slot, waiting for one until `until`; `None` once it passes, also
    /// when one frees just as it does.
    fn acquire(&self, until: Instant) -> Option<Slot<'_>> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let left = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
            if *used < self.max {
                break;
            }
            used = self.freed.wait_timeout(used, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        *used += 1;
        Some(Slot(self))
    }
}

/// One attempt of a request's batch: the batch, its items still pending, the
/// request's deadline and the room an attempt must leave before it.
type TimedAttempt<'a, T> = dyn FnMut(usize, &[usize], Instant, Duration) -> Attempt<T> + 'a;

/// Real time for [`retry_request`], from the request's start; the jitter random.
struct Clock(Instant);

impl RetryClock for Clock {
    fn elapsed_ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }
    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn jitter(&mut self, retry: u32) -> u32 {
        use std::hash::BuildHasher;
        (std::collections::hash_map::RandomState::new().hash_one((Instant::now(), retry)) % 1000) as u32
    }
}

/// A deadline every call of a client ends by, which its owner can move
/// (`quis hook` answers within one deadline from its start, and gives the
/// sync and the judgment each their part of it). Each call's timeout is then
/// the client's, or what is left until the deadline if that is less.
#[derive(Clone, Default, Debug)]
pub struct CallDeadline(std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>);

impl CallDeadline {
    pub fn set(&self, at: std::time::Instant) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(at);
    }

    /// No deadline any more, if it is still `at` (one set since stands).
    pub fn clear(&self, at: std::time::Instant) {
        let mut deadline = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if *deadline == Some(at) {
            *deadline = None;
        }
    }

    /// What is left until the deadline, zero once it has passed.
    fn remaining(&self) -> Option<Duration> {
        let at = (*self.0.lock().unwrap_or_else(|e| e.into_inner()))?;
        Some(at.saturating_duration_since(std::time::Instant::now()))
    }

    fn left(&self) -> Option<Duration> {
        let at = (*self.0.lock().unwrap_or_else(|e| e.into_inner()))?;
        // A deadline already past still gets a moment, so the call fails as a timeout.
        Some(at.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(1)))
    }
}

/// `GET /v1/terms`: the account's custom terms.
pub enum TermsFetch {
    /// 304 to an `If-None-Match`: the copy in memory is current.
    NotModified,
    Terms {
        terms_version: u64,
        terms: Vec<CustomTerm>,
        etag: Option<String>,
    },
}

/// How long judgment memory's `GET /v1/judging-version` may take inside a request (one attempt):
/// a stalling gate costs a request at most this, once per policy and target model every few
/// minutes, never `remote.timeout_ms` and its retries.
pub const JUDGING_VERSION_TIMEOUT: Duration = Duration::from_secs(1);

/// `GET /v1/judging-version`: the judging version the gate judges a policy's
/// items for a target model under now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgingVersionFetch {
    /// 304 to an `If-None-Match`: the version sent still holds.
    NotModified,
    Version { judging_version: String, etag: Option<String> },
}

/// One of the account's policies, as `GET /v1/policies` lists it (status and
/// logs only: synced policies are never applied to local judging).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PolicySummary {
    pub policy_id: String,
    pub latest_version: u64,
    #[serde(default)]
    pub published_version: Option<u64>,
}

/// How the client reaches the gate: directly with the bundled Mozilla roots
/// by default. Never from the environment.
#[derive(Clone, Default)]
pub struct Network {
    /// A proxy URL (`http://`, `socks5://`…), e.g. the gateway's
    /// `upstream.proxy`.
    pub proxy: Option<String>,
    /// PEM certificates trusted besides the bundled roots, e.g. the
    /// gateway's `upstream.ca_bundle`.
    pub ca_bundle_pem: Option<Vec<u8>>,
    /// A deadline that bounds every call besides the timeout.
    pub deadline: Option<CallDeadline>,
}

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Network")
            .field("proxy", &self.proxy.is_some())
            .field("ca_bundle", &self.ca_bundle_pem.is_some())
            .field("deadline", &self.deadline.is_some())
            .finish()
    }
}

impl HostedClient {
    /// `timeout` bounds each call as a whole (connect, send, answer).
    pub fn new(base: &str, api_key: &str, timeout: Duration) -> Self {
        Self::with_network(base, api_key, timeout, &Network::default()).expect("the default network needs no setup")
    }

    /// [`HostedClient::new`] through `network`. `Err`: a problem naming the
    /// setting, never its value.
    pub fn with_network(base: &str, api_key: &str, timeout: Duration, network: &Network) -> Result<Self, String> {
        let mut builder = ureq::AgentBuilder::new()
            .redirects(0)
            .try_proxy_from_env(false)
            .timeout(timeout)
            .timeout_connect(timeout.min(Duration::from_secs(10)))
            .user_agent(concat!("quis/", env!("CARGO_PKG_VERSION"), " (hybrid)"));
        if let Some(proxy) = &network.proxy {
            let proxy = ureq::Proxy::new(proxy).map_err(|_| "the proxy for the hosted service isn't a proxy's address that can be used".to_string())?;
            builder = builder.proxy(proxy);
        }
        if let Some(pem) = &network.ca_bundle_pem {
            builder = builder.tls_config(std::sync::Arc::new(tls_config(pem)?));
        }
        Ok(HostedClient {
            agent: builder.build(),
            base: base.trim_end_matches('/').to_string(),
            authorization: format!("Bearer {api_key}"),
            timeout,
            deadline: network.deadline.clone(),
            slots: Slots::process(),
        })
    }

    /// This client with slots of its own instead of the process's: `quis
    /// gateway`'s `limits.hosted_streams`, and tests.
    pub fn with_slots(mut self, slots: Arc<Slots>) -> Self {
        self.slots = slots;
        self
    }

    /// How many stream calls of this client may be in flight at once.
    pub fn max_streams(&self) -> usize {
        self.slots.max
    }

    fn post(&self, path: &str, left: Duration) -> ureq::Request {
        self.agent
            .post(&format!("{}{path}", self.base))
            .timeout(left)
            .set("Authorization", &self.authorization)
    }

    fn get(&self, path: &str, left: Duration) -> ureq::Request {
        self.agent
            .get(&format!("{}{path}", self.base))
            .timeout(left)
            .set("Authorization", &self.authorization)
            .set("Accept", "application/json")
    }

    /// One request of several calls (`batches`) with its retries
    /// ([`retry_request`]): each batch's deadline is `remote.timeout_ms` from
    /// its first attempt plus the allowance for what it uploads, never past the
    /// client's deadline (`quis hook`'s, the sidecar's), which each attempt is
    /// given with the room it must leave.
    fn retrying<T>(
        &self,
        batches: &[BatchSpec],
        attempt: &mut TimedAttempt<'_, T>,
    ) -> (Vec<Vec<Result<T, HostedError>>>, u32) {
        let started = Instant::now();
        let timeout_ms = self.timeout.as_millis() as u64;
        // Zero once the client's deadline has passed, so nothing more is sent (the 1 ms floor is for ureq's timeout).
        let outer_ms = self.deadline.as_ref().and_then(CallDeadline::remaining).map(|d| d.as_millis() as u64);
        let mut clock = Clock(started);
        retry_request(batches, timeout_ms, outer_ms, &mut clock, &mut |b, pending, deadline_ms, _| {
            let own = timeout_ms.saturating_add(size_allowance_ms(batches[b].bytes));
            let room = Duration::from_millis(RETRY_ROOM_MS.min(own).min(outer_ms.unwrap_or(own)));
            attempt(b, pending, started + Duration::from_millis(deadline_ms), room)
        })
    }

    /// One call with its retries: [`HostedClient::retrying`] of one batch that
    /// uploads nothing to speak of.
    fn retrying_one<T>(&self, items: usize, attempt: &mut dyn FnMut(&[usize], Instant) -> Attempt<T>) -> (Vec<Result<T, HostedError>>, u32) {
        let (mut results, retries) = self.retrying(&[BatchSpec { items, bytes: 0 }], &mut |_, pending, deadline, _| attempt(pending, deadline));
        (results.pop().unwrap_or_default(), retries)
    }

    /// What an attempt starting now has of its batch's `deadline` (and of the
    /// client's, which may have moved).
    fn left(&self, deadline: Instant) -> Duration {
        let left = deadline.saturating_duration_since(Instant::now());
        let left = self.deadline.as_ref().and_then(CallDeadline::left).map_or(left, |outer| left.min(outer));
        left.max(Duration::from_millis(1))
    }

    /// When an attempt's upload must be done: its batch's deadline, or the
    /// client's when nearer.
    fn until(&self, deadline: Instant) -> Instant {
        Instant::now() + self.left(deadline)
    }

    /// One text: `POST /v1/process`, once.
    fn process_once(&self, item: &HostedItem, deadline: Instant) -> Attempt<HostedVerdict> {
        let (answer, retry_after) = match self
            .post("/v1/process", self.left(deadline))
            .set("Accept", "application/json")
            .set("Content-Type", "application/json")
            .send_until(request_body(item).to_string().into_bytes(), self.until(deadline))
        {
            Ok(resp) if resp.status() == 200 => (read_body(resp).and_then(|t| parse_result(&t)).map_err(settled), None),
            Ok(_) => (Err(settled(HostedError::Invalid)), None),
            Err(e) => {
                let (failed, retry_after) = refused(e, false);
                (Err(failed), retry_after)
            }
        };
        Attempt { answers: vec![answer], retry_after }
    }

    /// Several texts: `POST /v1/process/stream`, once, holding one of the
    /// [`Slots`]; one verdict (or error) per item, in order. Items without one
    /// are [`HostedError::Invalid`]. A stream that gets no slot by `room`
    /// before the deadline is a timeout, never sent.
    fn stream_once(&self, items: &[&HostedItem], deadline: Instant, room: Duration) -> Attempt<HostedVerdict> {
        let all = |failed: Failed, retry_after| Attempt { answers: items.iter().map(|_| Err(failed)).collect(), retry_after };
        let Some(_slot) = self.slots.acquire(deadline - room) else {
            return all(settled(HostedError::Timeout), None);
        };
        let mut body = String::new();
        for item in items {
            body.push_str(&request_body(item).to_string());
            body.push('\n');
        }
        let resp = match self
            .post("/v1/process/stream", self.left(deadline))
            .set("Content-Type", "application/x-ndjson")
            .set("Accept", "text/event-stream")
            .send_until(body.into_bytes(), self.until(deadline))
        {
            Ok(resp) if resp.status() == 200 => resp,
            Ok(_) => return all(settled(HostedError::Invalid), None),
            Err(e) => {
                let (failed, retry_after) = refused(e, false);
                return all(failed, retry_after);
            }
        };
        let mut answers = Vec::with_capacity(items.len());
        let mut reader = EventReader::new(BufReader::new(resp.into_reader().take(MAX_ANSWER_BYTES)));
        while answers.len() < items.len() {
            match reader.next_event() {
                Ok(Some(event)) => match event.name.as_str() {
                    wire::VERDICT => answers.push(parse_result(&event.data).map_err(settled)),
                    wire::ERROR => answers.push(Err(item_failed(&event.data))),
                    wire::DONE => break,
                    // Signals arrive with the verdict too; unknown events are additive growth.
                    _ => {}
                },
                Ok(None) => break,
                // A stream broken after its answer began is not asked again: what arrived stands.
                Err(e) => {
                    let kind = if is_timeout(&e) { HostedError::Timeout } else { HostedError::Unreachable };
                    answers.resize(items.len(), Err(settled(kind)));
                }
            }
        }
        // An item the stream never answered was never judged: never an allow.
        answers.resize(items.len(), Err(settled(HostedError::Invalid)));
        Attempt { answers, retry_after: None }
    }

    /// One batch, with its retries: a lone item (or a lone item left to ask
    /// again) goes to `/v1/process`, several to the stream.
    /// A request's batches with one retry budget: a lone item (or a lone item
    /// left to ask again) goes to `/v1/process`, several to the stream.
    fn judge_batches(&self, batches: &[&[HostedItem]]) -> (Vec<Vec<Result<HostedVerdict, HostedError>>>, u32) {
        let specs: Vec<BatchSpec> = batches.iter().map(|b| BatchSpec { items: b.len(), bytes: upload_bytes(b) }).collect();
        self.retrying(&specs, &mut |b, pending, deadline, room| match pending {
            [one] => self.process_once(&batches[b][*one], deadline),
            _ => self.stream_once(&pending.iter().map(|&i| &batches[b][i]).collect::<Vec<_>>(), deadline, room),
        })
    }

    /// `GET /v1/terms`, with the last ETag, and its retries. A key without the
    /// `sync` scope gets 403: [`HostedError::SyncForbidden`], never retried.
    pub fn fetch_terms(&self, etag: Option<&str>) -> Result<TermsFetch, HostedError> {
        let (results, _) = self.retrying_one(1, &mut |_, deadline| {
            let mut req = self.get("/v1/terms", self.left(deadline));
            if let Some(tag) = etag {
                req = req.set("If-None-Match", tag);
            }
            let answer = match req.call() {
                Ok(resp) => match resp.status() {
                    304 => Ok(TermsFetch::NotModified),
                    200 => {
                        let etag = resp.header("etag").map(str::to_string);
                        read_body(resp)
                            .and_then(|t| parse_terms(&t))
                            .map(|(terms_version, terms)| TermsFetch::Terms { terms_version, terms, etag })
                            .map_err(settled)
                    }
                    _ => Err(settled(HostedError::Invalid)),
                },
                Err(e) => {
                    let (failed, retry_after) = refused(e, true);
                    return Attempt { answers: vec![Err(failed)], retry_after };
                }
            };
            Attempt { answers: vec![answer], retry_after: None }
        });
        results.into_iter().next().unwrap_or(Err(HostedError::Invalid))
    }

    /// `GET /v1/judging-version?policy_id=…&target_model=…`, with the last
    /// ETag, and its retries: the judging version the gate judges
    /// `policy_id`'s items for `target_model` under now. For judgment memory (a
    /// process asks once per policy and target model before it reuses a
    /// remembered hosted judgment); normal judging never calls it. A key
    /// without the `process` scope gets 403 ([`HostedError::Unauthorized`]); a
    /// gate without the endpoint 404 ([`HostedError::Refused`]), which a caller
    /// reads as a version it does not know.
    pub fn fetch_judging_version(&self, policy_id: &str, target_model: Option<&str>, etag: Option<&str>) -> Result<JudgingVersionFetch, HostedError> {
        let (results, _) = self.retrying_one(1, &mut |_, deadline| {
            let mut req = self.get("/v1/judging-version", self.left(deadline)).query("policy_id", policy_id);
            if let Some(model) = target_model {
                req = req.query("target_model", model);
            }
            if let Some(tag) = etag {
                req = req.set("If-None-Match", tag);
            }
            let answer = match req.call() {
                Ok(resp) => match resp.status() {
                    304 => Ok(JudgingVersionFetch::NotModified),
                    200 => {
                        let etag = resp.header("etag").map(str::to_string);
                        read_body(resp)
                            .and_then(|t| parse_judging_version(&t))
                            .map(|judging_version| JudgingVersionFetch::Version { judging_version, etag })
                            .map_err(settled)
                    }
                    _ => Err(settled(HostedError::Invalid)),
                },
                Err(e) => {
                    let (failed, retry_after) = refused(e, false);
                    return Attempt { answers: vec![Err(failed)], retry_after };
                }
            };
            Attempt { answers: vec![answer], retry_after: None }
        });
        results.into_iter().next().unwrap_or(Err(HostedError::Invalid))
    }

    /// [`HostedClient::fetch_judging_version`] as judgment memory asks it inside a request: one
    /// attempt, no retry, within `timeout` (and the client's own deadline, when sooner). A failure
    /// reads as a version not known, which only costs judging again; the engine asks again later.
    pub fn fetch_judging_version_once(
        &self,
        policy_id: &str,
        target_model: Option<&str>,
        etag: Option<&str>,
        timeout: Duration,
    ) -> Result<JudgingVersionFetch, HostedError> {
        let left = self.deadline.as_ref().and_then(CallDeadline::left).map_or(timeout, |outer| outer.min(timeout));
        let mut req = self.get("/v1/judging-version", left.max(Duration::from_millis(1))).query("policy_id", policy_id);
        if let Some(model) = target_model {
            req = req.query("target_model", model);
        }
        if let Some(tag) = etag {
            req = req.set("If-None-Match", tag);
        }
        match req.call() {
            Ok(resp) => match resp.status() {
                304 => Ok(JudgingVersionFetch::NotModified),
                200 => {
                    let etag = resp.header("etag").map(str::to_string);
                    read_body(resp)
                        .and_then(|t| parse_judging_version(&t))
                        .map(|judging_version| JudgingVersionFetch::Version { judging_version, etag })
                }
                _ => Err(HostedError::Invalid),
            },
            Err(e) => Err(refused(e, false).0.error),
        }
    }

    /// `GET /v1/policies`: summaries, for status and logs; with its retries.
    pub fn fetch_policies(&self) -> Result<Vec<PolicySummary>, HostedError> {
        let (results, _) = self.retrying_one(1, &mut |_, deadline| match self.get("/v1/policies", self.left(deadline)).call() {
            Ok(resp) if resp.status() == 200 => Attempt {
                answers: vec![read_body(resp).and_then(|t| parse_policies(&t)).map_err(settled)],
                retry_after: None,
            },
            Ok(_) => Attempt { answers: vec![Err(settled(HostedError::Invalid))], retry_after: None },
            Err(e) => {
                let (failed, retry_after) = refused(e, true);
                Attempt { answers: vec![Err(failed)], retry_after }
            }
        });
        results.into_iter().next().unwrap_or(Err(HostedError::Invalid))
    }
}

impl HostedGate for HostedClient {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
        self.judge_counted(items).0
    }

    /// Judgment memory's `GET /v1/judging-version` ([`HostedClient::fetch_judging_version`]).
    fn judging_version(&self, policy_id: &str, target_model: Option<&str>, etag: Option<&str>) -> Result<aam_core::hosted::JudgingVersionAnswer, HostedError> {
        use aam_core::hosted::JudgingVersionAnswer;
        Ok(match self.fetch_judging_version_once(policy_id, target_model, etag, JUDGING_VERSION_TIMEOUT)? {
            JudgingVersionFetch::NotModified => JudgingVersionAnswer::NotModified,
            JudgingVersionFetch::Version { judging_version, etag } => JudgingVersionAnswer::Version { value: judging_version, etag },
        })
    }

    /// One retry budget for the whole request, across its batches:
    /// once one batch runs out, no later batch is sent.
    fn judge_counted(&self, items: &[HostedItem]) -> (Vec<Result<HostedVerdict, HostedError>>, u32) {
        let (judged, retries) = self.judge_batches(&batches(items));
        (judged.into_iter().flatten().collect(), retries)
    }
}

/// A body sent no later than a deadline: ureq bounds reading the
/// answer by the request's timeout, but a write only by the socket's send
/// timeout, which starts again with every partial write, so a peer that reads
/// slowly could hold an upload far past it. Each read of the body (4 KiB at a
/// time) checks the deadline first. An upload may still overrun the deadline
/// by one blocked socket write, which ureq bounds by the attempt's whole time
/// left (measured 1.4–5 s on macOS loopback); it always ends as a timeout.
struct UntilDeadline {
    body: std::io::Cursor<Vec<u8>>,
    until: Instant,
}

impl Read for UntilDeadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.until {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the upload passed its deadline"));
        }
        let n = buf.len().min(4 * 1024);
        self.body.read(&mut buf[..n])
    }
}

/// [`ureq::Request::send`] of a body with its length, the upload bounded by
/// `until` ([`UntilDeadline`]).
trait SendUntil {
    // ureq's own error, as its `send` returns it.
    #[allow(clippy::result_large_err)]
    fn send_until(self, body: Vec<u8>, until: Instant) -> Result<ureq::Response, ureq::Error>;
}

impl SendUntil for ureq::Request {
    #[allow(clippy::result_large_err)]
    fn send_until(self, body: Vec<u8>, until: Instant) -> Result<ureq::Response, ureq::Error> {
        let length = body.len().to_string();
        self.set("Content-Length", &length).send(UntilDeadline { body: std::io::Cursor::new(body), until })
    }
}

/// A failure not worth asking again.
fn settled(error: HostedError) -> Failed {
    Failed { error, transient: false }
}

/// A request-level failure, by status or transport, whether to ask again, and
/// the `Retry-After` of a refused call. A connection reset or closed before
/// any answer is transient; a refused connection, DNS, TLS or a timeout is not.
fn refused(err: ureq::Error, sync: bool) -> (Failed, Option<u64>) {
    match err {
        ureq::Error::Status(code, resp) => {
            let retry_after = retry_after_ms(resp.header("retry-after"));
            // A 402 or a 403 says more in its body (`plan_required`; a page the gate
            // did not write). Read under the call's own deadline, at most MAX_ERROR_BODY_BYTES.
            let body = matches!(code, 402 | 403).then(|| error_body(resp)).flatten();
            (Failed { error: classify_response(code, sync, body.as_deref()), transient: transient_status(code) }, retry_after)
        }
        ureq::Error::Transport(t) => {
            let io = matches!(t.kind(), ureq::ErrorKind::Io)
                .then(|| std::error::Error::source(&t).and_then(|s| s.downcast_ref::<std::io::Error>()).map(std::io::Error::kind))
                .flatten();
            match io {
                Some(kind) if is_timeout_kind(kind) => (settled(HostedError::Timeout), None),
                Some(
                    std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof,
                ) => (Failed { error: HostedError::Unreachable, transient: true }, None),
                _ => (settled(HostedError::Unreachable), None),
            }
        }
    }
}

/// TLS with the bundled Mozilla roots plus the PEM certificates in `pem`.
fn tls_config(pem: &[u8]) -> Result<rustls::ClientConfig, String> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let mut added = 0;
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|_| "the CA bundle for the hosted service holds no PEM certificate that can be used".to_string())?;
        roots
            .add(cert)
            .map_err(|_| "the CA bundle for the hosted service holds no PEM certificate that can be used".to_string())?;
        added += 1;
    }
    if added == 0 {
        return Err("the CA bundle for the hosted service holds no PEM certificate".into());
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS for the hosted service can't be set up".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Consecutive runs of at most [`BATCH_ITEMS`] items and (unless one item
/// alone is larger) [`BATCH_BYTES`] bytes of prompts.
pub fn batches(items: &[HostedItem]) -> Vec<&[HostedItem]> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, item) in items.iter().enumerate() {
        let n = i - start;
        if n > 0 && (n >= BATCH_ITEMS || bytes + item.prompt.len() > BATCH_BYTES) {
            out.push(&items[start..i]);
            (start, bytes) = (i, 0);
        }
        bytes += item.prompt.len();
    }
    if start < items.len() {
        out.push(&items[start..]);
    }
    out
}

/// What a batch's first attempt uploads: its items' request bodies (one JSON
/// line each), for the size allowance.
fn upload_bytes(batch: &[HostedItem]) -> u64 {
    batch.iter().map(|item| request_body(item).to_string().len() as u64 + 1).sum()
}

fn request_body(item: &HostedItem) -> serde_json::Value {
    let mut body = serde_json::json!({ "prompt": item.prompt, "policy_id": item.policy_id });
    if let Some(model) = &item.target_model {
        body["target_model"] = model.clone().into();
    }
    body
}

/// A refused call's body, for [`classify_response`]: at most
/// [`MAX_ERROR_BODY_BYTES`], `None` when it can't be read as UTF-8 text.
fn error_body(resp: ureq::Response) -> Option<String> {
    let mut bytes = Vec::new();
    resp.into_reader().take(MAX_ERROR_BODY_BYTES).read_to_end(&mut bytes).ok()?;
    String::from_utf8(bytes).ok()
}

fn read_body(resp: ureq::Response) -> Result<String, HostedError> {
    let mut text = String::new();
    resp.into_reader()
        .take(MAX_ANSWER_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| if is_timeout(&e) { HostedError::Timeout } else { HostedError::Unreachable })?;
    Ok(text)
}

fn is_timeout(e: &std::io::Error) -> bool {
    is_timeout_kind(e.kind())
}

fn is_timeout_kind(kind: std::io::ErrorKind) -> bool {
    matches!(kind, std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

/// A request-level failure, by status or transport. `sync`: a 403 on a sync
/// endpoint means a key without the `sync` scope.
pub fn classify(err: ureq::Error, sync: bool) -> HostedError {
    refused(err, sync).0.error
}

/// A stream item's `error` event (`{"message": …, "code": …}`), by its
/// stable `code` (the contract's `ErrorCode`), never by the message's words.
/// A missing or unknown code is [`HostedError::Refused`].
#[cfg(test)]
fn item_error(data: &str) -> HostedError {
    item_failed(data).error
}

/// [`item_error`], and whether to ask again (`rate_limited`, `not_ready`).
fn item_failed(data: &str) -> Failed {
    let code = serde_json::from_str::<serde_json::Value>(data)
        .ok()
        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_string))
        .unwrap_or_default();
    Failed { error: error_for_code(&code), transient: transient_code(&code) }
}

/// A `TermList` (`GET /v1/terms`): its version and the terms (value and
/// category; ids and times are ignored).
pub fn parse_terms(text: &str) -> Result<(u64, Vec<CustomTerm>), HostedError> {
    let list: TermList = serde_json::from_str(text).map_err(|_| HostedError::Invalid)?;
    let terms = list.terms.into_iter().map(|t| CustomTerm { value: t.value, category: t.category }).collect();
    Ok((list.terms_version, terms))
}

/// A `JudgingVersion` (`GET /v1/judging-version`): its value, which must be of
/// the contract's form (the endpoint's only point); the fields beside it are
/// ignored.
pub fn parse_judging_version(text: &str) -> Result<String, HostedError> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| HostedError::Invalid)?;
    aam_core::hosted::judging_version_of(v.get("judging_version")).ok_or(HostedError::Invalid)
}

/// A `PolicySummary` list (`GET /v1/policies`).
pub fn parse_policies(text: &str) -> Result<Vec<PolicySummary>, HostedError> {
    serde_json::from_str(text).map_err(|_| HostedError::Invalid)
}

#[derive(Deserialize)]
struct TermList {
    terms_version: u64,
    terms: Vec<Term>,
}

#[derive(Deserialize)]
struct Term {
    value: String,
    category: String,
}


#[cfg(test)]
mod tests {
    use super::*;
    use aam_core::engine::Action;
    use aam_core::hosted::RulePackRef;

    /// Copies of the API contract's fixtures (`packages/api-contract/fixtures`
    /// in the monorepo; the public quis tree has only the copies).
    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/contract");

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()
    }

    /// In the monorepo, the copies are the contract's fixtures byte for byte.
    #[test]
    fn the_fixture_copies_are_the_contracts() {
        let contract = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/api-contract/fixtures");
        if !contract.is_dir() {
            return; // the public quis tree: the copies are all there is
        }
        for entry in std::fs::read_dir(FIXTURES).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let original = std::fs::read(contract.join(&name)).unwrap_or_else(|_| panic!("{name} is not a contract fixture"));
            assert_eq!(fixture(&name).into_bytes(), original, "{name} drifted: copy it from packages/api-contract/fixtures");
        }
        // Every result fixture is copied.
        for entry in std::fs::read_dir(&contract).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.starts_with("ProcessResult.") {
                assert!(std::path::Path::new(FIXTURES).join(&name).exists(), "{name} is not copied");
            }
        }
    }

    #[test]
    fn every_contract_result_fixture_parses() {
        let dir = FIXTURES;
        let mut seen = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.starts_with("ProcessResult.") {
                let v = parse_result(&fixture(&name)).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(v.action == Action::Reject, v.output_prompt.is_none(), "{name}");
                seen += 1;
            }
        }
        assert!(seen >= 5, "{seen}");
        let pack = parse_result(&fixture("ProcessResult.rule_pack.json")).unwrap();
        assert_eq!(pack.rule_pack, Some(RulePackRef { id: "claude".into(), version: "2026.10.02-1".into() }));
        assert_eq!(pack.signals[0].span, Some((8, 22)));
        let obf = parse_result(&fixture("ProcessResult.obfuscate.json")).unwrap();
        assert_eq!(obf.map.len(), 2);
    }

    /// Every result carries its judging version; one without the field has none; a value not of
    /// the contract's form is none and the verdict stands.
    #[test]
    fn results_carry_their_judging_version() {
        let fixed = format!("jv1-{}", "0".repeat(64));
        for entry in std::fs::read_dir(FIXTURES).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.starts_with("ProcessResult.") {
                assert_eq!(parse_result(&fixture(&name)).unwrap().judging_version.as_deref(), Some(fixed.as_str()), "{name}");
            }
        }
        let mut before: serde_json::Value = serde_json::from_str(&fixture("ProcessResult.allow.json")).unwrap();
        before.as_object_mut().unwrap().remove("judging_version");
        assert_eq!(parse_result(&before.to_string()).unwrap().judging_version, None);
        before["judging_version"] = serde_json::json!("two words");
        let odd = parse_result(&before.to_string()).unwrap();
        assert_eq!((odd.judging_version, odd.action), (None, Action::Allow));
        assert_eq!(parse_judging_version(&fixture("JudgingVersion.json")), Ok(fixed));
        for bad in ["", "{}", r#"{"judging_version":null}"#, r#"{"judging_version":"a b"}"#, "[]"] {
            assert_eq!(parse_judging_version(bad), Err(HostedError::Invalid), "{bad}");
        }
    }

    /// Judgment memory's GET (`HostedGate::judging_version`) never slows a request beyond judging it
    /// fresh: a short timeout of its own, whatever `remote.timeout_ms` says, and no retry.
    #[test]
    fn judgment_memorys_version_fetch_is_short_and_never_retried() {
        use aam_core::hosted::HostedGate;
        let body = fixture("JudgingVersion.json");
        let m = mock(vec![Reply::Slow(body.clone(), "application/json", LONG)]);
        let client = m.client(30_000);
        let started = Instant::now();
        assert_eq!(client.judging_version("aam.user", None, None), Err(HostedError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(25), "{:?}", started.elapsed());
        let m = mock(vec![Reply::Status(503, None), Reply::With(200, String::new(), body)]);
        let client = m.client(5000);
        assert!(client.judging_version("aam.user", None, None).is_err());
        assert_eq!(m.hits().len(), 1, "a transient refusal is not asked again (the engine asks again later)");
    }

    /// Under a caller's deadline (the hook's, the
    /// sidecar's) the GET still stops at its own 1 s, not at the deadline; a sooner deadline wins.
    #[test]
    fn judgment_memorys_version_fetch_keeps_its_second_under_a_callers_deadline() {
        use aam_core::hosted::HostedGate;
        for (deadline_ms, under_ms) in [(30_000, 25_000), (100, 900)] {
            ends_within(Duration::from_millis(under_ms), || {
                let m = mock(vec![Reply::Slow(fixture("JudgingVersion.json"), "application/json", LONG)]);
                let deadline = CallDeadline::default();
                deadline.set(Instant::now() + Duration::from_millis(deadline_ms));
                let network = Network { deadline: Some(deadline), ..Network::default() };
                let client = HostedClient::with_network(&m.origin, "k", Duration::from_secs(30), &network).unwrap().with_slots(Slots::new(4));
                let started = Instant::now();
                assert_eq!(client.judging_version("aam.user", None, None), Err(HostedError::Timeout), "deadline {deadline_ms} ms");
                started.elapsed()
            });
        }
    }

    #[test]
    fn the_judging_version_its_query_etag_and_304() {
        let body = fixture("JudgingVersion.json");
        let fixed = format!("jv1-{}", "0".repeat(64));
        let m = mock(vec![
            Reply::With(404, String::new(), r#"{"code":"not_found","error":"not found"}"#.into()),
            Reply::With(200, format!("etag: \"{fixed}\"\r\n"), body.clone()),
            Reply::With(304, format!("etag: \"{fixed}\"\r\n"), String::new()),
            Reply::Status(429, Some("0")),
            Reply::With(200, String::new(), body),
            Reply::With(403, String::new(), r#"{"code":"scope_missing","error":"x"}"#.into()),
        ]);
        let client = m.client(5000);
        // A gate before the endpoint: a version not known.
        assert_eq!(client.fetch_judging_version("aam.user", None, None), Err(HostedError::Refused));
        let got = client.fetch_judging_version("aam.document", Some("anthropic/claude-opus-5-5"), None).unwrap();
        assert_eq!(got, JudgingVersionFetch::Version { judging_version: fixed.clone(), etag: Some(format!("\"{fixed}\"")) });
        let tag = format!("\"{fixed}\"");
        assert_eq!(client.fetch_judging_version("aam.user", None, Some(&tag)), Ok(JudgingVersionFetch::NotModified));
        // Asked again after a transient refusal.
        assert!(matches!(client.fetch_judging_version("aam.user", None, None), Ok(JudgingVersionFetch::Version { etag: None, .. })));
        // A key without the process scope: refused as for judging, never asked again.
        assert_eq!(client.fetch_judging_version("aam.user", None, None), Err(HostedError::Unauthorized));
        let hits = m.hits();
        assert_eq!(hits.len(), 6);
        assert_eq!(hits[1].path, "/v1/judging-version?policy_id=aam.document&target_model=anthropic%2Fclaude-opus-5-5");
        assert_eq!(hits[2].path, "/v1/judging-version?policy_id=aam.user");
        assert!(hits[2].headers.contains(&format!("if-none-match: {tag}\r\n")), "{}", hits[2].headers);
        assert!(!hits[1].headers.contains("if-none-match"));
        for hit in &hits {
            assert!(hit.headers.contains("authorization: bearer sk-test-canary-retry\r\n"), "{}", hit.headers);
            assert!(hit.body.is_empty(), "a GET uploads nothing");
        }
    }

    #[test]
    fn the_contracts_sync_fixtures_parse() {
        let (version, terms) = parse_terms(&fixture("TermList.json")).unwrap();
        assert_eq!(version, 1);
        assert_eq!(terms.len(), 1);
        assert_eq!((terms[0].value.as_str(), terms[0].category.as_str()), ("Project Falcon", "CODENAME"));
        let policies = parse_policies(&fixture("PolicySummary.list.json")).unwrap();
        assert_eq!(policies, vec![PolicySummary { policy_id: "strict-inbound".into(), latest_version: 2, published_version: Some(2) }]);
        assert_eq!(parse_terms("{}").err(), Some(HostedError::Invalid));
        assert_eq!(parse_policies("{}").err(), Some(HostedError::Invalid));
        // A key without the sync scope: 403 on a sync read.
        assert!(fixture("Error.403_scope_sync.json").contains("policy sync"));
        assert_eq!(classify_status(403, true), HostedError::SyncForbidden);
    }

    #[test]
    fn answers_quis_cannot_use_are_invalid() {
        for bad in [
            "",
            "{}",
            "<html>",
            r#"{"action":"allow","policy_id":"p","policy_version":"1"}"#,
            r#"{"action":"bless","output_prompt":"x","policy_id":"p","policy_version":"1"}"#,
            r#"{"action":"allow","output_prompt":"x","policy_id":"p","policy_version":"1","signals":[{"span":[0,1]}]}"#,
        ] {
            assert_eq!(parse_result(bad).err(), Some(HostedError::Invalid), "{bad}");
        }
    }

    #[test]
    fn statuses_map_to_kinds() {
        assert_eq!(classify_status(401, false), HostedError::Unauthorized);
        assert_eq!(classify_status(403, false), HostedError::Unauthorized);
        assert_eq!(classify_status(403, true), HostedError::SyncForbidden);
        assert_eq!(classify_status(401, true), HostedError::Unauthorized);
        assert_eq!(classify_status(402, false), HostedError::Paused);
        assert_eq!(classify_status(408, false), HostedError::Timeout);
        assert_eq!(classify_status(413, false), HostedError::TooLarge);
        assert_eq!(classify_status(429, false), HostedError::RateLimited);
        assert_eq!(classify_status(503, false), HostedError::Unavailable);
        assert_eq!(classify_status(500, false), HostedError::Invalid, "the gate failed on the text: not a gate that is away");
        assert_eq!(classify_status(500, true), HostedError::Unavailable);
        assert_eq!(classify_status(400, false), HostedError::Refused);
        assert_eq!(classify_status(302, false), HostedError::Refused);
    }

    #[test]
    fn stream_item_errors_map_by_code_never_by_message() {
        assert_eq!(item_error(&fixture("Error.402_hosted_paused.json").replace("\"error\"", "\"message\"")), HostedError::Paused);
        assert_eq!(item_error(&fixture("Error.408_timeout.json").replace("\"error\"", "\"message\"")), HostedError::Timeout);
        assert_eq!(item_error(&fixture("Error.413_prompt_too_long.json").replace("\"error\"", "\"message\"")), HostedError::TooLarge);
        assert_eq!(item_error(r#"{"code":"invalid_request","message":"malformed JSON at line 1 column 3"}"#), HostedError::Refused);
        assert_eq!(item_error(r#"{"code":"rate_limited","message":"x"}"#), HostedError::RateLimited);
        assert_eq!(item_error(r#"{"code":"not_ready","message":"x"}"#), HostedError::Unavailable);
        // The words no longer decide: a message saying "paused" with another code, or none.
        assert_eq!(item_error(r#"{"code":"invalid_request","message":"hosted processing is paused"}"#), HostedError::Refused);
        assert_eq!(item_error(r#"{"message":"hosted processing is paused"}"#), HostedError::Refused);
        assert_eq!(item_error("not json"), HostedError::Refused);
    }

    #[test]
    fn the_network_is_only_what_the_caller_gives() {
        let none = Network::default();
        assert!(HostedClient::with_network("https://gate.example.com", "k", Duration::from_secs(1), &none).is_ok());
        let proxy = Network { proxy: Some("http://127.0.0.1:3128".into()), ..Network::default() };
        assert!(HostedClient::with_network("https://gate.example.com", "k", Duration::from_secs(1), &proxy).is_ok());
        let bad_proxy = Network { proxy: Some("gopher://proxy.example:70".into()), ..Network::default() };
        let problem = HostedClient::with_network("https://gate.example.com", "k", Duration::from_secs(1), &bad_proxy).err().unwrap();
        assert!(!problem.contains("proxy.example"), "{problem}");
        let empty = Network { ca_bundle_pem: Some(b"no certificates here".to_vec()), ..Network::default() };
        assert!(HostedClient::with_network("https://gate.example.com", "k", Duration::from_secs(1), &empty).is_err());
    }

    #[test]
    fn a_configured_proxy_carries_the_calls() {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Read the whole request (head and body) before answering: closing with unread bytes would reset the
            // connection, and the client would see a broken connection rather than the 500 (a 500, which is never
            // asked again: this proxy takes one connection).
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            std::io::Read::read_exact(&mut reader, &mut vec![0; length]).unwrap();
            let _ = (&stream).write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n");
            first
        });
        let network = Network { proxy: Some(proxy), ..Network::default() };
        let client = HostedClient::with_network("http://gate.invalid", "k", Duration::from_secs(5), &network).unwrap();
        let item = HostedItem { prompt: "hello".into(), policy_id: "aam.user".into(), target_model: None };
        assert!(matches!(client.judge(&[item]).as_slice(), [Err(HostedError::Invalid)]));
        assert!(seen.join().unwrap().starts_with("POST http://gate.invalid/v1/process "));
    }

    // ---- retries (decided 2026-11-14), against a scripted local mock: never the real gate ----

    /// What the scripted mock answers one connection with.
    enum Reply {
        /// A status with the contract's error body, and maybe `Retry-After`.
        Status(u16, Option<&'static str>),
        /// 200 with this body and content type.
        Ok(String, &'static str),
        /// Read the request, then close the connection with a reset and no answer.
        Reset,
        /// 200 with this body and content type, after holding the request this long.
        Slow(String, &'static str, Duration),
        /// A status with the contract's error body, after holding the request this long.
        SlowStatus(u16, Duration),
        /// Read the body at this many bytes a second (a slow link), then answer 200 with this JSON body.
        SlowRead(usize, String),
        /// Answer 200 with headers only (a body delimited by the connection's close), a stream's
        /// with an SSE comment, then stall this long before closing.
        StallAfterHeaders(Duration),
        /// This status, these extra header lines (each ending in CRLF) and this JSON body.
        With(u16, String, String),
    }

    #[derive(Debug, Clone)]
    struct Hit {
        at: std::time::Instant,
        /// With its query string.
        path: String,
        /// The request's header lines, lowercased.
        headers: String,
        body: String,
    }

    /// A one-connection-per-request HTTP mock on a free loopback port that answers with `replies`
    /// in order (`Connection: close`, so no connection is reused), recording each request. It
    /// serves up to `replies.len()` connections, each on a thread of its own, and counts how many
    /// were open at once.
    struct Mock {
        origin: String,
        hits: std::sync::Arc<std::sync::Mutex<Vec<Hit>>>,
        most_at_once: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    fn read_request(stream: &std::net::TcpStream, bytes_per_s: Option<usize>) -> Option<(String, String, String)> {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stream.try_clone().ok()?);
        let mut first = String::new();
        reader.read_line(&mut first).ok()?;
        let path = first.split(' ').nth(1)?.to_string();
        let mut length = 0;
        let mut headers = String::new();
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).ok()?;
            if header.trim().is_empty() {
                break;
            }
            headers.push_str(&header.to_ascii_lowercase());
            if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().ok()?;
            }
        }
        let mut body = vec![0; length];
        match bytes_per_s {
            None => std::io::Read::read_exact(&mut reader, &mut body).ok()?,
            // A slow link: a tenth of a second's worth at a time.
            Some(rate) => {
                for chunk in body.chunks_mut((rate / 10).max(1)) {
                    std::io::Read::read_exact(&mut reader, chunk).ok()?;
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Some((path, headers, String::from_utf8_lossy(&body).into_owned()))
    }

    fn mock(replies: Vec<Reply>) -> Mock {
        mock_with(replies, None)
    }

    /// [`mock`], its sockets' receive buffers set to `rcvbuf` bytes (a peer that takes an upload
    /// only as fast as it reads it).
    fn mock_with(replies: Vec<Reply>, rcvbuf: Option<i32>) -> Mock {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        #[cfg(unix)]
        if let Some(size) = rcvbuf {
            use std::os::unix::io::AsRawFd;
            // SAFETY: a valid socket and an int option.
            unsafe {
                libc::setsockopt(
                    listener.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &size as *const i32 as *const libc::c_void,
                    std::mem::size_of::<i32>() as libc::socklen_t,
                );
            }
        }
        #[cfg(not(unix))]
        let _ = rcvbuf;
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let most_at_once = std::sync::Arc::new(AtomicUsize::new(0));
        let open = std::sync::Arc::new(AtomicUsize::new(0));
        let (h, most) = (hits.clone(), most_at_once.clone());
        std::thread::spawn(move || {
            for reply in replies {
                let Ok((stream, _)) = listener.accept() else { return };
                // The accepted socket too: a listener's buffer size is not always inherited.
                #[cfg(unix)]
                if let Some(size) = rcvbuf {
                    use std::os::unix::io::AsRawFd;
                    // SAFETY: a valid socket and an int option.
                    unsafe {
                        libc::setsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_RCVBUF,
                            &size as *const i32 as *const libc::c_void,
                            std::mem::size_of::<i32>() as libc::socklen_t,
                        );
                    }
                }
                let (h, most, open) = (h.clone(), most.clone(), open.clone());
                std::thread::spawn(move || {
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    let rate = match reply {
                        Reply::SlowRead(rate, _) => Some(rate),
                        _ => None,
                    };
                    let Some((path, headers, body)) = read_request(&stream, rate) else { return };
                    let path_is_stream = path == "/v1/process/stream";
                    h.lock().unwrap().push(Hit { at: std::time::Instant::now(), path, headers, body });
                    let answer = |status: u16, extra: &str, content_type: &str, body: &str| {
                        format!(
                            "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n{extra}\r\n{body}",
                            body.len()
                        )
                    };
                    let text = match reply {
                        Reply::Status(code, retry_after) => {
                            let extra = retry_after.map(|r| format!("retry-after: {r}\r\n")).unwrap_or_default();
                            let code_name = match code {
                                429 => "rate_limited",
                                503 => "not_ready",
                                402 => "hosted_paused",
                                _ => "internal",
                            };
                            Some(answer(code, &extra, "application/json", &format!(r#"{{"code":"{code_name}","error":"x"}}"#)))
                        }
                        Reply::Ok(body, content_type) => Some(answer(200, "", content_type, &body)),
                        Reply::Slow(body, content_type, hold) => {
                            std::thread::sleep(hold);
                            Some(answer(200, "", content_type, &body))
                        }
                        Reply::SlowStatus(code, hold) => {
                            std::thread::sleep(hold);
                            Some(answer(code, "", "application/json", r#"{"code":"rate_limited","error":"x"}"#))
                        }
                        Reply::SlowRead(_, body) => Some(answer(200, "", "application/json", &body)),
                        Reply::StallAfterHeaders(hold) => {
                            let content_type = if path_is_stream { "text/event-stream" } else { "application/json" };
                            let _ = (&stream).write_all(
                                format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n: keepalive\n\n").as_bytes(),
                            );
                            let _ = (&stream).flush();
                            std::thread::sleep(hold);
                            None
                        }
                        Reply::Reset => None,
                        Reply::With(code, extra, body) => Some(answer(code, &extra, "application/json", &body)),
                    };
                    match text {
                        Some(text) => {
                            let _ = (&stream).write_all(text.as_bytes());
                            let _ = (&stream).flush();
                        }
                        None => {
                            // SO_LINGER 0: closing sends a reset, not an orderly end.
                            #[cfg(unix)]
                            unsafe {
                                use std::os::unix::io::AsRawFd;
                                let linger = libc::linger { l_onoff: 1, l_linger: 0 };
                                libc::setsockopt(
                                    stream.as_raw_fd(),
                                    libc::SOL_SOCKET,
                                    libc::SO_LINGER,
                                    &linger as *const libc::linger as *const libc::c_void,
                                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                                );
                            }
                        }
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Mock { origin, hits, most_at_once }
    }

    impl Mock {
        fn hits(&self) -> Vec<Hit> {
            self.hits.lock().unwrap().clone()
        }
        fn gaps_ms(&self) -> Vec<u128> {
            let hits = self.hits();
            hits.windows(2).map(|w| w[1].at.duration_since(w[0].at).as_millis()).collect()
        }
        fn client(&self, timeout_ms: u64) -> HostedClient {
            // Slots of its own, so tests running at once never queue behind each other.
            HostedClient::new(&self.origin, "sk-test-CANARY-retry", Duration::from_millis(timeout_ms))
                .with_slots(Slots::new(aam_core::hosted::MAX_CONCURRENT_STREAMS))
        }
    }

    fn verdict_body() -> String {
        fixture("ProcessResult.allow.json")
    }

    fn one() -> Vec<HostedItem> {
        vec![HostedItem { prompt: "hello".into(), policy_id: "aam.user".into(), target_model: None }]
    }

    /// Against hanging, ten times what any of these takes: that something was sent once, or not again, is counted.
    const LONG: Duration = Duration::from_secs(60);

    /// Whether `took` was under `limit` in one of three rounds. For what only a clock can tell (which of two deadlines
    /// ended a call): a busy computer is late now and then, a call that keeps to the wrong one is late each time.
    fn ends_within(limit: Duration, took: impl Fn() -> Duration) {
        let mut all = Vec::new();
        for _ in 0..3 {
            all.push(took());
            if all.last().is_some_and(|took| *took < limit) {
                return;
            }
        }
        panic!("never within {limit:?}: {all:?}");
    }

    fn kinds<T>(results: &[Result<T, HostedError>]) -> Vec<Option<HostedError>> {
        results.iter().map(|r| r.as_ref().err().copied()).collect()
    }

    #[test]
    fn a_rate_limit_is_waited_out_as_retry_after_asks() {
        let m = mock(vec![Reply::Status(429, Some("1")), Reply::Ok(verdict_body(), "application/json")]);
        let (results, retries) = m.client(5000).judge_counted(&one());
        assert_eq!((kinds(&results), retries), (vec![None], 1));
        // At least the second; the wait itself, to the millisecond, is `conformance/aam/hybrid.json`'s (`retry_cases`).
        let gaps = m.gaps_ms();
        assert!(gaps[0] >= 1000, "{gaps:?}");
    }

    #[test]
    fn without_retry_after_the_backoff_doubles() {
        let m = mock(vec![Reply::Status(429, None), Reply::Status(429, None), Reply::Ok(verdict_body(), "application/json")]);
        let (results, retries) = m.client(5000).judge_counted(&one());
        assert_eq!((kinds(&results), retries), (vec![None], 2));
        let gaps = m.gaps_ms();
        assert!(gaps[0] >= 200 && gaps[1] >= 400, "{gaps:?}");
    }

    #[test]
    fn a_503_and_a_reset_connection_are_retried() {
        let m = mock(vec![Reply::Status(503, Some("0")), Reply::Reset, Reply::Ok(verdict_body(), "application/json")]);
        let (results, retries) = m.client(5000).judge_counted(&one());
        assert_eq!((kinds(&results), retries), (vec![None], 2));
        assert_eq!(m.hits().len(), 3);
    }

    /// The contract's narrower codes on 429 and 503 (`invites_free_pool`, `clerk_busy`,
    /// `invites_full`, `invites_busy`, `team_not_configured`; the team routes', which quis never calls)
    /// are read by their status, as any code added later: rate limited or unavailable, and asked again
    /// as `Retry-After` says. On a stream item, where the gate never sends them, an unknown code is
    /// refused and not asked again, as before.
    #[test]
    fn a_narrower_code_on_429_or_503_is_read_by_its_status_and_retried() {
        for (status, code, kind) in [
            (429, "invites_free_pool", HostedError::RateLimited),
            (503, "clerk_busy", HostedError::Unavailable),
            (503, "invites_full", HostedError::Unavailable),
            (503, "invites_busy", HostedError::Unavailable),
            (503, "team_not_configured", HostedError::Unavailable),
        ] {
            let body = format!(r#"{{"code":"{code}","error":"x"}}"#);
            for sync in [false, true] {
                assert_eq!(classify_response(status, sync, Some(&body)), kind, "{code}");
            }
            let m = mock(vec![Reply::With(status, "retry-after: 0\r\n".into(), body.clone()), Reply::Ok(verdict_body(), "application/json")]);
            let (results, retries) = m.client(5000).judge_counted(&one());
            assert_eq!((kinds(&results), retries), (vec![None], 1), "{code}");
            assert_eq!(item_error(&format!(r#"{{"code":"{code}","message":"x"}}"#)), HostedError::Refused, "{code}");
        }
    }

    #[test]
    fn other_refusals_are_never_retried() {
        for (status, kind) in [
            (400, HostedError::Refused),
            (401, HostedError::Unauthorized),
            (402, HostedError::Paused),
            (403, HostedError::Unauthorized),
            (413, HostedError::TooLarge),
            (422, HostedError::Refused),
            (500, HostedError::Invalid),
            (502, HostedError::Unavailable),
        ] {
            let m = mock(vec![Reply::Status(status, Some("0")), Reply::Ok(verdict_body(), "application/json")]);
            let (results, retries) = m.client(5000).judge_counted(&one());
            assert_eq!((kinds(&results), retries), (vec![Some(kind)], 0), "{status}");
            assert_eq!(m.hits().len(), 1, "{status}");
        }
    }

    #[test]
    fn a_wait_past_the_deadline_is_not_taken() {
        // remote.timeout_ms 1000: a one-second wait leaves no room for the retry.
        let m = mock(vec![Reply::Status(429, Some("1")), Reply::Ok(verdict_body(), "application/json")]);
        let (results, retries) = m.client(1000).judge_counted(&one());
        assert_eq!((kinds(&results), retries), (vec![Some(HostedError::RateLimited)], 0));
        // A caller's deadline (the hook's) bounds the retries too.
        let m = mock(vec![Reply::Status(429, None), Reply::Status(429, None), Reply::Status(429, None), Reply::Ok(verdict_body(), "application/json")]);
        let deadline = CallDeadline::default();
        deadline.set(std::time::Instant::now() + Duration::from_millis(1200));
        let network = Network { deadline: Some(deadline), ..Network::default() };
        let client = HostedClient::with_network(&m.origin, "k", Duration::from_secs(5), &network).unwrap().with_slots(Slots::new(4));
        let (results, retries) = client.judge_counted(&one());
        // 200 then 400 ms fit in 1200 with room to ask; 800 more do not. On a busy computer fewer fit.
        assert_eq!(kinds(&results), vec![Some(HostedError::RateLimited)]);
        assert!(retries <= 2, "{retries}");
        assert_eq!(m.hits().len(), retries as usize + 1);
    }

    #[test]
    fn a_stream_asks_again_for_its_rate_limited_items_only() {
        let v = verdict_body().replace('\n', "");
        let sse = format!(
            "event: verdict\ndata: {v}\n\nevent: error\ndata: {{\"code\":\"rate_limited\",\"message\":\"x\"}}\n\nevent: error\ndata: {{\"code\":\"internal\",\"message\":\"x\"}}\n\nevent: done\ndata: {{}}\n\n"
        );
        let m = mock(vec![Reply::Ok(sse, "text/event-stream"), Reply::Ok(verdict_body(), "application/json")]);
        let items: Vec<HostedItem> = ["first", "second", "third"]
            .iter()
            .map(|p| HostedItem { prompt: (*p).into(), policy_id: "aam.user".into(), target_model: None })
            .collect();
        let (results, retries) = m.client(5000).judge_counted(&items);
        assert_eq!((kinds(&results), retries), (vec![None, None, Some(HostedError::Invalid)], 1));
        let hits = m.hits();
        assert_eq!(hits[0].path, "/v1/process/stream");
        // Only the rate-limited item goes again (alone, so to /v1/process).
        assert_eq!(hits[1].path, "/v1/process");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&hits[1].body).unwrap()["prompt"], "second");
    }

    /// The gate ends a judging stream early (its lifetime, or unread past its idle timeout): it
    /// answers each item it did not judge `not_ready`, then `end`, not `done` (its own fixture,
    /// `stream.ended.sse`). Those items are asked again, and judged.
    #[test]
    fn a_stream_the_gate_ended_is_asked_again_for_its_unjudged_items() {
        let v = verdict_body().replace('\n', "");
        let again = format!("event: verdict\nid: 0\ndata: {v}\n\nevent: verdict\nid: 1\ndata: {v}\n\nevent: done\ndata: {{}}\n\n");
        let m = mock(vec![Reply::Ok(fixture("stream.ended.sse"), "text/event-stream"), Reply::Ok(again, "text/event-stream")]);
        let items: Vec<HostedItem> = ["first", "second"].iter().map(|p| HostedItem { prompt: (*p).into(), policy_id: "aam.user".into(), target_model: None }).collect();
        let (results, retries) = m.client(5000).judge_counted(&items);
        assert_eq!((kinds(&results), retries), (vec![None, None], 1));
        let hits = m.hits();
        assert_eq!(hits.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["/v1/process/stream", "/v1/process/stream"]);
    }

    /// At SIGTERM the gate ends a judging stream it cannot finish: the item being judged gets its
    /// verdict, each later one `not_ready`, then `end` `{"reason":"shutdown"}` (its fixture,
    /// `stream.shutdown.sse`, for a stream that judged nothing). Exactly the unjudged items are
    /// asked again.
    #[test]
    fn a_stream_the_drain_ended_is_asked_again_for_its_unjudged_items() {
        let v = verdict_body().replace('\n', "");
        let again = format!("event: verdict\nid: 0\ndata: {v}\n\nevent: verdict\nid: 1\ndata: {v}\n\nevent: done\ndata: {{}}\n\n");
        let m = mock(vec![Reply::Ok(fixture("stream.shutdown.sse"), "text/event-stream"), Reply::Ok(again, "text/event-stream")]);
        let items: Vec<HostedItem> = ["first", "second"].iter().map(|p| HostedItem { prompt: (*p).into(), policy_id: "aam.user".into(), target_model: None }).collect();
        let (results, retries) = m.client(5000).judge_counted(&items);
        assert_eq!((kinds(&results), retries), (vec![None, None], 1));
        assert_eq!(m.hits().iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["/v1/process/stream", "/v1/process/stream"]);

        // Cut after its first item: only the second goes again (alone, so to /v1/process).
        let shutdown = fixture("stream.shutdown.sse");
        let not_ready = shutdown.split("\n\n").find(|e| e.contains("id: 1")).unwrap();
        let cut = format!("event: verdict\nid: 0\ndata: {v}\n\n{not_ready}\n\nevent: end\ndata: {{\"reason\":\"shutdown\"}}\n\n");
        let m = mock(vec![Reply::Ok(cut, "text/event-stream"), Reply::Ok(verdict_body(), "application/json")]);
        let (results, retries) = m.client(5000).judge_counted(&items);
        assert_eq!((kinds(&results), retries), (vec![None, None], 1));
        let hits = m.hits();
        assert_eq!(hits.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["/v1/process/stream", "/v1/process"]);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&hits[1].body).unwrap()["prompt"], "second");
    }

    #[test]
    fn policy_sync_is_retried_but_a_missing_scope_is_not() {
        let m = mock(vec![Reply::Status(429, Some("0")), Reply::Ok(fixture("TermList.json"), "application/json")]);
        assert!(matches!(m.client(5000).fetch_terms(None), Ok(TermsFetch::Terms { terms_version: 1, .. })));
        assert_eq!(m.hits().len(), 2);
        let m = mock(vec![Reply::Status(403, None), Reply::Ok(fixture("TermList.json"), "application/json")]);
        assert!(matches!(m.client(5000).fetch_terms(None), Err(HostedError::SyncForbidden)));
        assert_eq!(m.hits().len(), 1);
    }

    /// A 403 the gate did not write (an HTML page from a proxy, a firewall or an edge's
    /// IP allowlist) is `hosted.blocked`, never a missing scope or a refused key; the gate's own 403
    /// (`scope_missing`, the contract's fixture) keeps its meaning. Neither is asked again.
    #[test]
    fn an_edges_html_403_is_told_apart_from_the_gates_scope_missing() {
        const PAGE: &str = "<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>";
        let m = mock(vec![Reply::With(403, String::new(), PAGE.into()), Reply::Ok(fixture("TermList.json"), "application/json")]);
        assert!(matches!(m.client(5000).fetch_terms(None), Err(HostedError::Blocked)));
        assert_eq!(m.hits().len(), 1, "not asked again");
        let m = mock(vec![Reply::With(403, String::new(), fixture("Error.403_scope_sync.json"))]);
        assert!(matches!(m.client(5000).fetch_terms(None), Err(HostedError::SyncForbidden)));
        let m = mock(vec![Reply::With(403, String::new(), PAGE.into())]);
        let item = HostedItem { prompt: "hello".into(), policy_id: "aam.user".into(), target_model: None };
        assert!(matches!(m.client(5000).judge(std::slice::from_ref(&item)).as_slice(), [Err(HostedError::Blocked)]));
        let m = mock(vec![Reply::With(403, String::new(), String::new())]);
        assert!(matches!(m.client(5000).judge(&[item]).as_slice(), [Err(HostedError::Blocked)]), "an empty 403 is not the gate's");
    }

    /// 402 `plan_required` (no plan and no trial) is `hosted.no_plan`, apart from 402
    /// `hosted_paused` (a used-up trial), on a judging call, a stream's items and a sync read.
    #[test]
    fn no_plan_is_told_apart_from_a_used_up_trial() {
        let item = || HostedItem { prompt: "hello".into(), policy_id: "aam.user".into(), target_model: None };
        let m = mock(vec![Reply::With(402, String::new(), fixture("Error.402_plan_required.json"))]);
        assert!(matches!(m.client(5000).judge(&[item()]).as_slice(), [Err(HostedError::NoPlan)]));
        let m = mock(vec![Reply::With(402, String::new(), fixture("Error.402_hosted_paused.json"))]);
        assert!(matches!(m.client(5000).judge(&[item()]).as_slice(), [Err(HostedError::Paused)]));
        let m = mock(vec![Reply::With(402, String::new(), fixture("Error.402_plan_required.json"))]);
        assert!(matches!(m.client(5000).fetch_terms(None), Err(HostedError::NoPlan)));
        assert_eq!(item_error(&fixture("Error.402_plan_required.json").replace("\"error\"", "\"message\"")), HostedError::NoPlan);
    }

    /// The gate answers a stream from an account that may not judge with one 402 for the whole
    /// request, from its headers: every item is told why, in one call, never judged.
    #[test]
    fn a_streams_whole_request_402_is_every_items_answer() {
        let m = mock(vec![Reply::With(402, String::new(), fixture("Error.402_plan_required.json"))]);
        let results = m.client(5000).judge(&two());
        assert!(matches!(results.as_slice(), [Err(HostedError::NoPlan), Err(HostedError::NoPlan)]));
        let m2 = mock(vec![Reply::With(402, String::new(), fixture("Error.402_hosted_paused.json"))]);
        assert!(matches!(m2.client(5000).judge(&two()).as_slice(), [Err(HostedError::Paused), Err(HostedError::Paused)]));
        assert_eq!(m.hits().iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["/v1/process/stream"], "one call, not asked again");
    }

    /// Two items: a stream call.
    fn two() -> Vec<HostedItem> {
        ["first", "second"].iter().map(|p| HostedItem { prompt: (*p).into(), policy_id: "aam.user".into(), target_model: None }).collect()
    }

    /// The stream's answer to [`two`].
    fn two_verdicts() -> String {
        let v = verdict_body().replace('\n', "");
        format!("event: verdict\ndata: {v}\n\nevent: verdict\ndata: {v}\n\nevent: done\ndata: {{}}\n\n")
    }

    /// Several clients judging at once from as many threads: each one's kinds.
    fn at_once(clients: Vec<std::sync::Arc<HostedClient>>, items: fn() -> Vec<HostedItem>) -> Vec<Vec<Option<HostedError>>> {
        let threads: Vec<_> = clients
            .into_iter()
            .map(|client| std::thread::spawn(move || kinds(&client.judge_counted(&items()).0)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    }

    #[test]
    fn one_process_has_at_most_its_cap_of_streams_in_flight() {
        let m = mock((0..6).map(|_| Reply::Slow(two_verdicts(), "text/event-stream", Duration::from_millis(150))).collect());
        let client = std::sync::Arc::new(m.client(5000).with_slots(Slots::new(2)));
        for kinds in at_once(vec![client; 6], two) {
            assert_eq!(kinds, vec![None, None]);
        }
        assert!(m.hits().iter().all(|h| h.path == "/v1/process/stream"));
        assert_eq!(m.hits().len(), 6);
        assert!(m.most_at_once.load(std::sync::atomic::Ordering::SeqCst) <= 2, "{:?}", m.most_at_once);
        // The process's own cap.
        assert_eq!(Slots::process().max, aam_core::hosted::MAX_CONCURRENT_STREAMS);
    }

    #[test]
    fn one_text_calls_are_not_capped() {
        // The gate limits their rate, not how many are open: a 429 on them is retried instead.
        let m = mock((0..4).map(|_| Reply::Slow(verdict_body(), "application/json", Duration::from_millis(400))).collect());
        let client = std::sync::Arc::new(m.client(5000).with_slots(Slots::new(1)));
        for kinds in at_once(vec![client; 4], one) {
            assert_eq!(kinds, vec![None]);
        }
        assert!(m.most_at_once.load(std::sync::atomic::Ordering::SeqCst) > 1, "{:?}", m.most_at_once);
    }

    /// A stream stops queuing for a slot 250 ms before its deadline, so one whose
    /// slot frees exactly at its deadline is never sent (it used to go out a few ms late).
    #[test]
    fn a_stream_queued_until_its_deadline_is_never_sent() {
        // In one of three rounds: the slot frees between the end of the queuing (750 ms) and the deadline (1000 ms), and a
        // busy computer may let that pass before the queuing began.
        let sent = |_| {
            let m = mock(vec![Reply::Ok(two_verdicts(), "text/event-stream")]);
            let slots = Slots::new(1);
            let quick = m.client(1000).with_slots(slots.clone());
            let held = slots.acquire(Instant::now() + LONG).unwrap();
            let results = std::thread::scope(|threads| {
                let queued = threads.spawn(|| kinds(&quick.judge_counted(&two()).0));
                std::thread::sleep(Duration::from_millis(900));
                drop(held);
                queued.join().unwrap()
            });
            std::thread::sleep(Duration::from_millis(200));
            (results, m.hits().len())
        };
        let mut rounds = (0..3).map(sent);
        assert!(rounds.any(|(results, sent)| results == vec![Some(HostedError::Timeout); 2] && sent == 0), "the queued stream reached the gate");
    }

    fn many(n: usize) -> Vec<HostedItem> {
        (0..n).map(|i| HostedItem { prompt: format!("item {i}"), policy_id: "aam.user".into(), target_model: None }).collect()
    }

    /// A request's batches share one retry budget. 200 items (4 batches) against a gate
    /// that stays at 429 refuse within one call's bound, and once the first batch runs out no later
    /// batch is sent.
    #[test]
    fn a_request_of_several_batches_has_one_retry_budget() {
        let m = mock((0..40).map(|_| Reply::Status(429, None)).collect());
        let (results, retries) = m.client(5000).judge_counted(&many(200));
        assert_eq!(results.len(), 200);
        assert!(results.iter().all(|r| r.as_ref().err() == Some(&HostedError::RateLimited)));
        // Four fit in the five seconds; on a busy computer fewer.
        assert!((1..=4).contains(&retries), "{retries}");
        std::thread::sleep(Duration::from_millis(300));
        let hits = m.hits();
        assert_eq!(hits.len(), retries as usize + 1, "the first batch only");
        assert!(hits.iter().all(|h| h.path == "/v1/process/stream" && h.body.lines().count() == 64));
    }

    /// The same at the 8 s cap (`remote.timeout_ms` 60000): never one budget per batch.
    #[test]
    fn the_total_cap_bounds_the_whole_request() {
        let m = mock((0..40).map(|_| Reply::Status(429, None)).collect());
        let started = std::time::Instant::now();
        let (results, retries) = m.client(60_000).judge_counted(&many(130));
        let took = started.elapsed();
        assert!(results.iter().all(|r| r.as_ref().err() == Some(&HostedError::RateLimited)));
        // Six, unless the jitter (or a busy computer) leaves the next wait no room under the cap.
        assert!((1..=6).contains(&retries), "{retries}");
        assert!(took < LONG, "{took:?}");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(m.hits().len(), retries as usize + 1);
    }

    /// A 5 MB compaction input once timed out at 5 s in total (2026-11-15): a
    /// healthy request of many batches, each answered after about 1 s, gets every verdict, since
    /// each batch has its own `remote.timeout_ms`. 8 items of 600 KiB are 8 batches of 1 MiB at most.
    #[test]
    fn a_healthy_large_request_gets_every_verdict() {
        let m = mock((0..8).map(|_| Reply::Slow(verdict_body(), "application/json", Duration::from_millis(1000))).collect());
        let items: Vec<HostedItem> =
            (0..8).map(|i| HostedItem { prompt: format!("{i} {}", "x".repeat(600 * 1024)), policy_id: "aam.user".into(), target_model: None }).collect();
        let started = std::time::Instant::now();
        let (results, retries) = m.client(5000).judge_counted(&items);
        let took = started.elapsed();
        assert_eq!((kinds(&results), retries), (vec![None; 8], 0), "{took:?}");
        assert_eq!(m.hits().len(), 8, "one batch per item: 1 MiB at most");
        assert!(took >= Duration::from_millis(8000), "{took:?}");
    }

    /// An attempt may take 1 s per 256 KiB it uploads beyond `remote.timeout_ms`, so a
    /// 1 MiB batch over a 200 KiB/s link (about 5.1 s) is answered at 5000.
    #[test]
    fn a_slow_link_gets_its_size_allowance() {
        let m = mock(vec![Reply::SlowRead(200 * 1024, verdict_body())]);
        let item = HostedItem { prompt: "y".repeat(1024 * 1024 - 100), policy_id: "aam.user".into(), target_model: None };
        let started = std::time::Instant::now();
        let (results, _) = m.client(5000).judge_counted(&[item]);
        let took = started.elapsed();
        assert_eq!(kinds(&results), vec![None], "{took:?}");
        assert!(took > Duration::from_millis(5000), "the upload alone took longer than remote.timeout_ms: {took:?}");
    }

    /// The upload is bounded by the deadline too. 2 MiB to a peer that reads 32 KiB a
    /// second (about 64 s) is cut near the batch's budget, 1 s plus 8 s of allowance; it used to run
    /// on to about 44 s. What can be guaranteed is the budget plus one blocked socket write, which
    /// ureq bounds by the attempt's whole time left (measured 1.4–5 s past it on macOS loopback).
    #[test]
    fn a_slow_reading_peer_is_cut_near_the_budget() {
        let m = mock_with(vec![Reply::SlowRead(32 * 1024, verdict_body())], Some(4096));
        let item = HostedItem { prompt: "z".repeat(2 * 1024 * 1024 - 100), policy_id: "aam.user".into(), target_model: None };
        let started = std::time::Instant::now();
        let (results, _) = m.client(1000).judge_counted(&[item]);
        let took = started.elapsed();
        assert_eq!(kinds(&results), vec![Some(HostedError::Timeout)], "{took:?}");
        // The 9 s budget, plus at most one write blocked for the attempt's time left, plus slack.
        assert!(took < Duration::from_millis(9000 * 2 + 2000), "{took:?}");
    }

    /// The same under a client's (outer) deadline, the hook's and the sidecar's: 3 s, with
    /// `remote.timeout_ms` 5000 and 8 s of allowance. The upload stops near the outer deadline
    /// (about 5.1 s measured), never at the batch's own 13 s: the request's timeout, which takes the
    /// outer deadline, bounds each write, and the body's own check is a second guard.
    #[test]
    fn a_slow_upload_stops_near_the_clients_deadline() {
        let m = mock_with(vec![Reply::SlowRead(32 * 1024, verdict_body())], Some(4096));
        let item = HostedItem { prompt: "z".repeat(2 * 1024 * 1024 - 100), policy_id: "aam.user".into(), target_model: None };
        let deadline = CallDeadline::default();
        deadline.set(std::time::Instant::now() + Duration::from_secs(3));
        let network = Network { deadline: Some(deadline), ..Network::default() };
        let client = HostedClient::with_network(&m.origin, "k", Duration::from_secs(5), &network).unwrap().with_slots(Slots::new(4));
        let started = std::time::Instant::now();
        let (results, _) = client.judge_counted(&[item]);
        let took = started.elapsed();
        assert_eq!(kinds(&results), vec![Some(HostedError::Timeout)], "{took:?}");
        // 3 s, plus at most one write blocked for the 3 s left, plus slack.
        assert!(took < Duration::from_millis(3000 * 2 + 2000), "{took:?}");
    }

    /// A gate that sends its headers and then
    /// stalls is cut at the batch's deadline as a timeout, and the request stops: one request.
    #[test]
    fn a_gate_that_stalls_after_its_headers_times_out_and_stops_the_request() {
        let m = mock((0..3).map(|_| Reply::StallAfterHeaders(LONG)).collect());
        let items: Vec<HostedItem> =
            (0..65).map(|i| HostedItem { prompt: format!("x{i}"), policy_id: "aam.user".into(), target_model: None }).collect();
        let started = std::time::Instant::now();
        let (results, _) = m.client(500).judge_counted(&items);
        let took = started.elapsed();
        assert_eq!(kinds(&results), vec![Some(HostedError::Timeout); 65], "{took:?}");
        assert!(took < LONG, "{took:?}");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(m.hits().len(), 1);
    }

    /// Once the client's deadline has passed, nothing is sent.
    #[test]
    fn nothing_is_sent_past_the_clients_deadline() {
        let m = mock(vec![Reply::Ok(verdict_body(), "application/json")]);
        let deadline = CallDeadline::default();
        deadline.set(std::time::Instant::now());
        std::thread::sleep(Duration::from_millis(5));
        let network = Network { deadline: Some(deadline), ..Network::default() };
        let client = HostedClient::with_network(&m.origin, "k", Duration::from_secs(5), &network).unwrap().with_slots(Slots::new(4));
        assert_eq!(kinds(&client.judge_counted(&one()).0), vec![Some(HostedError::Timeout)]);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(m.hits().len(), 0);
    }

    /// A refused connection (nothing listening) is never asked again.
    #[test]
    fn a_refused_connection_is_never_retried() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let client = HostedClient::new(&format!("http://127.0.0.1:{port}"), "k", Duration::from_secs(5)).with_slots(Slots::new(4));
        let (results, retries) = client.judge_counted(&one());
        assert_eq!((kinds(&results), retries), (vec![Some(HostedError::Unreachable)], 0));
    }

    /// Each attempt gets only what is left of the call. The 429 comes 3 s late: the second attempt
    /// starts at about 3.25 s, gets no answer and is cut at the 5 s deadline (with the whole
    /// `remote.timeout_ms` of its own it would end at about 8.25 s). Cut after a 429, it reads as
    /// the busy gate it is (`hosted.rate_limited`), not as a slow one.
    #[test]
    fn each_attempt_gets_only_what_is_left_of_the_call() {
        ends_within(Duration::from_millis(7_500), || {
            let m = mock(vec![Reply::SlowStatus(429, Duration::from_secs(3)), Reply::SlowStatus(429, LONG)]);
            let started = std::time::Instant::now();
            let (results, _) = m.client(5000).judge_counted(&one());
            let took = started.elapsed();
            assert!(took >= Duration::from_millis(4900), "{took:?}");
            assert_eq!(kinds(&results), vec![Some(HostedError::RateLimited)]);
            took
        });
    }

    #[test]
    fn batches_bound_items_and_bytes() {
        let item = |n: usize| HostedItem { prompt: "x".repeat(n), policy_id: "aam.user".into(), target_model: None };
        let many: Vec<HostedItem> = (0..150).map(|_| item(10)).collect();
        let sizes: Vec<usize> = batches(&many).iter().map(|b| b.len()).collect();
        assert_eq!(sizes, vec![64, 64, 22]);
        let big = vec![item(3 * 1024 * 1024), item(3 * 1024 * 1024), item(BATCH_BYTES + 1)];
        let sizes: Vec<usize> = batches(&big).iter().map(|b| b.len()).collect();
        assert_eq!(sizes, vec![1, 1, 1]);
        assert!(batches(&[]).is_empty());
    }

    #[test]
    fn the_request_body_carries_text_policy_and_target_only() {
        let body = request_body(&HostedItem {
            prompt: "use SECRET_1".into(),
            policy_id: "aam.user".into(),
            target_model: Some("anthropic/claude-opus-5-5".into()),
        });
        assert_eq!(
            body,
            serde_json::json!({"prompt": "use SECRET_1", "policy_id": "aam.user", "target_model": "anthropic/claude-opus-5-5"})
        );
        let body = request_body(&HostedItem { prompt: "x".into(), policy_id: "aam.document".into(), target_model: None });
        assert_eq!(body.as_object().unwrap().len(), 2);
    }
}
