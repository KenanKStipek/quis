//! Hybrid mode (docs/aam-plugin.md §1): the hosted gate as a second judge
//! after the local one. Pure, like the rest of aam-core: the [`HostedGate`]
//! trait is the seam, and `quis` implements it over HTTP.
//!
//! What leaves the machine is only the **locally cleaned** text — the local
//! engine's output, with its placeholders in place — with the role's
//! built-in policy id and the request's `target_model`. Never an original,
//! never a map, never a custom term's value.
//!
//! The verdict: the stricter wins ([`merge`]). A hosted reject rejects; the
//! hosted output (its censor and redact spans applied to the cleaned text) is
//! what is sent, and must keep the local placeholders intact; restore stays
//! local.
//!
//! The flow is five steps, each a function with plain data in and out:
//! `local_judge` ([`crate::Engine::judge_with`]), `remote_judge`
//! ([`remote_judge`], the hosted call), `merge_verdicts` ([`merge_verdicts`]),
//! `apply` ([`apply`], the hosted spans over the placeholders; [`merge`] is the
//! two together) and `restore` ([`crate::Session::restore_dict`] with
//! [`crate::Dict::scan_replace`], [`crate::StreamRestorer`] and
//! [`crate::restore_json`]). The pipeline orchestrates them: the session
//! cache, `fail_mode` ([`HostedError::open_passes`]) and the session's
//! placeholder numbering.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use gate_core::words_among;

use crate::engine::{Action, Judgment};

/// One text for the hosted gate: locally cleaned. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct HostedItem {
    pub prompt: String,
    pub policy_id: String,
    pub target_model: Option<String>,
}

impl std::fmt::Debug for HostedItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostedItem")
            .field("prompt", &format_args!("<{} bytes>", self.prompt.len()))
            .field("policy_id", &self.policy_id)
            .field("target_model", &self.target_model)
            .finish()
    }
}

/// A signal of a hosted verdict: its name and span (UTF-8 byte offsets into
/// the text sent), as `/v1/process` returns them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedSignal {
    pub name: String,
    pub span: Option<(usize, usize)>,
}

/// The model-specific rule pack that ran (`ProcessResult.rule_pack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePackRef {
    pub id: String,
    pub version: String,
}

/// The hosted gate's verdict on one item, as `/v1/process` returns it.
/// `output_prompt` and `map` hold text derived from the cleaned text only;
/// no `Debug` on purpose.
#[derive(Clone, PartialEq)]
pub struct HostedVerdict {
    pub action: Action,
    pub signals: Vec<HostedSignal>,
    pub output_prompt: Option<String>,
    pub map: BTreeMap<String, String>,
    pub policy_id: String,
    pub policy_version: String,
    pub terms_version: u64,
    pub rule_pack: Option<RulePackRef>,
    /// Everything that can change the gate's verdict for the account, the
    /// policy and the target model, as one opaque value
    /// (`ProcessResult.judging_version`, read by [`judging_version_of`]);
    /// `None` from a gate without it.
    pub judging_version: Option<String>,
}

/// The longest judging version of the contract's form (`JudgingVersionValue`).
pub const MAX_JUDGING_VERSION_BYTES: usize = 128;

/// Whether `value` is of the contract's form: 1 to 128 of `A-Z a-z 0-9 . _ : -`.
pub fn judging_version_ok(value: &str) -> bool {
    (1..=MAX_JUDGING_VERSION_BYTES).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// A result's `judging_version` as the clients read it: the value when it is
/// a string of the contract's form, else `None` (absent, null, another type,
/// or not of the form). Never makes the result invalid: a value the client
/// can't use is a version it doesn't know, as from a gate without the field.
/// As TypeScript's and Python's (hybrid.json `judging_version_cases`).
pub fn judging_version_of(value: Option<&serde_json::Value>) -> Option<String> {
    value.and_then(serde_json::Value::as_str).filter(|v| judging_version_ok(v)).map(str::to_string)
}

/// The merge rules this client merges hosted verdicts by, for judgment memory's hosted key: the
/// SHA-256 `conformance/aam/judgment_memory.json` names as `merge_rules` (`reference.py`'s
/// `jm_merge_rules`, over `hybrid.json`'s and `hybrid_generated.json`'s rule-defining cases). Every
/// port embeds the same value and checks it against the vectors.
pub const MERGE_RULES: &str = "949669b4142665dc545a05cd746ae3418b5dec883de93700901b183b94797172";

/// What `GET /v1/judging-version` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgingVersionAnswer {
    /// The value, and the ETag to ask with next time.
    Version { value: String, etag: Option<String> },
    /// 304: the value asked with is still the gate's.
    NotModified,
}

/// A text's hosted verdicts (its pieces' and probes') carry different judging
/// versions: the gate's rules changed between them, so the merged judgment is
/// not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedJudgingVersions;

/// The judging version `verdicts` share (`None`: none carries one), or
/// [`MixedJudgingVersions`] when they differ.
pub fn shared_judging_version<'a>(verdicts: impl IntoIterator<Item = &'a HostedVerdict>) -> Result<Option<&'a str>, MixedJudgingVersions> {
    let mut shared: Option<Option<&str>> = None;
    for v in verdicts {
        let version = v.judging_version.as_deref();
        match shared {
            None => shared = Some(version),
            Some(seen) if seen != version => return Err(MixedJudgingVersions),
            Some(_) => {}
        }
    }
    Ok(shared.flatten())
}

/// Why the hosted gate gave no usable verdict. Carries no text: what is
/// reported is the kind, as a signal name ([`HostedError::signal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostedError {
    /// No answer within `remote.timeout_ms` (or the gate's own 408).
    Timeout,
    /// The gate could not be reached (DNS, connect, TLS, a broken connection).
    Unreachable,
    /// 401 or 403: the API key is missing, wrong or revoked.
    Unauthorized,
    /// 402 `hosted_paused`: no active plan, and the trial allowance is used up (a used-up trial, or a
    /// lapsed subscription, which falls back to it).
    Paused,
    /// 429.
    RateLimited,
    /// 5xx but 500, among them 503 while the gate loads.
    Unavailable,
    /// 413: the text is over the gate's limit.
    TooLarge,
    /// Another 4xx (an unknown policy id, a malformed request).
    Refused,
    /// No answer quis can use: the gate failed on the text (500 `internal`),
    /// malformed JSON, a missing field, or a verdict inconsistent with what
    /// was sent ([`merge`]).
    Invalid,
    /// Policy sync: the key may not read the account's terms (403 without the
    /// `sync` scope) — a configuration problem.
    SyncForbidden,
    /// Policy sync: no copy of the account's terms yet (the first sync failed
    /// or has not finished).
    SyncUnavailable,
    /// 402 `plan_required`: the account has no plan and no active
    /// trial (none, or a new account's waiting for its verified email), so the
    /// gate has nothing to judge under.
    NoPlan,
    /// A 403 the gate did not write: its body is no JSON error
    /// with a `code` (an HTML page from a proxy, a firewall or an edge's IP
    /// allowlist), so neither a refused key nor a missing scope.
    Blocked,
}

impl HostedError {
    /// The signal a refusal names (rejection replies, logs, summaries).
    pub fn signal(self) -> &'static str {
        match self {
            HostedError::Timeout => "hosted.timeout",
            HostedError::Unreachable => "hosted.unreachable",
            HostedError::Unauthorized => "hosted.unauthorized",
            HostedError::Paused => "hosted.paused",
            HostedError::RateLimited => "hosted.rate_limited",
            HostedError::Unavailable => "hosted.unavailable",
            HostedError::TooLarge => "hosted.too_large",
            HostedError::Refused => "hosted.refused",
            HostedError::Invalid => "hosted.invalid",
            HostedError::SyncForbidden => "hosted.sync_forbidden",
            HostedError::SyncUnavailable => "hosted.sync_unavailable",
            HostedError::NoPlan => "hosted.no_plan",
            HostedError::Blocked => "hosted.blocked",
        }
    }

    /// Whether `fail_mode: open` sends the local verdict after this failure:
    /// only one a text can't cause (a gate that is out of reach or too slow, a
    /// rate limit, a plan, a key, terms that aren't synced). After any other
    /// the text is refused, as under closed: the gate failed on it or gave no
    /// answer that fits it, it is over the gate's limit, or something refused
    /// the request, perhaps for the text in it. Otherwise whoever finds such a
    /// text could switch the hosted gate off with it.
    /// `conformance/aam/hybrid.json` `open_cases` pins every port to it.
    pub fn open_passes(self) -> bool {
        match self {
            HostedError::Timeout
            | HostedError::Unreachable
            | HostedError::Unavailable
            | HostedError::RateLimited
            | HostedError::Paused
            | HostedError::NoPlan
            | HostedError::Unauthorized
            | HostedError::SyncForbidden
            | HostedError::SyncUnavailable => true,
            HostedError::Invalid | HostedError::TooLarge | HostedError::Refused | HostedError::Blocked => false,
        }
    }

    /// Every kind, for tests and docs.
    pub const ALL: [HostedError; 13] = [
        HostedError::Timeout,
        HostedError::Unreachable,
        HostedError::Unauthorized,
        HostedError::Paused,
        HostedError::RateLimited,
        HostedError::Unavailable,
        HostedError::TooLarge,
        HostedError::Refused,
        HostedError::Invalid,
        HostedError::SyncForbidden,
        HostedError::SyncUnavailable,
        HostedError::NoPlan,
        HostedError::Blocked,
    ];
}

impl std::fmt::Display for HostedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.signal())
    }
}

impl std::error::Error for HostedError {}

/// The last line of the rejection reply when hosted judging failed, in place
/// of "Edit the prompt and try again." (the prompt is not at fault). Names
/// settings and commands, never values.
pub fn advice(error: HostedError) -> &'static str {
    match error {
        HostedError::Timeout | HostedError::Unreachable | HostedError::Unavailable => {
            "The hosted service did not check it. Try again; with fail_mode: open it is sent after the check on this computer alone."
        }
        // Only once the retries ran out ([`with_retries`]). From judging or from policy sync (a
        // first sync lost to 429): the signal can't tell which, so both families of limits.
        HostedError::RateLimited => {
            "The hosted service is busy (rate limited) and stayed busy while Archangel Michael tried again. Try again in a moment. If it keeps happening, its limits are too low for how many sessions you run (checks: GATE_PROCESS_MAX_STREAMS, GATE_PROCESS_RATE_<PLAN>; policy sync: GATE_SYNC_RATE_PER_MINUTE, GATE_SYNC_ACCOUNT_RATE_PER_MINUTE)."
        }
        HostedError::Unauthorized => {
            "The hosted service refused the API key. Check the key in the variable that remote.api_key_env names (or, with quis, run `quis login`)."
        }
        HostedError::Paused => {
            "The hosted service is paused for this account: it has no active plan, and its trial allowance is used up. Choose or renew a plan in the console, or unset remote.url to check on this computer only."
        }
        HostedError::NoPlan => {
            "This account has no plan and no active trial, so the hosted service checks nothing for it (a new account's trial starts once its email is verified). Choose a plan in the console, or unset remote.url to check on this computer only."
        }
        HostedError::Blocked => {
            "Something between this computer and the hosted service refused the request (an HTTP 403 that is not the service's own answer: a proxy, a firewall, or an IP allowlist). The API key was not refused. Check the network and remote.url."
        }
        HostedError::TooLarge => {
            "The text is over the hosted service's limit. Send less at once, or unset remote.url to check on this computer only."
        }
        HostedError::Refused | HostedError::Invalid => {
            // The same text fails again, so no "try again".
            "The hosted service could not check it, and the same text ends the same way. Change it; if other texts fail too, update Archangel Michael."
        }
        HostedError::SyncForbidden => {
            "The API key may not sync the account's custom terms. Create a key with policy sync allowed, or set remote.sync: false."
        }
        HostedError::SyncUnavailable => {
            "The account's custom terms are not synced yet, so nothing is sent. Try again; with fail_mode: open the hosted service checks with the terms in force."
        }
    }
}

/// The hosted gate, as hybrid mode sees it. One result per item, in order;
/// a result list of another length is an invalid answer for every item.
pub trait HostedGate: Send + Sync {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>>;

    /// `GET /v1/judging-version` for `policy_id` and `target_model`, with `If-None-Match: etag`
    /// when given (judgment memory, [`crate::engine::Engine::memory_judging_version`]). A gate
    /// that can't say is a version not known: no hosted record is used or written.
    fn judging_version(&self, policy_id: &str, target_model: Option<&str>, etag: Option<&str>) -> Result<JudgingVersionAnswer, HostedError> {
        let _ = (policy_id, target_model, etag);
        Err(HostedError::Refused)
    }

    /// [`HostedGate::judge`], and how many times the gate was asked again
    /// after a transient refusal ([`with_retries`]), for the summaries. A gate
    /// that never retries is [`HostedGate::judge`] and 0.
    fn judge_counted(&self, items: &[HostedItem]) -> (Vec<Result<HostedVerdict, HostedError>>, u32) {
        (self.judge(items), 0)
    }
}

// --- Retries (decided 2026-11-14) -------------------------------------------
//
// One owner runs many sessions against one gate, and when they all judge at
// once the account's limits refuse some of them (429 `rate_limited`). A
// moment's wait gets through, so a hosted call — each call of a judging
// request, each policy-sync read — asks again after a transient refusal before
// the fail-mode rule applies. `conformance/aam/hybrid.json` (`hosted_retry`,
// `retry_after_cases`, `retry_cases`) is the executable form.

/// The longest one wait, whatever `Retry-After` asks.
pub const RETRY_AFTER_CAP_MS: u64 = 2_000;
/// The first wait without `Retry-After`; it doubles each retry, up to the cap.
pub const RETRY_BACKOFF_MS: u64 = 200;
/// No wait ends later than this after the call began, whatever its deadline
/// (`remote.timeout_ms` goes up to 60 s).
pub const RETRY_TOTAL_MS: u64 = 8_000;
/// What a retry needs left before its deadline once its wait is over; and
/// what any attempt needs left to be sent at all ([`attempt_room_ms`]), so a
/// stream also stops queuing for a slot this long before its deadline.
pub const RETRY_ROOM_MS: u64 = 250;
/// The shortest wait `Retry-After` gets: a `0` never sends the retries at once.
pub const RETRY_AFTER_FLOOR_MS: u64 = 100;
/// The most retries of one call.
pub const MAX_RETRIES: u32 = 6;
/// `/v1/process/stream` calls one process has in flight at once: the gate
/// limits an account's concurrent streams, which every session the owner runs
/// shares. The others queue within their deadlines. One-text `/v1/process`
/// calls and sync reads are not capped (the gate limits their rate, and a 429
/// is retried). `quis gateway` may raise it (`limits.hosted_streams`).
pub const MAX_CONCURRENT_STREAMS: usize = 4;

/// The kind of an HTTP status of 300 or more. `sync`: a 403 on a policy-sync
/// read means a key without the `sync` scope. A 500 on judging is the gate's
/// own failure on what it was sent, not a gate that is away.
pub fn classify_status(code: u16, sync: bool) -> HostedError {
    match code {
        403 if sync => HostedError::SyncForbidden,
        401 | 403 => HostedError::Unauthorized,
        402 => HostedError::Paused,
        408 | 504 => HostedError::Timeout,
        413 => HostedError::TooLarge,
        429 => HostedError::RateLimited,
        300..=399 => HostedError::Refused,
        500 if !sync => HostedError::Invalid,
        500..=599 => HostedError::Unavailable,
        _ => HostedError::Refused,
    }
}

/// The most of a refused call's body a client reads to classify it
/// ([`classify_response`]); the gate's error bodies are well under 1 KiB.
pub const MAX_ERROR_BODY_BYTES: u64 = 16 * 1024;

/// The `code` of the gate's own error body: a JSON object whose
/// `code` is a string. Anything else (an HTML page from a proxy or an edge, an
/// empty or cut-short body, another JSON value) is `None`.
pub fn error_body_code(body: Option<&str>) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body?).ok()?;
    value.as_object()?.get("code")?.as_str().map(str::to_string)
}

/// The kind of a refused call by its status and its body
/// (`conformance/aam/hybrid.json`, `classify_cases`): a 402 whose code is
/// `plan_required` is [`HostedError::NoPlan`], any other 402
/// [`HostedError::Paused`]; a 403 the gate did not write (no JSON error code)
/// is [`HostedError::Blocked`]; the rest is [`classify_status`].
pub fn classify_response(code: u16, sync: bool, body: Option<&str>) -> HostedError {
    let error_code = error_body_code(body);
    match (code, error_code.as_deref()) {
        (402, Some("plan_required")) => HostedError::NoPlan,
        (403, None) => HostedError::Blocked,
        _ => classify_status(code, sync),
    }
}

/// The kind for one of the contract's stable error codes (`ErrorCode`), as a
/// stream item's `error` event carries it. Another is [`HostedError::Refused`].
pub fn error_for_code(code: &str) -> HostedError {
    match code {
        "hosted_paused" => HostedError::Paused,
        "plan_required" => HostedError::NoPlan,
        "timeout" => HostedError::Timeout,
        "prompt_too_long" | "body_too_large" => HostedError::TooLarge,
        "rate_limited" => HostedError::RateLimited,
        "unauthorized" | "scope_missing" | "account_deleted" => HostedError::Unauthorized,
        "internal" => HostedError::Invalid,
        "upstream_unavailable" | "not_ready" => HostedError::Unavailable,
        _ => HostedError::Refused,
    }
}

/// Whether a status is worth asking again: 429 (any rate limit: the
/// account's streams, its plan's rate, the key's) and 503 (the gate loading,
/// or busy). Never another 4xx — 401, 402 `hosted_paused`, 403, 413 and 422
/// need the user, and asking again changes nothing.
pub fn transient_status(code: u16) -> bool {
    matches!(code, 429 | 503)
}

/// Whether a stream item's error code is worth asking again: the gate's rate
/// limit and its not-ready state.
pub fn transient_code(code: &str) -> bool {
    matches!(code, "rate_limited" | "not_ready")
}

/// `Retry-After` as delay-seconds (ASCII digits, surrounding spaces and tabs
/// ignored), in milliseconds and capped at [`RETRY_AFTER_CAP_MS`]; `None`, so
/// the backoff applies, for anything else: absent, empty, an HTTP-date, a
/// fraction, a sign.
pub fn retry_after_ms(value: Option<&str>) -> Option<u64> {
    let v = value?.trim_matches([' ', '\t']);
    if v.is_empty() || v.len() > 6 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds: u64 = v.parse().ok()?;
    Some((seconds * 1000).clamp(RETRY_AFTER_FLOOR_MS, RETRY_AFTER_CAP_MS))
}

/// What an attempt needs left before the deadline to be sent: [`RETRY_ROOM_MS`],
/// or the whole budget when that is less (a call that starts with less still
/// asks once).
pub fn attempt_room_ms(budget_ms: u64) -> u64 {
    RETRY_ROOM_MS.min(budget_ms)
}

/// The wait before retry number `retry` (0 for the first), or `None` when
/// there is none: after [`MAX_RETRIES`], or when the wait and
/// [`RETRY_ROOM_MS`] after it would pass the call's deadline or
/// [`RETRY_TOTAL_MS`] (`elapsed_ms` and `deadline_ms` from the call's start).
/// The wait is what `Retry-After` asks ([`retry_after_ms`]), else the backoff
/// (200 ms doubling), plus a jitter of up to a quarter of it — `jitter`
/// thousandths of that quarter, 0 to 999 — and never over
/// [`RETRY_AFTER_CAP_MS`].
pub fn retry_wait(retry: u32, retry_after: Option<u64>, jitter: u32, elapsed_ms: u64, deadline_ms: u64) -> Option<u64> {
    if retry >= MAX_RETRIES {
        return None;
    }
    let base = retry_after
        .unwrap_or_else(|| (RETRY_BACKOFF_MS << retry.min(16)).min(RETRY_AFTER_CAP_MS))
        .min(RETRY_AFTER_CAP_MS);
    let wait = (base + base * u64::from(jitter.min(999)) / 4000).min(RETRY_AFTER_CAP_MS);
    if elapsed_ms.saturating_add(wait).saturating_add(RETRY_ROOM_MS) > deadline_ms.min(RETRY_TOTAL_MS) {
        return None;
    }
    Some(wait)
}

/// Why one item of an attempt has no answer, and whether to ask again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed {
    pub error: HostedError,
    pub transient: bool,
}

/// One attempt of a hosted call: an answer for each item it was sent, in
/// order, and the `Retry-After` of a refused call.
pub struct Attempt<T> {
    pub answers: Vec<Result<T, Failed>>,
    pub retry_after: Option<u64>,
}

/// Time for [`with_retries`]: the real clock in a transport, a virtual one in
/// the conformance vectors.
pub trait RetryClock {
    /// Since the call began.
    fn elapsed_ms(&self) -> u64;
    fn sleep_ms(&mut self, ms: u64);
    /// 0 to 999, random in a real call.
    fn jitter(&mut self, retry: u32) -> u32;
}

/// Most items in one hosted call: a longer request goes in several calls
/// ([`retry_request`]).
pub const BATCH_ITEMS: usize = 64;
/// Most bytes of prompts in one hosted call (a lone larger item goes alone):
/// about 1.3 s of a 0.78 MB/s uplink (it was 4 MiB until 2026-11-15).
pub const BATCH_BYTES: usize = 1024 * 1024;
/// An attempt may take 1 s beyond `remote.timeout_ms` per this many bytes it
/// uploads ([`size_allowance_ms`]), so a slow link can still send a large call.
pub const ALLOWANCE_BYTES_PER_S: u64 = 256 * 1024;

/// The time an attempt may take beyond `remote.timeout_ms` for what it
/// uploads: 1 s per [`ALLOWANCE_BYTES_PER_S`] bytes, in ms.
pub fn size_allowance_ms(uploaded: u64) -> u64 {
    uploaded.saturating_mul(1000) / ALLOWANCE_BYTES_PER_S
}

/// One call of a request: how many items it carries and the bytes it uploads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSpec {
    pub items: usize,
    pub bytes: u64,
}

/// One attempt of a request's batch: the batch, the indexes of its items
/// still pending, the batch's deadline (ms from the request's start, the
/// clock's) and the clock ([`retry_request`]).
pub type BatchAttempt<'a, T, C> = dyn FnMut(usize, &[usize], u64, &mut C) -> Attempt<T> + 'a;

/// One hosted call of `items` items, with its retries: [`retry_request`] of
/// one batch, `deadline_ms` its budget.
pub fn with_retries<T, C: RetryClock>(
    items: usize,
    deadline_ms: u64,
    clock: &mut C,
    attempt: &mut dyn FnMut(&[usize], &mut C) -> Attempt<T>,
) -> (Vec<Result<T, HostedError>>, u32) {
    let (mut results, retries) =
        retry_request(&[BatchSpec { items, bytes: 0 }], deadline_ms, None, clock, &mut |_, pending, _, clock| attempt(pending, clock));
    (results.pop().unwrap_or_default(), retries)
}

/// One hosted request of several calls — its batches, sent in order.
///
/// Each batch has its own deadline (since 2026-11-15): `timeout_ms`
/// from its first attempt plus [`size_allowance_ms`] of the bytes it uploads,
/// never past `outer_ms` (from the request's start; `quis hook`'s and the
/// sidecar's own deadlines). [`RETRY_ROOM_MS`] and the [`RETRY_TOTAL_MS`]
/// window are the batch's, from its first attempt; [`MAX_RETRIES`] is the
/// request's, shared by its batches.
///
/// Each attempt is sent its batch, the indexes of the batch's items still
/// pending — every item at first, then those whose answer was transient — and
/// the batch's deadline, and answers each item in that order; the transport
/// cuts an attempt at the deadline ([`HostedError::Timeout`]). No attempt is
/// sent with less than the room left (the room is [`RETRY_ROOM_MS`], or the
/// call's own budget or `outer_ms` when less), nor with nothing left: its
/// items are a timeout. An item cut by the deadline after a transient answer
/// keeps that answer (a busy gate reads as busy, not slow). When a batch ends
/// with its retries or its time run out (a transient answer, or a timeout,
/// stands), no later batch is sent: their items take that answer, so closed
/// refuses at once and open sends their local verdicts. Returns each batch's
/// results and the retries made.
pub fn retry_request<T, C: RetryClock>(
    batches: &[BatchSpec],
    timeout_ms: u64,
    outer_ms: Option<u64>,
    clock: &mut C,
    attempt: &mut BatchAttempt<'_, T, C>,
) -> (Vec<Vec<Result<T, HostedError>>>, u32) {
    let mut out = Vec::with_capacity(batches.len());
    let mut retry = 0;
    let mut stopped: Option<HostedError> = None;
    for (b, spec) in batches.iter().enumerate() {
        let items = spec.items;
        if let Some(e) = stopped {
            out.push((0..items).map(|_| Err(e)).collect());
            continue;
        }
        let start = clock.elapsed_ms();
        let own = timeout_ms.saturating_add(size_allowance_ms(spec.bytes));
        let deadline = outer_ms.map_or(start.saturating_add(own), |o| start.saturating_add(own).min(o));
        let budget = deadline.saturating_sub(start);
        let room = RETRY_ROOM_MS.min(own).min(outer_ms.unwrap_or(own));
        let mut results: Vec<Option<Result<T, HostedError>>> = (0..items).map(|_| None).collect();
        let mut last_transient: Vec<Option<HostedError>> = vec![None; items];
        let mut pending: Vec<usize> = (0..items).collect();
        while !pending.is_empty() {
            let left = deadline.saturating_sub(clock.elapsed_ms());
            if left == 0 || left < room {
                // Too late to be answered: never sent.
                for &i in &pending {
                    results[i] = Some(Err(last_transient[i].unwrap_or(HostedError::Timeout)));
                }
                stopped = Some(last_transient[pending[0]].unwrap_or(HostedError::Timeout));
                break;
            }
            let answered = attempt(b, &pending, deadline, clock);
            let mut again = Vec::new();
            let mut timed_out = None;
            let mut answers = answered.answers.into_iter();
            for &i in &pending {
                // An attempt that answers fewer items than it was sent leaves them unjudged: never an allow.
                let answer = answers.next().unwrap_or(Err(Failed { error: HostedError::Invalid, transient: false }));
                let answer = match answer {
                    Err(Failed { error: HostedError::Timeout, .. }) => {
                        let error = last_transient[i].unwrap_or(HostedError::Timeout);
                        timed_out.get_or_insert(error);
                        Err(Failed { error, transient: false })
                    }
                    other => other,
                };
                if let Err(f) = &answer {
                    if f.transient {
                        again.push(i);
                        last_transient[i] = Some(f.error);
                    }
                }
                results[i] = Some(answer.map_err(|f| f.error));
            }
            if again.is_empty() {
                stopped = timed_out;
                break;
            }
            let jitter = clock.jitter(retry);
            let elapsed = clock.elapsed_ms().saturating_sub(start);
            let Some(wait) = retry_wait(retry, answered.retry_after, jitter, elapsed, budget) else {
                stopped = again.first().and_then(|&i| last_transient[i]);
                break;
            };
            clock.sleep_ms(wait);
            retry += 1;
            pending = again;
        }
        out.push(results.into_iter().map(|r| r.unwrap_or(Err(HostedError::Invalid))).collect());
    }
    (out, retry)
}

/// The most characters one hosted item carries. Longer cleaned texts are
/// split ([`chunks`]) and each piece judged on its own: the gate refuses
/// prompts over its limit (100,000 characters by default).
pub const HOSTED_CHUNK_CHARS: usize = 50_000;

/// The characters on each side of a piece boundary in its probe
/// ([`boundary_probes`]).
pub const HOSTED_PROBE_CHARS: usize = 2_000;

/// The text around one piece boundary ([`boundary_probes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe<'a> {
    pub text: &'a str,
    /// The boundary: a UTF-8 byte offset into `text`.
    pub cut: usize,
}

/// For each boundary between two pieces of `text` ([`chunks`] with `max`),
/// the text around it: up to `overlap` characters on each side. Each probe
/// goes to the hosted gate with the pieces, so a phrase a cut splits is still
/// judged whole; it counts only for a flagged span across its cut ([`merge`]).
pub fn boundary_probes(text: &str, max: usize, overlap: usize) -> Vec<Probe<'_>> {
    let pieces = chunks(text, max);
    let mut out = Vec::with_capacity(pieces.len().saturating_sub(1));
    let mut at = 0;
    for piece in &pieces[..pieces.len().saturating_sub(1)] {
        at += piece.len();
        let start = text[..at].char_indices().rev().nth(overlap.saturating_sub(1)).map_or(0, |(i, _)| i);
        let start = if overlap == 0 { at } else { start };
        let end = text[at..].char_indices().nth(overlap).map_or(text.len(), |(i, _)| at + i);
        out.push(Probe { text: &text[start..end], cut: at - start });
    }
    out
}

/// `target_model` for the hosted gate (`/v1/process`, e.g.
/// `anthropic/claude-opus-5-5`): the request's `model`, trimmed and
/// lower-cased, prefixed with the endpoint's provider (`anthropic`, `openai`)
/// unless it already names one (`vendor/model`). `None` — no target model,
/// so the gate uses its general pack — for anything that does not read as a
/// model id: empty, longer than 128 bytes, or with a character outside
/// `[a-z0-9._:@/-]`; and for a bare model when no provider is known
/// (`provider` empty): a provider is never guessed from a model's name. The
/// model field is the client's, so nothing else of it is ever sent.
pub fn target_model(provider: &str, model: &str) -> Option<String> {
    let model = model.trim().to_ascii_lowercase();
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:@/-".contains(&b))
    };
    if !ok(&model) || model.starts_with('/') || model.ends_with('/') {
        return None;
    }
    let qualified = match (model.contains('/'), provider.is_empty()) {
        (true, _) => model,
        // A bare model, no provider known: never guessed.
        (false, true) => return None,
        (false, false) => format!("{provider}/{model}"),
    };
    ok(&qualified).then_some(qualified)
}

/// Split cleaned text into pieces of at most `max` characters, each ending
/// after the last newline in its window, else after the last whitespace, else
/// at the last boundary (the window's end included) next to a character that
/// cannot be inside a placeholder — so a local placeholder is never cut in
/// two; a window of nothing but `[A-Z0-9_]` is cut at its end. Concatenated,
/// the pieces are the text.
pub fn chunks(text: &str, max: usize) -> Vec<&str> {
    let max = max.max(1);
    let mut out = Vec::new();
    let mut rest = text;
    while rest.chars().count() > max {
        let window_end = rest.char_indices().nth(max).map_or(rest.len(), |(i, _)| i);
        let window = &rest[..window_end];
        let placeholder_char = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
        let cut = window
            .rfind('\n')
            .map(|i| i + 1)
            .or_else(|| window.rfind(char::is_whitespace).map(|i| i + window[i..].chars().next().map_or(1, char::len_utf8)))
            .or_else(|| {
                // The last boundary, the window's end included, between two
                // characters of which at least one cannot be in a placeholder.
                let mut prev: Option<char> = None;
                let mut best = None;
                for (i, c) in rest.char_indices().take(max + 1) {
                    if let Some(p) = prev {
                        if !(placeholder_char(p) && placeholder_char(c)) {
                            best = Some(i);
                        }
                    }
                    prev = Some(c);
                }
                best
            })
            .filter(|&cut| cut > 0)
            .unwrap_or(window_end);
        out.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    if !rest.is_empty() || out.is_empty() {
        out.push(rest);
    }
    out
}

/// One locally cleaned text for [`remote_judge`]: what leaves the machine
/// (`text`, the local engine's output) and the role's built-in policy id.
#[derive(Clone, Copy)]
pub struct RemoteWork<'a> {
    pub text: &'a str,
    pub policy_id: &'a str,
}

/// The hosted verdicts on one text: on each piece, and on each boundary
/// probe ([`boundary_probes`]), each with the text it judged. Where the gate
/// gave no verdict on a part, that part is missing here and `failed` says why
/// ([`deciding_failure`]): [`merge_parts`] makes one judgment of it.
pub struct RemoteVerdicts<'a> {
    pub pieces: Vec<(&'a str, HostedVerdict)>,
    pub probes: Vec<(Probe<'a>, HostedVerdict)>,
    pub failed: Option<HostedError>,
    /// The pieces without a verdict, each with its place among all of them.
    pub missing: Vec<(usize, &'a str)>,
}

/// A text without a verdict on all of it ([`merge_parts`]).
#[derive(Clone)]
pub struct PartlyJudged {
    pub error: HostedError,
    /// What `fail_mode: open` sends it by: the local judgment with what the
    /// gate asked for in the parts it did answer. `None` where open refuses it
    /// too. It is never kept: the text is asked about again.
    pub open: Option<Arc<Judgment>>,
}

impl From<HostedError> for PartlyJudged {
    fn from(error: HostedError) -> Self {
        PartlyJudged { error, open: None }
    }
}

/// Which of a text's failures stands for it: the first that `fail_mode: open`
/// refuses ([`HostedError::open_passes`]), else the first. So a rate limit on
/// one part never hides that the gate failed on another.
pub fn deciding_failure(failures: impl IntoIterator<Item = HostedError>) -> Option<HostedError> {
    let mut first = None;
    for e in failures {
        if !e.open_passes() {
            return Some(e);
        }
        first.get_or_insert(e);
    }
    first
}

/// Step `remote_judge` (hybrid mode): the hosted gate's verdicts on locally
/// cleaned texts. Each text goes in pieces of at most [`HOSTED_CHUNK_CHARS`]
/// characters ([`chunks`]), followed by a probe around each cut
/// ([`boundary_probes`], [`HOSTED_PROBE_CHARS`] each side); every piece and
/// probe of every text in one call, with its policy id and `target_model` —
/// nothing else. A gate that panics, or answers with another number of
/// results, is [`HostedError::Invalid`] for every text.
pub fn remote_judge<'a>(
    gate: &dyn HostedGate,
    work: &[RemoteWork<'a>],
    target_model: Option<&str>,
) -> Vec<RemoteVerdicts<'a>> {
    remote_judge_counted(gate, work, target_model).0
}

/// [`remote_judge`], and the retries the call made
/// ([`HostedGate::judge_counted`]).
pub fn remote_judge_counted<'a>(
    gate: &dyn HostedGate,
    work: &[RemoteWork<'a>],
    target_model: Option<&str>,
) -> (Vec<RemoteVerdicts<'a>>, u32) {
    let texts: Vec<(Vec<&'a str>, Vec<Probe<'a>>)> = work
        .iter()
        .map(|w| (chunks(w.text, HOSTED_CHUNK_CHARS), boundary_probes(w.text, HOSTED_CHUNK_CHARS, HOSTED_PROBE_CHARS)))
        .collect();
    let items: Vec<HostedItem> = work
        .iter()
        .zip(&texts)
        .flat_map(|(w, (pieces, probes))| {
            pieces.iter().copied().chain(probes.iter().map(|p| p.text)).map(|part| HostedItem {
                prompt: part.to_string(),
                policy_id: w.policy_id.to_string(),
                target_model: target_model.map(str::to_string),
            })
        })
        .collect();
    let answered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| gate.judge_counted(&items))).ok();
    let retries = answered.as_ref().map_or(0, |(_, r)| *r);
    let Some(answers) = answered.map(|(a, _)| a).filter(|a| a.len() == items.len()) else {
        let unusable = || RemoteVerdicts { pieces: Vec::new(), probes: Vec::new(), failed: Some(HostedError::Invalid), missing: Vec::new() };
        return (work.iter().map(|_| unusable()).collect(), retries);
    };
    let mut answers = answers.into_iter();
    let judged = texts
        .into_iter()
        .map(|(pieces, probes)| {
            let (mut failures, mut missing) = (Vec::new(), Vec::new());
            let pieces: Vec<_> = pieces
                .into_iter()
                .zip(answers.by_ref())
                .enumerate()
                .filter_map(|(at, (piece, answer))| match answer {
                    Ok(verdict) => Some((piece, verdict)),
                    Err(e) => {
                        failures.push(e);
                        missing.push((at, piece));
                        None
                    }
                })
                .collect();
            let probes = probes.into_iter().zip(answers.by_ref()).filter_map(|(probe, answer)| answer.map_err(|e| failures.push(e)).ok().map(|v| (probe, v))).collect();
            RemoteVerdicts { pieces, probes, failed: deciding_failure(failures), missing }
        })
        .collect();
    (judged, retries)
}

/// What [`merge_verdicts`] decides: the action and the signals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedVerdict {
    pub action: Action,
    /// The local signals, then each hosted one not already there, in order.
    pub signals: Vec<String>,
}

/// Step `merge_verdicts`: the stricter verdict wins. A hosted reject of any
/// piece rejects; otherwise the action is the most severe of the local one
/// and every hosted one. Signals accumulate, each name once.
pub fn merge_verdicts(local: &Judgment, hosted: &[&HostedVerdict]) -> MergedVerdict {
    let mut signals = local.signals.clone();
    for verdict in hosted {
        for s in &verdict.signals {
            if !signals.contains(&s.name) {
                signals.push(s.name.clone());
            }
        }
    }
    // Reject is the most severe action, so one hosted reject rejects.
    let action = hosted.iter().fold(local.action, |a, v| most_severe(a, v.action));
    MergedVerdict { action, signals }
}

/// What [`apply`] gives: the text to send and the request's map.
/// Radioactive (the map holds originals); no `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Applied {
    /// The hosted outputs concatenated: hosted censor and redact spans
    /// applied to the cleaned text, local placeholders kept.
    pub output: String,
    /// The local map, plus each hosted placeholder with its original.
    pub map: BTreeMap<String, String>,
    /// The local members, plus each hosted placeholder's (§4.5).
    pub members: crate::members::Members,
    /// The local own words' placeholders, plus the hosted ones that its signals say are one's.
    pub own_words: std::collections::BTreeSet<String>,
}

/// gate-core's censor marker: what a censored span becomes.
pub const CENSOR_MARKER: &str = "[REDACTED]";
/// gate-core's placeholder category for a non-sensitive span obfuscated.
const FLAGGED: &str = "FLAGGED";
/// Most signals one hosted verdict may carry (or one per byte of the text it
/// judged, if that is more: gate-core reports every name in a document of
/// them)…
pub const MAX_HOSTED_SIGNALS: usize = 256;
/// …of at most this many distinct names…
pub const MAX_HOSTED_SIGNAL_NAMES: usize = 256;
/// …each at most this many bytes (`<category>.ward.<slug>` with a 64-byte
/// rule-pack slug fits).
pub const MAX_HOSTED_SIGNAL_BYTES: usize = 128;
/// The censoring check's work bound ([`apply`]): steps per character of the
/// piece, counted twice (its parts, and the output that copies them), plus
/// one. Honest gate-core answers take under one; an answer that needs more is
/// invalid.
pub const ALIGNMENT_WORK: usize = 8;
/// gate-core's signal categories: the first part of every signal name.
pub const SIGNAL_CATEGORIES: [&str; 5] = ["pattern", "structural", "statistical", "classifier", "sensitive"];

/// Whether a hosted signal name may be used: one of [`SIGNAL_CATEGORIES`]
/// then one to seven `.[a-z0-9_]+` parts, at most
/// [`MAX_HOSTED_SIGNAL_BYTES`] bytes (so never one of ours, `hosted.*`). A
/// hosted answer can so put no free text in a rejection reply, a log or a
/// counter.
pub fn hosted_signal_ok(name: &str) -> bool {
    let mut parts = name.split('.');
    let first_ok = parts.next().is_some_and(|p| SIGNAL_CATEGORIES.contains(&p));
    let rest: Vec<&str> = parts.collect();
    let rest_ok = (1..=7).contains(&rest.len())
        && rest.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    name.len() <= MAX_HOSTED_SIGNAL_BYTES && first_ok && rest_ok && !name.starts_with("hosted.")
}

/// A hosted verdict's checks before any of it is used: at most
/// [`MAX_HOSTED_SIGNALS`] signals (or one per byte of `text`) of at most [`MAX_HOSTED_SIGNAL_NAMES`]
/// names, each name [`hosted_signal_ok`], each span inside `text` on
/// character boundaries. Returns the spans.
fn checked_spans(text: &str, verdict: &HostedVerdict) -> Result<Vec<(usize, usize)>, HostedError> {
    let names: std::collections::BTreeSet<&str> = verdict.signals.iter().map(|s| s.name.as_str()).collect();
    if verdict.signals.len() > MAX_HOSTED_SIGNALS.max(text.len())
        || names.len() > MAX_HOSTED_SIGNAL_NAMES
        || !names.iter().all(|n| hosted_signal_ok(n))
    {
        return Err(HostedError::Invalid);
    }
    let mut spans = Vec::new();
    for (a, b) in verdict.signals.iter().filter_map(|s| s.span) {
        if a > b || b > text.len() || !text.is_char_boundary(a) || !text.is_char_boundary(b) {
            return Err(HostedError::Invalid);
        }
        spans.push((a, b));
    }
    Ok(spans)
}

/// How many leading characters of `other` stand at `text[at..]`.
fn common(text: &str, at: usize, other: &str, other_chars: usize) -> usize {
    if text[at..].starts_with(other) {
        return other_chars;
    }
    text[at..].chars().zip(other.chars()).take_while(|(a, b)| a == b).count()
}

/// The texts of a run's parts, looked up character by character: each node's children by
/// `(node, character)`, and at the node where texts end, the parts with that text in order — others,
/// then local placeholders.
struct RunTexts {
    children: HashMap<(u32, char), u32>,
    ends: HashMap<u32, [Vec<usize>; 2]>,
}

impl RunTexts {
    fn new(parts: &[(&str, bool, bool)], first: usize, last: usize) -> RunTexts {
        let mut children: HashMap<(u32, char), u32> = HashMap::new();
        let mut ends: HashMap<u32, [Vec<usize>; 2]> = HashMap::new();
        for (k, &(text, _, whole)) in parts.iter().enumerate().take(last).skip(first) {
            let mut node = 0;
            for c in text.chars() {
                let next = children.len() as u32 + 1;
                node = *children.entry((node, c)).or_insert(next);
            }
            ends.entry(node).or_default()[usize::from(whole)].push(k);
        }
        RunTexts { children, ends }
    }
}

/// Whether `output` is `piece` censored within `spans`: with each new hosted
/// placeholder (`new_map`) replaced by its original, the output must align
/// with the piece cut at every span's ends and at the ends of each local
/// placeholder of the piece (`locals`, sorted), each part copied or — inside
/// a span or an invisible right beside one ([`with_invisibles`]) — dropped or replaced by [`CENSOR_MARKER`]. So nothing is inserted
/// or rewritten, a new placeholder stands where its original is, and the
/// output is no longer than the piece plus its markers.
///
/// A local placeholder of the output (a token that is one of `local_keys`) is a whole copy of
/// the same one of the piece, in place: a part that is a local placeholder is copied only as a
/// whole token of the output, and no other part overlaps one (nor can a marker: its only word
/// run, `REDACTED`, is no placeholder). So a deletion can't join one to the next word (`EMAIL_1 2`
/// → `EMAIL_12`), form one (`MY_ SECRET_1` → `MY_SECRET_1`) or move one, through a fold or not.
///
/// A part lies between two consecutive cuts, so no span end is inside it: it is covered by a span
/// exactly when it is inside the union of the spans, merged once and walked with the cuts.
///
/// The search is `conformance/aam/reference.py`'s `censoring`, step for step. The gaps between
/// parts are numbered 0..m, and a run is the gaps joined by covered parts: any of them may be
/// dropped, so an output position reached at one gap of a run is reached at every later gap of it,
/// and is opened once per run, at the first gap that reaches it. An opened position goes on to the
/// marker, to a copy of any later part of its run that stands there (the run's texts, looked up
/// character by character), and to a copy of the uncovered part after the run. A position whose
/// rest of the output can't fit the parts after its gap is not opened. The work — 1 per opened
/// position, plus the characters it reads of the run's texts and of the part after the run, in
/// Unicode scalar values as every implementation counts them — is bounded by [`ALIGNMENT_WORK`]
/// × (2 × the piece's characters + 1), whatever the output's length; past it the answer is invalid.
fn censoring(
    piece: &str,
    output: &str,
    new_map: &HashMap<&str, &str>,
    spans: &[(usize, usize)],
    locals: &[(usize, usize)],
    local_keys: &HashSet<&str>,
) -> bool {
    let expanded = replace_tokens(output, new_map);
    let tokens = local_runs(&expanded, local_keys);
    // Whether a part copied at `a..b` fits: a local placeholder part as exactly that token of the
    // output, any other part over none.
    let fits = |a: usize, b: usize, whole: bool| {
        if whole {
            tokens.binary_search(&(a, b)).is_ok()
        } else {
            let k = tokens.partition_point(|&(_, end)| end <= a);
            tokens.get(k).is_none_or(|&(start, _)| start >= b)
        }
    };
    let spans = &with_invisibles(piece, spans)[..];
    let mut cuts: Vec<usize> =
        spans.iter().chain(locals).flat_map(|&(a, b)| [a, b]).chain([0, piece.len()]).collect();
    cuts.sort_unstable();
    cuts.dedup();
    let union = merged(spans);
    let (mut next_interval, mut next_local) = (0, 0);
    // Each part: its text, whether a span covers it, whether it is a local placeholder.
    let mut parts: Vec<(&str, bool, bool)> = Vec::with_capacity(cuts.len());
    for w in cuts.windows(2) {
        let (lo, hi) = (w[0], w[1]);
        while union.get(next_interval).is_some_and(|&(_, b)| b <= lo) {
            next_interval += 1;
        }
        let covered = union.get(next_interval).is_some_and(|&(a, b)| a <= lo && hi <= b);
        while locals.get(next_local).is_some_and(|&(_, b)| b <= lo) {
            next_local += 1;
        }
        parts.push((&piece[lo..hi], covered, locals.get(next_local) == Some(&(lo, hi))));
    }
    let m = parts.len();
    let chars: Vec<usize> = parts.iter().map(|(text, _, _)| text.chars().count()).collect();
    // The last and first gap of each gap's run.
    let mut last: Vec<usize> = (0..=m).collect();
    for g in (0..m).rev() {
        if parts[g].1 {
            last[g] = last[g + 1];
        }
    }
    let mut first: Vec<usize> = (0..=m).collect();
    for g in 1..=m {
        if parts[g - 1].1 {
            first[g] = first[g - 1];
        }
    }
    // The longest and shortest images of the parts after each gap, in characters.
    let (mut longest, mut shortest) = (vec![0usize; m + 1], vec![0usize; m + 1]);
    for g in (0..m).rev() {
        let covered = parts[g].1;
        longest[g] = longest[g + 1] + if covered { chars[g].max(CENSOR_MARKER.len()) } else { chars[g] };
        shortest[g] = shortest[g + 1] + if covered { 0 } else { chars[g] };
    }
    let n = expanded.chars().count();
    let budget = ALIGNMENT_WORK * (2 * piece.chars().count() + 1);
    let mut work = 0usize;
    // The output positions arriving at each gap: (byte offset, character offset).
    let mut arrivals: Vec<Vec<(usize, usize)>> = vec![Vec::new(); m + 1];
    arrivals[0].push((0, 0));
    // The run's last gap → the output positions opened in it.
    let mut opened: HashMap<usize, HashSet<usize>> = HashMap::new();
    let mut runs: HashMap<usize, RunTexts> = HashMap::new();
    for g in 0..=m {
        let here = std::mem::take(&mut arrivals[g]);
        let b = last[g];
        for (x, cx) in here {
            let rest = n - cx;
            let seen = opened.entry(b).or_default();
            if seen.contains(&x) || rest > longest[g] || rest < shortest[g] {
                continue;
            }
            seen.insert(x);
            work += 1;
            if g < b {
                if expanded[x..].starts_with(CENSOR_MARKER) {
                    arrivals[g + 1].push((x + CENSOR_MARKER.len(), cx + CENSOR_MARKER.len()));
                }
                if b - first[g] == 1 {
                    // A run of one part: its text.
                    let d = common(&expanded, x, parts[g].0, chars[g]);
                    if d == chars[g] && fits(x, x + parts[g].0.len(), parts[g].2) {
                        arrivals[g + 1].push((x + parts[g].0.len(), cx + d));
                    }
                    work += d;
                } else {
                    let run = runs.entry(b).or_insert_with(|| RunTexts::new(&parts, first[g], b));
                    let (mut node, mut d, mut y) = (0u32, 0usize, x);
                    for c in expanded[x..].chars() {
                        let Some(&next) = run.children.get(&(node, c)) else { break };
                        (node, d, y) = (next, d + 1, y + c.len_utf8());
                        if let Some(found) = run.ends.get(&node) {
                            for (whole, ks) in [(false, &found[0]), (true, &found[1])] {
                                if !ks.is_empty() && fits(x, y, whole) {
                                    if let Some(&k) = ks.get(ks.partition_point(|&k| k < g)) {
                                        arrivals[k + 1].push((y, cx + d));
                                    }
                                }
                            }
                        }
                    }
                    work += d;
                }
            }
            if b < m {
                let d = common(&expanded, x, parts[b].0, chars[b]);
                work += d;
                if d == chars[b] && fits(x, x + parts[b].0.len(), parts[b].2) {
                    arrivals[b + 1].push((x + parts[b].0.len(), cx + d));
                }
            }
            if work > budget {
                return false;
            }
        }
    }
    opened.get(&m).is_some_and(|seen| seen.contains(&expanded.len()))
}

/// Where the local placeholders (`local_keys`) are tokens of `text`: their byte ranges, in order.
fn local_runs(text: &str, local_keys: &HashSet<&str>) -> Vec<(usize, usize)> {
    if local_keys.is_empty() {
        return Vec::new();
    }
    words_among(text, |w| local_keys.contains(w)).into_iter().map(|(at, w)| (at, at + w.len())).collect()
}

/// `spans`, and the invisible characters right beside each (non-empty) one: gate-core takes them along with what it cuts
/// (`offsets::absorb_invisibles`), also one that a cleaned text keeps (an emoji's selector), and names the span without
/// them. One look at each run of them: what stands in it before its last span's start, and behind its first span's end.
fn with_invisibles(piece: &str, spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut all = spans.to_vec();
    if piece.is_ascii() {
        return all;
    }
    let (mut starts, mut ends): (Vec<usize>, Vec<usize>) = spans.iter().copied().filter(|&(a, b)| a < b).unzip();
    starts.sort_unstable();
    ends.sort_unstable();
    let mut chars = piece.char_indices().peekable();
    while let Some((x, c)) = chars.next() {
        if !gate_core::is_removable_invisible(c) {
            continue;
        }
        while chars.next_if(|&(_, c)| gate_core::is_removable_invisible(c)).is_some() {}
        let y = chars.peek().map_or(piece.len(), |&(at, _)| at);
        let k = starts.partition_point(|&a| a <= y);
        all.extend(k.checked_sub(1).map(|k| (x, starts[k])).filter(|&(x, a)| x < a));
        all.extend(ends.get(ends.partition_point(|&b| b < x)).map(|&b| (b, y)).filter(|&(b, y)| b < y));
    }
    all
}

/// The union of the non-empty spans: sorted, disjoint, touching ones joined.
fn merged(spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut sorted: Vec<(usize, usize)> = spans.iter().copied().filter(|&(a, b)| a < b).collect();
    sorted.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(sorted.len());
    for (a, b) in sorted {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// `text` with every placeholder of `map` replaced by its value: the scan's result for placeholder
/// keys, found with one pass and a lookup for each run of word characters ([`gate_core::words_among`]), so linear in the
/// text; so are all the checks below that find placeholders.
fn replace_tokens<V: AsRef<str>>(text: &str, map: &HashMap<&str, V>) -> String {
    if map.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, word) in words_among(text, |w| map.contains_key(w)) {
        out.push_str(&text[at..start]);
        out.push_str(map[word].as_ref());
        at = start + word.len();
    }
    out.push_str(&text[at..]);
    out
}

/// The characters of `output` with each placeholder of `folded`, then of `new`, replaced (what
/// [`replace_tokens`] twice gives), counted in one pass without building it.
fn expanded_chars(output: &str, folded: &HashMap<&str, &str>, new: &HashMap<&str, &str>) -> usize {
    // Each key → the characters it expands to.
    let mut expands: HashMap<&str, usize> = new.iter().map(|(&key, original)| (key, original.chars().count())).collect();
    for (&key, &local_key) in folded {
        expands.insert(key, new.get(local_key).unwrap_or(&local_key).chars().count());
    }
    let mut n = output.chars().count();
    if !expands.is_empty() {
        gate_core::each_word_among(output, |w| expands.contains_key(w), |_, word| {
            // The key's characters, ASCII.
            n = n.saturating_add(expands[word]) - word.len();
        });
    }
    n
}

/// Step `apply`: the hosted spans over the cleaned text, checked so that
/// nothing the gate says can undo local work. The pieces, in order, must be
/// `local.output`; each needs an output, which under an allow is its piece
/// with an empty map. A hosted placeholder must be placeholder-shaped, stand
/// in its output, not be a token of its piece (gate-core skips numbers in
/// use) and stand for a non-empty piece of the text it was sent. One that
/// stands for exactly a local placeholder (gate-core judging it again) is
/// folded back: the local key returns to the output and the entry is
/// dropped, so the category stays local; no new key may be a local key
/// another folds back to. One whose original holds a local
/// placeholder and more is invalid: it would carry the user's value under
/// another category, past `restore.categories` and taint. Each output must
/// be its piece censored within the verdict's spans ([`censoring`]), each
/// local placeholder in it a whole, in-place copy of the same one of its
/// piece, and no span may start or end strictly inside a local placeholder
/// of its piece (a cut `SECRET_12` could become `SECRET_1`). An output whose
/// placeholders would expand past a [`CENSOR_MARKER`] for each character of
/// its piece, longer than any censoring of it, is refused before anything is
/// expanded. The new placeholders are then renumbered: each past the local keys, the earlier pieces' keys and every
/// token of the text sent, in order of first appearance, at most
/// `u64::MAX`, and the same original keeps one key (gate-core numbers each
/// piece on its own). A local placeholder may appear in the result no more
/// often than in the text sent. Anything else is [`HostedError::Invalid`].
/// Not for a rejected verdict (nothing is sent).
///
/// Every step is linear in the text (or `S log S` in the spans): the local
/// keys are placeholders (the engine's), so every scan for a placeholder is
/// a lookup per run of word characters, and the next number of each category is
/// kept, not recomputed. One step is not: each original that is no word of
/// its piece is looked for in it with `memmem`, a search of up to the piece
/// each, the originals' total length at most ten times the piece's (the
/// expansion bound); the cost tests keep it within budget (TypeScript, where
/// a short needle's search reads each false start, indexes the piece once).
pub fn apply(local: &Judgment, judged: &[(&str, &HostedVerdict)]) -> Result<Applied, HostedError> {
    use crate::scan::placeholder_parts;
    let invalid = HostedError::Invalid;
    let sent: String = judged.iter().map(|(piece, _)| *piece).collect();
    if sent != local.output || judged.is_empty() || !local.map.keys().all(|k| placeholder_parts(k).is_some()) {
        return Err(invalid);
    }
    let local_keys: HashSet<&str> = local.map.keys().map(String::as_str).collect();
    // The text's placeholder-shaped tokens: a fresh key skips them.
    let sent_placeholders: HashSet<&str> = words(&sent).into_iter().filter(|w| placeholder_parts(w).is_some()).collect();
    let mut output = String::with_capacity(sent.len());
    let mut map = local.map.clone();
    // Each key's members beyond its own (§4.5): the local ones, then the hosted gate's for its keys.
    let mut members = local.members.clone();
    let mut own_words = local.own_words.clone();
    // Original → its key in `map`, across pieces.
    let mut assigned: HashMap<&str, String> = HashMap::new();
    // Category → the highest number in `map`, so a fresh key is never in it.
    let mut high: HashMap<&str, u64> = HashMap::new();
    for (category, n) in local.map.keys().filter_map(|k| placeholder_parts(k)) {
        let top = high.entry(category).or_default();
        *top = (*top).max(n);
    }
    for (piece, verdict) in judged {
        let spans = checked_spans(piece, verdict)?;
        let out = verdict.output_prompt.as_deref().ok_or(invalid)?;
        if verdict.action == Action::Allow && (out != *piece || !verdict.map.is_empty()) {
            return Err(invalid);
        }
        // No span end strictly inside a local placeholder of the piece.
        let locals = local_runs(piece, &local_keys);
        let inside = |x: usize| {
            let k = locals.partition_point(|&(_, end)| end <= x);
            locals.get(k).is_some_and(|&(start, end)| start < x && x < end)
        };
        if spans.iter().any(|&(a, b)| inside(a) || inside(b)) {
            return Err(invalid);
        }
        let (piece_words, out_words) = (words(piece), words(out));
        let mut folded: HashMap<&str, &str> = HashMap::new();
        let mut new: HashMap<&str, &str> = HashMap::new();
        for (key, original) in &verdict.map {
            if placeholder_parts(key).is_none() || piece_words.contains(key.as_str()) || !out_words.contains(key.as_str()) || original.is_empty() {
                return Err(invalid);
            }
            if local.map.contains_key(original) {
                folded.insert(key, original);
            } else {
                new.insert(key, original);
            }
        }
        // A new key equal to a folded local key: gate-core never sends one (a folded original is a token of the
        // piece, a new key never is), and folding first would build more than the expansion counts.
        if folded.values().any(|local_key| new.contains_key(local_key)) {
            return Err(invalid);
        }
        // No censoring of the piece is longer than a marker for each of its characters: an answer whose
        // expansion would be is refused before anything is expanded, or looked for in the piece.
        if expanded_chars(out, &folded, &new) > CENSOR_MARKER.len() * piece.chars().count() {
            return Err(invalid);
        }
        let mut originals: HashSet<&str> = HashSet::new();
        for &original in folded.values().chain(new.values()) {
            if originals.insert(original) && !(piece_words.contains(original) || piece.contains(original)) {
                return Err(invalid);
            }
        }
        let out = replace_tokens(out, &folded);
        if !censoring(piece, &out, &new, &spans, &locals, &local_keys) {
            return Err(invalid);
        }
        // A new original holding a local placeholder and more would relabel it.
        if !local_keys.is_empty() && new.values().any(|original| !words_among(original, |w| local_keys.contains(w)).is_empty()) {
            return Err(invalid);
        }
        // The hosted gate's members of its new keys: its sensitive signals on the piece, its terms unknown.
        let fresh: BTreeMap<String, String> = new.iter().map(|(k, o)| (k.to_string(), o.to_string())).collect();
        let hosted_members = crate::members::members(piece, verdict.signals.iter().map(|s| (s.name.as_str(), s.span)), &fresh, &[], true);
        let own = crate::members::own_words(piece, verdict.signals.iter().map(|s| (s.name.as_str(), s.span)), &fresh);
        let mut rename: HashMap<&str, String> = HashMap::new();
        for (_, key) in words_among(&out, |w| new.contains_key(w)) {
            let (key, &original) = new.get_key_value(key).expect("one of them");
            if rename.contains_key(key) {
                continue;
            }
            if !assigned.contains_key(original) {
                let (category, _) = placeholder_parts(key).ok_or(invalid)?;
                let top = high.entry(category).or_default();
                let mut n = top.checked_add(1).ok_or(invalid)?;
                let fresh = loop {
                    let candidate = format!("{category}_{n}");
                    if !sent_placeholders.contains(candidate.as_str()) {
                        break candidate;
                    }
                    n = n.checked_add(1).ok_or(invalid)?;
                };
                *top = n;
                map.insert(fresh.clone(), original.to_string());
                assigned.insert(original, fresh);
            }
            if let Some(found) = hosted_members.get(*key) {
                members.entry(assigned[original].clone()).or_default().extend(found.iter().cloned());
            }
            if own.contains(*key) {
                own_words.insert(assigned[original].clone());
            }
            rename.insert(key, assigned[original].clone());
        }
        output.push_str(&replace_tokens(&out, &rename));
    }
    fn count<'t>(text: &'t str, keys: &HashSet<&str>) -> HashMap<&'t str, usize> {
        let mut n: HashMap<&str, usize> = HashMap::new();
        for (_, key) in words_among(text, |w| keys.contains(w)) {
            *n.entry(key).or_default() += 1;
        }
        n
    }
    let before = count(&sent, &local_keys);
    if !local_keys.is_empty() && count(&output, &local_keys).iter().any(|(key, n)| *n > before.get(key).copied().unwrap_or(0)) {
        return Err(invalid);
    }
    Ok(Applied { output, map, members, own_words })
}

/// The words of `text` ([`gate_core::each_word`]):
/// a placeholder is a token of the text (the scan finds it) only where it
/// is one of them. One pass, so the checks stay linear in the text.
fn words(text: &str) -> HashSet<&str> {
    let mut words = HashSet::new();
    gate_core::each_word(text, |_, w| {
        words.insert(w);
    });
    words
}

/// Whether this is the gate's answer for a text that its own engine failed on
/// (it panicked): a reject that names no signal.
fn names_nothing(verdict: &HostedVerdict) -> bool {
    verdict.action == Action::Reject && verdict.signals.is_empty()
}

/// Whether a probe's verdict ([`boundary_probes`]) rejects: only for a
/// flagged span across its cut. A pattern, structural or classifier signal
/// has a span `a..b` with `a < cut < b`, and the verdict rejects, censors or
/// redacts, or obfuscates and changes more than its sensitive spans
/// ([`probe_censors`]). Sensitive and statistical spans across the cut are
/// each piece's own business: sensitive ones are obfuscated, never censored,
/// and statistics are relative to the judged text, which a probe's window
/// isn't (an entropy spike over a base64 image just past a cut, which the
/// piece holding it allows). A span on one side of the cut is its piece's
/// business, and a signal without a span never counts. A reject that names
/// no signal is the gate's engine failing on the window, so what the cut
/// splits wasn't checked: it rejects too. A user turn is then
/// rejected and a document withheld; a probe's output is never sent.
fn probe_flags(probe: Probe<'_>, verdict: &HostedVerdict) -> bool {
    if names_nothing(verdict) {
        return true;
    }
    let crossing = verdict
        .signals
        .iter()
        .filter(|s| !s.name.starts_with("sensitive.") && !s.name.starts_with("statistical."))
        .any(|s| s.span.is_some_and(|(a, b)| a < probe.cut && probe.cut < b));
    if !crossing || verdict.action == Action::Allow {
        return false;
    }
    verdict.action != Action::Obfuscate || probe_censors(probe.text, verdict)
}

/// Whether an obfuscating verdict on a probe changed more than its sensitive
/// spans: unless its output, each placeholder of its map read as its
/// original, is the probe's text censored within its sensitive spans only
/// ([`censoring`], with no local placeholder: a sensitive run stays as it is,
/// through its placeholder, or is a marker when it holds no letter or
/// digit), it censored its other spans too. The hybrid policies give every
/// span but a sensitive one the same action, the verdict's threshold, which
/// under an obfuscating verdict is allow or censor: so this is whether a span
/// across the cut was censored, read from the alignment of the whole window
/// and not from counting markers, which literal markers fool (a run of k
/// censored to one marker hides k − 1 new ones). An answer that can't be read
/// counts as censoring: no output, a key that is no placeholder, or an output
/// longer, expanded, than any censoring of the text (a marker for each
/// character). So does a `FLAGGED_n` key, gate-core's placeholder for a
/// non-sensitive span obfuscated: read through the map it stands for its
/// text, so the alignment would read the span as left in place while the
/// window's one action enforced it. No hybrid policy obfuscates a
/// non-sensitive signal, so this only fails closed. The search is bounded as
/// a piece's is.
fn probe_censors(text: &str, verdict: &HostedVerdict) -> bool {
    use crate::scan::placeholder_parts;
    let Some(output) = verdict.output_prompt.as_deref() else { return true };
    if !verdict.map.keys().all(|k| placeholder_parts(k).is_some_and(|(category, _)| category != FLAGGED)) {
        return true;
    }
    let map: HashMap<&str, &str> = verdict.map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    if expanded_chars(output, &HashMap::new(), &map) > CENSOR_MARKER.len() * text.chars().count() {
        return true;
    }
    let sensitive: Vec<(usize, usize)> =
        verdict.signals.iter().filter(|s| s.name.starts_with("sensitive.")).filter_map(|s| s.span).collect();
    !censoring(text, output, &map, &sensitive, &[], &HashSet::new())
}

/// The hosted verdicts on the pieces of `local.output` (in order, each with
/// the piece it judged) and on its boundary probes merged into one judgment:
/// every verdict's signals checked ([`hosted_signal_ok`], the caps, spans
/// inside their text), then [`merge_verdicts`] and, unless that or a probe
/// rejects ([`probe_flags`]), [`apply`]. A reject sends nothing (an empty
/// output, the local map).
pub fn merge(
    local: &Judgment,
    judged: &[(&str, &HostedVerdict)],
    probes: &[(Probe<'_>, &HostedVerdict)],
) -> Result<Judgment, HostedError> {
    let sent: String = judged.iter().map(|(piece, _)| *piece).collect();
    if sent != local.output || judged.is_empty() {
        return Err(HostedError::Invalid);
    }
    let MergedVerdict { action, signals } = decided(local, judged, probes)?;
    let (output, map, members, own_words) = if action == Action::Reject {
        (String::new(), local.map.clone(), local.members.clone(), local.own_words.clone())
    } else {
        let applied = apply(local, judged)?;
        (applied.output, applied.map, applied.members, applied.own_words)
    };
    Ok(Judgment {
        action,
        signals,
        output,
        map,
        members,
        own_words,
        policy_id: local.policy_id.clone(),
        policy_version: local.policy_version.clone(),
    })
}

/// What the verdicts on a text's parts decide: every verdict's signals
/// checked, the pieces' strictest action, and a reject where a probe rejects
/// ([`probe_flags`]); a probe adds its signals and can only reject. A reject
/// that no part names a signal for says `engine.error`: it is the gate's
/// engine that failed ([`names_nothing`]).
fn decided(
    local: &Judgment,
    judged: &[(&str, &HostedVerdict)],
    probes: &[(Probe<'_>, &HostedVerdict)],
) -> Result<MergedVerdict, HostedError> {
    for (text, verdict) in judged.iter().copied().chain(probes.iter().map(|(p, v)| (p.text, *v))) {
        checked_spans(text, verdict)?;
    }
    let pieces: Vec<&HostedVerdict> = judged.iter().map(|(_, v)| *v).collect();
    let everything: Vec<&HostedVerdict> = pieces.iter().copied().chain(probes.iter().map(|(_, v)| *v)).collect();
    let mut signals = merge_verdicts(local, &everything).signals;
    let by_probes: Vec<&HostedVerdict> = probes.iter().filter(|(probe, v)| probe_flags(*probe, v)).map(|(_, v)| *v).collect();
    let rejects = !by_probes.is_empty();
    let mut rejecting = pieces.iter().copied().filter(|v| v.action == Action::Reject).chain(by_probes).peekable();
    if rejecting.peek().is_some() && rejecting.all(names_nothing) {
        signals.push(crate::pipeline::ENGINE_ERROR_SIGNAL.into());
    }
    let action = if rejects { Action::Reject } else { merge_verdicts(local, &pieces).action };
    Ok(MergedVerdict { action, signals })
}

/// [`merge`] for a text whose parts may have got different answers: the
/// verdicts of some, `failed` for the others. Nothing may be lost behind a
/// failure that `fail_mode: open` passes: a reject of any part rejects the
/// text; else a failure that open refuses stands, an answer [`merge`] could
/// not use among them; else the first failure
/// ([`deciding_failure`]), and open sends what [`merge`] makes of the answers
/// with an allow for each missing piece: a cut or a name in one part holds,
/// whatever became of the others ([`PartlyJudged::open`]).
pub fn merge_parts(local: &Judgment, verdicts: &RemoteVerdicts<'_>) -> Result<Judgment, PartlyJudged> {
    let mut pieces: Vec<(&str, &HostedVerdict)> = verdicts.pieces.iter().map(|(p, v)| (*p, v)).collect();
    let probes: Vec<(Probe<'_>, &HostedVerdict)> = verdicts.probes.iter().map(|(p, v)| (*p, v)).collect();
    let Some(failed) = verdicts.failed else {
        return merge(local, &pieces, &probes).map_err(PartlyJudged::from);
    };
    let passes = failed.open_passes();
    if pieces.is_empty() && probes.is_empty() {
        return Err(PartlyJudged { error: failed, open: passes.then(|| Arc::new(local.clone())) });
    }
    let allowed: Vec<HostedVerdict> = verdicts.missing.iter().map(|(_, piece)| allowing(piece)).collect();
    // Each at its place: the places grow.
    for ((at, piece), allow) in verdicts.missing.iter().zip(&allowed) {
        pieces.insert(*at, (piece, allow));
    }
    match merge(local, &pieces, &probes) {
        Ok(judged) if judged.action == Action::Reject => Ok(judged),
        Ok(judged) => Err(PartlyJudged { error: failed, open: passes.then(|| Arc::new(judged)) }),
        Err(e) => Err(if passes { e } else { failed }.into()),
    }
}

/// A verdict that allows `piece` as it is.
fn allowing(piece: &str) -> HostedVerdict {
    HostedVerdict {
        action: Action::Allow,
        signals: Vec::new(),
        output_prompt: Some(piece.to_string()),
        map: Default::default(),
        policy_id: String::new(),
        policy_version: String::new(),
        terms_version: 0,
        rule_pack: None,
        judging_version: None,
    }
}

/// The gate's part of a merged judgment whose action is `merged_action` ([`merge`] on these
/// pieces and probes): a reject when the merged judgment rejects (a local reject is never sent,
/// so a piece or a probe did), else the most severe of the pieces' actions; and every verdict's
/// signal names in [`merge_verdicts`]'s order, each once.
pub fn hosted_part(pieces: &[(&str, &HostedVerdict)], probes: &[(Probe<'_>, &HostedVerdict)], merged_action: Action) -> crate::engine::HostedPart {
    let action = if merged_action == Action::Reject {
        Action::Reject
    } else {
        pieces.iter().fold(Action::Allow, |a, (_, v)| most_severe(a, v.action))
    };
    let mut signals: Vec<String> = Vec::new();
    for v in pieces.iter().map(|(_, v)| *v).chain(probes.iter().map(|(_, v)| *v)) {
        for s in &v.signals {
            if !signals.contains(&s.name) {
                signals.push(s.name.clone());
            }
        }
    }
    crate::engine::HostedPart { action, signals }
}

/// The severity ordering: Reject > Redact ≥ Obfuscate > Censor > Allow.
pub fn most_severe(a: Action, b: Action) -> Action {
    let rank = |x: Action| match x {
        Action::Allow => 0,
        Action::Censor => 1,
        Action::Obfuscate => 2,
        Action::Redact => 3,
        Action::Reject => 4,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checks find local placeholders by word run, so a local map must hold placeholders only (the
    /// engine's always do); anything else is refused rather than half-checked.
    #[test]
    fn a_local_key_that_is_no_placeholder_is_invalid() {
        let verdict = HostedVerdict {
            action: Action::Allow,
            signals: Vec::new(),
            output_prompt: Some("use key-1 now".into()),
            map: BTreeMap::new(),
            policy_id: "aam.user".into(),
            policy_version: "1".into(),
            terms_version: 0,
            rule_pack: None,
            judging_version: None,
        };
        let local = |key: &str| Judgment {
            action: Action::Obfuscate,
            signals: Vec::new(),
            output: "use key-1 now".into(),
            map: BTreeMap::from([(key.to_string(), "sk-test-CANARY-0".to_string())]),
            policy_id: "aam.user".into(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: "1".into(),
        };
        assert!(merge(&local("SECRET_1"), &[("use key-1 now", &verdict)], &[]).is_ok());
        assert_eq!(merge(&local("key-1"), &[("use key-1 now", &verdict)], &[]).err(), Some(HostedError::Invalid));
    }
}
