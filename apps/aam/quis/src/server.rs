//! The loopback proxy (docs/aam-plugin.md §8.1).
//!
//! Routes, all under a per-session token (`/<token>/…`): `/anthropic/<path>`
//! → the Anthropic upstream, `/openai/<path>` → the OpenAI upstream,
//! `GET /_quis/health`, `/_quis/check/<port>/<provider>/<path>` → judged the same way, then sent to a
//! stand-in on that port of this computer instead of the upstream (`quis setup`'s test). Transformed endpoints: Anthropic `POST /v1/messages`
//! and `/v1/messages/count_tokens`; OpenAI `POST …/chat/completions` and
//! `POST …/responses`. Everything else passes through untouched, streamed
//! both ways.
//!
//! Only the tool quis was started for may use it (§6): requests whose `Host`
//! is not `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding), requests
//! carrying `Origin` or `Sec-Fetch-Site` (browsers), every `OPTIONS`, and
//! requests without the session token (other local users, port scans) are
//! refused with 403; `access-control-*` headers never reach the client.
//! Otherwise any caller could ask the model to repeat `SECRET_1` and read the
//! restored original.
//!
//! Never logged: bodies, headers (auth headers are forwarded untouched),
//! originals, maps. Logged at debug: endpoint, status, counts, latency.
//!
//! The judged request path itself — read, judge on the blocking pool, forward,
//! restore — is [`judged`], shared with `quis gateway`: access
//! control, routing and the credential policy are each mode's own layer in
//! front of it.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aam_core::asking::{self, Asking, Egress};
use aam_core::pipeline::SignedNote;
use aam_core::providers::{call_policy_with, rejection, restore_response_with, transform_request_with, Restore};
use aam_core::{Endpoint, Outcome, Pipeline, SessionKey, SessionStore, StoreLimits, StreamRewriter};
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{json, Value};

use crate::permits::Permits;

/// Largest request body Quis will judge; larger ones are refused (fail closed).
const MAX_BODY: usize = 64 * 1024 * 1024;

/// Largest non-streaming reply Quis will buffer to restore; larger ones are
/// refused with 502 rather than buffered without bound.
const MAX_REPLY: usize = 64 * 1024 * 1024;

pub const DEFAULT_ANTHROPIC: &str = "https://api.anthropic.com";
pub const DEFAULT_OPENAI: &str = "https://api.openai.com/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
}

#[derive(Debug, Clone)]
pub struct Upstreams {
    pub anthropic: String,
    pub openai: String,
}

impl Default for Upstreams {
    fn default() -> Self {
        Upstreams {
            anthropic: DEFAULT_ANTHROPIC.into(),
            openai: DEFAULT_OPENAI.into(),
        }
    }
}

/// Each route's label: a circuit's `target_endpoint` for a request on it whose upstream isn't a
/// first-party host ([`target_endpoint`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteLabels {
    pub anthropic: Option<String>,
    pub openai: Option<String>,
}

/// The configuration's labels for `upstreams`: each route's own (`upstream.anthropic.provider`,
/// `upstream.openai.provider`), or the shorthand `upstream.provider` for the one upstream that
/// isn't a first-party host. `Err`: the shorthand can't say which upstream it labels (both or
/// neither aren't first-party); a configuration problem, naming the keys.
pub fn route_labels(labels: &crate::config::UpstreamLabels, upstreams: &Upstreams) -> Result<RouteLabels, String> {
    let Some(shorthand) = &labels.provider else {
        return Ok(RouteLabels { anthropic: labels.anthropic.clone(), openai: labels.openai.clone() });
    };
    let outside = |url: &str| target_endpoint(url, None).is_empty();
    match (outside(&upstreams.anthropic), outside(&upstreams.openai)) {
        (true, false) => Ok(RouteLabels { anthropic: Some(shorthand.clone()), openai: None }),
        (false, true) => Ok(RouteLabels { anthropic: None, openai: Some(shorthand.clone()) }),
        (true, true) => Err("upstream.provider labels one upstream, and both of quis's upstreams are hosts other than api.anthropic.com and \
             api.openai.com (ANTHROPIC_BASE_URL, OPENAI_BASE_URL): label each route instead (upstream.anthropic.provider, \
             upstream.openai.provider)"
            .into()),
        (false, false) => Err("upstream.provider labels the upstream that isn't a first-party host, and both of quis's upstreams are \
             api.anthropic.com and api.openai.com: remove it, or label a route (upstream.anthropic.provider, upstream.openai.provider)"
            .into()),
    }
}

/// A fresh session token: 128 bits from the OS, as 32 hex characters.
pub fn new_token() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A token is at least 32 characters of `[A-Za-z0-9_-]`: unguessable and safe
/// in a URL path.
pub fn valid_token(token: &str) -> bool {
    token.len() >= 32 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The key-holder of every loopback session: whoever has the token.
pub const LOCAL_HOLDER: &str = "local";

// Client headers forwarded with a judged OpenAI Responses request whose text is forward-mapped:
// Codex copies its turn metadata (an agent's name included) into this one. The gateway refuses to
// forward them.
use crate::gateway::config::TEXT_HEADERS;

/// The session of requests that carry no usable session header.
pub const DEFAULT_SESSION: &str = "default";

/// The header Claude Code sends on every request: "a unique identifier for the
/// current Claude Code session" (subagents share it).
pub const SESSION_HEADER: &str = "x-claude-code-session-id";

/// The header Codex sends on every request to its backend: its conversation's
/// id (codex-cli 0.148, `session-id`).
pub const CODEX_SESSION_HEADER: &str = "session-id";

/// Which session a request belongs to: Claude Code's session header, else
/// Codex's, when it is 1–128 visible ASCII characters; else the default
/// session. A Codex conversation's key starts with `codex ` (a space, which
/// neither header's value can hold), so the two never share a session. Never
/// logged.
pub fn session_key(headers: &HeaderMap) -> SessionKey {
    let usable = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .filter(|id| (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic()))
    };
    let id = match (usable(SESSION_HEADER), usable(CODEX_SESSION_HEADER)) {
        (Some(id), _) => id.to_string(),
        (None, Some(id)) => format!("codex {id}"),
        (None, None) => DEFAULT_SESSION.to_string(),
    };
    SessionKey::new(LOCAL_HOLDER, id)
}

/// What the shared judged path needs, whichever mode serves it: the upstream
/// client, the session store and the judging permits.
pub struct Judging {
    pub client: reqwest::Client,
    pub sessions: Arc<SessionStore>,
    /// Judging runs on the blocking pool, at most this many at once, shared
    /// fairly between holders.
    pub permits: Permits,
    /// How long a request may wait for a permit (or in-flight budget) before
    /// it is answered 503 (`None`: it waits).
    pub queue_timeout: Option<Duration>,
    /// Largest request body read; larger ones get 413, from `Content-Length`
    /// before anything is read.
    pub max_body: usize,
    /// Bounds checked on the raw body before it is parsed (`None`: serde's own).
    pub json_limits: Option<JsonLimits>,
    /// Every request's in-flight bytes together (see [`Budget`]).
    pub inflight: Option<Budget>,
    /// How long a request body may stall (no bytes at all); then 408.
    pub body_timeout: Option<Duration>,
    /// How long a whole request body may take to arrive; then 408.
    pub upload_timeout: Option<Duration>,
    /// Whether Codex's ChatGPT apps are known to be off (`quis proxy --codex-apps-off`): its tool
    /// search and deferred-tools note then come from local MCP servers and don't hold back
    /// code-mode exec.
    pub codex_apps: CodexApps,
    /// Whether a person is asked before a real password or key goes into a call of Codex's that can send it off this
    /// computer (`egress_guard`). The gateway leaves it off: it serves programs, not a person's Codex.
    pub egress: Egress,
}

/// What the proxy knows about Codex's ChatGPT apps.
#[derive(Debug, Clone, Default)]
pub enum CodexApps {
    /// Nothing: they may be on (Codex's default).
    #[default]
    Unknown,
    /// Off, on the setup's word alone (`--codex-apps-off`).
    Off,
    /// Off while Codex's config says so (`--codex-apps-off --codex-config <path>`).
    OffWhileConfigSays(Arc<crate::codex_config::AppsWatch>),
}

impl CodexApps {
    /// Whether apps are known off now.
    pub fn known_off(&self) -> bool {
        match self {
            CodexApps::Unknown => false,
            CodexApps::Off => true,
            CodexApps::OffWhileConfigSays(watch) => watch.known_off(),
        }
    }
}

impl Judging {
    /// Permits sized to the cores; no queue timeout, no in-flight budget.
    pub fn new(client: reqwest::Client, sessions: Arc<SessionStore>) -> Self {
        let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
        Judging {
            client,
            sessions,
            permits: Permits::new(cores, cores),
            queue_timeout: None,
            max_body: MAX_BODY,
            json_limits: None,
            inflight: None,
            body_timeout: None,
            upload_timeout: None,
            codex_apps: CodexApps::Unknown,
            egress: Egress::Off,
        }
    }
}

/// Caps on a request body's JSON structure, checked before it is parsed: a
/// parsed value can take many times the bytes it came from (`1,` takes ×36,
/// `[{},{},…]` ×24).
#[derive(Debug, Clone, Copy)]
pub struct JsonLimits {
    /// Values of every kind: scalars, strings (object keys included),
    /// objects and arrays.
    pub values: usize,
    /// Objects and arrays together.
    pub containers: usize,
    pub depth: usize,
}

/// Why a body's structure is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonShape {
    TooManyValues,
    TooManyContainers,
    TooDeep,
}

/// What a body holds, as counted by [`JsonScan`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JsonCounts {
    pub values: usize,
    pub containers: usize,
}

/// Resident bytes `serde_json` (`preserve_order`, and `arbitrary_precision`, which quis's
/// dependency graph turns on: a number keeps its digits in a string) takes per parsed value.
/// Measured on 32 MiB bodies: 72 a number, `true` or empty container, 88 a one-letter string
/// (longer strings' bytes are in [`INFLIGHT_FACTOR`]); with `arbitrary_precision`, 75.5 for `true`
/// and up to 91.5 for a number of eight characters (`-0.5e-12`; `tests/parse_bytes.rs`, a counting
/// allocator, quis's own build). Charged at 96.
pub const PARSED_VALUE_BYTES: usize = 96;

/// Resident bytes per object or array on top of its values: a non-empty one
/// allocates room for several (measured: `[1]` 394 bytes, `{"k":1}` 459, for
/// 2 and 3 values).
pub const PARSED_CONTAINER_BYTES: usize = 320;

impl JsonCounts {
    /// What parsing these values takes beyond the body's own bytes.
    pub fn parse_bytes(self) -> usize {
        self.values
            .saturating_mul(PARSED_VALUE_BYTES)
            .saturating_add(self.containers.saturating_mul(PARSED_CONTAINER_BYTES))
    }
}

/// Counts a body's values, containers and nesting (outside strings) as its
/// bytes arrive, stopping at the first cap exceeded. Not a validator: the
/// parser runs afterwards.
#[derive(Debug)]
pub struct JsonScan {
    limits: JsonLimits,
    counts: JsonCounts,
    depth: usize,
    in_string: bool,
    escaped: bool,
    /// Inside a number, `true`, `false` or `null`.
    in_bare: bool,
    failed: Option<JsonShape>,
}

impl JsonScan {
    pub fn new(limits: JsonLimits) -> Self {
        JsonScan {
            limits,
            counts: JsonCounts::default(),
            depth: 0,
            in_string: false,
            escaped: false,
            in_bare: false,
            failed: None,
        }
    }

    /// Scan the next bytes; once a cap is exceeded, that stays the answer.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), JsonShape> {
        if let Some(shape) = self.failed {
            return Err(shape);
        }
        for &b in bytes {
            if self.in_string {
                match (self.escaped, b) {
                    (true, _) => self.escaped = false,
                    (false, b'\\') => self.escaped = true,
                    (false, b'"') => self.in_string = false,
                    _ => {}
                }
                continue;
            }
            let value = match b {
                b'"' => {
                    self.in_string = true;
                    true
                }
                b'{' | b'[' => {
                    self.counts.containers += 1;
                    self.depth += 1;
                    if self.counts.containers > self.limits.containers {
                        return self.fail(JsonShape::TooManyContainers);
                    }
                    if self.depth > self.limits.depth {
                        return self.fail(JsonShape::TooDeep);
                    }
                    true
                }
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    false
                }
                b',' | b':' | b' ' | b'\t' | b'\n' | b'\r' => false,
                // A scalar's first byte starts a value; the rest of it does not.
                _ => !self.in_bare,
            };
            self.in_bare = !matches!(b, b'"' | b'{' | b'[' | b'}' | b']' | b',' | b':' | b' ' | b'\t' | b'\n' | b'\r');
            if value {
                self.counts.values += 1;
                if self.counts.values > self.limits.values {
                    return self.fail(JsonShape::TooManyValues);
                }
            }
        }
        Ok(())
    }

    fn fail(&mut self, shape: JsonShape) -> Result<(), JsonShape> {
        self.failed = Some(shape);
        Err(shape)
    }

    /// The counts so far, or the cap exceeded.
    pub fn result(&self) -> Result<JsonCounts, JsonShape> {
        self.failed.map_or(Ok(self.counts), Err)
    }
}

/// [`JsonScan`] over a whole body.
pub fn check_json(bytes: &[u8], limits: JsonLimits) -> Result<JsonCounts, JsonShape> {
    let mut scan = JsonScan::new(limits);
    scan.feed(bytes)?;
    scan.result()
}

/// An in-flight byte budget: a weighted semaphore in KiB. A request takes
/// [`INFLIGHT_FACTOR`] × its declared length (the raw body, its strings once
/// parsed, the judged copy sent upstream) before its body is read, then what
/// its parse will take ([`JsonCounts::parse_bytes`]) before it is parsed, and
/// gives both back when the judged body has gone upstream.
#[derive(Clone)]
pub struct Budget {
    semaphore: Arc<tokio::sync::Semaphore>,
    kib: u32,
}

/// The weight of a body: this many times its bytes.
pub const INFLIGHT_FACTOR: usize = 4;

impl Budget {
    pub fn new(bytes: usize) -> Self {
        let kib = u32::try_from(bytes / 1024).unwrap_or(u32::MAX).clamp(1, (tokio::sync::Semaphore::MAX_PERMITS >> 1) as u32);
        Budget {
            semaphore: Arc::new(tokio::sync::Semaphore::new(kib as usize)),
            kib,
        }
    }

    /// The weight, in KiB, of a body of `bytes`, never more than the budget.
    fn weight(&self, bytes: usize) -> u32 {
        let kib = bytes.saturating_mul(INFLIGHT_FACTOR).div_ceil(1024);
        u32::try_from(kib).unwrap_or(u32::MAX).clamp(1, self.kib)
    }

    async fn take(&self, bytes: usize) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.semaphore.clone().acquire_many_owned(self.weight(bytes)).await.ok()
    }

    /// The KiB to take on top of a body's weight for `parse` more bytes, or
    /// `None` when the two together could never fit this budget.
    fn more(&self, body: usize, parse: usize) -> Option<u32> {
        let more = u32::try_from(parse.div_ceil(1024)).ok()?;
        (u64::from(self.weight(body)) + u64::from(more) <= u64::from(self.kib)).then_some(more)
    }

    /// Whether a request holds this budget (or a part of it).
    pub fn in_use(&self) -> bool {
        Arc::strong_count(&self.semaphore) > 1
    }

    /// The bytes requests hold now (whole KiB).
    pub fn held_bytes(&self) -> usize {
        (self.kib as usize - self.semaphore.available_permits().min(self.kib as usize)) * 1024
    }
}

pub struct ProxyState {
    /// One session per Claude Code session (§2.5): maps, judgment cache and
    /// taint are never shared between them.
    pub sessions: Arc<SessionStore>,
    pub upstreams: Upstreams,
    /// Each route's label, when its upstream isn't a first-party host.
    labels: RouteLabels,
    judging: Judging,
    /// The loopback port the proxy listens on; `Host` must name it.
    port: u16,
    /// The per-session token every path starts with. Never logged.
    token: String,
    /// Set when the configuration is invalid (§6): judged endpoints get a
    /// `config.invalid` reply listing these problems; nothing is judged or sent.
    blocked: Option<Arc<Vec<String>>>,
}

impl ProxyState {
    /// `port` is the bound listener's; `token` comes from [`new_token`] (or a
    /// user-supplied value that passed [`valid_token`]).
    pub fn new(
        sessions: Arc<SessionStore>,
        upstreams: Upstreams,
        port: u16,
        token: String,
    ) -> Result<Self, reqwest::Error> {
        assert!(valid_token(&token), "session token too short or not URL-safe");
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(30));
        for cert in extra_roots() {
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build()?;
        Ok(ProxyState {
            judging: Judging::new(client, sessions.clone()),
            sessions,
            upstreams,
            labels: RouteLabels::default(),
            port,
            token,
            blocked: None,
        })
    }

    /// What the proxy knows about Codex's ChatGPT apps ([`Judging::codex_apps`]).
    pub fn with_codex_apps(mut self, apps: CodexApps) -> Self {
        self.judging.codex_apps = apps;
        self
    }

    /// `egress_guard` ([`Judging::egress`]).
    pub fn with_egress(mut self, egress: Egress) -> Self {
        self.judging.egress = egress;
        self
    }

    /// Each route's label ([`route_labels`]).
    pub fn with_labels(mut self, labels: RouteLabels) -> Self {
        self.labels = labels;
        self
    }

    /// At most `n` judgments at once (default: the cores).
    pub fn with_judging_limit(mut self, n: usize) -> Self {
        self.judging.permits = Permits::new(n, n);
        self
    }

    /// A store of sessions like `template` (engine and config), with `limits`.
    pub fn store(template: &Pipeline, limits: StoreLimits) -> Arc<SessionStore> {
        Arc::new(SessionStore::new(template.new_session(), limits))
    }

    /// [`ProxyState::store`] whose sessions remember what they judged across restarts, each in
    /// its conversation's judgment memory ([`crate::memory::for_session`]): Codex conversations
    /// by `session-id`, Claude Code sessions by their header, never the `default` session.
    /// `memory` is `None` when it is off.
    ///
    /// What they do is counted when this process records it ([`crate::activity`]).
    pub fn store_with_memory(template: &Pipeline, limits: StoreLimits, memory: Option<Arc<aam_core::memory::Memory>>) -> Arc<SessionStore> {
        let store = SessionStore::new(template.new_session(), limits).with_tally(Arc::new(crate::activity::for_session));
        Arc::new(match memory {
            Some(m) => store.with_memory(Arc::new(move |key: &aam_core::SessionKey| crate::memory::for_session(&m, key))),
            None => store,
        })
    }

    /// A proxy for an invalid configuration: it judges nothing and answers
    /// every judged endpoint with a `config.invalid` reply listing `problems`
    /// (fields and locations, never values). It never falls back to defaults.
    pub fn blocked(upstreams: Upstreams, port: u16, token: String, problems: Vec<String>) -> Result<Self, reqwest::Error> {
        let mut state = Self::new(idle_store(), upstreams, port, token)?;
        state.blocked = Some(Arc::new(problems));
        Ok(state)
    }

    /// Why nothing can be judged now, if nothing can: the configuration (until quis starts again), or the team's guardrails
    /// (until they are back).
    fn problems(&self) -> Option<Arc<Vec<String>>> {
        self.blocked.clone().or_else(|| crate::team::refusing().map(|why| Arc::new(vec![why.into()])))
    }

    /// `http://127.0.0.1:<port>/<token>`: the prefix of every route.
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/{}", self.port, self.token)
    }

    /// Base URLs for a client: (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`).
    pub fn child_base_urls(&self) -> (String, String) {
        let base = self.base_url();
        (format!("{base}/anthropic"), format!("{base}/openai"))
    }

    /// Why a request is refused before routing, if it is (§6).
    fn refusal(&self, req: &Request<Body>) -> Option<&'static str> {
        if req.method() == Method::OPTIONS {
            return Some("preflight");
        }
        let headers = req.headers();
        if headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site") {
            return Some("browser");
        }
        let host_ok = headers.get(header::HOST).and_then(|h| h.to_str().ok()).is_some_and(|host| {
            let (name, port) = host.rsplit_once(':').unwrap_or((host, ""));
            port.parse::<u16>().ok() == Some(self.port)
                && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost"))
        });
        if !host_ok {
            return Some("host");
        }
        None
    }

    /// The path after `/<token>`, if the path starts with the token as a whole
    /// segment. Compared in constant time.
    fn strip_token<'p>(&self, path: &'p str) -> Option<&'p str> {
        let rest = path.strip_prefix('/')?;
        let (segment, tail) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let a = segment.as_bytes();
        let b = self.token.as_bytes();
        let diff = a.iter().zip(b).fold(a.len() ^ b.len(), |acc, (x, y)| acc | usize::from(x ^ y));
        (diff == 0).then_some(tail)
    }
}

/// The SHA-256 of the program this process runs, as `GET /_quis/health` names it: another than the
/// installed quis's is a service that was not restarted after an update. Read once, when first asked or
/// when the proxy starts ([`serve`]), before an update can put another file in its place.
pub fn build() -> &'static str {
    static BUILD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BUILD.get_or_init(|| {
        let program = std::env::current_exe().and_then(std::fs::read);
        program.map(|b| crate::sealed::hex(ring::digest::digest(&ring::digest::SHA256, &b).as_ref())).unwrap_or_default()
    })
}

/// The digest of the settings this process judges by ([`started_with`]), as `GET /_quis/health` names it:
/// another than the settings of now is a service that was not started again since they changed.
static SETTINGS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Note the settings of now, before they are read: a change in between then counts as one.
pub fn started_with(settings: String) {
    let _ = SETTINGS.set(settings);
}

/// A check's path (`/_quis/check/<port>/<provider>/…`): the stand-in's port, and the rest. A stand-in is
/// a port of this computer and nothing else, so a check can send nothing anywhere else.
fn split_check(path: &str) -> Option<(u16, &str)> {
    let rest = path.strip_prefix("/_quis/check/")?;
    let (port, _) = rest.split_once('/')?;
    let number = port.bytes().all(|b| b.is_ascii_digit()).then(|| port.parse::<u16>().ok()).flatten().filter(|p| *p != 0)?;
    Some((number, &rest[port.len()..]))
}

/// A store that is never used to judge, for a blocked mode: it only keeps
/// the (empty) stats.
pub fn idle_store() -> Arc<SessionStore> {
    let idle = aam_core::Engine::new(&aam_core::EngineConfig::default()).expect("built-in policies load");
    let pipeline = Pipeline::new(idle, aam_core::PipelineConfig::default());
    ProxyState::store(&pipeline, StoreLimits::default())
}

/// Trust roots beyond the bundled Mozilla set, for networks with TLS
/// inspection: the PEM bundles named by `SSL_CERT_FILE` and
/// `NODE_EXTRA_CA_CERTS`, and the PEM files in the directory `SSL_CERT_DIR`
/// names (what Claude Code and Codex users behind such proxies already set;
/// `quis setup` carries all three into the service). One that cannot be used
/// is ignored with a warning naming the variable. The OS keychain is not read:
/// on macOS that costs ~2 s at every start.
pub(crate) fn extra_roots() -> Vec<reqwest::Certificate> {
    let mut out = Vec::new();
    for var in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "SSL_CERT_DIR"] {
        let Some(path) = std::env::var_os(var).filter(|p| !p.is_empty()) else {
            continue;
        };
        let certs = if var == "SSL_CERT_DIR" {
            cert_dir(Path::new(&path)).map_err(drop)
        } else {
            std::fs::read(&path).map_err(drop).and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).map_err(drop))
        };
        match certs {
            Ok(certs) => out.extend(certs),
            Err(()) => tracing::warn!(var, "could not load the CA bundle it names; ignoring it"),
        }
    }
    out
}

/// At most this many files of `SSL_CERT_DIR` are read, each at most
/// [`CERT_DIR_FILE_BYTES`].
const CERT_DIR_FILES: usize = 1000;
const CERT_DIR_FILE_BYTES: u64 = 1 << 20;

/// The certificates in the PEM files of `dir`, as OpenSSL's `SSL_CERT_DIR`
/// holds them (`c_rehash`): regular files and symlinks to files, not
/// subdirectories. A file that is too large, does not parse as PEM, or holds
/// a certificate rustls would refuse is skipped; at most [`CERT_DIR_FILES`]
/// files are read. `Err`: the directory cannot be listed.
fn cert_dir(dir: &Path) -> std::io::Result<Vec<reqwest::Certificate>> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut out = Vec::new();
    let (mut files, mut skipped, mut over) = (0usize, 0usize, false);
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        // Follows a symlink: a link to a file counts as the file.
        let Ok(meta) = std::fs::metadata(entry.path()) else { continue };
        if !meta.is_file() {
            continue;
        }
        if files == CERT_DIR_FILES {
            over = true;
            break;
        }
        files += 1;
        let read = || -> Option<Vec<reqwest::Certificate>> {
            use std::io::Read;
            if meta.len() > CERT_DIR_FILE_BYTES {
                return None;
            }
            let mut pem = Vec::new();
            std::fs::File::open(entry.path()).ok()?.take(CERT_DIR_FILE_BYTES + 1).read_to_end(&mut pem).ok()?;
            if pem.len() as u64 > CERT_DIR_FILE_BYTES {
                return None;
            }
            let ders = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>().ok()?;
            // What the client builder will check: a certificate it refuses
            // would stop the client from being built at all.
            let mut probe = rustls::RootCertStore::empty();
            ders.iter()
                .map(|der| {
                    probe.add(der.clone()).ok()?;
                    reqwest::Certificate::from_der(der).ok()
                })
                .collect()
        };
        match read() {
            Some(certs) => out.extend(certs),
            None => skipped += 1,
        }
    }
    if skipped > 0 {
        tracing::warn!(var = "SSL_CERT_DIR", skipped, "skipped files that are not PEM certificates of at most 1 MiB");
    }
    if over {
        tracing::warn!(var = "SSL_CERT_DIR", "holds more than {CERT_DIR_FILES} files; the rest are ignored");
    }
    Ok(out)
}

pub fn router(state: Arc<ProxyState>) -> axum::Router {
    axum::Router::new().fallback(handle).with_state(state)
}

/// How long an answer that still runs may go on once the proxy is told to stop: an update starts the next one
/// only when this one is gone, and until then the tool reaches no model.
const LAST_ANSWERS: std::time::Duration = std::time::Duration::from_secs(3);

/// Serve until `shutdown` resolves, and then the answers that still run, for [`LAST_ANSWERS`] at most.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<ProxyState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    std::thread::spawn(build);
    let (stopping, told) = tokio::sync::oneshot::channel();
    let answers = axum::serve(listener, router(state)).with_graceful_shutdown(async move {
        shutdown.await;
        let _ = stopping.send(());
    });
    let too_long = async {
        match told.await {
            Ok(()) => tokio::time::sleep(LAST_ANSWERS).await,
            // It ended by itself: the other branch says how.
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        ended = answers => ended,
        () = too_long => Ok(()),
    }
}

/// What the proxy does with a request.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// Judge the request and restore the reply.
    Transform(Endpoint),
    /// Not on the allowlist: refused rather than forwarded unjudged (§8.1).
    Refuse,
    /// A known content-free read (model lists): streamed through untouched.
    Pass,
}

/// A path quis can match exactly: starts with `/`, no empty, `.` or `..`
/// segments (so no trailing slash or `//`), no percent-encoding or backslash.
/// Anything else is refused, whatever an upstream would make of it.
pub(crate) fn normalised(rest: &str) -> bool {
    rest.strip_prefix('/').is_some_and(|tail| {
        !rest.contains(['%', '\\'])
            && tail.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    })
}

/// The routing allowlist (§8.1): the judged endpoints, plus `GET` of the model
/// list and of one model (no prompt content goes up; the reply is metadata).
/// Every other request is refused: legacy completions, embeddings, batches,
/// files, conversations, threads, stored responses, Azure-style deployment
/// paths, and any non-normalised path.
fn classify(provider: Provider, method: &Method, rest: &str) -> Route {
    if !normalised(rest) {
        return Route::Refuse;
    }
    let is_model = |p: &str, prefix: &str| {
        p == prefix || p.strip_prefix(prefix).and_then(|t| t.strip_prefix('/')).is_some_and(|id| !id.contains('/'))
    };
    match provider {
        Provider::Anthropic => match (method, rest) {
            (&Method::POST, "/v1/messages") => Route::Transform(Endpoint::AnthropicMessages),
            (&Method::POST, "/v1/messages/count_tokens") => Route::Transform(Endpoint::AnthropicCountTokens),
            (&Method::GET, p) if is_model(p, "/v1/models") => Route::Pass,
            _ => Route::Refuse,
        },
        Provider::OpenAi => {
            // The child's base URL stands for the upstream's (which usually
            // ends in /v1); accept an explicit /v1 too.
            let p = rest.strip_prefix("/v1").filter(|t| t.starts_with('/')).unwrap_or(rest);
            match (method, p) {
                (&Method::POST, "/chat/completions") => Route::Transform(Endpoint::OpenAiChat),
                (&Method::POST, "/responses") => Route::Transform(Endpoint::OpenAiResponses),
                (&Method::GET, p) if is_model(p, "/models") => Route::Pass,
                _ => Route::Refuse,
            }
        }
    }
}

/// A WebSocket upgrade of the Responses route (`GET [/v1]/responses` with `Upgrade: websocket`).
fn websocket_to_responses(method: &Method, rest: &str, headers: &HeaderMap) -> bool {
    let path = rest.strip_prefix("/v1").filter(|t| t.starts_with('/')).unwrap_or(rest);
    method == Method::GET
        && path == "/responses"
        && headers
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|p| p.trim().eq_ignore_ascii_case("websocket")))
}

fn split_route(path: &str) -> Option<(Provider, &str)> {
    for (prefix, provider) in [("/anthropic", Provider::Anthropic), ("/openai", Provider::OpenAi)] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                return Some((provider, rest));
            }
        }
    }
    None
}

async fn handle(State(state): State<Arc<ProxyState>>, req: Request<Body>) -> Response<Body> {
    let started = Instant::now();
    if let Some(why) = state.refusal(&req) {
        tracing::warn!(why, "request refused: quis serves only the process it was started for");
        return forbidden();
    }
    let Some(path) = state.strip_token(req.uri().path()).map(str::to_string) else {
        tracing::warn!(why = "token", "request refused: quis serves only the process it was started for");
        return forbidden();
    };
    if path == "/_quis/health" {
        return json_response(
            StatusCode::OK,
            &json!({"quis": "ok", "version": env!("CARGO_PKG_VERSION"), "build": build(), "settings": SETTINGS.get(), "put_in": true, "homepage": "https://archangelmichael.app"}),
        );
    }
    if path == "/_quis/put-in" && req.method() == Method::POST {
        return put_in(&state, req).await;
    }
    if path == "/_quis/carried" && req.method() == Method::POST {
        return carried(&state, req).await;
    }
    let check = split_check(&path);
    crate::team::follow::used();
    let Some((provider, rest)) = split_route(check.map_or(path.as_str(), |(_, rest)| rest)) else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": {"type": "quis_error",
                "message": "quis: unknown route; point ANTHROPIC_BASE_URL at /anthropic and OPENAI_BASE_URL at /openai"}}),
        );
    };
    let (base, label) = match provider {
        Provider::Anthropic => (&state.upstreams.anthropic, &state.labels.anthropic),
        Provider::OpenAi => (&state.upstreams.openai, &state.labels.openai),
    };
    let mut target = format!("{}{}", base.trim_end_matches('/'), rest);
    if let Some(q) = req.uri().query() {
        target.push('?');
        target.push_str(q);
    }
    // A check (`quis setup`, `quis status --test`) is judged as the same request would be, for the same
    // upstream; only then does it go to the stand-in. It belongs to no conversation, so nothing of it is
    // remembered, or counted as the person's (`crate::activity::tool_of`).
    let key = if check.is_some() { session_key(&HeaderMap::new()) } else { session_key(req.headers()) };
    let mut label = label.clone();
    if let Some((port, _)) = check {
        label = Some(target_endpoint(&target, label.as_deref())).filter(|l| !l.is_empty());
        target = format!("http://127.0.0.1:{port}{}", &target[base.trim_end_matches('/').len()..]);
    }
    let response = match classify(provider, req.method(), rest) {
        Route::Transform(endpoint) => match state.problems() {
            Some(problems) => {
                if endpoint != Endpoint::AnthropicCountTokens {
                    crate::activity::not_judged(&key, Some(aam_core::pipeline::CONFIG_INVALID_SIGNAL));
                }
                config_invalid(provider, endpoint, req, &problems, BodyRead::default()).await
            }
            None => {
                let exchange = Exchange {
                    provider,
                    endpoint,
                    target,
                    key: key.clone(),
                    inspect: None,
                    budget: None,
                    upstream_headers: None,
                    holder: None,
                    upstream_provider: label,
                };
                let judged = judged(&state.judging, exchange, req).await;
                if matches!(judged.report.verdict, "refused" | "error") && endpoint != Endpoint::AnthropicCountTokens {
                    crate::activity::not_judged(&key, None);
                }
                judged.response
            }
        },
        // A content-free read carries no body; one that does is not content-free.
        Route::Pass if has_body(req.headers()) => {
            tracing::warn!(provider = ?provider, "read with a request body refused");
            error_response(provider, StatusCode::FORBIDDEN, "quis: a model-list request must not carry a body")
        }
        Route::Pass => passthrough(&state.judging.client, provider, target, req, &forward_headers).await,
        // Codex asks for Responses over a WebSocket first; quis carries none. 426 is the answer on
        // which it falls back to HTTPS at once (any other status costs it five retries): still a
        // refusal, nothing is forwarded.
        Route::Refuse if provider == Provider::OpenAi && websocket_to_responses(req.method(), rest, req.headers()) => {
            tracing::debug!("WebSocket upgrade refused (426); the client falls back to HTTPS");
            error_response(
                provider,
                StatusCode::UPGRADE_REQUIRED,
                "quis: WebSockets are not carried; send Responses requests as plain HTTP requests",
            )
        }
        Route::Refuse => {
            tracing::warn!(provider = ?provider, "request not on the routing allowlist; refused");
            error_response(
                provider,
                StatusCode::FORBIDDEN,
                "quis: this endpoint is not one quis can check, so it is refused rather than sent unchecked",
            )
        }
    };
    tracing::debug!(
        provider = ?provider,
        status = response.status().as_u16(),
        micros = started.elapsed().as_micros() as u64,
        "request proxied (headers sent)"
    );
    response
}

/// What the plugin's hook asks before a call runs ([`crate::put_in`]).
async fn put_in(state: &ProxyState, req: Request<Body>) -> Response<Body> {
    let body = axum::body::to_bytes(req.into_body(), 4096).await.unwrap_or_default();
    let put = |session: &str, id: &str| {
        let session = state.sessions.get(&SessionKey::new(LOCAL_HOLDER, session));
        // No session: this quis gave it nothing.
        session.map_or(aam_core::asking::put::Put::Secrets { n: 0, allowed: false, hidden: false }, |s| s.put_into(id))
    };
    match crate::put_in::proxy_answer(&state.token, &body, put) {
        Some(answer) => json_response(StatusCode::OK, &answer),
        None => json_response(StatusCode::BAD_REQUEST, &json!({"error": {"type": "quis_error", "message": "quis: no such question"}})),
    }
}

/// What the plugin's hook asks of what it found that a call takes with it ([`crate::put_in`]).
async fn carried(state: &ProxyState, req: Request<Body>) -> Response<Body> {
    // Text in JSON can be six times as long.
    let body = axum::body::to_bytes(req.into_body(), 8 * crate::put_in::MAX_SCRIPTS).await.unwrap_or_default();
    let said = |session: &str, id: &str, found: &aam_core::asking::put::Found| {
        let session = state.sessions.get(&SessionKey::new(LOCAL_HOLDER, session))?;
        session.put_in().carried(id, found, &session.answers())
    };
    match crate::put_in::proxy_carried_answer(&state.token, &body, said) {
        Some(answer) => json_response(StatusCode::OK, &answer),
        None => json_response(StatusCode::BAD_REQUEST, &json!({"error": {"type": "quis_error", "message": "quis: no such question"}})),
    }
}

/// How much of a blocked request's body is read to shape the reply, and for
/// how long.
pub(crate) struct BodyRead {
    pub cap: usize,
    pub timeout: Option<Duration>,
}

impl Default for BodyRead {
    /// The loopback proxy's: its one caller is trusted.
    fn default() -> Self {
        BodyRead {
            cap: MAX_BODY,
            timeout: None,
        }
    }
}

/// The reply to a judged endpoint while the configuration is invalid: a
/// synthesized assistant reply in the provider's format (streamed if asked
/// for) with signal `config.invalid`; `count_tokens` gets a 403 error.
pub(crate) async fn config_invalid(
    provider: Provider,
    endpoint: Endpoint,
    req: Request<Body>,
    problems: &[String],
    read: BodyRead,
) -> Response<Body> {
    tracing::warn!(endpoint = endpoint.name(), problems = problems.len(), "configuration invalid; request blocked");
    let text = crate::team::says::invalid_text(problems);
    if endpoint == Endpoint::AnthropicCountTokens {
        return error_response(provider, StatusCode::FORBIDDEN, &text);
    }
    // Only `model` and `stream` are read, to shape the reply: from a body of
    // at most `read.cap` bytes (a larger one is not read), within `read.timeout`.
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let bytes = if declared.is_some_and(|n| n > read.cap as u64) {
        None
    } else {
        let body = axum::body::to_bytes(req.into_body(), read.cap);
        match read.timeout {
            None => body.await.ok(),
            Some(t) => tokio::time::timeout(t, body).await.ok().and_then(Result::ok),
        }
    };
    let request = bytes
        .and_then(|b| crate::json_text::read(&b))
        .map_or(Value::Null, |read| read.value);
    let (content_type, body) = aam_core::providers::synthesized_reply(endpoint, &request, &text);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header("x-quis-verdict", "config-invalid")
        .body(Body::from(body))
        .unwrap_or_else(|_| internal_error(provider))
}

pub(crate) fn has_body(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.to_str().ok().and_then(|n| n.trim().parse::<u64>().ok()) != Some(0))
}

/// Stream a content-free read through untouched, with the headers `headers`
/// makes of the client's (the mode's credential policy; `false`: not
/// transformed).
pub(crate) async fn passthrough(
    client: &reqwest::Client,
    provider: Provider,
    target: String,
    req: Request<Body>,
    headers: &(dyn Fn(&HeaderMap, bool) -> HeaderMap + Sync),
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let upstream = client
        .request(parts.method, &target)
        .headers(headers(&parts.headers, false))
        .body(reqwest::Body::wrap_stream(body.into_data_stream()))
        .send()
        .await;
    match upstream {
        Ok(resp) => {
            let mut builder = Response::builder().status(resp.status());
            copy_response_headers(resp.headers(), builder.headers_mut().expect("fresh builder"), false);
            builder
                .body(Body::from_stream(resp.bytes_stream()))
                .unwrap_or_else(|_| internal_error(provider))
        }
        Err(e) => upstream_error(provider, &e),
    }
}

/// A body check a mode runs on the parsed request before it is judged: a
/// response refuses the request (nothing is judged or sent).
pub type Inspect<'a> = &'a (dyn Fn(&Value) -> Option<Response<Body>> + Send + Sync);

/// One judged request, as its mode routed it.
pub struct Exchange<'a> {
    pub provider: Provider,
    pub endpoint: Endpoint,
    /// The upstream URL, query included.
    pub target: String,
    /// The session the request belongs to (§2.5).
    pub key: SessionKey,
    pub inspect: Option<Inspect<'a>>,
    /// The caller's own in-flight budget (a gateway principal's), taken
    /// before the total one.
    pub budget: Option<Budget>,
    /// The headers the upstream gets, when the mode decides them (the
    /// gateway's allowlist); `None`: the client's own. The judged path's own
    /// checks (`content-length`, `content-encoding`) always read the client's.
    pub upstream_headers: Option<HeaderMap>,
    /// Who the judging permit is for (a gateway principal), for its fair
    /// share ([`Permits`]); `None`: the one local holder.
    pub holder: Option<Arc<str>>,
    /// The label the configuration gives this upstream when it isn't a first-party host (the
    /// route's, [`route_labels`], or the gateway's `upstream.provider`); `None`: unknown.
    pub upstream_provider: Option<String>,
}

/// A circuit's `target_endpoint` for a request quis forwards to `target_url`: `anthropic` or
/// `openai` for their own API hosts (`https://api.anthropic.com`, `https://api.openai.com`),
/// whatever `label` says; else `label`, the route's configured label; else `""`, unknown,
/// treated as outside the owner's control. The request can't write it: its `model` never decides
/// where it goes. The URL is read by the parser the request is sent with (`reqwest::Url`), so
/// every spelling that reaches a first-party host (a trailing dot, an escape, a user, case,
/// fullwidth letters, backslashes, spaces) is that host.
pub fn target_endpoint(target_url: &str, label: Option<&str>) -> String {
    let url = reqwest::Url::parse(target_url).ok().filter(|u| u.scheme() == "https");
    let host = url.as_ref().and_then(|u| u.host_str()).map(|h| h.trim_end_matches('.'));
    match host {
        Some("api.anthropic.com") => "anthropic".into(),
        Some("api.openai.com") => "openai".into(),
        _ => label.filter(|l| aam_core::circuit::model::endpoint_label_ok(l)).unwrap_or_default().to_string(),
    }
}

/// What became of a judged request, for the mode's log line: counts and
/// signal names only.
#[derive(Debug, Default)]
pub struct Report {
    /// `forwarded`, `rejected`, `refused` (before judging), `busy` (no permit
    /// in time) or `error`.
    pub verdict: &'static str,
    /// Placeholders sent in this request.
    pub placeholders: usize,
    /// Their categories (`SECRET`, `EMAIL`, …), sorted, each once.
    pub categories: Vec<String>,
    pub judge_micros: u64,
    /// The signals of a rejection.
    pub signals: Vec<String>,
    /// Signed blocks quis would change, forwarded unchanged (the gateway
    /// logs each).
    pub signed: Vec<SignedNote>,
}

pub struct Judged {
    pub response: Response<Body>,
    pub report: Report,
}

impl Judged {
    fn early(response: Response<Body>, verdict: &'static str) -> Self {
        Judged {
            response,
            report: Report {
                verdict,
                ..Report::default()
            },
        }
    }
}

/// `fut`, unless `deadline` passes first (`None`).
async fn until<F: std::future::Future>(deadline: Option<tokio::time::Instant>, fut: F) -> Option<F::Output> {
    match deadline {
        None => Some(fut.await),
        Some(d) => tokio::time::timeout_at(d, fut).await.ok(),
    }
}

/// How long a client is asked to wait when no judging permit came in time
/// (integer seconds, as Claude Code reads `retry-after`).
pub const BUSY_RETRY_AFTER_SECS: u64 = 2;

/// Which Codex sent a request, as its headers say (codex-rs `client.rs`, 0.148): a thread that another one started names
/// itself or its parent, and `codex exec` names itself the originator.
fn codex_client(headers: &HeaderMap, egress: Egress) -> asking::Client {
    asking::Client {
        egress,
        subagent: headers.contains_key("x-openai-subagent") || headers.contains_key("x-codex-parent-thread-id"),
        unattended: headers.get("originator").is_some_and(|v| v.as_bytes().starts_with(b"codex_exec")),
    }
}

/// The shared judged path: read the body (fail closed on a
/// compressed or oversized one), run the mode's inspection, judge on the
/// blocking pool in the request's session, forward with `req`'s headers (the
/// mode has already applied its credential policy), restore the reply. A
/// rejection never calls upstream; upstream errors pass through unchanged.
pub async fn judged(core: &Judging, exchange: Exchange<'_>, req: Request<Body>) -> Judged {
    let Exchange {
        provider,
        endpoint,
        target,
        key,
        inspect,
        budget,
        upstream_headers,
        holder,
        upstream_provider,
    } = exchange;
    let (parts, body) = req.into_parts();
    // A compressed request body cannot be judged: fail closed.
    if let Some(enc) = parts.headers.get(header::CONTENT_ENCODING) {
        if enc.as_bytes() != b"identity" {
            // Codex compresses by default (zstd, with a ChatGPT login); its setting is named so the
            // user can turn it off.
            let message = "quis cannot check a compressed request body, so it refused it; turn request compression \
                           off in the client (Codex: `[features] enable_request_compression = false` in \
                           ~/.codex/config.toml, or run `quis setup codex`)";
            return Judged::early(error_response(provider, StatusCode::UNSUPPORTED_MEDIA_TYPE, message), "refused");
        }
    }
    let too_large = || {
        let message = format!("request body too large for quis to check (at most {} bytes)", core.max_body);
        Judged::early(error_kind(provider, StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", &message), "refused")
    };
    // The size the client declares decides before anything is read.
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > core.max_body as u64) {
        return too_large();
    }
    let weight = declared.map_or(core.max_body, |n| n as usize);
    // The in-flight budgets are waited for on one queue timeout, before the
    // body is read; what comes after the body (the parse's charge, a judging
    // permit) on another, from when the body has arrived: a slow upload
    // spends none of the queue's time.
    let deadline = core.queue_timeout.map(|t| tokio::time::Instant::now() + t);
    let wait = |what: &'static str| {
        move || {
            tracing::warn!(endpoint = endpoint.name(), what, "nothing free within the queue timeout; 503");
            Judged::early(busy(provider), "busy")
        }
    };
    let mut held = Vec::new();
    for b in budget.iter().chain(core.inflight.iter()) {
        match until(deadline, b.take(weight)).await {
            Some(Some(p)) => held.push(p),
            Some(None) => return Judged::early(internal_error(provider), "error"),
            None => return wait("in-flight budget")(),
        }
    }
    // The body's structure is counted as it arrives (no parse yet).
    let mut scan = core.json_limits.map(JsonScan::new);
    let timing = Timing {
        idle: core.body_timeout,
        deadline: core.upload_timeout.map(|t| tokio::time::Instant::now() + t),
    };
    let bytes = match read_body(body, core.max_body, declared, scan.as_mut(), timing).await {
        Ok(b) => b,
        Err(ReadError::TooLarge) => return too_large(),
        Err(ReadError::TooSlow) => {
            let message = "quis: the request body did not arrive in time";
            return Judged::early(error_kind(provider, StatusCode::REQUEST_TIMEOUT, "timeout_error", message), "refused");
        }
        Err(ReadError::Broken) => {
            let message = "quis: the request body could not be read";
            return Judged::early(error_response(provider, StatusCode::BAD_REQUEST, message), "refused");
        }
    };
    let too_many = |what: &str| {
        let message = format!("quis: the request body has too many JSON {what} to check");
        Judged::early(error_kind(provider, StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", &message), "refused")
    };
    let counts = match scan.map(|s| s.result()) {
        None => JsonCounts::default(),
        Some(Ok(counts)) => counts,
        Some(Err(JsonShape::TooManyValues)) => return too_many("values"),
        Some(Err(JsonShape::TooManyContainers)) => return too_many("containers"),
        Some(Err(JsonShape::TooDeep)) => {
            let message = "quis: the request body is nested too deeply to check";
            return Judged::early(error_response(provider, StatusCode::BAD_REQUEST, message), "refused");
        }
    };
    let deadline = core.queue_timeout.map(|t| tokio::time::Instant::now() + t);
    // What the parse will really take, on top of the body's weight, before it
    // is parsed: the budgets bound parsed bodies, not just raw ones.
    let parse = counts.parse_bytes();
    for b in budget.iter().chain(core.inflight.iter()) {
        let Some(more) = b.more(weight, parse) else {
            return too_many("values for the in-flight memory limits");
        };
        if more == 0 {
            continue;
        }
        match until(deadline, b.semaphore.clone().acquire_many_owned(more)).await {
            Some(Ok(p)) => held.push(p),
            Some(Err(_)) => return Judged::early(internal_error(provider), "error"),
            None => return wait("in-flight budget")(),
        }
    }
    // This request's session (§2.5), parsed, looked up and judged on the
    // blocking pool, and only once a judging permit is held: at most
    // `permits` parsed bodies exist at once, a long judgment never stalls
    // other sessions' streams, and no session lock is ever taken on an async
    // worker. The permits travel with the work, so a request whose client went
    // away still counts until its judgment ends.
    let judging = Instant::now();
    let holder = holder.unwrap_or_else(|| Arc::from(LOCAL_HOLDER));
    let permit = match until(deadline, core.permits.acquire(&holder)).await {
        Some(Ok(p)) => p,
        Some(Err(_)) => return Judged::early(internal_error(provider), "error"),
        None => return wait("judging permit")(),
    };
    // Mended where serde_json doesn't read it: what is judged is this value, and it is what goes upstream.
    let parsed = tokio::task::spawn_blocking(move || (crate::json_text::read(&bytes), permit, held)).await;
    let Ok((value, permit, held)) = parsed else {
        return Judged::early(internal_error(provider), "error");
    };
    let mut request: Value = match value {
        Some(read) => read.value,
        None => {
            let message = "quis: request body is not valid JSON";
            return Judged::early(error_response(provider, StatusCode::BAD_REQUEST, message), "refused");
        }
    };
    if let Some(refusal) = inspect.and_then(|check| check(&request)) {
        return Judged::early(refusal, "refused");
    }
    let sessions = core.sessions.clone();
    let forward_to = target.clone();
    // Client headers that carry text a value quis restored can end up in (Codex's turn metadata):
    // forward-mapped with the body. Only the client's own headers, never credentials.
    let text_headers: Vec<(HeaderName, String)> = if endpoint == Endpoint::OpenAiResponses && upstream_headers.is_none() {
        TEXT_HEADERS
            .iter()
            .filter_map(|name| {
                let v = parts.headers.get(*name)?.to_str().ok()?;
                Some((HeaderName::from_static(name), v.to_string()))
            })
            .collect()
    } else {
        Vec::new()
    };
    let codex = codex_client(&parts.headers, core.egress);
    let judged = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let pipeline = sessions.session(&key);
        // quis's own calls out of the history, whatever `egress_guard` says now.
        let history = match endpoint {
            Endpoint::OpenAiResponses => asking::put_right(&mut request, &pipeline.answers()),
            _ => asking::History::default(),
        };
        let to = target_endpoint(&forward_to, upstream_provider.as_deref());
        let mut extra: Vec<String> = text_headers.iter().map(|(_, v)| v.clone()).collect();
        let (outcome, signed) = transform_request_with(endpoint, &mut request, &pipeline, &to, &mut extra);
        let mapped: Vec<(HeaderName, String)> = text_headers.into_iter().map(|(n, _)| n).zip(extra).collect();
        (request, outcome, signed, pipeline, held, mapped, history)
    })
    .await;
    let Ok((request, outcome, signed, pipeline, held, mapped, history)) = judged else {
        // The judging task panicked: fail closed.
        tracing::warn!(endpoint = endpoint.name(), "judging failed; request refused");
        return Judged::early(internal_error(provider), "error");
    };
    let judge_micros = judging.elapsed().as_micros() as u64;
    let dict = match outcome {
        Outcome::Reject { signals } => {
            tracing::info!(endpoint = endpoint.name(), signals = ?signals, "newest user turn rejected; upstream not called");
            let (content_type, body) = rejection(endpoint, &request, &signals);
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header("x-quis-verdict", "reject")
                .body(Body::from(body))
                .unwrap_or_else(|_| internal_error(provider));
            let report = Report {
                verdict: "rejected",
                judge_micros,
                signals,
                signed,
                ..Report::default()
            };
            return Judged { response, report };
        }
        Outcome::Forward { reverse } => reverse,
    };
    tracing::debug!(endpoint = endpoint.name(), judge_micros, placeholders = dict.len(), "request judged");
    let mut categories: Vec<String> = dict
        .keys()
        .filter_map(aam_core::placeholder_parts)
        .map(|(category, _)| category.to_string())
        .collect();
    categories.sort_unstable();
    categories.dedup();
    let report = Report {
        verdict: "forwarded",
        placeholders: dict.len(),
        categories,
        judge_micros,
        signals: Vec::new(),
        signed,
    };
    // Which reply tool calls get the real values (no restore into one that runs off the machine).
    let calls = call_policy_with(endpoint, &request, core.codex_apps.known_off());
    let asking = match endpoint {
        Endpoint::OpenAiResponses => Asking::new(&request, codex, &history, &pipeline).map(Arc::new),
        _ => None,
    };
    let claude_code = match endpoint {
        Endpoint::AnthropicMessages => aam_core::providers::ClaudeCode::of(&request, &pipeline),
        _ => None,
    };
    if let (Some(sink), true) = (pipeline.tally_sink(), history.stopped > 0) {
        sink(aam_core::tally::Tally { stopped: history.stopped, ..Default::default() });
    }
    if !history.run.is_empty() {
        // The person said yes: Codex gets the AI's own call, and the model hears of it with its result.
        let mut restore = pipeline.reply_restore(dict);
        restore.calls = calls;
        let approved = match &asking {
            // None was asked about that may not have its values.
            Some(asking) => asking.approved(&history.run, &restore, |name| pipeline.issued(name)),
            None => history.run.iter().map(|a| a.call.clone()).collect(),
        };
        restore.calls = None;
        let usage = history.run.iter().find_map(|a| a.usage.clone());
        let stream = endpoint.is_streaming(&request);
        let (content_type, body) = aam_core::providers::openai_responses::calls_reply(&request, approved, &restore, usage, stream);
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header("x-quis-verdict", "asked")
            .body(Body::from(body))
            .unwrap_or_else(|_| internal_error(provider));
        return Judged { response, report };
    }
    let upstream = Upstream {
        provider,
        endpoint,
        target,
        calls,
        asking,
        claude_code,
    };
    let mut parts = parts;
    if let Some(h) = upstream_headers {
        parts.headers = h;
    }
    for (name, value) in mapped {
        match HeaderValue::from_str(&value) {
            Ok(v) => {
                parts.headers.insert(name, v);
            }
            Err(_) => {
                parts.headers.remove(name);
            }
        }
    }
    let response = forward_and_restore(&core.client, upstream, parts, request, &pipeline, dict, held).await;
    Judged { response, report }
}

/// Why a request body could not be read.
enum ReadError {
    /// Over the cap.
    TooLarge,
    /// The connection failed mid-body.
    Broken,
    /// It stalled for the idle timeout, or missed the deadline.
    TooSlow,
}

/// How long a body may take: `idle` without a byte, and all of it by
/// `deadline`.
struct Timing {
    idle: Option<Duration>,
    deadline: Option<tokio::time::Instant>,
}

/// Read a body of at most `cap` bytes (room for `declared` made up front),
/// feeding `scan` as it arrives. Once the scan has refused it, the rest is
/// read but not kept.
async fn read_body(
    body: Body,
    cap: usize,
    declared: Option<u64>,
    mut scan: Option<&mut JsonScan>,
    timing: Timing,
) -> Result<Vec<u8>, ReadError> {
    let mut out = Vec::with_capacity(declared.map_or(0, |n| n as usize).min(cap));
    let mut read = 0usize;
    let mut stream = body.into_data_stream();
    loop {
        let next = until(timing.deadline, async {
            match timing.idle {
                None => Some(stream.next().await),
                Some(idle) => tokio::time::timeout(idle, stream.next()).await.ok(),
            }
        });
        let Some(chunk) = next.await.flatten().ok_or(ReadError::TooSlow)? else {
            break;
        };
        let chunk = chunk.map_err(|_| ReadError::Broken)?;
        read += chunk.len();
        if read > cap {
            return Err(ReadError::TooLarge);
        }
        match scan.as_deref_mut().map(|s| s.feed(&chunk)) {
            Some(Err(_)) => out = Vec::new(),
            _ => out.extend_from_slice(&chunk),
        }
    }
    Ok(out)
}

/// Where a judged body goes.
struct Upstream {
    provider: Provider,
    endpoint: Endpoint,
    target: String,
    /// Which reply tool calls get the real values ([`call_policy`]).
    calls: Option<Arc<aam_core::providers::openai_responses::CallPolicy>>,
    /// Who decides whether they may run with a real password or key in them.
    asking: Option<Arc<Asking>>,
    /// It answers Claude Code, whose hook asks what went into a call.
    claude_code: Option<aam_core::providers::ClaudeCode>,
}

/// Send the judged body upstream and restore the reply (streamed or not).
/// `held` (the request's in-flight budget) is given back once the body has
/// gone upstream, before the reply is read.
async fn forward_and_restore(
    client: &reqwest::Client,
    upstream: Upstream,
    parts: axum::http::request::Parts,
    request: Value,
    pipeline: &Pipeline,
    dict: Arc<aam_core::Dict>,
    held: Vec<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Body> {
    let Upstream {
        provider,
        endpoint,
        target,
        calls,
        asking,
        claude_code,
    } = upstream;
    let out = match serde_json::to_vec(&request) {
        Ok(b) => b,
        Err(_) => return internal_error(provider),
    };
    let streaming = endpoint.is_streaming(&request);
    drop(request);
    let mut headers = forward_headers(&parts.headers, true);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let sent = client.request(parts.method, &target).headers(headers).body(out).send().await;
    // The judged body has gone upstream (or never will): its bytes are free
    // again, whether or not the reply is still to come.
    drop(held);
    let resp = match sent {
        Ok(r) => r,
        Err(e) => return upstream_error(provider, &e),
    };
    let status = resp.status();
    let mut builder = Response::builder().status(status);
    let kind = reply_kind(resp.headers().get(header::CONTENT_TYPE), streaming);
    let encoded = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v.as_bytes() != b"identity");
    if !status.is_success() || encoded || endpoint == Endpoint::AnthropicCountTokens {
        if encoded {
            tracing::warn!(endpoint = endpoint.name(), "upstream ignored accept-encoding: identity; reply not restored");
        }
        copy_response_headers(resp.headers(), builder.headers_mut().expect("fresh builder"), false);
        return builder
            .body(Body::from_stream(resp.bytes_stream()))
            .unwrap_or_else(|_| internal_error(provider));
    }
    copy_response_headers(resp.headers(), builder.headers_mut().expect("fresh builder"), true);
    // Taint and prose_only categories (§4.5) decide what tool calls get.
    let mut restore = pipeline.reply_restore(dict);
    restore.calls = calls;
    restore.asking = asking;
    restore.claude_code = claude_code;
    let content_length = resp.content_length();
    let mut body = resp.bytes_stream().boxed();
    // No media type on a streaming request: the first byte that isn't whitespace decides.
    let mut prefix = Vec::new();
    let is_sse = match kind {
        ReplyKind::Sse => true,
        ReplyKind::Json => false,
        ReplyKind::Sniff => match sniff(&mut body, &mut prefix).await {
            Ok(first) => first != Some(b'{'),
            Err(e) => return upstream_error(provider, &e),
        },
    };
    let body = futures_util::stream::iter((!prefix.is_empty()).then(|| Ok(Bytes::from(prefix)))).chain(body);
    if is_sse {
        return builder
            .body(Body::from_stream(restore_stream(endpoint, restore, body)))
            .unwrap_or_else(|_| internal_error(provider));
    }
    let body = match read_capped(content_length, body, MAX_REPLY).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            tracing::warn!(endpoint = endpoint.name(), "upstream reply too large to restore; refused");
            return error_response(provider, StatusCode::BAD_GATEWAY, "quis: upstream reply too large to restore");
        }
        Err(e) => return upstream_error(provider, &e),
    };
    let restored = match serde_json::from_slice::<Value>(&body) {
        Ok(mut v) => {
            restore_response_with(endpoint, &mut v, &restore);
            serde_json::to_vec(&v).map(Bytes::from).unwrap_or(body)
        }
        // Nothing quis could restore into it: refused when the reply may hold placeholders this
        // request needs back, passed on as is when there are none.
        Err(_) if !restore.text.is_empty() => {
            tracing::warn!(endpoint = endpoint.name(), "upstream reply is neither an event stream nor JSON; refused");
            return error_response(
                provider,
                StatusCode::BAD_GATEWAY,
                "quis: the upstream reply is neither an event stream nor JSON, so quis cannot restore it; refused",
            );
        }
        Err(_) => body,
    };
    builder.body(Body::from(restored)).unwrap_or_else(|_| internal_error(provider))
}

/// How a 2xx reply is read.
#[derive(Debug, PartialEq, Eq)]
enum ReplyKind {
    Sse,
    Json,
    /// No media type on a streaming request: the first byte that isn't whitespace decides
    /// (`{` is JSON).
    Sniff,
}

/// Largest whitespace prefix [`sniff`] reads before it gives up looking for JSON.
const MAX_SNIFF: usize = 64 * 1024;

/// Reads `body` into `prefix` until a byte that isn't ASCII whitespace arrives (returned), the
/// body ends (`None`), or [`MAX_SNIFF`] bytes of whitespace came (`None`).
async fn sniff<S>(body: &mut S, prefix: &mut Vec<u8>) -> Result<Option<u8>, reqwest::Error>
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    while prefix.len() < MAX_SNIFF {
        match body.next().await {
            Some(chunk) => {
                let chunk = chunk?;
                prefix.extend_from_slice(&chunk);
                if let Some(b) = prefix.iter().find(|b| !b.is_ascii_whitespace()) {
                    return Ok(Some(*b));
                }
            }
            None => return Ok(None),
        }
    }
    Ok(None)
}

/// How a 2xx reply is read: as an event stream when its media type is `text/event-stream` (any
/// case, parameters allowed); as JSON for any other media type, or none on a request that asked
/// for no stream; sniffed when it has none (no header, or an empty one) and the request asked for a
/// stream. ChatGPT's Codex backend (`…/backend-api/codex/responses`) streams its SSE reply with no
/// Content-Type header; taken for JSON, it failed to parse and went on unrestored.
fn reply_kind(content_type: Option<&HeaderValue>, streaming: bool) -> ReplyKind {
    let none = if streaming { ReplyKind::Sniff } else { ReplyKind::Json };
    match content_type {
        None => none,
        Some(v) => match v.to_str().map(|v| v.split(';').next().unwrap_or_default().trim()) {
            Ok("") => none,
            Ok(media) if media.eq_ignore_ascii_case("text/event-stream") => ReplyKind::Sse,
            _ => ReplyKind::Json,
        },
    }
}

/// The whole body, or `None` once it outgrows `cap`.
async fn read_capped<S>(content_length: Option<u64>, mut stream: S, cap: usize) -> Result<Option<Bytes>, reqwest::Error>
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    if content_length.is_some_and(|n| n > cap as u64) {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len() + chunk.len() > cap {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(Bytes::from(body)))
}

fn restore_stream<S>(
    endpoint: Endpoint,
    restore: Restore,
    upstream: S,
) -> impl futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send
where
    S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send + Unpin + 'static,
{
    let rewriter = StreamRewriter::with_restore(endpoint, restore);
    futures_util::stream::unfold((upstream, Some(rewriter)), move |(mut up, rewriter)| async move {
        let mut rw = rewriter?;
        loop {
            match up.next().await {
                Some(Ok(chunk)) => {
                    let out = rw.push(&chunk);
                    if rw.failed() {
                        // Cut off (a cap was exceeded): end with the error event.
                        return Some((Ok(Bytes::from(out)), (up, None)));
                    }
                    if !out.is_empty() {
                        return Some((Ok(Bytes::from(out)), (up, Some(rw))));
                    }
                }
                Some(Err(e)) => return Some((Err(e), (up, None))),
                None => {
                    let out = rw.finish();
                    if rw.data_events() == 0 {
                        tracing::warn!(endpoint = endpoint.name(), "upstream reply stream carried no data events; nothing restored");
                    }
                    return Some((Ok(Bytes::from(out)), (up, None)));
                }
            }
        }
    })
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Request headers for upstream: everything (auth included, untouched) except
/// hop-by-hop headers, Host and Content-Length. Transformed requests ask for an
/// identity-encoded reply so it can be restored.
pub(crate) fn forward_headers(incoming: &HeaderMap, transformed: bool) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(incoming.len());
    for (name, value) in incoming {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n == "host" || n == "content-length" {
            continue;
        }
        if transformed && (n == "accept-encoding" || n == "content-type") {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    if transformed {
        out.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    out
}

/// Response headers for the client: everything except hop-by-hop headers and
/// `access-control-*` (no browser may read a reply through quis).
pub(crate) fn copy_response_headers(from: &HeaderMap, to: &mut HeaderMap, body_rewritten: bool) {
    for (name, value) in from {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n.starts_with("access-control-") {
            continue;
        }
        if body_rewritten && n == "content-length" {
            continue;
        }
        to.append(name.clone(), value.clone());
    }
    if body_rewritten {
        // Only on replies quis actually restored.
        to.insert(HeaderName::from_static("x-quis"), HeaderValue::from_static("judged"));
    }
}

pub(crate) fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("static response parts are valid")
}

/// The refusal for callers other than the tool quis was started for. Says
/// nothing about the token or the expected host.
fn forbidden() -> Response<Body> {
    json_response(
        StatusCode::FORBIDDEN,
        &json!({"type": "error", "error": {"type": "permission_error",
            "message": "quis: this proxy serves only the process it was started for"}}),
    )
}

/// [`error_response`] with the Anthropic error `kind` (`request_too_large`, …).
pub(crate) fn error_kind(provider: Provider, status: StatusCode, kind: &str, message: &str) -> Response<Body> {
    match provider {
        Provider::Anthropic => {
            json_response(status, &json!({"type": "error", "error": {"type": kind, "message": message}}))
        }
        Provider::OpenAi => error_response(provider, status, message),
    }
}

/// An error in the provider's own error format, so SDKs surface the message.
pub(crate) fn error_response(provider: Provider, status: StatusCode, message: &str) -> Response<Body> {
    let body = match provider {
        Provider::Anthropic => json!({"type": "error", "error": {"type": "api_error", "message": message}}),
        Provider::OpenAi => json!({"error": {"message": message, "type": "quis_error", "param": null, "code": null}}),
    };
    json_response(status, &body)
}

pub(crate) fn upstream_error(provider: Provider, e: &reqwest::Error) -> Response<Body> {
    // reqwest errors can embed the URL; the upstream URL is not secret, but keep
    // the message to the error class anyway.
    let class = if e.is_connect() {
        "connect"
    } else if e.is_timeout() {
        "timeout"
    } else {
        "transport"
    };
    tracing::warn!(class, "upstream request failed");
    error_response(provider, StatusCode::BAD_GATEWAY, &format!("quis: upstream {class} error"))
}

pub(crate) fn internal_error(provider: Provider) -> Response<Body> {
    error_response(provider, StatusCode::INTERNAL_SERVER_ERROR, "quis: internal error")
}

/// Load shed: 503 with an integer `retry-after`, in the provider's error format.
pub(crate) fn busy(provider: Provider) -> Response<Body> {
    let message = "quis: busy checking other requests; retry shortly";
    let body = match provider {
        Provider::Anthropic => json!({"type": "error", "error": {"type": "overloaded_error", "message": message}}),
        Provider::OpenAi => json!({"error": {"message": message, "type": "quis_error", "param": null, "code": null}}),
    };
    let mut response = json_response(StatusCode::SERVICE_UNAVAILABLE, &body);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(BUSY_RETRY_AFTER_SECS));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_of(pairs: &[(&str, &[u8])]) -> SessionKey {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(axum::http::HeaderName::from_bytes(n.as_bytes()).unwrap(), axum::http::HeaderValue::from_bytes(v).unwrap());
        }
        session_key(&h)
    }

    /// Codex's `session-id`: validated like Claude Code's header, kept apart from it (the `codex `
    /// prefix), and second to it.
    #[test]
    fn codex_conversations_are_keyed_by_their_session_id() {
        let default = session_of(&[]);
        let a = session_of(&[("session-id", b"019a-a")]);
        assert!(a != session_of(&[("session-id", b"019a-b")]));
        assert!(a != default);
        assert!(a == SessionKey::new(LOCAL_HOLDER, "codex 019a-a"));
        // Claude Code's header wins; the same id in the two headers is two sessions.
        let claude = session_of(&[("x-claude-code-session-id", b"s1")]);
        assert!(session_of(&[("x-claude-code-session-id", b"s1"), ("session-id", b"019a-a")]) == claude);
        assert!(session_of(&[("x-claude-code-session-id", b"019a-a")]) != a);
        // A Codex id "default" is not the default session.
        assert!(session_of(&[("session-id", b"default")]) != default);
        // An unusable Claude Code header falls through to Codex's.
        assert!(session_of(&[("x-claude-code-session-id", &[b'x'; 129]), ("session-id", b"019a-a")]) == a);
        // 1-128 visible ASCII; anything else is the default session.
        assert!(session_of(&[("session-id", &[b'z'; 128])]) != default);
        let mut tried = 0;
        for bad in [&[b'x'; 129][..], b"", b"a b", b"tab\there", b"\x7fdel", "\u{fc}n".as_bytes()] {
            // A value HTTP itself refuses can't arrive at all.
            if axum::http::HeaderValue::from_bytes(bad).is_ok() {
                tried += 1;
                assert!(session_of(&[("session-id", bad)]) == default, "{bad:?}");
            }
        }
        assert!(tried >= 5, "{tried}");
        // Of two `session-id` headers, the first.
        assert!(session_of(&[("session-id", b"019a-a"), ("session-id", b"019a-b")]) == a);
    }

    /// ChatGPT's Codex backend streams with no Content-Type: a streaming request's reply without
    /// one is sniffed; a media type decides when there is one, in any case.
    #[test]
    fn a_reply_is_read_by_its_media_type_or_sniffed_when_a_stream_has_none() {
        let ct = |s: &'static str| HeaderValue::from_static(s);
        assert_eq!(reply_kind(None, true), ReplyKind::Sniff, "no Content-Type, a streaming request");
        assert_eq!(reply_kind(Some(&ct("")), true), ReplyKind::Sniff, "an empty one");
        assert_eq!(reply_kind(None, false), ReplyKind::Json, "no Content-Type, a plain request: JSON");
        for v in ["text/event-stream", "text/event-stream; charset=utf-8", "Text/Event-Stream", " text/event-stream ;x=1"] {
            assert_eq!(reply_kind(Some(&ct(v)), false), ReplyKind::Sse, "{v}");
        }
        for v in ["application/json", "text/plain", "text/event-streamx"] {
            assert_eq!(reply_kind(Some(&ct(v)), true), ReplyKind::Json, "{v}");
        }
    }

    #[test]
    fn the_endpoint_is_the_host_quis_forwards_to_never_the_requests_model() {
        // First-party hosts are their provider, whatever the configured label says.
        assert_eq!(target_endpoint("https://api.anthropic.com/v1/messages", None), "anthropic");
        assert_eq!(target_endpoint("https://API.Anthropic.com:443/v1/messages", Some("local")), "anthropic");
        assert_eq!(target_endpoint("https://api.openai.com/v1/chat/completions?x=1", Some("local")), "openai");
        // Any other upstream: the label the configuration gives it, else unknown.
        assert_eq!(target_endpoint("http://127.0.0.1:11434/v1/chat/completions", Some("local")), "local");
        assert_eq!(target_endpoint("http://127.0.0.1:11434/v1/chat/completions", None), "");
        // Look-alike hosts and plain http are not first-party.
        assert_eq!(target_endpoint("https://api.anthropic.com.example.net/v1/messages", None), "");
        assert_eq!(target_endpoint("https://api-anthropic.com/v1/messages", Some("local")), "local");
        assert_eq!(target_endpoint("http://api.anthropic.com/v1/messages", None), "");
        // Every spelling that reaches the host is the host: the URL is read as the request reads it.
        for spelling in [
            "https://api.anthropic.com./v1/messages",
            "https://api.anthropic.com../v1/messages",
            "https://api%2eanthropic.com/v1/messages",
            "HTTPS://api.anthropic.com/v1/messages",
            "https://user@api.anthropic.com/v1/messages",
            "https://user@api.anthropic.com:443/v1/messages",
            "https://\u{ff41}pi.anthropic.com/v1/messages",
            "https://api.anthropic.com\\v1\\messages",
            " https://api.anthropic.com/v1/messages",
            "https://api.anthro\tpic.com/v1/messages",
        ] {
            let host = reqwest::Url::parse(spelling).ok().and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_string()));
            assert_eq!(host.as_deref(), Some("api.anthropic.com"), "{spelling:?}: the request goes to the first-party host");
            assert_eq!(target_endpoint(spelling, Some("local")), "anthropic", "{spelling:?}");
        }
        assert_eq!(target_endpoint("https://api.openai.com./v1/chat/completions", Some("local")), "openai");
        assert_eq!(target_endpoint("https://gw.example.com/anthropic/v1/messages", Some("corp-gw")), "corp-gw");
        // A label the input can't hold is no label.
        assert_eq!(target_endpoint("http://127.0.0.1:1/x", Some("Local Model")), "");
    }

    #[test]
    fn each_route_has_its_own_label_and_the_shorthand_names_the_one_upstream_that_isnt_first_party() {
        use crate::config::UpstreamLabels;
        let ups = |a: &str, o: &str| Upstreams { anthropic: a.into(), openai: o.into() };
        let labels = |p: Option<&str>, a: Option<&str>, o: Option<&str>| UpstreamLabels { provider: p.map(Into::into), anthropic: a.map(Into::into), openai: o.map(Into::into) };
        let local = "http://127.0.0.1:11434/v1";
        let gw = "https://gw.example.com/anthropic";
        // The shorthand labels the one upstream that isn't first-party.
        let r = route_labels(&labels(Some("local"), None, None), &ups(DEFAULT_ANTHROPIC, local)).unwrap();
        assert_eq!((r.anthropic, r.openai.as_deref()), (None, Some("local")));
        let r = route_labels(&labels(Some("corp-gw"), None, None), &ups(gw, DEFAULT_OPENAI)).unwrap();
        assert_eq!((r.anthropic.as_deref(), r.openai), (Some("corp-gw"), None));
        // Two such upstreams, or none: the shorthand can't say which, so the config is refused.
        let two = route_labels(&labels(Some("local"), None, None), &ups(gw, local)).unwrap_err();
        assert!(two.starts_with("upstream.provider labels one upstream, and both of quis's upstreams are hosts other than api.anthropic.com and api.openai.com"), "{two}");
        let none = route_labels(&labels(Some("local"), None, None), &Upstreams::default()).unwrap_err();
        assert!(none.starts_with("upstream.provider labels the upstream that isn't a first-party host, and both of quis's upstreams are"), "{none}");
        // A label per route: each route its own.
        let r = route_labels(&labels(None, Some("corp-gw"), Some("local")), &ups(gw, local)).unwrap();
        assert_eq!((r.anthropic.as_deref(), r.openai.as_deref()), (Some("corp-gw"), Some("local")));
        assert_eq!(route_labels(&labels(None, None, None), &ups(gw, local)).unwrap(), RouteLabels::default());
    }

    /// A throwaway self-signed CA certificate, as PEM.
    fn ca_pem(dir: &Path) -> String {
        let (key, cert) = (dir.join("ca.key"), dir.join("ca.pem"));
        let out = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1"])
            .args(["-subj", "/CN=quis test CA", "-addext", "basicConstraints=critical,CA:TRUE", "-keyout"])
            .args([key.as_os_str(), "-out".as_ref(), cert.as_os_str()])
            .output()
            .expect("this test needs the openssl command to make a throwaway CA");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        std::fs::read_to_string(cert).unwrap()
    }

    /// `SSL_CERT_DIR`: regular files and symlinks to files, at most 1,000 of
    /// them, each at most 1 MiB; files that do not parse are skipped.
    #[test]
    fn ssl_cert_dir_is_read_within_its_bounds() {
        let scratch = tempfile::tempdir().unwrap();
        let pem = ca_pem(scratch.path());
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("a.pem"), &pem).unwrap();
        std::os::unix::fs::symlink(scratch.path().join("ca.pem"), d.join("5ed36f99.0")).unwrap();
        std::os::unix::fs::symlink(scratch.path().join("gone.pem"), d.join("dangling.0")).unwrap();
        std::fs::write(d.join("two.pem"), format!("{pem}{pem}")).unwrap();
        std::fs::write(d.join("broken.pem"), "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n").unwrap();
        std::fs::write(d.join("readme.txt"), "no certificates here\n").unwrap();
        std::fs::create_dir(d.join("nested")).unwrap();
        std::fs::write(d.join("nested/c.pem"), &pem).unwrap();
        // Exactly 1 MiB is read; one byte more is skipped.
        let pad = |len: usize| format!("{pem}{}\n", "#".repeat(len - pem.len() - 1));
        std::fs::write(d.join("at-limit.pem"), pad(1 << 20)).unwrap();
        std::fs::write(d.join("over-limit.pem"), pad((1 << 20) + 1)).unwrap();
        // a, the link, two, at-limit: five certificates.
        assert_eq!(cert_dir(d).unwrap().len(), 5);

        // At most 1,000 files are read.
        let many = tempfile::tempdir().unwrap();
        for i in 0..CERT_DIR_FILES + 5 {
            std::fs::write(many.path().join(format!("{i:04}.pem")), &pem).unwrap();
        }
        assert_eq!(cert_dir(many.path()).unwrap().len(), CERT_DIR_FILES);

        // A directory that cannot be listed is an error (the caller warns and
        // goes on without it, as for an unreadable SSL_CERT_FILE).
        assert!(cert_dir(&d.join("missing")).is_err());
        assert!(cert_dir(&d.join("a.pem")).is_err(), "a file is not a directory");
    }

    #[test]
    fn routes_and_endpoints() {
        assert_eq!(split_route("/anthropic/v1/messages"), Some((Provider::Anthropic, "/v1/messages")));
        assert_eq!(split_route("/openai/chat/completions"), Some((Provider::OpenAi, "/chat/completions")));
        assert_eq!(split_route("/anthropicx/v1"), None);
        assert_eq!(split_route("/v1/messages"), None);
        let (post, get) = (Method::POST, Method::GET);
        let t = Route::Transform;
        assert_eq!(classify(Provider::Anthropic, &post, "/v1/messages"), t(Endpoint::AnthropicMessages));
        assert_eq!(
            classify(Provider::Anthropic, &post, "/v1/messages/count_tokens"),
            t(Endpoint::AnthropicCountTokens)
        );
        assert_eq!(classify(Provider::OpenAi, &post, "/chat/completions"), t(Endpoint::OpenAiChat));
        assert_eq!(classify(Provider::OpenAi, &post, "/v1/chat/completions"), t(Endpoint::OpenAiChat));
        assert_eq!(classify(Provider::OpenAi, &post, "/responses"), t(Endpoint::OpenAiResponses));
        assert_eq!(classify(Provider::OpenAi, &post, "/v1/responses"), t(Endpoint::OpenAiResponses));
        for (provider, path) in [
            (Provider::Anthropic, "/v1/models"),
            (Provider::Anthropic, "/v1/models/claude-x"),
            (Provider::OpenAi, "/models"),
            (Provider::OpenAi, "/v1/models/gpt-x"),
        ] {
            assert_eq!(classify(provider, &get, path), Route::Pass, "{path}");
            assert_eq!(classify(provider, &post, path), Route::Refuse, "POST {path}");
        }
        for refused in [
            "", "/", "/v1/complete", "/v1/messages/", "/v1/messages/batches", "/v1//messages", "/v1/./messages",
            "/v1/x/../messages", "/v1/%6Dessages", "/v1\\messages", "/v1/models/a/b",
        ] {
            assert_eq!(classify(Provider::Anthropic, &post, refused), Route::Refuse, "{refused}");
        }
        assert_eq!(classify(Provider::Anthropic, &get, "/v1/messages"), Route::Refuse);
        for refused in [
            "/completions", "/v1/completions", "/embeddings", "/conversations", "/threads/t/runs",
            "/chat/completions/", "/responses/r1", "/deployments/d/chat/completions", "/v1v1/responses",
        ] {
            assert_eq!(classify(Provider::OpenAi, &post, refused), Route::Refuse, "{refused}");
        }
        assert_eq!(classify(Provider::OpenAi, &get, "/responses/r1"), Route::Refuse);
    }

    #[test]
    fn json_structure_is_counted_outside_strings() {
        let l = JsonLimits { values: 100, containers: 4, depth: 3 };
        let counts = |values, containers| Ok(JsonCounts { values, containers });
        // {} "a" [] 1 {} "b" 2 "c" []: object keys are values too.
        assert_eq!(check_json(br#"{"a":[1,{"b":2}],"c":[]}"#, l), counts(9, 4));
        assert_eq!(check_json(br#"[{},{},{},{},{}]"#, l), Err(JsonShape::TooManyContainers));
        assert_eq!(check_json(br#"[[[[1]]]]"#, l), Err(JsonShape::TooDeep));
        // Brackets inside strings, escaped quotes included, do not count.
        assert_eq!(check_json(br#"{"t":"[[[{{{ \"[[[ \\"}"#, l), counts(3, 1));
        assert_eq!(check_json(br#"{"t":"\\", "u":[[[1]]]}"#, l), Err(JsonShape::TooDeep));
        // Every scalar is one value, however long, and whitespace never is.
        assert_eq!(check_json(b"[ -1.5e+3 ,true,false,null,\"x\" ,\n12345678901234567890 ]", l), counts(7, 1));
        assert_eq!(check_json(b"7", l), counts(1, 0));
        let tight = JsonLimits { values: 3, ..l };
        assert_eq!(check_json(b"[1,2]", tight), counts(3, 1));
        assert_eq!(check_json(b"[1,2,3]", tight), Err(JsonShape::TooManyValues));
        assert_eq!(check_json(br#"{"a":"b"}"#, tight), counts(3, 1));
        assert_eq!(check_json(br#"{"a":"b","c":1}"#, tight), Err(JsonShape::TooManyValues));
    }

    #[test]
    fn json_is_scanned_as_it_arrives() {
        let l = JsonLimits { values: 100, containers: 10, depth: 10 };
        let body = br#"{"key":[12345,"a\"b",true],"n":null}"#;
        let whole = check_json(body, l);
        // Split anywhere, even inside a number, a string or an escape.
        for at in 0..=body.len() {
            let mut scan = JsonScan::new(l);
            scan.feed(&body[..at]).unwrap();
            scan.feed(&body[at..]).unwrap();
            assert_eq!(scan.result(), whole, "split at {at}");
        }
        assert_eq!(whole, Ok(JsonCounts { values: 8, containers: 2 }));
        // A refusal stays one.
        let mut scan = JsonScan::new(JsonLimits { values: 1, ..l });
        assert_eq!(scan.feed(b"[1"), Err(JsonShape::TooManyValues));
        assert_eq!(scan.feed(b"]"), Err(JsonShape::TooManyValues));
        assert_eq!(scan.result(), Err(JsonShape::TooManyValues));
    }

    #[test]
    fn a_parse_costs_its_values_and_containers() {
        assert_eq!(JsonCounts { values: 10, containers: 2 }.parse_bytes(), 10 * PARSED_VALUE_BYTES + 2 * PARSED_CONTAINER_BYTES);
        let budget = Budget::new(1 << 20);
        // 1 KiB body: 4 KiB weight; 1020 KiB more fits exactly, 1021 never does.
        assert_eq!(budget.more(1024, 1020 * 1024), Some(1020));
        assert_eq!(budget.more(1024, 1020 * 1024 + 1), None);
        assert_eq!(budget.more(1024, 0), Some(0));
    }

    #[test]
    fn auth_headers_are_forwarded_and_hop_by_hop_dropped() {
        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static("sk-test-CANARY-header"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer sk-test-CANARY-bearer"));
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1"));
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let out = forward_headers(&h, true);
        assert_eq!(out["x-api-key"], "sk-test-CANARY-header");
        assert_eq!(out[header::AUTHORIZATION], "Bearer sk-test-CANARY-bearer");
        assert!(out.get(header::CONNECTION).is_none());
        assert!(out.get(header::HOST).is_none());
        assert_eq!(out[header::ACCEPT_ENCODING], "identity");
        assert_eq!(forward_headers(&h, false)[header::ACCEPT_ENCODING], "gzip");
    }
}
