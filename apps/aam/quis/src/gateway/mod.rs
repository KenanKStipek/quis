//! `quis gateway`: AAM for Claude Desktop and Cowork in
//! third-party inference mode, for organisations that run it themselves.
//!
//! The same judged request path as `quis proxy` ([`crate::server::judged`]),
//! behind the gateway's own layers:
//!
//! - **who may call:** `Host` must be a `listen.public_hosts` name (DNS
//!   rebinding); `Origin`, `Sec-Fetch-Site` and every `OPTIONS` are refused;
//!   then a gateway token, an OIDC JWT, or the front gateway's secret with its
//!   identity header ([`auth`]);
//! - **routes:** `POST /v1/messages` and `/v1/messages/count_tokens` (judged),
//!   `GET /v1/models[/<id>]` (the configured list, or passed through),
//!   `HEAD /api/hello` (404), `/healthz` and `/readyz`; everything else 403;
//! - **body policy:** provider-executed tools are refused (400), subscription
//!   markers too (403) ([`policy`]);
//! - **credentials:** the caller's are stripped, the org's injected;
//! - **sessions:** one per (principal, `x-claude-code-session-id`), so a
//!   request only ever reaches its own principal's sessions (§2.5).
//!
//! Logged per request: route, status, latency, verdict, counts, signal names,
//! and keyed hashes of the principal and session id — nothing else (§2.7).

pub mod auth;
pub mod config;
pub mod jwt;
pub mod policy;
pub mod shapes;
pub mod tls;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aam_core::{Endpoint, Pipeline, SessionKey, SessionStore, StoreLimits};
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use serde_json::{json, Value};

use crate::server::{self, Exchange, Judging, Provider, SESSION_HEADER};
use auth::{Authenticator, Authn, OidcKeys, Principal};
use config::{Auth, Listen, Settings};

/// Objects and arrays one request body may hold (a real Claude Code request
/// holds tens of thousands); more is refused before parsing.
pub const MAX_JSON_CONTAINERS: usize = 1_000_000;

/// Nesting one request body may have (below serde_json's own 128).
pub const MAX_JSON_DEPTH: usize = 100;

/// The session of a principal's requests without a session header. Never a
/// valid header value (it starts with a space), so no client can name it.
pub const DEFAULT_SESSION: &str = " default";

/// What the gateway does with a request, by method and path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Judged(Endpoint),
    /// `GET /v1/models` (`None`) or `GET /v1/models/<id>` (`Some`).
    Models(Option<usize>),
    /// `HEAD /api/hello`: Claude Code's connection-warming probe.
    Hello,
    Refuse,
}

impl Route {
    fn name(self) -> &'static str {
        match self {
            Route::Judged(e) => e.name(),
            Route::Models(_) => "models",
            Route::Hello => "hello",
            Route::Refuse => "refused",
        }
    }
}

fn classify(method: &Method, path: &str) -> Route {
    if !server::normalised(path) {
        return Route::Refuse;
    }
    match (method, path) {
        (&Method::POST, "/v1/messages") => Route::Judged(Endpoint::AnthropicMessages),
        (&Method::POST, "/v1/messages/count_tokens") => Route::Judged(Endpoint::AnthropicCountTokens),
        (&Method::GET, "/v1/models") => Route::Models(None),
        (&Method::GET, p) => match p.strip_prefix("/v1/models/") {
            Some(id) if !id.contains('/') => Route::Models(Some("/v1/models/".len())),
            _ => Route::Refuse,
        },
        (&Method::HEAD, "/api/hello") => Route::Hello,
        _ => Route::Refuse,
    }
}

/// Per-principal concurrency and rate state.
struct PrincipalState {
    concurrent: Arc<tokio::sync::Semaphore>,
    /// This principal's in-flight request bytes.
    inflight: server::Budget,
    /// Whom this principal's judging permits are for (its fair share).
    holder: Arc<str>,
    tokens: f64,
    refilled: Instant,
    used: Instant,
}

/// Everything a serving (not blocked) gateway holds besides the store.
struct Serving {
    settings: Settings,
    /// The served model list, prebuilt.
    models: Option<Vec<Value>>,
}

pub struct Gateway {
    public_hosts: Vec<String>,
    judging: Judging,
    auth: Option<Authenticator>,
    serving: Option<Serving>,
    /// Set when the configuration is invalid: judged endpoints answer
    /// `config.invalid`; `/readyz` 503.
    blocked: Option<Vec<String>>,
    principals: Mutex<HashMap<Principal, PrincipalState>>,
    /// When each principal's default session was last used.
    defaults: Mutex<HashMap<Principal, Instant>>,
    /// Keys the log's principal and session hashes; random per process.
    log_key: ring::hmac::Key,
    shapes: Option<shapes::Recorder>,
}

/// What a blocked gateway reads of a request body to shape its reply: it
/// holds no upload, whoever sends it.
fn blocked_read() -> server::BodyRead {
    server::BodyRead {
        cap: 64 << 10,
        timeout: Some(Duration::from_secs(10)),
    }
}

/// The problem shown to callers who cannot be authenticated while the
/// gateway's own settings are invalid.
const SETTINGS_INVALID: &str = "the gateway configuration is invalid; its administrator can see the problems in the gateway's log";

impl Gateway {
    /// A serving gateway: `pipeline` gives the engine and judging config every
    /// session shares.
    pub fn new(listen: &Listen, settings: Settings, pipeline: &Pipeline) -> Result<Self, String> {
        let auth = authenticator(&settings)?;
        let client = upstream_client(&settings.upstream)?;
        let l = &settings.limits;
        let limits = StoreLimits {
            idle_ttl: l.idle_ttl,
            session_bytes: l.session_memory,
            holder_bytes: l.principal_memory,
            total_bytes: l.memory,
            max_sessions: l.max_sessions,
            max_sessions_per_holder: l.max_sessions_per_principal,
        };
        // A client could write an unsigned compaction block: in the gateway it
        // is judged as a document (signed ones stay untouched).
        let mut config = pipeline.config().clone();
        config.judge_compaction = true;
        let template = Pipeline::shared(pipeline.engine(), Arc::new(config));
        let sessions = Arc::new(SessionStore::new(template, limits));
        let mut judging = Judging::new(client, sessions);
        judging.permits = crate::permits::Permits::new(l.judging_concurrency, judging_share(l.judging_concurrency));
        judging.queue_timeout = Some(l.queue_timeout);
        judging.max_body = l.max_request_bytes;
        judging.json_limits = Some(server::JsonLimits {
            values: l.max_json_values,
            containers: MAX_JSON_CONTAINERS,
            depth: MAX_JSON_DEPTH,
        });
        judging.inflight = Some(server::Budget::new(l.inflight_memory));
        judging.body_timeout = Some(l.body_timeout);
        judging.upload_timeout = Some(l.upload_timeout);
        let models = settings.models.as_ref().map(|m| m.iter().map(model_json).collect());
        Ok(Gateway {
            public_hosts: listen.public_hosts.clone(),
            judging,
            auth: Some(auth),
            serving: Some(Serving { settings, models }),
            blocked: None,
            principals: Mutex::new(HashMap::new()),
            defaults: Mutex::new(HashMap::new()),
            log_key: log_key(),
            shapes: None,
        })
    }

    /// A blocked gateway: it judges and forwards nothing. With `settings`
    /// (only the judging config was invalid) callers still authenticate and
    /// see the problems; without, they see that the configuration is invalid.
    pub fn blocked(listen: &Listen, problems: Vec<String>, settings: Option<&Settings>) -> Self {
        let auth = settings.and_then(|s| authenticator(s).ok());
        // The key set is fetched with the upstream's own network settings (its
        // proxy and trust roots), never the environment's.
        let client = settings
            .and_then(|s| upstream_client(&s.upstream).ok())
            .unwrap_or_else(|| {
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("an HTTP client without proxies builds")
            });
        Gateway {
            public_hosts: listen.public_hosts.clone(),
            judging: Judging::new(client, server::idle_store()),
            auth,
            serving: None,
            blocked: Some(problems),
            principals: Mutex::new(HashMap::new()),
            defaults: Mutex::new(HashMap::new()),
            log_key: log_key(),
            shapes: None,
        }
    }

    /// Record each judged request's shape into `recorder` (§2.9).
    pub fn with_shapes(mut self, recorder: shapes::Recorder) -> Self {
        self.shapes = Some(recorder);
        self
    }

    pub fn sessions(&self) -> Arc<SessionStore> {
        self.judging.sessions.clone()
    }

    pub fn oidc_keys(&self) -> Option<Arc<OidcKeys>> {
        self.auth.as_ref().and_then(|a| a.oidc_keys().cloned())
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.judging.client
    }

    /// What requests hold now: every exit path gives it all back.
    pub fn in_flight(&self) -> InFlight {
        let mut held = InFlight {
            bytes: self.judging.inflight.as_ref().map_or(0, server::Budget::held_bytes),
            judging: self.judging.permits.held(),
            ..InFlight::default()
        };
        let max_concurrent = self.serving.as_ref().map_or(0, |s| s.settings.limits.max_concurrent_per_principal);
        let map = self.principals.lock().unwrap_or_else(|e| e.into_inner());
        for state in map.values() {
            held.principal_bytes += state.inflight.held_bytes();
            if max_concurrent > 0 {
                held.requests += max_concurrent - state.concurrent.available_permits();
            }
        }
        held
    }

    /// Ready to judge: a valid configuration, the upstream credential loaded
    /// (at config time) and, with OIDC, a key set. No upstream call.
    pub fn ready(&self) -> bool {
        self.blocked.is_none() && self.serving.is_some() && self.auth.as_ref().is_some_and(Authenticator::ready)
    }

    /// Why a request is refused before routing, if it is.
    fn refusal(&self, headers: &HeaderMap, method: &Method) -> Option<&'static str> {
        if method == Method::OPTIONS {
            return Some("preflight");
        }
        if headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site") {
            return Some("browser");
        }
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_ascii_lowercase);
        let Some(host) = host else {
            return Some("host");
        };
        let name = match host.rsplit_once(':') {
            Some((n, p)) if !n.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !n.ends_with(':') => n,
            _ => host.as_str(),
        };
        let ok = self
            .public_hosts
            .iter()
            .any(|entry| *entry == host || (!entry_has_port(entry) && entry == name));
        (!ok).then_some("host")
    }

    /// A keyed hash for the log: correlates one principal's (or session's)
    /// lines within this process, and cannot be reversed by guessing.
    fn tag(&self, value: &str) -> String {
        let t = ring::hmac::sign(&self.log_key, value.as_bytes());
        t.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The session a request belongs to: its principal's, by the session
    /// header, or the principal's default session (short idle TTL).
    fn session_key(&self, principal: &Principal, headers: &HeaderMap) -> SessionKey {
        if let Some(id) = session_id(headers) {
            return SessionKey::new(principal.as_str(), id);
        }
        let key = SessionKey::new(principal.as_str(), DEFAULT_SESSION);
        let ttl = self
            .serving
            .as_ref()
            .map_or(Duration::from_secs(600), |s| s.settings.limits.default_session_ttl);
        let now = Instant::now();
        let mut defaults = self.defaults.lock().unwrap_or_else(|e| e.into_inner());
        if defaults.get(principal).is_some_and(|last| now.duration_since(*last) > ttl) {
            self.judging.sessions.drop_session(&key);
        }
        if defaults.len() > 10_000 {
            defaults.retain(|_, last| now.duration_since(*last) <= ttl);
        }
        defaults.insert(principal.clone(), now);
        key
    }

    /// The per-principal concurrency permit and in-flight budget, or why the
    /// request is limited.
    fn admit(&self, principal: &Principal) -> Result<Admitted, Limited> {
        let Some(serving) = &self.serving else {
            return Ok(Admitted::default());
        };
        let l = &serving.settings.limits;
        let now = Instant::now();
        let mut map = self.principals.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            // Keep the recently used, and any whose permits or budget a request still holds.
            map.retain(|_, s| {
                now.duration_since(s.used) < Duration::from_secs(600) || Arc::strong_count(&s.concurrent) > 1 || s.inflight.in_use()
            });
        }
        let rpm = f64::from(l.requests_per_minute_per_principal);
        let state = map.entry(principal.clone()).or_insert_with(|| PrincipalState {
            concurrent: Arc::new(tokio::sync::Semaphore::new(l.max_concurrent_per_principal.max(1))),
            inflight: server::Budget::new(l.principal_inflight_memory),
            holder: Arc::from(principal.as_str()),
            tokens: rpm,
            refilled: now,
            used: now,
        });
        state.used = now;
        // Concurrency first: a request refused for it spends no rate token.
        let permit = if l.max_concurrent_per_principal == 0 {
            None
        } else {
            match state.concurrent.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    return Err(Limited {
                        retry_after: 1,
                        message: "quis gateway: too many concurrent requests for this principal; retry shortly",
                    })
                }
            }
        };
        if rpm > 0.0 {
            let rate = rpm / 60.0;
            state.tokens = (state.tokens + now.duration_since(state.refilled).as_secs_f64() * rate).min(rpm);
            state.refilled = now;
            if state.tokens < 1.0 {
                let wait = ((1.0 - state.tokens) / rate).ceil().max(1.0) as u64;
                return Err(Limited {
                    retry_after: wait,
                    message: "quis gateway: too many requests for this principal; retry later",
                });
            }
            state.tokens -= 1.0;
        }
        Ok(Admitted {
            permit,
            budget: Some(state.inflight.clone()),
            holder: Some(state.holder.clone()),
        })
    }
}

fn entry_has_port(entry: &str) -> bool {
    match entry.rsplit_once(':') {
        Some((n, p)) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && (n.ends_with(']') || !n.contains(':')),
        None => false,
    }
}

fn log_key() -> ring::hmac::Key {
    let rng = ring::rand::SystemRandom::new();
    ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).expect("the OS random source works")
}

fn authenticator(settings: &Settings) -> Result<Authenticator, String> {
    Ok(match &settings.auth {
        Auth::Tokens { file } => Authenticator::tokens(auth::read_tokens_file(file)?),
        Auth::Oidc(oidc) => Authenticator::oidc(Arc::new(OidcKeys::new(oidc.clone()))),
        Auth::TrustedProxy { secret } => Authenticator::trusted_proxy(secret),
    })
}

/// The upstream client: no redirects, and **no ambient proxy** — only
/// `upstream.proxy`. Trust roots: the bundled Mozilla set plus
/// `upstream.ca_bundle`, never `SSL_CERT_FILE` and the like.
fn upstream_client(upstream: &config::Upstream) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .no_proxy();
    if let Some(proxy) = &upstream.proxy {
        let proxy = reqwest::Proxy::all(proxy).map_err(|_| "upstream.proxy is not a usable proxy URL".to_string())?;
        builder = builder.proxy(proxy);
    }
    if let Some(path) = &upstream.ca_bundle {
        let pem = std::fs::read(path).map_err(|e| format!("upstream.ca_bundle cannot be read ({})", e.kind()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|_| "upstream.ca_bundle holds no usable PEM certificate".to_string())?;
        if certs.is_empty() {
            return Err("upstream.ca_bundle holds no PEM certificate".into());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|_| "the upstream HTTP client cannot be built".to_string())
}

/// A served model entry: `type` and `display_name` as the API's list has
/// them, plus what Claude Desktop reads.
fn model_json(m: &config::Model) -> Value {
    let mut v = json!({"type": "model", "id": m.id, "display_name": m.display_name.as_deref().unwrap_or(&m.id)});
    if let Some(d) = &m.description {
        v["description"] = json!(d);
    }
    if let Some(t) = &m.anthropic_family_tier {
        v["anthropic_family_tier"] = json!(t);
    }
    if let Some(b) = m.is_family_default {
        v["is_family_default"] = json!(b);
    }
    if let Some(b) = m.supports_1m {
        v["supports_1m"] = json!(b);
    }
    if let Some(n) = m.max_input_tokens {
        v["max_input_tokens"] = json!(n);
    }
    v
}

fn anthropic_error(status: StatusCode, kind: &str, message: &str) -> Response<Body> {
    server::json_response(status, &json!({"type": "error", "error": {"type": kind, "message": message}}))
}

/// What requests hold, from [`Gateway::in_flight`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InFlight {
    /// The total in-flight budget's bytes.
    pub bytes: usize,
    /// Every principal's in-flight budget's bytes, together.
    pub principal_bytes: usize,
    /// Judging permits.
    pub judging: usize,
    /// Per-principal concurrency permits, together.
    pub requests: usize,
}

/// What a principal's request holds while it runs.
#[derive(Default)]
struct Admitted {
    /// A concurrency permit, held to the end of the response body.
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The principal's in-flight byte budget.
    budget: Option<server::Budget>,
    /// Whom the judging permit is for.
    holder: Option<Arc<str>>,
}

/// One principal's share of `judging_concurrency` permits: half (at least
/// one). It may hold more while no one else waits; a permit that comes back
/// goes to a principal under its share first ([`crate::permits`]).
pub fn judging_share(judging_concurrency: usize) -> usize {
    (judging_concurrency / 2).max(1)
}

/// A per-principal limit was hit: 429 with an integer `retry-after`.
struct Limited {
    retry_after: u64,
    message: &'static str,
}

impl Limited {
    fn response(&self) -> Response<Body> {
        let mut r = anthropic_error(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", self.message);
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(self.retry_after));
        r
    }
}

const UNAUTHORIZED: &str = "quis gateway: this credential is not valid here. Use the gateway token or the \
    organization sign-in you were given; a Claude subscription login is never accepted or relayed.";

/// Content-free health answers.
fn health(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(if status.is_success() { "ok\n" } else { "not ready\n" }))
        .expect("static response parts are valid")
}

/// Holds a per-principal permit until the response body is done (streams
/// included).
struct Guarded {
    inner: Body,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl http_body::Body for Guarded {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// What one request's log line carries: counts, names, hashes.
#[derive(Default)]
struct Line {
    route: &'static str,
    verdict: &'static str,
    principal: Option<String>,
    session: Option<String>,
    placeholders: usize,
    categories: Vec<String>,
    judge_micros: u64,
    signals: Vec<String>,
    why: &'static str,
}

pub fn router(state: Arc<Gateway>) -> axum::Router {
    axum::Router::new().fallback(handle).with_state(state)
}

async fn handle(State(gw): State<Arc<Gateway>>, req: Request<Body>) -> Response<Body> {
    let started = Instant::now();
    let mut line = Line::default();
    let response = route(&gw, req, &mut line).await;
    let status = response.status().as_u16();
    let micros = started.elapsed().as_micros() as u64;
    if line.route == "health" {
        return response;
    }
    tracing::info!(
        target: "quis::gateway",
        route = line.route,
        status,
        micros,
        verdict = line.verdict,
        why = line.why,
        principal = line.principal.as_deref().unwrap_or("-"),
        session = line.session.as_deref().unwrap_or("-"),
        placeholders = line.placeholders,
        categories = ?line.categories,
        judge_micros = line.judge_micros,
        signals = ?line.signals,
        "request"
    );
    response
}

async fn route(gw: &Gateway, mut req: Request<Body>, line: &mut Line) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if method == Method::GET || method == Method::HEAD {
        match path.as_str() {
            "/healthz" => {
                line.route = "health";
                return health(StatusCode::OK);
            }
            "/readyz" => {
                line.route = "health";
                return health(if gw.ready() { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE });
            }
            _ => {}
        }
    }
    if let Some(why) = gw.refusal(req.headers(), &method) {
        line.route = "refused";
        line.verdict = "refused";
        line.why = why;
        return anthropic_error(
            StatusCode::FORBIDDEN,
            "permission_error",
            "quis gateway: this request is refused (browsers and unknown host names are not served)",
        );
    }
    let route = classify(&method, &path);
    line.route = route.name();
    match route {
        Route::Hello => {
            line.verdict = "not_found";
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .expect("static response parts are valid");
        }
        Route::Refuse => {
            line.verdict = "refused";
            line.why = "route";
            return anthropic_error(
                StatusCode::FORBIDDEN,
                "permission_error",
                "quis gateway: this endpoint is not one quis can judge, so it is refused rather than sent unjudged",
            );
        }
        Route::Judged(_) | Route::Models(_) => {}
    }

    // Who is calling.
    let Some(authenticator) = &gw.auth else {
        line.verdict = "blocked";
        return match route {
            Route::Judged(endpoint) => {
                server::config_invalid(Provider::Anthropic, endpoint, req, &[SETTINGS_INVALID.to_string()], blocked_read()).await
            }
            _ => anthropic_error(StatusCode::SERVICE_UNAVAILABLE, "api_error", SETTINGS_INVALID),
        };
    };
    let mut kid_miss = false;
    let principal = match authenticator.authenticate(req.headers(), &mut kid_miss) {
        Authn::Ok(p) => p,
        Authn::Unauthorized(why) => {
            if kid_miss {
                refresh_on_kid_miss(gw);
            }
            line.verdict = "unauthorized";
            line.why = why;
            return anthropic_error(StatusCode::UNAUTHORIZED, "authentication_error", UNAUTHORIZED);
        }
        Authn::Unavailable(why) => {
            line.verdict = "unavailable";
            line.why = why;
            let mut r = anthropic_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "quis gateway: the identity provider's keys are not loaded; retry shortly",
            );
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(5u64));
            return r;
        }
    };
    line.principal = Some(gw.tag(principal.as_str()));

    let Some(serving) = &gw.serving else {
        line.verdict = "blocked";
        let problems = gw.blocked.clone().unwrap_or_default();
        return match route {
            Route::Judged(endpoint) => {
                server::config_invalid(Provider::Anthropic, endpoint, req, &problems, blocked_read()).await
            }
            _ => anthropic_error(StatusCode::SERVICE_UNAVAILABLE, "api_error", SETTINGS_INVALID),
        };
    };
    let settings = &serving.settings;

    // Subscription markers are refused in every mode (§2.8 rule 3).
    if policy::has_subscription_marker(req.headers(), &settings.policy.subscription_markers) {
        line.verdict = "refused";
        line.why = "subscription_marker";
        return anthropic_error(StatusCode::FORBIDDEN, "permission_error", policy::SUBSCRIPTION_REFUSAL);
    }

    let Admitted { permit, budget, holder } = match gw.admit(&principal) {
        Ok(a) => a,
        Err(limited) => {
            line.verdict = "limited";
            return limited.response();
        }
    };

    let upstream = &settings.upstream;
    let headers = policy::HeaderPolicy {
        credential: upstream.credential.as_ref(),
        forward: &upstream.forward_headers,
        set: &upstream.headers,
    }
    .apply(req.headers());
    let base = settings.upstream.base_url.as_str();
    let mut target = format!("{base}{path}");
    if let Some(q) = req.uri().query() {
        target.push('?');
        target.push_str(q);
    }

    let response = match route {
        Route::Models(id_at) => {
            if server::has_body(req.headers()) {
                line.verdict = "refused";
                line.why = "body";
                return anthropic_error(
                    StatusCode::FORBIDDEN,
                    "permission_error",
                    "quis gateway: a model-list request must not carry a body",
                );
            }
            match &serving.models {
                Some(models) => {
                    line.verdict = "served";
                    models_reply(models, id_at.map(|at| &path[at..]))
                }
                None => {
                    line.verdict = "passed";
                    *req.headers_mut() = headers;
                    let forward = |h: &HeaderMap, t: bool| server::forward_headers(h, t);
                    server::passthrough(&gw.judging.client, Provider::Anthropic, target, req, &forward).await
                }
            }
        }
        Route::Judged(endpoint) => {
            let key = gw.session_key(&principal, req.headers());
            line.session = Some(session_tag(gw, &principal, req.headers()));
            let refuse_tools = settings.policy.server_tools == config::ServerTools::Refuse;
            let shapes = gw.shapes.as_ref();
            let beta = req.headers().get("anthropic-beta").cloned();
            let inspect = move |body: &Value| -> Option<Response<Body>> {
                if let Some(recorder) = shapes {
                    recorder.record(endpoint, beta.as_ref(), body);
                }
                if refuse_tools {
                    if let Some(kind) = policy::server_tool(body) {
                        return Some(anthropic_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_request_error",
                            &policy::server_tool_message(&kind),
                        ));
                    }
                }
                None
            };
            let exchange = Exchange {
                provider: Provider::Anthropic,
                endpoint,
                target,
                key,
                inspect: Some(&inspect),
                budget,
                upstream_headers: Some(headers),
                holder,
                upstream_provider: serving.settings.upstream.provider.clone(),
            };
            let judged = server::judged(&gw.judging, exchange, req).await;
            // Signed blocks go out unchanged (the same JSON value); what quis
            // would have changed in them is logged as names and counts only,
            // once per session and block (the memo is aam-core's).
            for note in &judged.report.signed {
                tracing::warn!(
                    target: "quis::gateway",
                    block = note.kind,
                    principal = line.principal.as_deref().unwrap_or("-"),
                    session = line.session.as_deref().unwrap_or("-"),
                    categories = ?note.categories,
                    values = note.values,
                    originals = note.originals,
                    signals = ?note.signals,
                    unjudged = note.unjudged.unwrap_or("-"),
                    "a signed block carries text quis would change; forwarded unchanged (it cannot be edited without \
                     breaking its signature)"
                );
            }
            line.verdict = judged.report.verdict;
            line.placeholders = judged.report.placeholders;
            line.categories = judged.report.categories;
            line.judge_micros = judged.report.judge_micros;
            line.signals = judged.report.signals;
            judged.response
        }
        Route::Hello | Route::Refuse => unreachable!("answered above"),
    };
    // An upstream's cookies are for no one behind the gateway.
    let mut response = response;
    response.headers_mut().remove(header::SET_COOKIE);
    match permit {
        Some(permit) => response.map(|inner| Body::new(Guarded { inner, _permit: permit })),
        None => response,
    }
}

/// A usable `x-claude-code-session-id`: 1–128 visible ASCII characters. Any
/// other value means the principal's default session — for the key and the
/// log line alike.
fn session_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|id| (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic()))
}

/// The session id's keyed hash, scoped by principal (`-` for the default session).
fn session_tag(gw: &Gateway, principal: &Principal, headers: &HeaderMap) -> String {
    match session_id(headers) {
        Some(id) => gw.tag(&format!("{}\u{0}{id}", principal.as_str())),
        None => "default".into(),
    }
}

fn models_reply(models: &[Value], id: Option<&str>) -> Response<Body> {
    match id {
        None => {
            let first = models.first().map(|m| m["id"].clone()).unwrap_or(Value::Null);
            let last = models.last().map(|m| m["id"].clone()).unwrap_or(Value::Null);
            server::json_response(
                StatusCode::OK,
                &json!({"data": models, "has_more": false, "first_id": first, "last_id": last}),
            )
        }
        Some(id) => match models.iter().find(|m| m["id"] == id) {
            Some(m) => server::json_response(StatusCode::OK, m),
            None => anthropic_error(StatusCode::NOT_FOUND, "not_found_error", "quis gateway: no such model here"),
        },
    }
}

/// An unknown `kid` may mean the IdP rotated its keys: refresh, at most
/// every few minutes.
fn refresh_on_kid_miss(gw: &Gateway) {
    let Some(keys) = gw.oidc_keys() else {
        return;
    };
    if !keys.may_refresh() {
        return;
    }
    let client = gw.client().clone();
    tokio::spawn(async move {
        match keys.refresh(&client).await {
            Ok(n) => tracing::info!(target: "quis::gateway", keys = n, "identity provider key set refreshed"),
            Err(problem) => tracing::warn!(target: "quis::gateway", problem, "identity provider key set refresh failed"),
        }
    });
}

/// What holds connections in check (from `limits`).
#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    pub header_timeout: Duration,
    pub max_connections: usize,
    /// 0: no per-address cap.
    pub max_connections_per_ip: usize,
}

impl From<&config::Limits> for ConnLimits {
    fn from(l: &config::Limits) -> Self {
        ConnLimits {
            header_timeout: l.header_timeout,
            max_connections: l.max_connections,
            max_connections_per_ip: l.max_connections_per_ip,
        }
    }
}

impl Default for ConnLimits {
    fn default() -> Self {
        ConnLimits::from(&config::Limits::default())
    }
}

/// One client address's open connections; the count goes down when dropped.
struct AddressSlot {
    counts: Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
    ip: std::net::IpAddr,
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// How long in-flight connections get to finish once shutdown starts.
const DRAIN: Duration = Duration::from_secs(5);

/// Serve until `shutdown` resolves: plain HTTP, or TLS with `tls`. Every
/// connection is HTTP/1.1 under hyper's timer: a request head (and a
/// keep-alive connection's next one) must arrive within
/// `conn.header_timeout`, and so must a TLS handshake. At most
/// `conn.max_connections` are open (accepting waits for a free slot), and at
/// most `conn.max_connections_per_ip` from one address (more are closed at
/// once).
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<Gateway>,
    tls: Option<Arc<rustls::ServerConfig>>,
    conn: ConnLimits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let router = router(state);
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Arc::new(tokio::sync::Semaphore::new(conn.max_connections));
    let counts: Arc<Mutex<HashMap<std::net::IpAddr, usize>>> = Arc::default();
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(conn.header_timeout)
        .keep_alive(true);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let slot = tokio::select! {
            _ = &mut shutdown => break,
            slot = slots.clone().acquire_owned() => slot.expect("the semaphore is never closed"),
        };
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(target: "quis::gateway", kind = ?e.kind(), "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let address = if conn.max_connections_per_ip > 0 {
            let ip = peer.ip();
            let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
            let n = map.entry(ip).or_insert(0);
            if *n >= conn.max_connections_per_ip {
                drop(map);
                tracing::warn!(target: "quis::gateway", "connection refused: too many from one address");
                drop(stream);
                continue;
            }
            *n += 1;
            Some(AddressSlot { counts: counts.clone(), ip })
        } else {
            None
        };
        let _ = stream.set_nodelay(true);
        let (router, acceptor, http) = (router.clone(), acceptor.clone(), http.clone());
        tokio::spawn(async move {
            let _held = (slot, address);
            let service = hyper_util::service::TowerToHyperService::new(router);
            match acceptor {
                None => {
                    let _ = http.serve_connection(hyper_util::rt::TokioIo::new(stream), service).await;
                }
                Some(acceptor) => {
                    let Ok(Ok(tls)) = tokio::time::timeout(conn.header_timeout, acceptor.accept(stream)).await else {
                        tracing::debug!(target: "quis::gateway", "TLS handshake failed or timed out");
                        return;
                    };
                    let _ = http.serve_connection(hyper_util::rt::TokioIo::new(tls), service).await;
                }
            }
        });
    }
    // Let in-flight connections finish, briefly.
    let all = u32::try_from(conn.max_connections).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(DRAIN, slots.acquire_many(all)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let (post, get, head) = (Method::POST, Method::GET, Method::HEAD);
        assert_eq!(classify(&post, "/v1/messages"), Route::Judged(Endpoint::AnthropicMessages));
        assert_eq!(classify(&post, "/v1/messages/count_tokens"), Route::Judged(Endpoint::AnthropicCountTokens));
        assert_eq!(classify(&get, "/v1/models"), Route::Models(None));
        assert_eq!(classify(&get, "/v1/models/claude-x"), Route::Models(Some(11)));
        assert_eq!(classify(&head, "/api/hello"), Route::Hello);
        for (m, p) in [
            (&post, "/v1/messages/batches"),
            (&post, "/v1/messages/"),
            (&post, "/v1/complete"),
            (&post, "/v1/files"),
            (&get, "/v1/files"),
            (&get, "/v1/messages"),
            (&post, "/v1/models"),
            (&get, "/v1/models/a/b"),
            (&get, "/api/hello"),
            (&post, "/anthropic/v1/messages"),
            (&post, "/v1//messages"),
            (&post, "/v1/%6Dessages"),
            (&post, "/v1/./messages"),
            (&Method::DELETE, "/v1/messages"),
            (&Method::PUT, "/v1/messages"),
        ] {
            assert_eq!(classify(m, p), Route::Refuse, "{m} {p}");
        }
    }

    #[test]
    fn session_ids_are_read_one_way_for_keys_and_logs() {
        let mut h = HeaderMap::new();
        assert_eq!(session_id(&h), None);
        h.insert(SESSION_HEADER, HeaderValue::from_static("s-1"));
        assert_eq!(session_id(&h), Some("s-1"));
        h.insert(SESSION_HEADER, HeaderValue::from_str(&"x".repeat(129)).unwrap());
        assert_eq!(session_id(&h), None, "too long: the default session, and logged as such");
        h.insert(SESSION_HEADER, HeaderValue::from_static("a b"));
        assert_eq!(session_id(&h), None);
    }

    #[test]
    fn host_entries() {
        assert!(entry_has_port("gw.example.com:8443"));
        assert!(entry_has_port("[::1]:8443"));
        assert!(!entry_has_port("gw.example.com"));
        assert!(!entry_has_port("::1"));
    }
}
