//! `gateway.yaml`: what `quis gateway` serves, who may call it, where it sends
//! judged requests.
//!
//! Read in two steps. `listen` first: without a valid listener the gateway
//! cannot start at all (exit 11). Then everything else: a problem there starts
//! the gateway **blocked** — `/readyz` answers 503 and judged endpoints answer
//! `config.invalid` (§2.7) — never with a default standing in for what the
//! operator wrote.
//!
//! Secrets (`upstream.auth.*`, `auth.trusted_proxy.secret`) are written as
//! `${VAR}` (an environment variable that must be set) or `${file:/abs/path}`
//! (the file's content, trimmed). Problems name fields and file locations,
//! never a value: a `config.invalid` reply carries them to callers.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::commands::proxy::{parse_duration, parse_size};

/// A credential from the config. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// `listen`: where the gateway serves.
#[derive(Debug, Clone)]
pub struct Listen {
    pub address: SocketAddr,
    /// Names the `Host` header must carry (DNS-rebinding defence). An entry
    /// without a port matches any port. Loopback binds default to
    /// `127.0.0.1:<port>` and `localhost:<port>`.
    pub public_hosts: Vec<String>,
    pub tls: Option<Tls>,
    /// A non-loopback bind without TLS: allowed only when set, with a warning.
    pub allow_plaintext: bool,
}

#[derive(Debug, Clone)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// `auth.mode`.
#[derive(Debug, Clone)]
pub enum Auth {
    /// `sha256(token) principal` lines in a private file.
    Tokens { file: PathBuf },
    Oidc(Oidc),
    /// Behind the Claude apps gateway: a shared secret, then its identity header.
    TrustedProxy { secret: Secret },
}

impl Auth {
    pub fn mode(&self) -> &'static str {
        match self {
            Auth::Tokens { .. } => "tokens",
            Auth::Oidc(_) => "oidc",
            Auth::TrustedProxy { .. } => "trusted-proxy",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Oidc {
    pub issuer: String,
    /// Required: without it the gateway would accept tokens issued to any
    /// application of the tenant.
    pub audiences: Vec<String>,
    pub jwks: JwksSource,
    pub jwks_refresh: Duration,
    /// `RS256` and/or `ES256`; never `none` or `HS*`.
    pub algorithms: Vec<String>,
    /// The claims that name the principal, first present wins (`oid`, `sub`).
    pub principal_claims: Vec<String>,
    pub clock_skew: Duration,
}

#[derive(Debug, Clone)]
pub enum JwksSource {
    File(PathBuf),
    Url(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    Anthropic,
    BedrockMantle,
    Foundry,
    AnthropicCompatible,
}

impl UpstreamKind {
    pub fn name(self) -> &'static str {
        match self {
            UpstreamKind::Anthropic => "anthropic",
            UpstreamKind::BedrockMantle => "bedrock-mantle",
            UpstreamKind::Foundry => "foundry",
            UpstreamKind::AnthropicCompatible => "anthropic-compatible",
        }
    }
}

/// How the org's credential is sent upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// `x-api-key`.
    ApiKey(Secret),
    /// `Authorization: Bearer` (WIF, Mantle, Entra).
    Bearer(Secret),
}

#[derive(Debug, Clone)]
pub struct Upstream {
    pub kind: UpstreamKind,
    /// Origin plus optional path prefix, no trailing slash.
    pub base_url: String,
    /// `None` only with `forward_client_credential`.
    pub credential: Option<Credential>,
    /// Chain in front of a gateway that does its own auth: the caller's
    /// credential goes upstream (subscription markers are still refused).
    pub forward_client_credential: bool,
    /// The only proxy used: ambient `HTTPS_PROXY`/`ALL_PROXY` are ignored.
    pub proxy: Option<String>,
    /// Extra trust roots (PEM), beyond the bundled Mozilla set.
    pub ca_bundle: Option<PathBuf>,
    /// Client header names (exact, lower-case) forwarded on top of the
    /// built-in allowlist, for a routing header the next hop needs.
    pub forward_headers: Vec<String>,
    /// Headers quis sets on every upstream request from the config (values
    /// may be secrets); a client's header of the same name never goes on.
    pub headers: Vec<(String, Secret)>,
    /// `upstream.provider`: the label of this upstream when it isn't a first-party host, a
    /// circuit's `target_endpoint` (e.g. `local`). A first-party host is always its own provider.
    pub provider: Option<String>,
}

/// Client headers whose text a value quis restored can end up in (Codex's turn metadata): the
/// proxy forward-maps them, the gateway never forwards them.
pub const TEXT_HEADERS: &[&str] = &["x-codex-turn-metadata"];

/// Header names an admin may not forward from clients or set statically:
/// quis owns them (credentials, transport, identity, its own).
pub fn reserved_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "x-api-key"
            | "proxy-authorization"
            | "cookie"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "expect"
            | "content-encoding"
            | "accept-encoding"
    ) || name.starts_with("x-claude-gateway-")
        || name.starts_with("x-quis")
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One entry of the served `GET /v1/models` list.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub anthropic_family_tier: Option<String>,
    pub is_family_default: Option<bool>,
    pub supports_1m: Option<bool>,
    pub max_input_tokens: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTools {
    /// 400 for a provider-executed tool: its results would reach the model unjudged.
    Refuse,
    Allow,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub server_tools: ServerTools,
    /// `anthropic-beta` values that mark subscription (claude.ai OAuth)
    /// traffic; refused with 403. Unconfirmed: the public docs name no value,
    /// so the default list is empty.
    pub subscription_markers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub idle_ttl: Duration,
    /// Idle TTL of a principal's default session (requests without a session header).
    pub default_session_ttl: Duration,
    pub session_memory: usize,
    pub principal_memory: usize,
    pub memory: usize,
    pub max_sessions: usize,
    pub max_sessions_per_principal: usize,
    pub judging_concurrency: usize,
    pub queue_timeout: Duration,
    /// 0: unlimited.
    pub max_concurrent_per_principal: usize,
    /// 0: unlimited.
    pub requests_per_minute_per_principal: u32,
    /// Largest request body (the Messages API's own limit, 32 MB).
    pub max_request_bytes: usize,
    /// JSON values one request body may hold: scalars, strings (object keys
    /// included), objects and arrays. A real Claude Code request holds tens
    /// of thousands.
    pub max_json_values: usize,
    /// In-flight request bytes per principal and in total (each request
    /// weighs 4 × its length), taken before its body is read.
    pub principal_inflight_memory: usize,
    pub inflight_memory: usize,
    /// A request head must arrive within this; also how long a keep-alive
    /// connection may wait idle for its next request.
    pub header_timeout: Duration,
    /// How long a request body may stall, no bytes at all (then 408).
    pub body_timeout: Duration,
    /// A whole request body must arrive within this, however steadily
    /// (then 408): an upload never holds its budget for longer.
    pub upload_timeout: Duration,
    /// Open connections, in total and per client address (0: no per-address cap).
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Hybrid mode: `/v1/process/stream` calls to the hosted gate in flight at
    /// once (1 to 64). One gateway serves a whole organisation, so it may hold
    /// more than one session's quis does; above the gate's per-account stream
    /// limit (`GATE_PROCESS_MAX_STREAMS`) it gains nothing, as the gate refuses
    /// the extra streams with 429 and they wait to be retried.
    pub hosted_streams: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            idle_ttl: Duration::from_secs(8 * 3600),
            default_session_ttl: Duration::from_secs(10 * 60),
            session_memory: 64 << 20,
            principal_memory: 256 << 20,
            memory: 1 << 30,
            max_sessions: 10_000,
            max_sessions_per_principal: 64,
            judging_concurrency: std::thread::available_parallelism().map_or(4, |n| n.get()),
            queue_timeout: Duration::from_secs(10),
            max_concurrent_per_principal: 32,
            requests_per_minute_per_principal: 0,
            max_request_bytes: 32 << 20,
            max_json_values: 2_000_000,
            principal_inflight_memory: 256 << 20,
            inflight_memory: 1 << 30,
            header_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(60),
            upload_timeout: Duration::from_secs(600),
            max_connections: 4096,
            max_connections_per_ip: 1024,
            hosted_streams: aam_core::hosted::MAX_CONCURRENT_STREAMS,
        }
    }
}

/// Everything but `listen`.
#[derive(Debug, Clone)]
pub struct Settings {
    pub auth: Auth,
    pub upstream: Upstream,
    /// `None`: `GET /v1/models` passes through to the upstream.
    pub models: Option<Vec<Model>>,
    pub policy: Policy,
    pub limits: Limits,
    /// The AAM judging config (docs/aam-plugin.md §7), resolved against the
    /// gateway file's folder. `None`: the usual resolution.
    pub aam_config: Option<PathBuf>,
}

/// A read `gateway.yaml`: the listener, and the rest or its problems.
#[derive(Debug)]
pub struct Loaded {
    pub listen: Listen,
    pub settings: Result<Settings, Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Read on its own first (see [`parse`]).
    #[serde(rename = "listen")]
    _listen: Option<serde_yaml::Value>,
    auth: Option<AuthFile>,
    upstream: Option<UpstreamFile>,
    models: Option<Vec<Model>>,
    policy: Option<PolicyFile>,
    limits: Option<LimitsFile>,
    aam_config: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenFile {
    address: Option<String>,
    public_hosts: Option<Vec<String>>,
    tls: Option<TlsFile>,
    allow_plaintext: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsFile {
    cert: String,
    key: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthFile {
    mode: Option<String>,
    tokens_file: Option<String>,
    oidc: Option<OidcFile>,
    trusted_proxy: Option<TrustedProxyFile>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcFile {
    issuer: Option<String>,
    audience: Option<OneOrMany>,
    jwks_file: Option<String>,
    jwks_url: Option<String>,
    jwks_refresh: Option<String>,
    algorithms: Option<Vec<String>>,
    principal_claims: Option<Vec<String>>,
    clock_skew: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedProxyFile {
    secret: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamFile {
    kind: Option<String>,
    provider: Option<String>,
    base_url: Option<String>,
    auth: Option<UpstreamAuthFile>,
    forward_client_credential: Option<bool>,
    proxy: Option<String>,
    ca_bundle: Option<String>,
    allow_plaintext: Option<bool>,
    forward_headers: Option<Vec<String>>,
    headers: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamAuthFile {
    api_key: Option<String>,
    bearer: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    server_tools: Option<String>,
    subscription_markers: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    idle_ttl: Option<String>,
    default_session_ttl: Option<String>,
    session_memory: Option<String>,
    principal_memory: Option<String>,
    memory: Option<String>,
    max_sessions: Option<u64>,
    max_sessions_per_principal: Option<u64>,
    judging_concurrency: Option<u64>,
    queue_timeout: Option<String>,
    max_concurrent_per_principal: Option<u64>,
    requests_per_minute_per_principal: Option<u32>,
    max_request_bytes: Option<String>,
    max_json_values: Option<u64>,
    principal_inflight_memory: Option<String>,
    inflight_memory: Option<String>,
    header_timeout: Option<String>,
    body_timeout: Option<String>,
    upload_timeout: Option<String>,
    max_connections: Option<u64>,
    max_connections_per_ip: Option<u64>,
    hosted_streams: Option<u64>,
}

/// Read `path`. `Err`: the gateway cannot start (no usable listener, or the
/// file is unreadable or not YAML).
pub fn load(path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Loaded, Vec<String>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| vec![format!("the gateway config file cannot be read ({})", e.kind())])?;
    let base = path.parent().unwrap_or(Path::new("."));
    parse(&text, base, env)
}

/// Parse `text`; relative paths resolve against `base`.
pub fn parse(text: &str, base: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Loaded, Vec<String>> {
    let value: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| vec![yaml_problem(&e)])?;
    if !value.is_mapping() {
        return Err(vec!["the gateway config file must be a YAML mapping".into()]);
    }
    let listen_value = value.get("listen").cloned().unwrap_or(serde_yaml::Value::Null);
    let listen = listen(listen_value, base)?;
    let settings = match serde_yaml::from_str::<File>(text) {
        Ok(file) => settings(file, base, env),
        Err(e) => Err(vec![yaml_problem(&e)]),
    };
    Ok(Loaded { listen, settings })
}

/// A serde_yaml error as a problem: where, and what kind — never the text
/// it quotes (an unknown key or a wrong value could be a pasted secret).
fn yaml_problem(e: &serde_yaml::Error) -> String {
    let message = e.to_string();
    let at = e
        .location()
        .map(|l| format!(" at line {}, column {}", l.line(), l.column()))
        .unwrap_or_default();
    // serde_yaml prefixes the path of known keys and indices: `upstream.auth: …`.
    let path = message
        .split_once(": ")
        .map(|(p, _)| p)
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.[]".contains(&b)));
    let under = path.map(|p| format!(" under {p}")).unwrap_or_default();
    let what = if message.contains("unknown field") {
        "an unknown key".to_string()
    } else if let Some(field) = message
        .split("missing field `")
        .nth(1)
        .and_then(|rest| rest.split('`').next())
        .filter(|f| f.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    {
        // A schema name, not the file's text.
        format!("missing key {field}")
    } else if message.contains("invalid type") || message.contains("did not match any variant") {
        "a value of the wrong type".to_string()
    } else if message.contains("invalid value") {
        "an invalid value".to_string()
    } else {
        "invalid YAML".to_string()
    };
    format!("gateway config: {what}{under}{at}")
}

fn listen(value: serde_yaml::Value, base: &Path) -> Result<Listen, Vec<String>> {
    if value.is_null() {
        return Err(vec!["listen.address is required (e.g. 127.0.0.1:8443)".into()]);
    }
    let file: ListenFile = serde_yaml::from_value(value).map_err(|e| {
        let mut p = yaml_problem(&e);
        p = p.replace("gateway config: ", "gateway config listen: ");
        vec![p]
    })?;
    let mut problems = Vec::new();
    let address = match file.address.as_deref().map(str::parse::<SocketAddr>) {
        Some(Ok(a)) => Some(a),
        Some(Err(_)) => {
            problems.push("listen.address must be an IP address and port (e.g. 127.0.0.1:8443 or 0.0.0.0:443)".into());
            None
        }
        None => {
            problems.push("listen.address is required (e.g. 127.0.0.1:8443)".into());
            None
        }
    };
    let tls = file.tls.map(|t| Tls {
        cert: resolve(base, &t.cert),
        key: resolve(base, &t.key),
    });
    let allow_plaintext = file.allow_plaintext.unwrap_or(false);
    let mut public_hosts = Vec::new();
    for (i, host) in file.public_hosts.unwrap_or_default().into_iter().enumerate() {
        if valid_host(&host) {
            public_hosts.push(host.to_ascii_lowercase());
        } else {
            problems.push(format!("listen.public_hosts[{i}] must be a host name, optionally with :port"));
        }
    }
    if let Some(address) = address {
        let loopback = address.ip().is_loopback();
        if !loopback && tls.is_none() && !allow_plaintext {
            problems.push(
                "listen.address is not loopback and listen.tls is not set: terminate TLS in front and set \
                 listen.allow_plaintext: true, or set listen.tls"
                    .into(),
            );
        }
        if public_hosts.is_empty() {
            if loopback {
                let port = address.port();
                public_hosts = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")];
            } else {
                problems.push("listen.public_hosts is required when listen.address is not loopback".into());
            }
        }
    }
    match address {
        Some(address) if problems.is_empty() => Ok(Listen {
            address,
            public_hosts,
            tls,
            allow_plaintext,
        }),
        _ => Err(problems),
    }
}

fn valid_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, _)) if !n.ends_with(']') && n.contains(':') => (host, None), // bare IPv6
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    let name_ok = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.[]:".contains(&b));
    name_ok && port.is_none_or(|p| p.parse::<u16>().is_ok())
}

fn resolve(base: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// A secret field: `${VAR}`, `${file:/abs/path}` or the literal value.
fn secret(field: &str, raw: &str, env: &dyn Fn(&str) -> Option<String>, problems: &mut Vec<String>) -> Option<Secret> {
    let value = if let Some(inner) = raw.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        if let Some(path) = inner.strip_prefix("file:") {
            if !Path::new(path).is_absolute() {
                problems.push(format!("{field}: ${{file:…}} needs an absolute path"));
                return None;
            }
            match std::fs::read_to_string(path) {
                Ok(text) => text.trim().to_string(),
                Err(e) => {
                    problems.push(format!("{field}: the file it names cannot be read ({})", e.kind()));
                    return None;
                }
            }
        } else if !inner.is_empty()
            && inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !inner.as_bytes()[0].is_ascii_digit()
        {
            match env(inner).filter(|v| !v.is_empty()) {
                Some(v) => v,
                None => {
                    problems.push(format!("{field}: the environment variable it names is not set"));
                    return None;
                }
            }
        } else {
            problems.push(format!("{field}: write ${{VAR}} or ${{file:/absolute/path}}"));
            return None;
        }
    } else {
        raw.to_string()
    };
    if value.is_empty() {
        problems.push(format!("{field} is empty"));
        return None;
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        problems.push(format!("{field} must be visible ASCII without spaces"));
        return None;
    }
    Some(Secret(value))
}

fn duration(field: &str, raw: Option<&str>, default: Duration, problems: &mut Vec<String>) -> Duration {
    match raw.map(parse_duration) {
        None => default,
        Some(Ok(d)) if !d.is_zero() => d,
        Some(_) => {
            problems.push(format!("{field} must be a positive duration such as 30s, 15m or 8h"));
            default
        }
    }
}

fn size(field: &str, raw: Option<&str>, default: usize, problems: &mut Vec<String>) -> usize {
    match raw.map(parse_size) {
        None => default,
        Some(Ok(n)) => n,
        Some(Err(_)) => {
            problems.push(format!("{field} must be a size such as 16MiB or 1GiB"));
            default
        }
    }
}

fn count(field: &str, raw: Option<u64>, default: usize, min: u64, problems: &mut Vec<String>) -> usize {
    match raw {
        None => default,
        Some(n) if n >= min => usize::try_from(n).unwrap_or(usize::MAX),
        Some(_) => {
            problems.push(format!("{field} must be at least {min}"));
            default
        }
    }
}

/// An `http(s)://` URL: (scheme, the rest). Nothing else is accepted.
fn url_parts(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split('/').next()?;
    let ok = matches!(scheme, "http" | "https")
        && !host.is_empty()
        && !rest.contains(['?', '#', ' '])
        && !host.contains('@');
    ok.then_some((scheme, rest))
}

fn url_is_loopback(rest: &str) -> bool {
    let host = rest.split('/').next().unwrap_or_default();
    let name = host
        .strip_prefix('[')
        .and_then(|h| h.split_once(']'))
        .map(|(n, _)| n)
        .unwrap_or_else(|| host.rsplit_once(':').map_or(host, |(n, _)| n));
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn settings(file: File, base: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Settings, Vec<String>> {
    let mut problems = Vec::new();
    let auth = auth(file.auth.unwrap_or_default(), base, env, &mut problems);
    let upstream = upstream(file.upstream.unwrap_or_default(), base, env, &mut problems);

    let models = file.models.inspect(|models| {
        let mut seen = HashSet::new();
        for (i, m) in models.iter().enumerate() {
            if m.id.is_empty() || !m.id.bytes().all(|b| b.is_ascii_graphic()) || m.id.len() > 256 {
                problems.push(format!("models[{i}].id must be 1–256 visible ASCII characters"));
            } else if !seen.insert(m.id.clone()) {
                problems.push(format!("models[{i}].id repeats an earlier entry"));
            }
        }
    });

    let policy_file = file.policy.unwrap_or_default();
    let server_tools = match policy_file.server_tools.as_deref() {
        None | Some("refuse") => ServerTools::Refuse,
        Some("allow") => ServerTools::Allow,
        Some(_) => {
            problems.push("policy.server_tools must be refuse or allow".into());
            ServerTools::Refuse
        }
    };
    let mut subscription_markers = Vec::new();
    for (i, m) in policy_file.subscription_markers.unwrap_or_default().into_iter().enumerate() {
        if m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
            problems.push(format!("policy.subscription_markers[{i}] must be one anthropic-beta value"));
        } else {
            subscription_markers.push(m.to_ascii_lowercase());
        }
    }

    let l = file.limits.unwrap_or_default();
    let d = Limits::default();
    let limits = Limits {
        idle_ttl: duration("limits.idle_ttl", l.idle_ttl.as_deref(), d.idle_ttl, &mut problems),
        default_session_ttl: duration(
            "limits.default_session_ttl",
            l.default_session_ttl.as_deref(),
            d.default_session_ttl,
            &mut problems,
        ),
        session_memory: size("limits.session_memory", l.session_memory.as_deref(), d.session_memory, &mut problems),
        principal_memory: size(
            "limits.principal_memory",
            l.principal_memory.as_deref(),
            d.principal_memory,
            &mut problems,
        ),
        memory: size("limits.memory", l.memory.as_deref(), d.memory, &mut problems),
        max_sessions: count("limits.max_sessions", l.max_sessions, d.max_sessions, 1, &mut problems),
        max_sessions_per_principal: count(
            "limits.max_sessions_per_principal",
            l.max_sessions_per_principal,
            d.max_sessions_per_principal,
            1,
            &mut problems,
        ),
        judging_concurrency: count(
            "limits.judging_concurrency",
            l.judging_concurrency,
            d.judging_concurrency,
            1,
            &mut problems,
        ),
        queue_timeout: duration("limits.queue_timeout", l.queue_timeout.as_deref(), d.queue_timeout, &mut problems),
        max_concurrent_per_principal: count(
            "limits.max_concurrent_per_principal",
            l.max_concurrent_per_principal,
            d.max_concurrent_per_principal,
            0,
            &mut problems,
        ),
        requests_per_minute_per_principal: l
            .requests_per_minute_per_principal
            .unwrap_or(d.requests_per_minute_per_principal),
        max_request_bytes: size(
            "limits.max_request_bytes",
            l.max_request_bytes.as_deref(),
            d.max_request_bytes,
            &mut problems,
        ),
        max_json_values: count("limits.max_json_values", l.max_json_values, d.max_json_values, 1, &mut problems),
        principal_inflight_memory: size(
            "limits.principal_inflight_memory",
            l.principal_inflight_memory.as_deref(),
            d.principal_inflight_memory,
            &mut problems,
        ),
        inflight_memory: size("limits.inflight_memory", l.inflight_memory.as_deref(), d.inflight_memory, &mut problems),
        header_timeout: duration("limits.header_timeout", l.header_timeout.as_deref(), d.header_timeout, &mut problems),
        body_timeout: duration("limits.body_timeout", l.body_timeout.as_deref(), d.body_timeout, &mut problems),
        upload_timeout: duration("limits.upload_timeout", l.upload_timeout.as_deref(), d.upload_timeout, &mut problems),
        max_connections: count("limits.max_connections", l.max_connections, d.max_connections, 1, &mut problems),
        max_connections_per_ip: count(
            "limits.max_connections_per_ip",
            l.max_connections_per_ip,
            d.max_connections_per_ip,
            0,
            &mut problems,
        ),
        hosted_streams: match l.hosted_streams {
            None => d.hosted_streams,
            Some(n @ 1..=64) => n as usize,
            Some(_) => {
                problems.push("limits.hosted_streams must be 1 to 64".into());
                d.hosted_streams
            }
        },
    };
    if limits.max_request_bytes.saturating_mul(crate::server::INFLIGHT_FACTOR) > limits.principal_inflight_memory
        || limits.principal_inflight_memory > limits.inflight_memory
    {
        problems.push(
            "limits: 4 × max_request_bytes ≤ principal_inflight_memory ≤ inflight_memory (a request weighs 4 × its size)"
                .into(),
        );
    }
    if limits.session_memory > limits.principal_memory || limits.principal_memory > limits.memory {
        problems.push("limits: session_memory ≤ principal_memory ≤ memory".into());
    }

    if let (Some(Auth::TrustedProxy { .. }), Some(u)) = (&auth, &upstream) {
        if u.forward_client_credential {
            problems.push(
                "upstream.forward_client_credential needs auth.mode tokens or oidc: behind a front gateway the \
                 only client credential is its shared secret"
                    .into(),
            );
        }
    }
    let aam_config = file.aam_config.map(|p| resolve(base, &p));

    match (auth, upstream) {
        (Some(auth), Some(upstream)) if problems.is_empty() => Ok(Settings {
            auth,
            upstream,
            models,
            policy: Policy {
                server_tools,
                subscription_markers,
            },
            limits,
            aam_config,
        }),
        _ => Err(problems),
    }
}

fn auth(file: AuthFile, base: &Path, env: &dyn Fn(&str) -> Option<String>, problems: &mut Vec<String>) -> Option<Auth> {
    let given = [
        ("auth.tokens_file", file.tokens_file.is_some(), "tokens"),
        ("auth.oidc", file.oidc.is_some(), "oidc"),
        ("auth.trusted_proxy", file.trusted_proxy.is_some(), "trusted-proxy"),
    ];
    let mode = file.mode.as_deref();
    for (field, set, owner) in given {
        if set && mode.is_some_and(|m| m != owner) {
            problems.push(format!("{field} applies only to auth.mode: {owner}"));
        }
    }
    match mode {
        Some("tokens") => match file.tokens_file {
            Some(f) => Some(Auth::Tokens { file: resolve(base, &f) }),
            None => {
                problems.push("auth.tokens_file is required with auth.mode: tokens".into());
                None
            }
        },
        Some("oidc") => oidc(file.oidc.unwrap_or_default(), base, problems).map(Auth::Oidc),
        Some("trusted-proxy") => {
            let raw = file.trusted_proxy.and_then(|t| t.secret);
            match raw {
                Some(raw) => {
                    let s = secret("auth.trusted_proxy.secret", &raw, env, problems)?;
                    if s.expose().len() < 32 {
                        problems.push("auth.trusted_proxy.secret must be at least 32 characters".into());
                        return None;
                    }
                    Some(Auth::TrustedProxy { secret: s })
                }
                None => {
                    problems.push("auth.trusted_proxy.secret is required with auth.mode: trusted-proxy".into());
                    None
                }
            }
        }
        Some(_) => {
            problems.push("auth.mode must be tokens, oidc or trusted-proxy".into());
            None
        }
        None => {
            problems.push("auth.mode is required: tokens, oidc or trusted-proxy".into());
            None
        }
    }
}

fn oidc(file: OidcFile, base: &Path, problems: &mut Vec<String>) -> Option<Oidc> {
    let before = problems.len();
    let issuer = file.issuer.filter(|i| !i.is_empty());
    if issuer.is_none() {
        problems.push("auth.oidc.issuer is required".into());
    }
    let audiences = match file.audience {
        Some(OneOrMany::One(a)) => vec![a],
        Some(OneOrMany::Many(a)) => a,
        None => Vec::new(),
    };
    if audiences.is_empty() || audiences.iter().any(String::is_empty) {
        problems.push(
            "auth.oidc.audience is required (the client ID of the Desktop app registration); without it any \
             application of the tenant would be accepted"
                .into(),
        );
    }
    let jwks = match (file.jwks_file, file.jwks_url) {
        (Some(f), None) => Some(JwksSource::File(resolve(base, &f))),
        (None, Some(u)) => match url_parts(&u) {
            Some(("https", _)) => Some(JwksSource::Url(u)),
            Some((_, rest)) if url_is_loopback(rest) => Some(JwksSource::Url(u)),
            _ => {
                problems.push("auth.oidc.jwks_url must be an https:// URL".into());
                None
            }
        },
        _ => {
            problems.push("auth.oidc needs exactly one of jwks_file and jwks_url".into());
            None
        }
    };
    let algorithms = file.algorithms.unwrap_or_else(|| vec!["RS256".into(), "ES256".into()]);
    if algorithms.is_empty() {
        problems.push("auth.oidc.algorithms must name RS256 and/or ES256".into());
    }
    for (i, a) in algorithms.iter().enumerate() {
        if !matches!(a.as_str(), "RS256" | "ES256") {
            problems.push(format!(
                "auth.oidc.algorithms[{i}] must be RS256 or ES256 (none and HS* are never accepted)"
            ));
        }
    }
    let principal_claims = file.principal_claims.unwrap_or_else(|| vec!["oid".into(), "sub".into()]);
    if principal_claims.is_empty()
        || principal_claims
            .iter()
            .any(|c| c.is_empty() || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        problems.push("auth.oidc.principal_claims must list claim names such as oid and sub".into());
    }
    let jwks_refresh = duration(
        "auth.oidc.jwks_refresh",
        file.jwks_refresh.as_deref(),
        Duration::from_secs(3600),
        problems,
    );
    let clock_skew = match file.clock_skew.as_deref().map(parse_duration) {
        None => Duration::from_secs(60),
        Some(Ok(d)) if d <= Duration::from_secs(600) => d,
        Some(_) => {
            problems.push("auth.oidc.clock_skew must be a duration of at most 10m".into());
            Duration::from_secs(60)
        }
    };
    if problems.len() > before {
        return None;
    }
    Some(Oidc {
        issuer: issuer?,
        audiences,
        jwks: jwks?,
        jwks_refresh,
        algorithms,
        principal_claims,
        clock_skew,
    })
}

fn upstream(
    file: UpstreamFile,
    base: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    problems: &mut Vec<String>,
) -> Option<Upstream> {
    let before = problems.len();
    let kind = match file.kind.as_deref() {
        Some("anthropic") => Some(UpstreamKind::Anthropic),
        Some("bedrock-mantle") => Some(UpstreamKind::BedrockMantle),
        Some("foundry") => Some(UpstreamKind::Foundry),
        Some("anthropic-compatible") => Some(UpstreamKind::AnthropicCompatible),
        Some(_) => {
            problems.push(
                "upstream.kind must be anthropic, bedrock-mantle, foundry or anthropic-compatible \
                 (Bedrock InvokeModel and Vertex directly are not supported: chain through an \
                 anthropic-compatible gateway)"
                    .into(),
            );
            None
        }
        None => {
            problems.push("upstream.kind is required".into());
            None
        }
    };
    let base_url = match (file.base_url, kind) {
        (Some(u), _) => Some(u.trim_end_matches('/').to_string()),
        (None, Some(UpstreamKind::Anthropic)) => Some(crate::server::DEFAULT_ANTHROPIC.to_string()),
        (None, Some(_)) => {
            problems.push("upstream.base_url is required for this upstream.kind".into());
            None
        }
        (None, None) => None,
    };
    if let Some(url) = &base_url {
        match url_parts(url) {
            Some(("https", _)) => {}
            Some((_, rest)) if url_is_loopback(rest) || file.allow_plaintext == Some(true) => {}
            Some(_) => problems.push(
                "upstream.base_url uses http:// to a host that is not loopback: use https://, or set \
                 upstream.allow_plaintext: true for a private network"
                    .into(),
            ),
            None => problems.push("upstream.base_url must be an http(s):// URL without credentials, query or fragment".into()),
        }
    }
    let forward = file.forward_client_credential.unwrap_or(false);
    let auth = file.auth.unwrap_or_default();
    let credential = match (auth.api_key, auth.bearer) {
        (Some(_), Some(_)) => {
            problems.push("upstream.auth: set api_key or bearer, not both".into());
            None
        }
        (Some(k), None) => {
            if kind == Some(UpstreamKind::BedrockMantle) {
                problems.push("upstream.auth: Bedrock Mantle authenticates with a bearer token (auth.bearer)".into());
            }
            secret("upstream.auth.api_key", &k, env, problems).map(Credential::ApiKey)
        }
        (None, Some(b)) => secret("upstream.auth.bearer", &b, env, problems).map(Credential::Bearer),
        (None, None) => None,
    };
    if forward && credential.is_some() {
        problems.push("upstream.forward_client_credential: true forwards the caller's credential; remove upstream.auth".into());
    }
    if !forward && credential.is_none() && problems.len() == before {
        problems.push("upstream.auth.api_key or upstream.auth.bearer is required".into());
    }
    let proxy = file.proxy.filter(|p| !p.is_empty());
    if let Some(p) = &proxy {
        if url_parts(p).is_none() {
            problems.push("upstream.proxy must be an http:// or https:// proxy URL".into());
        }
    }
    let ca_bundle = file.ca_bundle.map(|p| resolve(base, &p));
    let mut forward_headers = Vec::new();
    for (i, name) in file.forward_headers.unwrap_or_default().into_iter().enumerate() {
        let name = name.to_ascii_lowercase();
        if !valid_header_name(&name) {
            problems.push(format!("upstream.forward_headers[{i}] must be one header name (letters, digits, -)"));
        } else if reserved_header(&name) {
            problems.push(format!("upstream.forward_headers[{i}] names a header quis sets itself or never forwards"));
        } else if TEXT_HEADERS.contains(&name.as_str()) {
            // Codex's turn metadata can carry a value quis restored (an agent's name); the gateway
            // doesn't forward-map headers, so it never forwards this one.
            problems.push(format!(
                "upstream.forward_headers[{i}] names {name}, which can carry text quis restored; the gateway never forwards it"
            ));
        } else if !forward_headers.contains(&name) {
            forward_headers.push(name);
        }
    }
    let mut headers = Vec::new();
    // Named by position: the keys are the admin's, the values may be secrets.
    for (i, (name, raw)) in file.headers.unwrap_or_default().into_iter().enumerate() {
        let name = name.to_ascii_lowercase();
        let field = format!("upstream.headers entry #{}", i + 1);
        if !valid_header_name(&name) {
            problems.push(format!("{field} must be named by one header name (letters, digits, -)"));
            continue;
        }
        if reserved_header(&name) {
            problems.push(format!("{field} names a header quis sets itself or never forwards"));
            continue;
        }
        if forward_headers.contains(&name) {
            problems.push(format!("{field} is also in upstream.forward_headers: a static header is never the client's"));
            continue;
        }
        if let Some(value) = secret(&field, &raw, env, problems) {
            headers.push((name, value));
        }
    }
    let provider = file.provider;
    if provider.as_deref().is_some_and(|p| !aam_core::circuit::model::endpoint_label_ok(p)) {
        problems.push("upstream.provider must be a label of [a-z0-9._-], at most 32 bytes (e.g. local)".into());
    }
    if problems.len() > before {
        return None;
    }
    Some(Upstream {
        kind: kind?,
        base_url: base_url?,
        credential,
        forward_client_credential: forward,
        proxy,
        ca_bundle,
        forward_headers,
        headers,
        provider,
    })
}

/// `scheme://host[:port]` of a URL that may carry credentials: what a log may show.
pub fn origin_of(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let host = rest.split('/').next().unwrap_or_default();
            let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
            format!("{scheme}://{host}")
        }
        None => "(not a URL)".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "ANTHROPIC_API_KEY" => Some("sk-test-CANARY-upstream-key".into()),
            "PROXY_SECRET" => Some("CANARY-trusted-proxy-secret-0123456789abcdef".into()),
            _ => None,
        }
    }

    const MIN: &str = "listen: {address: 127.0.0.1:8443}\n\
                       auth: {mode: tokens, tokens_file: tokens}\n\
                       upstream: {kind: anthropic, auth: {api_key: '${ANTHROPIC_API_KEY}'}}\n";

    fn parsed(text: &str) -> Loaded {
        parse(text, Path::new("/etc/quis"), &env).unwrap()
    }

    #[test]
    fn a_minimal_file_and_its_defaults() {
        let loaded = parsed(MIN);
        assert_eq!(loaded.listen.address, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(loaded.listen.public_hosts, ["127.0.0.1:8443", "localhost:8443", "[::1]:8443"]);
        let s = loaded.settings.unwrap();
        assert!(matches!(&s.auth, Auth::Tokens { file } if file == Path::new("/etc/quis/tokens")));
        assert_eq!(s.upstream.base_url, "https://api.anthropic.com");
        assert_eq!(s.upstream.credential, Some(Credential::ApiKey(Secret::new("sk-test-CANARY-upstream-key"))));
        assert_eq!(s.policy.server_tools, ServerTools::Refuse);
        assert!(s.policy.subscription_markers.is_empty(), "unconfirmed: no default marker");
        let l = s.limits;
        assert_eq!(l.idle_ttl, Duration::from_secs(8 * 3600));
        assert_eq!(l.session_memory, 64 << 20);
        assert_eq!(l.memory, 1 << 30);
        assert_eq!(l.max_sessions, 10_000);
        assert_eq!(l.max_sessions_per_principal, 64);
        assert_eq!(l.queue_timeout, Duration::from_secs(10));
        assert_eq!(l.max_request_bytes, 32 << 20);
        assert_eq!(l.max_json_values, 2_000_000);
        assert_eq!(l.upload_timeout, Duration::from_secs(600));
        assert_eq!((l.principal_inflight_memory, l.inflight_memory), (256 << 20, 1 << 30));
        assert_eq!((l.header_timeout, l.body_timeout), (Duration::from_secs(10), Duration::from_secs(60)));
        assert_eq!((l.max_connections, l.max_connections_per_ip), (4096, 1024));
        assert_eq!(l.hosted_streams, aam_core::hosted::MAX_CONCURRENT_STREAMS);
    }

    /// 2026-11-14: one gateway process serves a whole organisation, so it may hold more of the
    /// account's concurrent hosted streams than a single session's quis (hybrid mode).
    #[test]
    fn limits_hosted_streams_raises_the_stream_cap_within_1_to_64() {
        let with = |n: &str| parsed(&format!("{MIN}limits: {{hosted_streams: {n}}}\n")).settings;
        assert_eq!(with("16").unwrap().limits.hosted_streams, 16);
        assert_eq!(with("64").unwrap().limits.hosted_streams, 64);
        assert_eq!(with("1").unwrap().limits.hosted_streams, 1);
        for bad in ["0", "65", "1000"] {
            let problems = with(bad).unwrap_err();
            assert!(problems.iter().any(|p| p == "limits.hosted_streams must be 1 to 64"), "{bad}: {problems:?}");
        }
    }

    #[test]
    fn upstream_provider_labels_an_upstream_that_isnt_first_party() {
        let s = parsed(MIN).settings.unwrap();
        assert_eq!(s.upstream.provider, None);
        let text = MIN.replace("upstream: {kind: anthropic,", "upstream: {kind: anthropic, provider: corp-gw,");
        assert_eq!(parsed(&text).settings.unwrap().upstream.provider.as_deref(), Some("corp-gw"));
        let bad = MIN.replace("upstream: {kind: anthropic,", "upstream: {kind: anthropic, provider: Corp GW,");
        let problems = parse(&bad, Path::new("/etc/quis"), &env).unwrap().settings.err().unwrap();
        assert!(problems.iter().any(|p| p == "upstream.provider must be a label of [a-z0-9._-], at most 32 bytes (e.g. local)"), "{problems:?}");
    }

    #[test]
    fn listen_problems_stop_the_start() {
        for (text, needle) in [
            ("auth: {mode: tokens}", "listen.address is required"),
            ("listen: {address: 'not an address'}", "must be an IP address"),
            ("listen: {address: 0.0.0.0:443, public_hosts: [gw.example.com]}", "listen.tls is not set"),
            ("listen: {address: 0.0.0.0:443, allow_plaintext: true}", "public_hosts is required"),
            ("listen: {address: 127.0.0.1:1, adress: x}", "an unknown key"),
        ] {
            let problems = parse(text, Path::new("/"), &env).unwrap_err();
            assert!(problems.iter().any(|p| p.contains(needle)), "{text}: {problems:?}");
        }
        let ok = "listen: {address: 0.0.0.0:443, allow_plaintext: true, public_hosts: [gw.example.com]}";
        assert!(parse(ok, Path::new("/"), &env).is_ok());
    }

    #[test]
    fn other_problems_block_and_never_echo_values() {
        let text = format!(
            "{MIN}upstream: {{kind: anthropic, auth: {{api_key: sk-test-CANARY-literal-key-0123456789abcdef}}}}\n"
        );
        // A repeated key is a YAML problem: reported by location only.
        let problems = parse(&text, Path::new("/"), &env).unwrap_err();
        assert_eq!(problems, ["gateway config: invalid YAML at line 1, column 1"]);
        // A wrong type under a known key: where, never what.
        let text = "listen: {address: 127.0.0.1:1}\nauth: {mode: [sk-test-CANARY-0123456789abcdef0123456789]}\n";
        let problems = parsed(text).settings.unwrap_err();
        assert!(problems.iter().all(|p| !p.contains("CANARY")), "{problems:?}");
        assert!(problems[0].contains("wrong type under auth.mode"), "{problems:?}");

        let cases = [
            ("upstream: {kind: anthropic, auth: {api_key: '${MISSING_VAR}'}}", "environment variable it names is not set"),
            ("upstream: {kind: bedrock, auth: {bearer: x}}", "upstream.kind must be"),
            ("upstream: {kind: foundry, auth: {api_key: abc}}", "upstream.base_url is required"),
            ("upstream: {kind: bedrock-mantle, base_url: 'https://m.example.com', auth: {api_key: abc}}", "bearer token"),
            ("upstream: {kind: anthropic-compatible, base_url: 'http://litellm.example.com', auth: {api_key: abc}}", "allow_plaintext"),
            ("upstream: {kind: anthropic}", "api_key or upstream.auth.bearer is required"),
            ("upstream: {kind: anthropic, forward_client_credential: true, auth: {api_key: abc}}", "remove upstream.auth"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, proxy: 'socks5://p:1'}", "upstream.proxy"),
            ("upstream: {kind: anthropic, auth: {api_key: 'sk-test-CANARY key'}}", "visible ASCII"),
            ("upstream: {kind: anthropic, auth: {api_key: '${file:relative}'}}", "absolute path"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, forward_headers: [Authorization]}", "quis sets itself"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, forward_headers: [x-claude-gateway-user-id]}", "quis sets itself"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, forward_headers: ['two words']}", "one header name"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, forward_headers: [X-Codex-Turn-Metadata]}", "restored"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, headers: {cookie: abc}}", "entry #1 names a header"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, headers: {x-a: '${MISSING_VAR}'}}", "entry #1: the environment"),
            ("upstream: {kind: anthropic, auth: {api_key: abc}, forward_headers: [x-a], headers: {x-a: abc}}", "also in upstream.forward_headers"),
        ];
        for (upstream, needle) in cases {
            let text = format!("listen: {{address: 127.0.0.1:1}}\nauth: {{mode: tokens, tokens_file: t}}\n{upstream}\n");
            let problems = parsed(&text).settings.unwrap_err();
            assert!(problems.iter().any(|p| p.contains(needle)), "{upstream}: {problems:?}");
            assert!(problems.iter().all(|p| !p.contains("CANARY") && !p.contains("abc")), "{problems:?}");
        }
    }

    #[test]
    fn auth_modes() {
        let up = "upstream: {kind: anthropic, auth: {api_key: abc}}\n";
        let l = "listen: {address: 127.0.0.1:1}\n";
        let ok = |auth: &str| parsed(&format!("{l}{up}{auth}")).settings;
        let oidc = "auth: {mode: oidc, oidc: {issuer: 'https://login.example.com/t/v2.0', audience: client-1, jwks_file: jwks.json}}";
        let s = ok(oidc).unwrap();
        let Auth::Oidc(o) = s.auth else { panic!() };
        assert_eq!(o.audiences, ["client-1"]);
        assert_eq!(o.algorithms, ["RS256", "ES256"]);
        assert_eq!(o.principal_claims, ["oid", "sub"]);
        assert!(matches!(o.jwks, JwksSource::File(p) if p == Path::new("/etc/quis/jwks.json")));

        for (auth, needle) in [
            ("auth: {mode: oidc, oidc: {issuer: 'https://i.example.com', jwks_file: j}}", "audience is required"),
            ("auth: {mode: oidc, oidc: {issuer: 'https://i.example.com', audience: a, jwks_file: j, algorithms: [HS256]}}", "never accepted"),
            ("auth: {mode: oidc, oidc: {issuer: 'https://i.example.com', audience: a, jwks_file: j, algorithms: [none]}}", "never accepted"),
            ("auth: {mode: oidc, oidc: {issuer: 'https://i.example.com', audience: a}}", "exactly one of jwks_file"),
            ("auth: {mode: oidc, oidc: {issuer: 'https://i.example.com', audience: a, jwks_url: 'http://idp.example.com/k'}}", "https://"),
            ("auth: {mode: trusted-proxy, trusted_proxy: {secret: short}}", "at least 32"),
            ("auth: {mode: trusted-proxy}", "secret is required"),
            ("auth: {mode: tokens, tokens_file: t, oidc: {issuer: x}}", "auth.oidc applies only"),
            ("auth: {mode: basic}", "auth.mode must be"),
            ("auth: {}", "auth.mode is required"),
        ] {
            let problems = ok(auth).unwrap_err();
            assert!(problems.iter().any(|p| p.contains(needle)), "{auth}: {problems:?}");
        }
        // The front gateway's secret is the only credential a trusted-proxy request carries.
        let problems = parsed(&format!(
            "{l}upstream: {{kind: anthropic, forward_client_credential: true}}\n\
             auth: {{mode: trusted-proxy, trusted_proxy: {{secret: '${{PROXY_SECRET}}'}}}}"
        ))
        .settings
        .unwrap_err();
        assert!(problems.iter().any(|p| p.contains("needs auth.mode tokens or oidc")), "{problems:?}");
        assert!(problems.iter().all(|p| !p.contains("CANARY")), "{problems:?}");
        let tp = ok("auth: {mode: trusted-proxy, trusted_proxy: {secret: '${PROXY_SECRET}'}}").unwrap();
        assert!(matches!(tp.auth, Auth::TrustedProxy { .. }));
        assert!(!format!("{:?}", tp.auth).contains("CANARY"), "secrets never print");
    }

    #[test]
    fn models_policy_and_limits() {
        let text = format!(
            "{MIN}models:\n  - {{id: claude-sonnet-5-5, display_name: Sonnet, anthropic_family_tier: sonnet, \
             is_family_default: true, supports_1m: true}}\n  - {{id: claude-opus-5-5}}\n\
             policy: {{server_tools: allow, subscription_markers: [Example-Marker-2026-01-01]}}\n\
             limits: {{idle_ttl: 2h, session_memory: 1MiB, principal_memory: 8MiB, memory: 64MiB, \
             max_sessions_per_principal: 4, queue_timeout: 3s, requests_per_minute_per_principal: 60}}\n\
             aam_config: aam.yaml\n"
        );
        let s = parsed(&text).settings.unwrap();
        let models = s.models.unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].anthropic_family_tier.as_deref(), Some("sonnet"));
        assert_eq!(s.policy.server_tools, ServerTools::Allow);
        assert_eq!(s.policy.subscription_markers, ["example-marker-2026-01-01"]);
        assert_eq!(s.limits.idle_ttl, Duration::from_secs(7200));
        assert_eq!(s.limits.max_sessions_per_principal, 4);
        assert_eq!(s.limits.requests_per_minute_per_principal, 60);
        assert_eq!(s.aam_config.as_deref(), Some(Path::new("/etc/quis/aam.yaml")));

        for (extra, needle) in [
            ("models: [{id: a}, {id: a}]", "repeats"),
            ("models: [{id: ''}]", "models[0].id"),
            ("models: [{id: a, colour: b}]", "an unknown key"),
            ("policy: {server_tools: maybe}", "refuse or allow"),
            ("policy: {subscription_markers: ['two values']}", "one anthropic-beta value"),
            ("limits: {idle_ttl: 2d}", "limits.idle_ttl"),
            ("limits: {memory: 1TiB}", "limits.memory"),
            ("limits: {session_memory: 2GiB}", "session_memory ≤ principal_memory"),
            ("limits: {judging_concurrency: 0}", "at least 1"),
            ("limits: {max_request_bytes: 128MiB}", "4 × max_request_bytes"),
            ("limits: {principal_inflight_memory: 2GiB}", "4 × max_request_bytes"),
            ("limits: {inflight_memory: 1MiB}", "4 × max_request_bytes"),
            ("colour: blue", "an unknown key"),
        ] {
            let problems = parsed(&format!("{MIN}{extra}\n")).settings.unwrap_err();
            assert!(problems.iter().any(|p| p.contains(needle)), "{extra}: {problems:?}");
        }
    }

    #[test]
    fn secrets_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, "sk-test-CANARY-from-file\n").unwrap();
        let text = format!(
            "listen: {{address: 127.0.0.1:1}}\nauth: {{mode: tokens, tokens_file: t}}\n\
             upstream: {{kind: anthropic, auth: {{bearer: '${{file:{}}}'}}}}\n",
            key.display()
        );
        let s = parsed(&text).settings.unwrap();
        assert_eq!(s.upstream.credential, Some(Credential::Bearer(Secret::new("sk-test-CANARY-from-file"))));
    }

    /// The example in the deployment guide stays valid.
    #[test]
    fn the_example_gateway_yaml_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-desktop/gateway.example.yaml");
        let loaded = parse(&std::fs::read_to_string(path).unwrap(), Path::new("/etc/quis"), &env).unwrap();
        assert_eq!(loaded.listen.public_hosts, ["quis-gateway.example.com"]);
        assert!(loaded.listen.tls.is_some());
        let s = loaded.settings.unwrap();
        assert_eq!(s.upstream.kind, UpstreamKind::Anthropic);
        assert_eq!(s.models.unwrap().len(), 2);
    }

    #[test]
    fn origins_drop_credentials() {
        assert_eq!(origin_of("http://user:CANARY@proxy.example.com:3128/x"), "http://proxy.example.com:3128");
        assert_eq!(origin_of("https://api.example.com/anthropic"), "https://api.example.com");
    }
}
