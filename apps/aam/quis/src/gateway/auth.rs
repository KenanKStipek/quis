//! Who is calling. Only gateway credentials authenticate: a
//! claude.ai login is not a gateway token or a JWT this gateway accepts, so it
//! gets 401 before anything is judged (§2.8 rule 1).
//!
//! The credential arrives as `Authorization: Bearer` or `x-api-key` (Claude
//! Code's model discovery may send both). A request authenticates when at
//! least one of them is valid and every valid one names the same principal.
//! Tokens, secrets and principals are never logged.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha256};

use super::config::{JwksSource, Oidc, Secret};
use super::jwt::{self, JwtError, Keys};

/// The identity header the Claude apps gateway adds with
/// `forward_user_identity: true` (the IdP `sub`).
pub const IDENTITY_HEADER: &str = "x-claude-gateway-user-id";

/// A caller: never printed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Principal(String);

impl Principal {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Principal(..)")
    }
}

/// The outcome of authenticating one request.
#[derive(Debug)]
pub enum Authn {
    Ok(Principal),
    /// 401. The reason is a fixed word, logged.
    Unauthorized(&'static str),
    /// 503: the gateway cannot check credentials now (no key set loaded).
    Unavailable(&'static str),
}

enum Kind {
    /// sha256(token) → principal, scanned whole for every lookup.
    Tokens(Vec<([u8; 32], Principal)>),
    Oidc(Arc<OidcKeys>),
    TrustedProxy { secret: [u8; 32] },
}

pub struct Authenticator {
    kind: Kind,
}

/// An OIDC configuration and its current key set.
pub struct OidcKeys {
    pub config: Oidc,
    keys: RwLock<Option<Arc<Keys>>>,
    /// When a refresh last ran (an unknown `kid` asks for one at most every
    /// [`KID_REFRESH_EVERY`]).
    last_refresh: RwLock<Option<Instant>>,
}

pub const KID_REFRESH_EVERY: Duration = Duration::from_secs(300);

/// The largest key set read (an IdP's holds a few keys: a few KiB).
pub const MAX_JWKS: usize = 1 << 20;

impl OidcKeys {
    pub fn new(config: Oidc) -> Self {
        OidcKeys {
            config,
            keys: RwLock::new(None),
            last_refresh: RwLock::new(None),
        }
    }

    pub fn loaded(&self) -> bool {
        self.keys.read().map(|k| k.is_some()).unwrap_or(false)
    }

    pub fn set(&self, keys: Keys) {
        if let Ok(mut k) = self.keys.write() {
            *k = Some(Arc::new(keys));
        }
    }

    fn current(&self) -> Option<Arc<Keys>> {
        self.keys.read().ok().and_then(|k| k.clone())
    }

    /// Whether an unknown `kid` may trigger a refresh now; marks it if so.
    pub fn may_refresh(&self) -> bool {
        let Ok(mut last) = self.last_refresh.write() else {
            return false;
        };
        if last.is_some_and(|t| t.elapsed() < KID_REFRESH_EVERY) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }

    /// (Re)load the key set from its source. On failure the previous set
    /// stays; with none, every request fails closed (503).
    pub async fn refresh(&self, client: &reqwest::Client) -> Result<usize, String> {
        let bytes = match &self.config.jwks {
            JwksSource::File(path) => {
                std::fs::read(path).map_err(|e| format!("the key set file cannot be read ({})", e.kind()))?
            }
            JwksSource::Url(url) => {
                let resp = client
                    .get(url)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|_| "the key set URL cannot be fetched".to_string())?;
                if !resp.status().is_success() {
                    return Err(format!("the key set URL answered {}", resp.status().as_u16()));
                }
                let too_large = || format!("the key set is too large (over {} bytes)", MAX_JWKS);
                if resp.content_length().is_some_and(|n| n > MAX_JWKS as u64) {
                    return Err(too_large());
                }
                let mut body = Vec::new();
                let mut stream = resp.bytes_stream();
                while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
                    let chunk = chunk.map_err(|_| "the key set URL cannot be read".to_string())?;
                    if body.len() + chunk.len() > MAX_JWKS {
                        return Err(too_large());
                    }
                    body.extend_from_slice(&chunk);
                }
                body
            }
        };
        let keys = jwt::parse_jwks(&bytes)?;
        let n = keys.len();
        self.set(keys);
        Ok(n)
    }
}

/// Read a tokens file: `<sha256 hex> <principal>` per line, `#` comments.
/// The file must be a regular file of this user's, not a symlink, readable by
/// no one else. Problems name lines, never their content.
pub fn read_tokens_file(path: &Path) -> Result<Vec<([u8; 32], Principal)>, String> {
    use std::io::Read;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "the tokens file is a symlink; point auth.tokens_file at the file itself".to_string(),
            _ => format!("the tokens file cannot be read ({})", e.kind()),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("the tokens file cannot be read ({})", e.kind()))?;
    if !meta.is_file() {
        return Err("the tokens file is not a regular file".into());
    }
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err("the tokens file belongs to another user".into());
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "the tokens file is readable by others (mode {:o}); run: chmod 600 on it",
            meta.mode() & 0o777
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| format!("the tokens file cannot be read ({})", e.kind()))?;
    let mut entries: Vec<([u8; 32], Principal)> = Vec::new();
    let mut problems = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = i + 1;
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(principal), None) = (fields.next(), fields.next(), fields.next()) else {
            problems.push(format!("tokens file line {n}: expected `<sha256 hex> <principal>`"));
            continue;
        };
        let Some(digest) = hex32(hash) else {
            problems.push(format!("tokens file line {n}: the hash must be 64 hex characters (sha256 of the token)"));
            continue;
        };
        if !valid_principal(principal) {
            problems.push(format!("tokens file line {n}: the principal must be 1–256 visible characters"));
            continue;
        }
        if entries.iter().any(|(d, _)| *d == digest) {
            problems.push(format!("tokens file line {n}: this token hash is listed twice"));
            continue;
        }
        entries.push((digest, Principal(principal.to_string())));
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    if entries.is_empty() {
        return Err("the tokens file lists no tokens".into());
    }
    Ok(entries)
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

fn valid_principal(p: &str) -> bool {
    (1..=256).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_graphic())
}

/// A front gateway's identity value: one IdP subject — visible ASCII with no
/// list or quoting characters, so a proxy that merged two header lines into
/// `a,b` (or anything else that is not one plain identifier) is refused.
fn valid_identity(v: &str) -> bool {
    valid_principal(v) && !v.contains([',', ';', '"', '\\'])
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Equal in time that depends only on the length (always 32 here).
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The credentials a request presents: the `Authorization: Bearer` value
/// and the `x-api-key` value, each at most once.
pub fn presented(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for value in headers.get_all(header::AUTHORIZATION) {
        if let Some(token) = value
            .to_str()
            .ok()
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, t)| t.trim())
            .filter(|t| !t.is_empty())
        {
            out.push(token.to_string());
        }
    }
    for value in headers.get_all("x-api-key") {
        if let Some(key) = value.to_str().ok().map(str::trim).filter(|k| !k.is_empty()) {
            out.push(key.to_string());
        }
    }
    out
}

impl Authenticator {
    pub fn tokens(entries: Vec<([u8; 32], Principal)>) -> Self {
        Authenticator {
            kind: Kind::Tokens(entries),
        }
    }

    pub fn oidc(keys: Arc<OidcKeys>) -> Self {
        Authenticator { kind: Kind::Oidc(keys) }
    }

    pub fn trusted_proxy(secret: &Secret) -> Self {
        Authenticator {
            kind: Kind::TrustedProxy {
                secret: digest(secret.expose().as_bytes()),
            },
        }
    }

    pub fn oidc_keys(&self) -> Option<&Arc<OidcKeys>> {
        match &self.kind {
            Kind::Oidc(k) => Some(k),
            _ => None,
        }
    }

    /// Whether credentials can be checked at all (OIDC: a key set is loaded).
    pub fn ready(&self) -> bool {
        match &self.kind {
            Kind::Oidc(k) => k.loaded(),
            _ => true,
        }
    }

    /// Authenticate a request by its headers. `kid_miss` is set when a JWT
    /// named a key the set does not hold (the caller may refresh the set).
    pub fn authenticate(&self, headers: &HeaderMap, kid_miss: &mut bool) -> Authn {
        let credentials = presented(headers);
        if credentials.is_empty() {
            return Authn::Unauthorized("missing");
        }
        let mut found: Option<Principal> = None;
        let mut why = "invalid";
        for credential in &credentials {
            let principal = match &self.kind {
                Kind::Tokens(entries) => {
                    let d = digest(credential.as_bytes());
                    // The whole list, every time: no early exit.
                    let mut hit = None;
                    for (entry, principal) in entries {
                        if ct_eq(entry, &d) {
                            hit = Some(principal.clone());
                        }
                    }
                    hit
                }
                Kind::Oidc(keys) => {
                    let Some(set) = keys.current() else {
                        return Authn::Unavailable("no key set loaded");
                    };
                    match jwt::validate(credential, &set, &keys.config, jwt::now()) {
                        Ok(p) => Some(Principal(p)),
                        Err(e) => {
                            if e == JwtError::UnknownKey {
                                *kid_miss = true;
                            }
                            why = e.name();
                            None
                        }
                    }
                }
                Kind::TrustedProxy { secret } => {
                    if ct_eq(secret, &digest(credential.as_bytes())) {
                        // The identity header counts only on a request carrying the secret.
                        let ids: Vec<_> = headers.get_all(IDENTITY_HEADER).iter().collect();
                        match ids.as_slice() {
                            [one] => match one.to_str().ok().filter(|v| valid_identity(v)) {
                                Some(id) => Some(Principal(id.to_string())),
                                None => return Authn::Unauthorized("identity_header"),
                            },
                            [] => return Authn::Unauthorized("no_identity_header"),
                            _ => return Authn::Unauthorized("identity_header"),
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(p) = principal {
                match &found {
                    Some(f) if *f != p => return Authn::Unauthorized("conflicting"),
                    _ => found = Some(p),
                }
            }
        }
        match found {
            Some(p) => Authn::Ok(p),
            None => Authn::Unauthorized(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn tokens_file_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens");
        let a = hex(digest(b"CANARY-token-alice-0123456789abcdef"));
        std::fs::write(&path, format!("# team\n{a} alice@example.com\n\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_tokens_file(&path).unwrap_err().contains("readable by others"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let entries = read_tokens_file(&path).unwrap();
        assert_eq!(entries.len(), 1);

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_tokens_file(&link).unwrap_err().contains("symlink"));

        for (content, needle) in [
            ("CANARY-not-a-hash alice", "line 1: the hash must be"),
            (a.as_str(), "line 1: expected"),
            (&format!("{a} alice\n{a} bob"), "line 2: this token hash is listed twice"),
            ("# nothing\n", "lists no tokens"),
        ] {
            std::fs::write(&path, content).unwrap();
            let e = read_tokens_file(&path).unwrap_err();
            assert!(e.contains(needle), "{e}");
            assert!(!e.contains("CANARY") && !e.contains("alice"), "{e}");
        }
    }

    #[test]
    fn tokens_authenticate_in_either_header() {
        let alice = "CANARY-token-alice-0123456789abcdef";
        let bob = "CANARY-token-bob-0123456789abcdef00";
        let auth = Authenticator::tokens(vec![
            (digest(alice.as_bytes()), Principal("alice".into())),
            (digest(bob.as_bytes()), Principal("bob".into())),
        ]);
        let mut miss = false;
        let ok = |h: HeaderMap| match auth.authenticate(&h, &mut false) {
            Authn::Ok(p) => Some(p.0),
            _ => None,
        };
        assert_eq!(ok(headers(&[("authorization", &format!("Bearer {alice}"))])).as_deref(), Some("alice"));
        assert_eq!(ok(headers(&[("x-api-key", bob)])).as_deref(), Some("bob"));
        assert_eq!(ok(headers(&[("authorization", &format!("bearer {bob}"))])).as_deref(), Some("bob"));
        // Discovery sends both: the same credential twice is fine.
        assert_eq!(
            ok(headers(&[("authorization", &format!("Bearer {alice}")), ("x-api-key", alice)])).as_deref(),
            Some("alice")
        );
        // Two valid credentials naming different principals: refused.
        assert!(matches!(
            auth.authenticate(&headers(&[("authorization", &format!("Bearer {alice}")), ("x-api-key", bob)]), &mut miss),
            Authn::Unauthorized("conflicting")
        ));
        for h in [
            headers(&[]),
            headers(&[("authorization", "Basic YWxpY2U6eA==")]),
            headers(&[("authorization", "Bearer sk-ant-CANARY-claude-ai-shaped-login-token")]),
            headers(&[("x-api-key", "CANARY-token-alice-0123456789abcdeX")]),
            headers(&[("cookie", &format!("token={alice}"))]),
        ] {
            assert!(matches!(auth.authenticate(&h, &mut miss), Authn::Unauthorized(_)));
        }
    }

    #[test]
    fn trusted_proxy_trusts_the_identity_header_only_with_the_secret() {
        let secret = Secret::new("CANARY-front-gateway-secret-0123456789abcdef");
        let auth = Authenticator::trusted_proxy(&secret);
        let mut miss = false;
        let good = headers(&[("x-api-key", secret.expose()), (IDENTITY_HEADER, "idp-sub-alice")]);
        assert!(matches!(auth.authenticate(&good, &mut miss), Authn::Ok(p) if p.0 == "idp-sub-alice"));
        // The identity header without the secret is nothing.
        let forged = headers(&[("x-api-key", "CANARY-wrong-secret"), (IDENTITY_HEADER, "idp-sub-alice")]);
        assert!(matches!(auth.authenticate(&forged, &mut miss), Authn::Unauthorized(_)));
        let bare = headers(&[(IDENTITY_HEADER, "idp-sub-alice")]);
        assert!(matches!(auth.authenticate(&bare, &mut miss), Authn::Unauthorized("missing")));
        // The secret without an identity: refused, not a shared principal.
        let anonymous = headers(&[("x-api-key", secret.expose())]);
        assert!(matches!(auth.authenticate(&anonymous, &mut miss), Authn::Unauthorized("no_identity_header")));
        let two = headers(&[("x-api-key", secret.expose()), (IDENTITY_HEADER, "a"), (IDENTITY_HEADER, "b")]);
        assert!(matches!(auth.authenticate(&two, &mut miss), Authn::Unauthorized("identity_header")));
        // One line holding two values (a proxy merged them), or anything that
        // is not one plain identifier: refused, never read as a principal.
        let mut bad = vec!["idp-a,idp-b", "idp-a, idp-b", "idp-a;idp-b", "idp a", ""];
        let tab = "idp-a\tidp-b".to_string();
        bad.push(&tab);
        for value in bad {
            let mut h = headers(&[("x-api-key", secret.expose())]);
            if let Ok(v) = HeaderValue::from_str(value) {
                h.append(IDENTITY_HEADER, v);
            }
            assert!(matches!(auth.authenticate(&h, &mut miss), Authn::Unauthorized(_)), "{value:?}");
        }
        let mut raw = headers(&[("x-api-key", secret.expose())]);
        raw.append(IDENTITY_HEADER, HeaderValue::from_bytes(b"idp-\xff").unwrap());
        assert!(matches!(auth.authenticate(&raw, &mut miss), Authn::Unauthorized("identity_header")));
    }
}
