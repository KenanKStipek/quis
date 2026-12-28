//! Is a Claude Code session's model traffic routed through a live quis?
//!
//! The check the plugin's hooks and `quis setup claude-code` share: the
//! session's `ANTHROPIC_BASE_URL` must be a quis base URL
//! (`http://127.0.0.1:<port>/<token>/anthropic`) whose health endpoint
//! (`/<token>/_quis/health`, answered only under the token) says `quis`. Under
//! `quis run`, `QUIS_PROXY_URL` names the proxy and the base URL points into it.
//!
//! The token is a secret (aam-plugin §6): it is never logged, never printed
//! and never put in a process's arguments; [`QuisUrl`] has no `Debug`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// How long the health check may take to connect, and then to answer.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1000);
const IO_TIMEOUT: Duration = Duration::from_millis(1500);

/// A loopback quis base URL, parsed. Holds the token: no `Debug`, no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct QuisUrl {
    pub ip: std::net::IpAddr,
    pub port: u16,
    /// The `Host` header the proxy expects (`127.0.0.1:<port>` or `localhost:<port>`).
    host: String,
    pub token: String,
}

impl QuisUrl {
    /// `http://<loopback>:<port>/<token>` — the prefix of every route.
    pub fn proxy_base(&self) -> String {
        format!("http://{}/{}", self.host, self.token)
    }
}

/// Parse a quis base URL: `http://` + a loopback host with a port + `/<token>`,
/// then optionally `/anthropic` (or `/openai`) and a trailing slash. Anything
/// else — another scheme, host or path, a query, userinfo — is not one.
pub fn parse_quis_url(url: &str) -> Option<QuisUrl> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/')?;
    let (name, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let ip = match name {
        "127.0.0.1" => std::net::IpAddr::from([127, 0, 0, 1]),
        n if n.eq_ignore_ascii_case("localhost") => std::net::IpAddr::from([127, 0, 0, 1]),
        "[::1]" => std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        _ => return None,
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    let (token, provider) = match path.split_once('/') {
        Some((t, p)) => (t, Some(p)),
        None => (path, None),
    };
    if !matches!(provider, None | Some("anthropic") | Some("openai")) || !crate::server::valid_token(token) {
        return None;
    }
    Some(QuisUrl {
        ip,
        port,
        host: authority.to_string(),
        token: token.to_string(),
    })
}

/// An http(s) URL, parsed far enough to tell where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub scheme: String,
    /// Lowercase, without brackets or a trailing dot.
    pub host: String,
    pub port: u16,
    /// The path, without query or fragment.
    pub path: String,
}

/// Parse `http(s)://[userinfo@]host[:port][/path][?query][#fragment]`.
pub fn parse_http_url(url: &str) -> Option<HttpUrl> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        (h, after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => default_port,
    };
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host).to_string();
    if host.is_empty() {
        return None;
    }
    let path = tail.split(['?', '#']).next().unwrap_or("").to_string();
    Some(HttpUrl { scheme, host, port, path })
}

/// `inet_aton`'s numeric IPv4 forms: `127.0.0.1`, `127.1`, `0x7f.1`, `2130706433`.
fn inet_aton(host: &str) -> Option<u32> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::new();
    for p in &parts {
        let n = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            u64::from_str_radix(&p[1..], 8).ok()?
        } else {
            p.parse::<u64>().ok()?
        };
        nums.push(n);
    }
    let (last, head) = nums.split_last()?;
    let mut value: u64 = 0;
    for (i, n) in head.iter().enumerate() {
        if *n > 255 {
            return None;
        }
        value |= n << (24 - 8 * i);
    }
    let room = 32 - 8 * head.len();
    if *last >= 1u64 << room {
        return None;
    }
    u32::try_from(value | last).ok()
}

/// Whether a host names this machine: `localhost` (and `*.localhost`), any
/// address in 127/8, `0.0.0.0` and its spellings, `::1`, `::`, and their
/// IPv4-mapped forms.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Some(v4) = inet_aton(&host) {
        return v4 >> 24 == 127 || v4 == 0;
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        let mapped = v6.to_ipv4_mapped().map(|v4| v4.is_loopback() || v4.is_unspecified());
        return v6.is_loopback() || v6.is_unspecified() || mapped == Some(true);
    }
    false
}

/// Whether `url` looks like any quis loopback URL, live or not: a loopback
/// host with the path `/<token>[/anthropic|/openai]`. Setup uses this to never
/// record quis itself as the daemon's upstream (a loop), nor back it up as the
/// user's original setting.
pub fn is_quis_url(url: &str) -> bool {
    let Some(u) = parse_http_url(url) else {
        return false;
    };
    if !is_loopback_host(&u.host) {
        return false;
    }
    let path = u.path.trim_matches('/');
    let (token, provider) = match path.split_once('/') {
        Some((t, p)) => (t, Some(p)),
        None => (path, None),
    };
    matches!(provider, None | Some("anthropic") | Some("openai")) && crate::server::valid_token(token)
}

/// Whether `url` reaches this machine on `port` (any loopback spelling).
pub fn points_at_port(url: &str, port: u16) -> bool {
    parse_http_url(url).is_some_and(|u| u.port == port && is_loopback_host(&u.host))
}

/// `scheme://host[:port]/path`: a URL without userinfo, query or fragment,
/// which may carry credentials. Unparseable input gives `(unreadable URL)`.
pub fn redact(url: &str) -> String {
    let Some(u) = parse_http_url(url) else {
        return "(unreadable URL)".into();
    };
    let default = if u.scheme == "https" { 443 } else { 80 };
    let host = if u.host.contains(':') { format!("[{}]", u.host) } else { u.host.clone() };
    let port = if u.port == default { String::new() } else { format!(":{}", u.port) };
    format!("{}://{host}{port}{}", u.scheme, u.path)
}

/// Cloud-provider switches, and the provider each names: with one on, Claude
/// Code sends its model traffic to that provider, never through quis.
pub const CLOUD_SWITCHES: &[(&str, &str)] = &[
    ("CLAUDE_CODE_USE_BEDROCK", "Amazon Bedrock"),
    ("CLAUDE_CODE_USE_VERTEX", "Google Vertex AI"),
    ("CLAUDE_CODE_USE_FOUNDRY", "Microsoft Foundry"),
    ("CLAUDE_CODE_USE_ANTHROPIC_AWS", "Claude Platform on AWS"),
    ("CLAUDE_CODE_USE_MANTLE", "Amazon Bedrock Mantle"),
    ("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "Claude Platform on Google Cloud"),
];

/// The provider a set of env values switches Claude Code to, if any.
pub fn cloud_provider(get: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    CLOUD_SWITCHES.iter().find_map(|(var, name)| {
        get(var)
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .map(|_| *name)
    })
}

/// Why a session is not routed. Never carries the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRouted {
    /// `ANTHROPIC_BASE_URL` is not set.
    Unset,
    /// It is set, but not to a quis URL.
    NotQuis,
    /// It is a quis URL that does not answer under its token:
    /// Claude Code then cannot reach the model at all.
    ProxyDown,
    /// A cloud-provider switch is on: the traffic goes to that provider.
    CloudProvider(&'static str),
}

impl NotRouted {
    pub fn describe(self) -> String {
        match self {
            NotRouted::Unset => "ANTHROPIC_BASE_URL is not set".into(),
            NotRouted::NotQuis => "ANTHROPIC_BASE_URL does not point at quis".into(),
            NotRouted::ProxyDown => "ANTHROPIC_BASE_URL points at a quis proxy that does not answer under its token".into(),
            NotRouted::CloudProvider(p) => format!("Claude Code is set to use {p}, which does not go through quis"),
        }
    }
}

/// The routing check, from the environment variables a session has.
/// `cloud`: the provider a cloud switch selects ([`cloud_provider`]).
pub fn check(base_url: Option<&str>, quis_proxy_url: Option<&str>, cloud: Option<&'static str>) -> Result<(), NotRouted> {
    if let Some(provider) = cloud {
        return Err(NotRouted::CloudProvider(provider));
    }
    let base = base_url.map(str::trim).filter(|b| !b.is_empty()).ok_or(NotRouted::Unset)?;
    // Under `quis run` the base URL points into the proxy it announced.
    let candidate = match quis_proxy_url.map(str::trim).filter(|p| !p.is_empty()) {
        Some(proxy) if base.starts_with(proxy) => proxy,
        _ => base,
    };
    let url = parse_quis_url(candidate).ok_or(NotRouted::NotQuis)?;
    if !base.trim_end_matches('/').ends_with("/anthropic") {
        return Err(NotRouted::NotQuis);
    }
    if healthy(&url) {
        Ok(())
    } else {
        Err(NotRouted::ProxyDown)
    }
}

/// [`check`] on this process's environment.
pub fn check_env() -> Result<(), NotRouted> {
    let base = std::env::var("ANTHROPIC_BASE_URL").ok();
    let proxy = std::env::var("QUIS_PROXY_URL").ok();
    check(base.as_deref(), proxy.as_deref(), cloud_provider(|k| std::env::var(k).ok()))
}

/// `GET /<token>/_quis/health` over loopback, with timeouts: a 200 whose body
/// names `quis`. Any error is "not healthy".
pub fn healthy(url: &QuisUrl) -> bool {
    health(url).is_some()
}

/// What the health endpoint says of itself, where a quis answers there: its version, and the SHA-256 of
/// the program that runs (`build`; an older quis doesn't say it).
pub fn health(url: &QuisUrl) -> Option<serde_json::Value> {
    match ask_health(url, IO_TIMEOUT) {
        Health::Says(v) => Some(v),
        Health::Slow | Health::Nobody => None,
    }
}

/// `POST /<token><path>` over loopback with `body`: the status and the JSON that come back, all within [`IO_TIMEOUT`]; `None`
/// for anything else. The body and what is asked are the caller's to check.
pub fn post(url: &QuisUrl, path: &str, body: &str) -> Option<(u16, serde_json::Value)> {
    let until = Instant::now() + IO_TIMEOUT;
    let left = || Some(until.saturating_duration_since(Instant::now())).filter(|l| !l.is_zero());
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(url.ip, url.port), left()?.min(CONNECT_TIMEOUT)).ok()?;
    stream.set_write_timeout(left()).ok()?;
    let request = format!(
        "POST /{}{path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        url.token,
        url.host,
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let (mut reply, mut part) = (Vec::new(), [0; 4096]);
    while reply.len() < 64 * 1024 {
        stream.set_read_timeout(left().map(Some)?).ok()?;
        match stream.read(&mut part).ok()? {
            0 => break,
            n => reply.extend_from_slice(&part[..n]),
        }
        let text = String::from_utf8_lossy(&reply);
        let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)?.parse().ok());
        if let Some(said) = text.split_once("\r\n\r\n").and_then(|(_, body)| serde_json::from_str(body).ok()) {
            return Some((status?, said));
        }
    }
    None
}

/// What came of asking.
#[derive(Debug, Clone, PartialEq)]
pub enum Health {
    /// A quis answered.
    Says(serde_json::Value),
    /// Somebody listens there, and no whole answer came in time: a busy computer, say.
    Slow,
    /// Nobody listens there, or it isn't quis that answers.
    Nobody,
}

/// The same, with at most `wait` for the whole of it, however the answer comes, and what it means that there is none.
pub fn ask_health(url: &QuisUrl, wait: Duration) -> Health {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    let until = Instant::now() + wait;
    let ask = || -> std::io::Result<Health> {
        // None of the time left is an error too, as a limit of zero is.
        let left = || Some(until.saturating_duration_since(Instant::now())).filter(|l| !l.is_zero()).ok_or(TimedOut);
        let mut stream = TcpStream::connect_timeout(&SocketAddr::new(url.ip, url.port), left()?.min(CONNECT_TIMEOUT))?;
        stream.set_write_timeout(Some(left()?))?;
        let request = format!(
            "GET /{}/_quis/health HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            url.token, url.host
        );
        stream.write_all(request.as_bytes())?;
        let (mut reply, mut part) = (Vec::new(), [0; 4096]);
        while reply.len() < 64 * 1024 {
            stream.set_read_timeout(Some(left()?))?;
            match stream.read(&mut part)? {
                0 => break,
                n => reply.extend_from_slice(&part[..n]),
            }
            // A whole answer counts, whatever becomes of the line after it.
            if let Some(said) = body_of(&reply).and_then(|b| serde_json::from_str(&b).ok()) {
                return Ok(Health::Says(said));
            }
        }
        Ok(body_of(&reply).map_or(Health::Nobody, |_| Health::Says(serde_json::Value::default())))
    };
    ask().unwrap_or_else(|e| if matches!(e.kind(), TimedOut | WouldBlock) { Health::Slow } else { Health::Nobody })
}

/// What a quis said in `reply`, as far as it has come.
fn body_of(reply: &[u8]) -> Option<String> {
    let reply = String::from_utf8_lossy(reply);
    let status_ok = reply.lines().next().is_some_and(|l| l.split_whitespace().nth(1) == Some("200"));
    reply.split_once("\r\n\r\n").map(|(_, b)| b).filter(|b| status_ok && b.contains("\"quis\"")).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_slow_answer_is_told_from_none() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = parse_quis_url(&format!("http://{}/{T}/openai", listener.local_addr().unwrap())).unwrap();
        // Against hanging only, where an answer is there to come.
        const LONG: Duration = Duration::from_secs(60);
        let ask = || ask_health(&url, Duration::from_millis(300));
        // Connected, and nobody has come to answer.
        assert_eq!(ask(), Health::Slow);
        let serve = |listener: std::net::TcpListener, answer: &'static str| {
            std::thread::spawn(move || {
                for stream in listener.incoming().take(2) {
                    let mut stream = stream.unwrap();
                    let _ = stream.read(&mut [0; 1024]);
                    let _ = stream.write_all(answer.as_bytes());
                }
                listener
            })
        };
        // The first of the two is the question from before, which nobody waits for any more.
        let served = serve(listener, "HTTP/1.1 200 OK\r\n\r\n{\"service\":\"quis\",\"build\":\"b\"}");
        assert!(matches!(ask_health(&url, LONG), Health::Says(v) if v["build"] == "b"));
        let listener = served.join().unwrap();
        // A whole answer counts, however the line ends: kept open, or broken off after it.
        for keeps_open in [true, false] {
            let whole = "HTTP/1.1 200 OK\r\n\r\n{\"service\":\"quis\",\"build\":\"b\"}";
            let listener = listener.try_clone().unwrap();
            let (heard, has_heard) = std::sync::mpsc::channel::<()>();
            let served = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                // What was asked isn't read to its end, so closing the line breaks it off.
                let _ = stream.read(&mut [0; 1]);
                let _ = stream.write_all(whole.as_bytes());
                // Kept open until the answer was heard, or for longer than anybody asks.
                if keeps_open {
                    let _ = has_heard.recv_timeout(2 * LONG);
                }
            });
            assert!(matches!(ask_health(&url, LONG), Health::Says(v) if v["build"] == "b"), "keeps open: {keeps_open}");
            drop(heard);
            served.join().unwrap();
        }
        // A byte at a time is no answer either: the limit is for the whole of it.
        let drips = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // For half a minute.
            (0..600).take_while(|_| stream.write_all(b"x").is_ok()).for_each(|_| std::thread::sleep(Duration::from_millis(50)));
            listener
        });
        let started = Instant::now();
        assert_eq!(ask(), Health::Slow);
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
        let listener = drips.join().unwrap();
        assert_eq!(health(&parse_quis_url(&format!("http://127.0.0.1:9/{T}")).unwrap()), None);
        drop(listener);
        assert_eq!(ask(), Health::Nobody);
    }

    #[test]
    fn quis_urls() {
        for ok in [
            format!("http://127.0.0.1:8800/{T}/anthropic"),
            format!("http://localhost:8800/{T}/anthropic/"),
            format!("http://[::1]:8800/{T}/anthropic"),
            format!("http://127.0.0.1:8800/{T}"),
            format!("http://127.0.0.1:8800/{T}/openai"),
        ] {
            let url = parse_quis_url(&ok).unwrap_or_else(|| panic!("{ok}"));
            assert_eq!(url.port, 8800);
            assert_eq!(url.token, T);
            assert!(url.proxy_base().ends_with(&format!(":8800/{T}")));
        }
        for bad in [
            format!("https://127.0.0.1:8800/{T}/anthropic"),
            format!("http://10.0.0.1:8800/{T}/anthropic"),
            format!("http://127.0.0.1/{T}/anthropic"),
            "http://127.0.0.1:8800/short/anthropic".to_string(),
            format!("http://127.0.0.1:8800/{T}/v1/messages"),
            format!("http://user@127.0.0.1:8800/{T}/anthropic"),
            "https://api.anthropic.com".to_string(),
            "https://gateway.example.com/anthropic".to_string(),
            String::new(),
        ] {
            assert!(parse_quis_url(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn loopback_spellings_and_quis_shapes() {
        for host in ["localhost", "localhost.", "a.localhost", "127.0.0.1", "127.1", "127.0.1", "0x7f.1", "2130706433", "0.0.0.0", "0", "::1", "[::1]", "::", "::ffff:127.0.0.1"] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in ["example.com", "128.0.0.1", "10.0.0.1", "::2", "localhost.example.com", "1.2.3.4.5"] {
            assert!(!is_loopback_host(host), "{host}");
        }
        for url in [
            format!("http://127.1:9/{T}/anthropic"),
            format!("http://0.0.0.0:8800/{T}/anthropic"),
            format!("http://localhost.:8800/{T}"),
            format!("https://[::1]:8800/{T}/openai/"),
        ] {
            assert!(is_quis_url(&url), "{url}");
        }
        assert!(!is_quis_url(&format!("https://gateway.example.com/{T}/anthropic")));
        assert!(!is_quis_url("http://127.0.0.1:4000/v1"));
        for url in ["http://127.1:8800", "http://0.0.0.0:8800/anthropic", "http://localhost.:8800/x", "http://[::1]:8800"] {
            assert!(points_at_port(url, 8800), "{url}");
        }
        assert!(!points_at_port("http://127.0.0.1:8801", 8800));
        assert!(!points_at_port("https://gateway.example.com:8800", 8800));
        assert_eq!(redact("https://u:pw@gw.example.com:8443/a/b?key=v#f"), "https://gw.example.com:8443/a/b");
        assert_eq!(redact("https://gw.example.com/anthropic"), "https://gw.example.com/anthropic");
    }

    #[test]
    fn unset_and_foreign_urls_are_not_routed() {
        assert_eq!(check(None, None, None), Err(NotRouted::Unset));
        assert_eq!(check(Some("  "), None, None), Err(NotRouted::Unset));
        assert_eq!(check(Some("https://api.anthropic.com"), None, None), Err(NotRouted::NotQuis));
        // A quis shape on a closed port.
        assert_eq!(check(Some(&format!("http://127.0.0.1:9/{T}/anthropic")), None, None), Err(NotRouted::ProxyDown));
        // The proxy itself, not its Anthropic route.
        assert_eq!(check(Some(&format!("http://127.0.0.1:9/{T}/openai")), None, None), Err(NotRouted::NotQuis));
        // A cloud switch wins.
        assert_eq!(
            check(Some(&format!("http://127.0.0.1:9/{T}/anthropic")), None, Some("Amazon Bedrock")),
            Err(NotRouted::CloudProvider("Amazon Bedrock"))
        );
    }
}
