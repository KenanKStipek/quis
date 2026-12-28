//! Connections cannot be held open for free (no credential needed): request
//! heads must arrive within `limits.header_timeout` (also the idle time a
//! keep-alive connection may wait for its next request), a body may stall
//! for at most `limits.body_timeout` and must arrive whole within
//! `limits.upload_timeout`, and connections are capped in total and per client
//! address. On the plain listener and the built-in TLS one alike.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use quis::gateway::{self, config, Gateway};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const ALICE: &str = "CANARY-token-alice-0123456789abcdef0123456789";

fn env(name: &str) -> Option<String> {
    (name == "ORG_KEY").then(|| "sk-test-EXAMPLE-org-upstream-key-0123".to_string())
}

fn openssl(args: &[&str]) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .output()
        .expect("these tests need the openssl command to make a throwaway certificate");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// A gateway with `limits`, plain or with a throwaway TLS certificate; its
/// port and, with TLS, the certificate's PEM.
async fn start(limits: &str, tls: bool) -> (u16, Option<Vec<u8>>) {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    let hash: String = Sha256::digest(ALICE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&tokens, format!("{hash} alice@example.com\n")).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mock_origin, _mock) = start_mock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let tls_yaml = if tls {
        openssl(&[
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(), "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth", "-addext", "keyUsage=critical,digitalSignature",
        ]);
        format!(", tls: {{cert: '{}', key: '{}'}}", cert.display(), key.display())
    } else {
        String::new()
    };
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'{tls_yaml}}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{mock_origin}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n{limits}\n"
    );
    let loaded = config::parse(&text, dir.path(), &env).unwrap();
    let tls_config = tls.then(|| gateway::tls::server_config(&cert, &key).unwrap());
    let pem = tls.then(|| std::fs::read(&cert).unwrap());
    let settings = loaded.settings.unwrap();
    let conn = gateway::ConnLimits::from(&settings.limits);
    let state = Gateway::new(&loaded.listen, settings, &fake_pipeline()).unwrap();
    tokio::spawn(gateway::serve(listener, Arc::new(state), tls_config, conn, std::future::pending()));
    std::mem::forget(dir);
    (port, pem)
}

/// Against hanging only: a connection that nobody closes stays open for good.
const LONG: Duration = Duration::from_secs(60);

/// Whether the server closed `c` (EOF or reset) within `wait`.
async fn closed_within<S: AsyncRead + Unpin>(c: &mut S, wait: Duration) -> bool {
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, c.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue, // a response (e.g. 408) before the close
        }
    }
}

fn half_head(port: u16) -> String {
    format!("POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n")
}

/// The probe: 50 connections each send half a request head and
/// nothing more. They used to stay open indefinitely.
#[tokio::test(flavor = "multi_thread")]
async fn half_sent_heads_are_closed_at_the_header_timeout() {
    let (port, _) = start("limits: {header_timeout: 2s}", false).await;
    let mut conns = Vec::new();
    for _ in 0..50 {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(half_head(port).as_bytes()).await.unwrap();
        conns.push(c);
    }
    let started = Instant::now();
    let mut closed = 0;
    for c in conns.iter_mut() {
        if closed_within(c, LONG.saturating_sub(started.elapsed())).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 50, "connections still open after the header timeout");
}

#[tokio::test(flavor = "multi_thread")]
async fn half_sent_heads_over_tls_are_closed_too() {
    let (port, pem) = start("limits: {header_timeout: 2s}", true).await;
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem.unwrap()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(half_head(port).as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    assert!(closed_within(&mut tls, LONG).await, "a half-sent head over TLS was never closed");
}

/// An idle keep-alive connection is closed after the header timeout too.
#[tokio::test(flavor = "multi_thread")]
async fn idle_keep_alive_connections_are_closed() {
    let (port, _) = start("limits: {header_timeout: 2s}", false).await;
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = c.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    assert!(closed_within(&mut c, LONG).await, "an idle keep-alive connection stayed open");
}

/// A body that stops arriving is answered 408 at the body timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_body_gets_408_at_the_body_timeout() {
    let (port, _) = start("limits: {header_timeout: 60s, body_timeout: 1s}", false).await;
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {ALICE}\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"model\":"
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let mut buf = [0u8; 4096];
    // Before any other limit of the gateway's: they are a minute and more.
    let n = tokio::time::timeout(Duration::from_secs(50), c.read(&mut buf)).await.expect("an answer").unwrap();
    let answer = String::from_utf8_lossy(&buf[..n]);
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
}

/// Send a request head and `body` in `pieces`, `gap` apart; the answer's
/// status line and when it came (from the head).
async fn upload(port: u16, body: &[u8], pieces: usize, gap: Duration) -> (String, Duration) {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {ALICE}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let started = Instant::now();
    let (mut reader, mut writer) = c.into_split();
    let answer = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(LONG, reader.read(&mut buf)).await.expect("an answer").unwrap_or(0);
        (String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string(), started.elapsed())
    });
    for piece in body.chunks(body.len().div_ceil(pieces)) {
        tokio::time::sleep(gap).await;
        if answer.is_finished() || writer.write_all(piece).await.is_err() {
            break;
        }
    }
    answer.await.unwrap()
}

fn request_of(len: usize) -> Vec<u8> {
    let text = "x".repeat(len);
    serde_json::json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": text}]}).to_string().into_bytes()
}

/// `body_timeout` is how long a body may stall, not how
/// long it may take. A steady upload slower in total than the body timeout,
/// but never stalled for it, is judged.
#[tokio::test(flavor = "multi_thread")]
async fn a_steady_slow_upload_outlasts_the_body_timeout() {
    let (port, _) = start("limits: {body_timeout: 4s}", false).await;
    // ~5 s in 50 pieces, 100 ms apart: a busy computer may hold one back for seconds.
    let (answer, took) = upload(port, &request_of(30_000), 50, Duration::from_millis(100)).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer} after {took:?}");
    assert!(took > Duration::from_millis(4500), "{took:?}");
}

/// A body that keeps trickling in is cut at `limits.upload_timeout`: 408.
#[tokio::test(flavor = "multi_thread")]
async fn a_trickle_is_cut_at_the_upload_timeout() {
    let (port, _) = start("limits: {body_timeout: 30s, upload_timeout: 2s}", false).await;
    // 20 pieces, 300 ms apart: 6 s in all, never stalled for long. Uncut, it is judged: 200.
    let (answer, took) = upload(port, &request_of(2_000), 20, Duration::from_millis(300)).await;
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer} after {took:?}");
    assert!(took > Duration::from_millis(1800), "{took:?}");
}

/// Connections from one address are capped: the next one is closed at once.
#[tokio::test(flavor = "multi_thread")]
async fn connections_per_client_address_are_capped() {
    let (port, _) = start("limits: {header_timeout: 30s, max_connections_per_ip: 3}", false).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(half_head(port).as_bytes()).await.unwrap();
        held.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut extra = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = extra.write_all(half_head(port).as_bytes()).await;
    assert!(closed_within(&mut extra, Duration::from_secs(20)).await, "a fourth connection was served");
    for c in &held {
        let mut buf = [0u8; 1];
        assert!(c.try_read(&mut buf).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "the first three stay open");
    }
    // A freed slot is usable again.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut again = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    again.write_all(format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(LONG, again.read(&mut buf)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
}

#[allow(dead_code)]
fn assert_stream<S: AsyncRead + AsyncWrite>() {}

/// A blocked gateway (invalid settings: no one can authenticate) is served by
/// the same accept loop: half-sent heads are closed at the header timeout,
/// and the per-address cap holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_gateway_keeps_the_header_timeout_and_connection_caps() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!("listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: basic}}\n");
    let loaded = config::parse(&text, std::path::Path::new("/"), &env).unwrap();
    let state = Gateway::blocked(&loaded.listen, loaded.settings.unwrap_err(), None);
    let conn = gateway::ConnLimits {
        header_timeout: Duration::from_secs(6),
        max_connections: 64,
        max_connections_per_ip: 3,
    };
    tokio::spawn(gateway::serve(listener, Arc::new(state), None, conn, std::future::pending()));
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(half_head(port).as_bytes()).await.unwrap();
        held.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut extra = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = extra.write_all(half_head(port).as_bytes()).await;
    assert!(closed_within(&mut extra, Duration::from_secs(5)).await, "a fourth connection was served");
    let started = Instant::now();
    for c in held.iter_mut() {
        assert!(closed_within(c, LONG.saturating_sub(started.elapsed())).await, "a half-sent head stayed open");
    }
}
