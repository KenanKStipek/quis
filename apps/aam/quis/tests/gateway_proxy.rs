//! The gateway's network proxy comes from `upstream.proxy` only (design
//! §2.4): ambient `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` are ignored. Its
//! own binary, because it sets process-wide environment variables.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use common::*;
use quis::gateway::{self, config, Gateway};
use serde_json::json;
use sha2::{Digest, Sha256};

const ALICE: &str = "CANARY-token-alice-0123456789abcdef0123456789";

fn env(name: &str) -> Option<String> {
    (name == "ORG_KEY").then(|| "sk-test-EXAMPLE-org-upstream-key-0123".to_string())
}

async fn gateway(upstream: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    let hash: String = Sha256::digest(ALICE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&tokens, format!("{hash} alice@example.com\n")).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, auth: {{api_key: '${{ORG_KEY}}'}}, {upstream}}}\n"
    );
    let loaded = config::parse(&text, dir.path(), &env).unwrap();
    let state = Gateway::new(&loaded.listen, loaded.settings.unwrap(), &fake_pipeline()).unwrap();
    tokio::spawn(gateway::serve(listener, Arc::new(state), None, gateway::ConnLimits::default(), std::future::pending()));
    std::mem::forget(dir);
    format!("http://127.0.0.1:{port}")
}

#[tokio::test(flavor = "multi_thread")]
async fn ambient_proxies_are_ignored_and_the_configured_one_is_used() {
    // A dead proxy everywhere in the environment.
    for var in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(var, "http://127.0.0.1:9");
    }
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let body = json!({"model": "c", "max_tokens": 5, "messages": [{"role": "user", "content": format!("k {CANARY}")}]});

    // No upstream.proxy: straight to the upstream, the environment notwithstanding.
    let (mock_origin, mock) = start_mock().await;
    let gw = gateway(&format!("base_url: '{mock_origin}'")).await;
    let r = client.post(format!("{gw}/v1/messages")).bearer_auth(ALICE).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert_eq!(mock.requests().len(), 1);

    // upstream.proxy: every upstream request goes through it.
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    let proxy = axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let s = s.clone();
        async move {
            s.lock().unwrap().push(req.uri().to_string());
            axum::http::Response::builder()
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({"id": "m", "type": "message", "role": "assistant", "model": "c",
                        "content": [{"type": "text", "text": "via proxy SECRET_1"}], "usage": {}})
                    .to_string(),
                ))
                .unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, proxy).await.unwrap() });
    let gw = gateway(&format!(
        "base_url: 'http://upstream.example.com/anthropic', allow_plaintext: true, proxy: '{proxy_origin}'"
    ))
    .await;
    let r = client.post(format!("{gw}/v1/messages?beta=true")).bearer_auth(ALICE).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains(CANARY), "restored through the proxy");
    assert_eq!(*seen.lock().unwrap(), ["http://upstream.example.com/anthropic/v1/messages?beta=true"]);
}

/// The identity provider's key set is fetched through `upstream.proxy` (with
/// `upstream.ca_bundle`), in blocked mode too, and a key set over 1 MiB is
/// refused, never buffered whole.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_set_is_fetched_through_the_configured_proxy_and_capped() {
    for var in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(var, "http://127.0.0.1:9");
    }
    // A forward "proxy" that answers every request with a key set (or a huge one).
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = seen.clone();
    let proxy = axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let s = s.clone();
        async move {
            let uri = req.uri().to_string();
            s.lock().unwrap().push(uri.clone());
            let body = if uri.contains("huge") {
                format!("{{\"keys\": [], \"pad\": \"{}\"}}", "x".repeat(2 << 20))
            } else {
                json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k", "use": "sig",
                    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]})
                .to_string()
            };
            axum::http::Response::builder()
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, proxy).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    for (path, blocked) in [("keys", false), ("keys", true), ("huge", false)] {
        let text = format!(
            "listen: {{address: '127.0.0.1:1'}}\n\
             auth: {{mode: oidc, oidc: {{issuer: 'https://idp.example.com', audience: a, jwks_url: 'http://127.0.0.1:9/{path}'}}}}\n\
             upstream: {{kind: anthropic, auth: {{api_key: '${{ORG_KEY}}'}}, proxy: '{proxy_origin}'}}\n"
        );
        let loaded = config::parse(&text, dir.path(), &env).unwrap();
        let settings = loaded.settings.unwrap();
        let state = if blocked {
            Gateway::blocked(&loaded.listen, vec!["a judging config problem".into()], Some(&settings))
        } else {
            Gateway::new(&loaded.listen, settings, &fake_pipeline()).unwrap()
        };
        let keys = state.oidc_keys().unwrap();
        let fetched = keys.refresh(state.client()).await;
        if path == "huge" {
            let e = fetched.unwrap_err();
            assert!(e.contains("too large"), "{e}");
        } else {
            assert_eq!(fetched, Ok(1), "blocked: {blocked}");
        }
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "every fetch went through the configured proxy: {seen:?}");
    assert!(seen.iter().all(|u| u.starts_with("http://127.0.0.1:9/")), "{seen:?}");
}
