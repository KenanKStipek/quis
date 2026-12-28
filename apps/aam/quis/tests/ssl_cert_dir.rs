//! `quis proxy` trusts the CA certificates in `SSL_CERT_DIR` (aam-plugin §8.1:
//! `quis setup` carries it into the service), as it does `SSL_CERT_FILE` and
//! `NODE_EXTRA_CA_CERTS`: a TLS upstream signed by a private CA, as behind TLS
//! inspection, is reached with only `SSL_CERT_DIR` naming a directory that
//! holds the CA, and not without it. An unusable `SSL_CERT_DIR` is handled as
//! an unusable `SSL_CERT_FILE` is: a warning naming the variable, and the
//! proxy starts without it.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "CANARYsslcertdir0123456789abcdef0123";
const MODELS: &str = r#"{"data":[{"id":"mock-model"}]}"#;

fn openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("these tests need the openssl command to make a throwaway CA");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// A throwaway CA in `dir/ca.pem` and a server certificate for 127.0.0.1 it
/// signed, in `dir/leaf.pem` and `dir/leaf.key`.
fn make_ca_and_leaf(dir: &Path) {
    let p = |name: &str| dir.join(name).to_str().unwrap().to_string();
    openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", &p("ca.key"),
        "-out", &p("ca.pem"), "-days", "1", "-subj", "/CN=quis test CA", "-addext",
        "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(&[
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", &p("leaf.key"),
        "-out", &p("leaf.csr"), "-subj", "/CN=127.0.0.1",
    ]);
    std::fs::write(
        dir.join("leaf.ext"),
        "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\n\
         extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n",
    )
    .unwrap();
    openssl(&[
        "x509", "-req", "-in", &p("leaf.csr"), "-CA", &p("ca.pem"), "-CAkey", &p("ca.key"), "-CAcreateserial",
        "-out", &p("leaf.pem"), "-days", "1", "-extfile", &p("leaf.ext"),
    ]);
}

/// A TLS upstream on 127.0.0.1 serving the model list to every request.
async fn start_tls_upstream(dir: &Path) -> u16 {
    let config = quis::gateway::tls::server_config(&dir.join("leaf.pem"), &dir.join("leaf.key")).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{MODELS}",
                    MODELS.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// A running `quis proxy`; what it printed goes to a file, read with [`Proxy::printed`].
struct Proxy {
    child: Child,
    port: u16,
    log: std::path::PathBuf,
}

impl Proxy {
    fn printed(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `quis proxy` with exactly `env` (and a scratch HOME), once it listens.
fn start_proxy(home: &Path, env: &[(&str, &str)]) -> Proxy {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let log = home.join(format!("proxy-{}.log", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
    c.args(["proxy", "--port", "0"]).env_clear().env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0").env("HOME", home).env("QUIS_PROXY_TOKEN", TOKEN);
    for (k, v) in env {
        c.env(k, v);
    }
    let child = c.stderr(std::fs::File::create(&log).unwrap()).stdout(Stdio::null()).spawn().unwrap();
    let mut proxy = Proxy { child, port: 0, log };
    for _ in 0..200 {
        if let Some(rest) = proxy.printed().split("listening on 127.0.0.1:").nth(1) {
            proxy.port = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
            return proxy;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the proxy did not start: {}", proxy.printed());
}

/// GET the model list through the proxy (a content-free read, passed through).
fn models(port: u16) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "GET /{TOKEN}/anthropic/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_with_only_ssl_cert_dir_reaches_an_upstream_its_ca_signed() {
    let dir = tempfile::tempdir().unwrap();
    make_ca_and_leaf(dir.path());
    let upstream = format!("https://127.0.0.1:{}", start_tls_upstream(dir.path()).await);

    // A c_rehash-style directory: the CA only as a symlink to a file outside it,
    // next to a file that does not parse (skipped) and a subdirectory (ignored).
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs).unwrap();
    std::os::unix::fs::symlink(dir.path().join("ca.pem"), certs.join("5ed36f99.0")).unwrap();
    std::fs::write(certs.join("broken.pem"), "-----BEGIN CERTIFICATE-----\nnot base64 at all\n").unwrap();
    std::fs::create_dir(certs.join("nested")).unwrap();
    let certs = certs.to_str().unwrap();

    let home = dir.path();
    let proxy = start_proxy(home, &[("ANTHROPIC_BASE_URL", &upstream), ("SSL_CERT_DIR", certs)]);
    let port = proxy.port;
    let through = tokio::task::spawn_blocking(move || models(port)).await.unwrap();
    assert!(through.starts_with("HTTP/1.1 200"), "{}\n{through}", proxy.printed());
    assert!(through.contains("mock-model"), "{through}");
    assert!(proxy.printed().contains("skipped=1"), "the broken file is skipped: {}", proxy.printed());
    drop(proxy);

    let proxy = start_proxy(home, &[("ANTHROPIC_BASE_URL", &upstream)]);
    let port = proxy.port;
    let without = tokio::task::spawn_blocking(move || models(port)).await.unwrap();
    assert!(
        without.starts_with("HTTP/1.1 502"),
        "without the CA the upstream is not trusted: {without}\n{}",
        proxy.printed()
    );
}

#[test]
fn an_unusable_ssl_cert_dir_is_handled_as_an_unusable_ssl_cert_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("CANARY-no-such-dir");
    let missing = missing.to_str().unwrap();
    let mut warnings = Vec::new();
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        let proxy = start_proxy(dir.path(), &[(var, missing)]);
        let port = proxy.port;
        let health = {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET /{TOKEN}/_quis/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let printed = proxy.printed();
        drop(proxy);
        assert!(health.starts_with("HTTP/1.1 200"), "{var}: the proxy starts without it: {health}");
        let warning = printed
            .lines()
            .find(|l| l.contains("could not load the CA bundle it names; ignoring it"))
            .unwrap_or_else(|| panic!("{var}: no warning in {printed}"))
            .to_string();
        assert!(warning.contains(var) && !warning.contains("CANARY"), "{warning}");
        warnings.push(warning.replace(var, "VAR"));
    }
    assert_eq!(
        warnings[0].split_once("WARN").map(|(_, w)| w),
        warnings[1].split_once("WARN").map(|(_, w)| w),
        "the same warning for both"
    );
}
