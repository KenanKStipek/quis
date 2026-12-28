//! The built-in TLS listener (`listen.tls`): for small
//! deployments and the single-Mac test. In production, terminate TLS in front
//! (an ingress, a load balancer, Caddy).

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A server config from PEM files: the certificate chain and its key.
/// Problems name the file, never its content.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|_| "listen.tls.cert cannot be read as PEM".to_string())?
        .collect::<Result<_, _>>()
        .map_err(|_| "listen.tls.cert is not a valid PEM certificate chain".to_string())?;
    if certs.is_empty() {
        return Err("listen.tls.cert holds no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|_| "listen.tls.key holds no usable PEM private key".to_string())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS cannot be set up".to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| "listen.tls.key does not match listen.tls.cert, or is of an unsupported kind".to_string())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
