//! Builds a `rustls` `ServerConfig` that presents a per-host leaf
//! certificate, for terminating the CONNECT tunnel's TLS (Phase B).

use std::sync::{Arc, Once};

use tokio_rustls::rustls::ServerConfig;

use crate::mitm::LeafCert;

static INSTALL_CRYPTO_PROVIDER: Once = Once::new();

/// Builds a rustls `ServerConfig` presenting the leaf (single cert chain +
/// key), advertising `http/1.1` via ALPN. The private key stays in memory;
/// it is never logged.
///
/// # Errors
///
/// Returns an error if the PEM can't be parsed or the cert/key are rejected.
pub fn server_config_for_leaf(leaf: &LeafCert) -> anyhow::Result<Arc<ServerConfig>> {
    // rustls 0.23 requires a `CryptoProvider` installed as the process
    // default before building a config. reqwest already pulls in `ring`
    // (via its `rustls-tls` feature), so install that provider to match.
    // Installing more than once is a no-op we just ignore.
    INSTALL_CRYPTO_PROVIDER.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });

    let certs =
        rustls_pemfile::certs(&mut leaf.cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "leaf PEM contained no certificate");
    let key = rustls_pemfile::private_key(&mut leaf.key_pem.as_bytes())?
        .ok_or_else(|| anyhow::anyhow!("leaf PEM contained no private key"))?;
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
