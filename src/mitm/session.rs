//! Gate decision + terminate-and-serve for the CONNECT-then-TLS-terminate
//! path (Phase B). `should_mitm` is the triple-gate; `serve` terminates TLS
//! on the upgraded stream with the per-host leaf and runs the decrypted
//! HTTP/1 connection through the same relay handler the base-URL traffic
//! uses, so token measurement is identical either way. Content capture
//! (Phase C) also applies to this path via that same shared handler hook,
//! gated by `[content].enabled` ∧ backend `mode=full` ∧ an approved provider.

use std::net::IpAddr;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use tokio_rustls::TlsAcceptor;

use crate::event::ToolStatus;
use crate::mode::Mode;
use crate::AppState;

/// Triple-gate (+ routability): only terminate TLS for an approved LLM API on
/// :443 while the backend mode is `full`, a CA is configured, AND the Catalog
/// can actually relay the host. Anything else stays a blind tunnel — the
/// proxy decrypts only the sanctioned, *actionable* API traffic. Approval
/// (`classify`) is the "should we observe/measure it" check; routability is
/// the separate "can we act on it" check — decrypting a host we can't relay
/// (e.g. an approved-but-unrouted provider) would needlessly expose the
/// client's real credentials for a request that's going to 404 anyway.
#[must_use]
pub fn should_mitm(state: &AppState, host: &str, port: u16) -> bool {
    port == 443
        && state.ca.is_some()
        && state.mode.current() == Mode::Full
        && matches!(state.shadow.classify(host), ToolStatus::Approved)
        && state.catalog.routable_host(host)
}

/// Bound on the TLS handshake so a stalled/absent `ClientHello` can't hold a
/// tunnel permit (and its CONNECT slot) forever.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Terminates TLS on the upgraded CONNECT stream with the per-host leaf, then
/// serves the decrypted HTTP/1 connection through the relay handler until the
/// client closes. Errors close only this session (fail-open elsewhere).
///
/// # Errors
/// Returns an error if leaf minting, the TLS handshake (including timing out
/// after [`HANDSHAKE_TIMEOUT`]), or the HTTP connection fails.
pub async fn serve<I>(
    state: Arc<AppState>,
    host: &str,
    peer: Option<IpAddr>,
    upgraded: I,
) -> anyhow::Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ca = state
        .ca
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("mitm serve without CA"))?;
    let leaf = ca.leaf_for(host)?;
    let cfg = super::tls::server_config_for_leaf(&leaf)?;
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(cfg).accept(upgraded))
        .await
        .map_err(|_| anyhow::anyhow!("mitm TLS handshake timed out"))??;

    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let st = state.clone();
        async move {
            // The decrypted request is ordinary HTTP with Host = the approved
            // API. Run it through the SAME relay logic the base-URL traffic
            // uses (route -> forward -> tee usage -> ingest) via `respond`
            // (see its doc comment for why this calls that instead of
            // `handler::handle` — that would recurse back through the
            // CONNECT dispatch and create a self-referential future type).
            // Content capture (Phase C) runs inside `respond` via the shared,
            // gated hook ([content].enabled ∧ mode=full ∧ approved provider).
            let axum_req: axum::extract::Request = req.map(axum::body::Body::new);
            Ok::<_, std::convert::Infallible>(
                crate::server::handler::respond(st, peer, axum_req).await,
            )
        }
    });

    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(tls), svc)
        .await
        .map_err(|e| anyhow::anyhow!("mitm http serve: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn gate_requires_all_conditions() {
        // A default Config has mitm disabled (ca = None) and startup mode rgpd,
        // so should_mitm is false even for an approved AND routable host
        // (api.anthropic.com is both approved and the one host the Catalog
        // can actually relay) on 443.
        let cfg = Config::default();
        let state = AppState::from_config(&cfg).unwrap();
        assert!(!should_mitm(&state, "api.anthropic.com", 443)); // ca None + mode rgpd
        assert!(!should_mitm(&state, "api.anthropic.com", 80)); // wrong port
        assert!(!should_mitm(&state, "chat.openai.com", 443)); // shadow, not approved

        // api.openai.com is a default *approved* host (Shadow-AI classify)
        // but the Catalog cannot relay it — the routability gate must keep
        // this false regardless of ca/mode. The positive case (routability
        // is the ONLY thing standing between "approved" and "mitm'd" once
        // ca+mode are set) is exercised by the negative e2e in
        // tests/mitm_terminate.rs, which needs a live AppState with mitm
        // actually enabled to prove the blind-tunnel fallback end-to-end.
        assert!(!should_mitm(&state, "api.openai.com", 443)); // approved, not routable
    }
}
