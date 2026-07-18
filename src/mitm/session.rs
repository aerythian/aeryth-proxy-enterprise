//! Gate decision + terminate-and-serve for the CONNECT-then-TLS-terminate
//! path (Phase B). `should_mitm` is the triple-gate; `serve` terminates TLS
//! on the upgraded stream with the per-host leaf and runs the decrypted
//! HTTP/1 connection through the same relay handler the base-URL traffic
//! uses, so token measurement is identical either way. No content capture
//! happens here — the body is forwarded, not persisted (Phase C).

use std::net::IpAddr;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use tokio_rustls::TlsAcceptor;

use crate::event::ToolStatus;
use crate::mode::Mode;
use crate::AppState;

/// Triple-gate: only terminate TLS for an approved LLM API on :443 while the
/// backend mode is `full` and a CA is configured. Anything else stays a blind
/// tunnel — the proxy decrypts only the sanctioned API traffic.
#[must_use]
pub fn should_mitm(state: &AppState, host: &str, port: u16) -> bool {
    port == 443
        && state.ca.is_some()
        && state.mode.current() == Mode::Full
        && matches!(state.shadow.classify(host), ToolStatus::Approved)
}

/// Terminates TLS on the upgraded CONNECT stream with the per-host leaf, then
/// serves the decrypted HTTP/1 connection through the relay handler until the
/// client closes. Errors close only this session (fail-open elsewhere).
///
/// # Errors
/// Returns an error if leaf minting, the TLS handshake, or the HTTP connection fails.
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
    let tls = TlsAcceptor::from(cfg).accept(upgraded).await?;

    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let st = state.clone();
        async move {
            // The decrypted request is ordinary HTTP with Host = the approved
            // API. Run it through the SAME relay logic the base-URL traffic
            // uses (route -> forward -> tee usage -> ingest) via `respond`
            // (see its doc comment for why this calls that instead of
            // `handler::handle` — that would recurse back through the
            // CONNECT dispatch and create a self-referential future type).
            // Body is forwarded, not captured (Phase C).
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
        // so should_mitm is false even for an approved host on 443.
        let cfg = Config::default();
        let state = AppState::from_config(&cfg).unwrap();
        assert!(!should_mitm(&state, "api.anthropic.com", 443)); // ca None + mode rgpd
        assert!(!should_mitm(&state, "api.anthropic.com", 80)); // wrong port
        assert!(!should_mitm(&state, "chat.openai.com", 443)); // shadow, not approved
    }
}
