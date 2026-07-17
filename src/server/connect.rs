use crate::event::UsageEvent;
use crate::modules::RequestCtx;
use crate::AppState;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;

/// Handles an HTTP `CONNECT`: classify the destination for Shadow-AI
/// (metadata only), then tunnel raw bytes to it. Never decrypts or inspects
/// the stream — TLS content never touches Aeryth.
///
/// `async` to match the handler shape callers `.await` uniformly with the
/// relay path (`handler::handle`); the tunnel itself runs in a spawned task
/// so this function never blocks on it.
///
/// # Panics
///
/// Panics only if building the (fixed, bodyless) `200 OK` response fails,
/// which cannot happen for a well-formed status + empty body.
#[allow(clippy::unused_async)]
pub async fn handle_connect(state: Arc<AppState>, peer: Option<IpAddr>, req: Request) -> Response {
    let Some((host, port)) = target(&req) else {
        return (StatusCode::BAD_REQUEST, "malformed CONNECT target").into_response();
    };
    // Anti open-relay: only tunnel to allowed ports.
    if !state.config_ports_allow(port) {
        tracing::warn!(port, "CONNECT to disallowed port refused");
        return (StatusCode::FORBIDDEN, "port not allowed").into_response();
    }

    // Shadow observation — metadata only, fire-and-forget, never blocks the tunnel.
    if state.shadow.enabled() {
        let status = state.shadow.classify(&host);
        let app_source = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let subject_id = state.identity.resolve(&crate::identity::IdentityInput {
            source_ip: peer,
            headers: req.headers().clone(),
        });
        let mut ev = UsageEvent {
            ts: super::now_ms(),
            host: host.clone(),
            tool_status: status,
            provider: None,
            model: None,
            tokens_in: None,
            tokens_out: None,
            cache_creation: None,
            cache_read: None,
            latency_ms: None,
            app_source: None,
            conversation_id: None,
            id: None,
            subject_id: None,
            reroute_action: None,
        };
        let ctx = RequestCtx {
            host: host.clone(),
            app_source,
            subject_id,
        };
        state.registry.on_measure(&mut ev, &ctx);
        tracing::info!(host = %host, port, status = ?status, "shadow");
        if let Some(ing) = &state.ingest {
            ing.send(ev);
        }
    }

    // Anti-DoS: bound the number of simultaneously-open tunnels. Acquired
    // after the port gate and shadow observation so a refusal here still
    // reflects a legitimately-vetted request, and moved into the spawned
    // task below so it's held for the tunnel's whole lifetime and released
    // (via `Drop`) the moment the tunnel closes.
    let Ok(permit) = state.tunnel_permits.clone().try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "tunnel capacity reached").into_response();
    };

    // 200, then upgrade + blind tunnel in the background.
    let addr = format!("{host}:{port}");
    let block_reserved = state.connect_block_reserved;
    tokio::spawn(async move {
        let _permit = permit;
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = tunnel(TokioIo::new(upgraded), &addr, block_reserved).await {
                    tracing::warn!(error = %e, "CONNECT tunnel closed with error");
                }
            }
            Err(e) => tracing::warn!(error = %e, "CONNECT upgrade failed"),
        }
    });
    // RFC 7231 forbids a Content-Length (or Transfer-Encoding) header on a
    // 2xx response to CONNECT; hyper's h1 encoder enforces this and aborts
    // the connection (dropping the pending upgrade) if one is present.
    // `Body::empty()` reports an *exact* zero-length size hint, and axum's
    // router unconditionally back-fills a `content-length` header from that
    // hint on every top-level response — so an empty-stream body (unknown,
    // not exact, size hint) is used instead to keep the response header-free
    // and let the upgrade complete.
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::from_stream(futures::stream::empty::<
            Result<bytes::Bytes, std::io::Error>,
        >()))
        .expect("valid 200")
}

/// Extracts (host, port) from a CONNECT request's authority-form target.
fn target(req: &Request) -> Option<(String, u16)> {
    let auth = req
        .uri()
        .authority()
        .map_or_else(|| req.uri().to_string(), ToString::to_string);
    let auth = auth.trim();
    if auth.is_empty() {
        return None;
    }
    // IPv6 literal like [::1]:443, or host:port.
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().ok()?)
        }
        _ => (auth.to_string(), 443u16),
    };
    Some((host, port))
}

/// True for loopback/private/link-local/unspecified/broadcast addresses —
/// the ranges a CONNECT tunnel must never reach when `block_reserved` is set,
/// since they'd let an attacker pivot the proxy at internal/cloud-metadata
/// services (SSRF).
fn is_reserved(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Resolves `addr` (host:port), optionally vets every candidate against
/// `is_reserved`, and connects to the first (vetted) resolved `SocketAddr`
/// directly — never re-resolving the hostname — so the address that was
/// checked is the address that's dialed, with no TOCTOU window for DNS to
/// rebind in between.
async fn tunnel<T>(mut client: T, addr: &str, block_reserved: bool) -> std::io::Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut candidates: Vec<std::net::SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
    if block_reserved {
        candidates.retain(|c| !is_reserved(c.ip()));
    }
    let Some(vetted) = candidates.into_iter().next() else {
        tracing::warn!(%addr, "CONNECT to reserved/blocked address refused");
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "destination address refused",
        ));
    };
    let mut server = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(&vetted),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))??;
    copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}
