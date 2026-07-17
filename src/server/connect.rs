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

    // 200, then upgrade + blind tunnel in the background.
    let addr = format!("{host}:{port}");
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = tunnel(TokioIo::new(upgraded), &addr).await {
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

async fn tunnel<T>(mut client: T, addr: &str) -> std::io::Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut server = TcpStream::connect(addr).await?;
    copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}
