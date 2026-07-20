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
/// (metadata only), then tunnel raw bytes to it. The tunnel is blind by
/// default — never decrypted or inspected. It is TLS-terminated only when
/// the MITM triple-gate holds for this destination (feature `mitm` +
/// `[mitm].enabled` + backend mode `full` + an approved, catalog-routable
/// API on port 443, see the `mitm` branch below); every other case —
/// feature absent, MITM off, mode `rgpd`, or a shadow/unknown/non-443
/// destination — is never decrypted and TLS content never touches Aeryth.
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

    // Classify, resolve identity, decide policy, and audit (shadow
    // observation and/or a block record) — metadata only, fire-and-forget,
    // never blocks the tunnel. `subject_id` is the subject resolved from the
    // CONNECT-layer request (where a Kerberos `Proxy-Authorization:
    // Negotiate` principal lives) — carried into the MITM branch below so it
    // pins the subject for every request served inside this tunnel, instead
    // of being discarded and re-resolved (potentially from a client-supplied
    // header) per inner request.
    // `subject_id` is only consumed by the MITM branch below (behind
    // `#[cfg(feature = "mitm")]`); allow it unused in a default (mitm-off) build.
    #[cfg_attr(not(feature = "mitm"), allow(unused_variables))]
    let (action, subject_id) = observe_and_decide(&state, &host, port, peer, &req);
    if action == crate::policy::Action::Block {
        tracing::info!(host = %host, port, "policy block — CONNECT refused");
        return (StatusCode::FORBIDDEN, "blocked by policy").into_response();
    }

    // MITM branch (Phase B, feature `mitm`): when the triple-gate holds for
    // this destination, terminate TLS with the per-host leaf and serve the
    // decrypted stream through the relay handler (real token measurement)
    // instead of blind-tunnelling. Any gate failure — feature absent, CA
    // unset, mode != full, not-approved, wrong port — falls through to the
    // existing blind tunnel below untouched.
    #[cfg(feature = "mitm")]
    if crate::mitm::session::should_mitm(&state, &host, port) {
        let Ok(permit) = state.tunnel_permits.clone().try_acquire_owned() else {
            return (StatusCode::SERVICE_UNAVAILABLE, "tunnel capacity reached").into_response();
        };
        let st = state.clone();
        let h = host.clone();
        let subject_override = subject_id;
        tokio::spawn(async move {
            let _permit = permit;
            match hyper::upgrade::on(req).await {
                Ok(up) => {
                    if let Err(e) = crate::mitm::session::serve(
                        st,
                        &h,
                        peer,
                        subject_override,
                        TokioIo::new(up),
                    )
                    .await
                    {
                        tracing::warn!(host = %h, error = %e, "MITM session closed with error");
                    }
                }
                Err(e) => tracing::warn!(host = %h, error = %e, "CONNECT upgrade failed (mitm)"),
            }
        });
        return connect_200();
    }

    // Anti-DoS: bound the number of simultaneously-open tunnels. Acquired
    // after the port gate, shadow observation, and policy evaluation (a
    // `block` short-circuits above, before a permit is ever taken) so a
    // refusal here still reflects a legitimately-vetted request, and moved
    // into the spawned task below so it's held for the tunnel's whole
    // lifetime and released (via `Drop`) the moment the tunnel closes.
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
    connect_200()
}

/// Header-free `200 OK`, shared by the blind-tunnel and MITM CONNECT paths.
///
/// RFC 7231 forbids a Content-Length (or Transfer-Encoding) header on a 2xx
/// response to CONNECT; hyper's h1 encoder enforces this and aborts the
/// connection (dropping the pending upgrade) if one is present. `Body::empty()`
/// reports an *exact* zero-length size hint, and axum's router unconditionally
/// back-fills a `content-length` header from that hint on every top-level
/// response — so an empty-stream body (unknown, not exact, size hint) is used
/// instead to keep the response header-free and let the upgrade complete.
///
/// # Panics
/// Panics only if building the (fixed, bodyless) `200 OK` response fails,
/// which cannot happen for a well-formed status + empty body.
fn connect_200() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::from_stream(futures::stream::empty::<
            Result<bytes::Bytes, std::io::Error>,
        >()))
        .expect("valid 200")
}

/// Classifies the destination, resolves the requesting subject, evaluates
/// policy, and audits the outcome — metadata only, fire-and-forget, never on
/// the tunnel's hot path. Classification + identity are computed regardless
/// of whether shadow observation is on, since a `block` rule on host/subject
/// must still apply even with shadow disabled (classification is then
/// `Unknown`, never fabricated as `Approved`/`Shadow`). When shadow is off, a
/// `block` is still audited (minimal event) so it is never silent; `warn`/
/// `allow` with shadow off are not recorded (unchanged from before policy).
///
/// Returns the resolved subject alongside the policy action — this is the
/// CONNECT-layer identity (where a Kerberos `Proxy-Authorization: Negotiate`
/// principal lives) and callers on the MITM path must carry it forward
/// (`mitm::session::serve`'s `subject_override`) rather than letting it be
/// re-resolved from the decrypted inner request's headers.
fn observe_and_decide(
    state: &AppState,
    host: &str,
    port: u16,
    peer: Option<IpAddr>,
    req: &Request,
) -> (crate::policy::Action, Option<String>) {
    let status = if state.shadow.enabled() {
        state.shadow.classify(host)
    } else {
        crate::event::ToolStatus::Unknown
    };
    let subject_id = state.identity.resolve(&crate::identity::IdentityInput {
        source_ip: peer,
        headers: req.headers().clone(),
    });
    let action = state.policy.evaluate(&crate::policy::PolicyCtx {
        host,
        classification: status,
        subject: subject_id.as_deref(),
    });

    if state.shadow.enabled() {
        let app_source = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        emit_event(state, host, status, action, app_source, subject_id.clone());
        tracing::info!(host = %host, port, status = ?status, "shadow");
    } else if action == crate::policy::Action::Block {
        emit_event(state, host, status, action, None, subject_id.clone());
    }
    (action, subject_id)
}

/// Builds and sends a metadata-only `UsageEvent` for a CONNECT observation
/// (shadow observation) or a policy block audit. Never carries tokens/content.
fn emit_event(
    state: &AppState,
    host: &str,
    status: crate::event::ToolStatus,
    action: crate::policy::Action,
    app_source: Option<String>,
    subject_id: Option<String>,
) {
    let mut ev = UsageEvent {
        ts: super::now_ms(),
        host: host.to_string(),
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
        reroute_action: Some(action.as_str().to_string()),
        is_sensitive: None,
    };
    let ctx = RequestCtx {
        host: host.to_string(),
        app_source,
        subject_id,
    };
    state.registry.on_measure(&mut ev, &ctx);
    if let Some(ing) = &state.ingest {
        ing.send(ev);
    }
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
