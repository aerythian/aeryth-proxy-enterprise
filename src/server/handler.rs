use crate::{error::ProxyError, event::UsageEvent, forward, modules::RequestCtx, tee, AppState};
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, Method};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Instant;

const BODY_CAP: usize = 8 * 1024 * 1024;

/// Orchestrates one proxied request: route -> buffer the body (bounded) ->
/// forward upstream -> stream the response back to the client while
/// measuring usage on the side. Never blocks the hot path on measurement or
/// ingestion; any orchestration error maps to a fail-open HTTP response.
///
/// `CONNECT` requests (forward-proxy tunnelling) branch off immediately to
/// `super::connect::handle_connect` — they never enter the relay flow below.
pub async fn handle(
    state: Arc<AppState>,
    peer: Option<std::net::IpAddr>,
    req: Request,
) -> Response {
    if req.method() == Method::CONNECT {
        return super::connect::handle_connect(state, peer, req).await;
    }
    match try_handle(state, peer, req).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn try_handle(
    state: Arc<AppState>,
    peer: Option<std::net::IpAddr>,
    req: Request,
) -> Result<Response, ProxyError> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // Clone headers before consuming the body so the originals (incl. the
    // client's real Authorization / x-api-key) can be forwarded upstream
    // as-is; `forward::send` strips hop-by-hop headers. Never logged.
    let in_headers = req.headers().clone();
    let host = in_headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let app_source = in_headers
        .get("x-app-source")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| {
            in_headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        });
    // Route first; never blind-forward. Identity resolution (which may
    // trigger an LDAP background fill on a cache miss) only runs below, for
    // requests that will actually be forwarded — unroutable 404s must not
    // be an amplification surface for directory lookups.
    let provider = state
        .catalog
        .route(&host, &path)
        .ok_or(ProxyError::Unroutable)?;
    let subject_id = state.identity.resolve(&crate::identity::IdentityInput {
        source_ip: peer,
        headers: in_headers.clone(),
    });
    let upstream_host = url_host(provider.upstream_base());
    let url = provider.upstream_url(&path);
    let tool_status = provider.tool_status();
    let provider_id = provider.id().to_string();
    let parser = provider.new_parser();

    // Buffer the request body (bounded).
    let body_bytes = axum::body::to_bytes(req.into_body(), BODY_CAP)
        .await
        .map_err(|_| ProxyError::BodyTooLarge)?;

    // Forward; latency = request -> first response received.
    let started = Instant::now();
    let fwd = forward::send(&state.http, method, &url, in_headers, body_bytes.to_vec()).await?;
    // Millis-since-request-start; u64::MAX is unreachable in practice (would
    // require ~584 million years of latency) so saturating here is just a
    // defensive fallback, not a real code path.
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = fwd.status;
    let out_headers = fwd.headers;

    // Cold-path callback: build + enrich + ingest the measurement. Fires
    // once the response stream completes (or the client disconnects early)
    // — never delays bytes to the client, never fails the request.
    let st = state.clone();
    let ctx = RequestCtx {
        host: upstream_host.clone(),
        app_source: app_source.clone(),
        subject_id: subject_id.clone(),
    };
    let on_ready = move |usage: Option<crate::usage::Usage>| {
        if let Some(u) = usage {
            let mut ev = UsageEvent {
                ts: super::now_ms(),
                host: upstream_host,
                tool_status,
                provider: Some(provider_id),
                model: u.model,
                tokens_in: u.tokens_in,
                tokens_out: u.tokens_out,
                cache_creation: u.cache_creation,
                cache_read: u.cache_read,
                latency_ms: Some(latency_ms),
                app_source: None,
                conversation_id: None,
                id: None,
                subject_id: None,
                reroute_action: None,
            };
            st.registry.on_measure(&mut ev, &ctx);
            tracing::info!(
                provider = ev.provider.as_deref(),
                model = ev.model.as_deref(),
                tokens_in = ev.tokens_in,
                tokens_out = ev.tokens_out,
                latency_ms = ev.latency_ms,
                "usage"
            );
            if let Some(ing) = &st.ingest {
                ing.send(ev);
            }
        }
    };

    let teed = tee::relay(fwd.stream, parser, on_ready);
    let mut builder = Response::builder().status(status);
    for (k, v) in &out_headers {
        builder = builder.header(k, v);
    }
    Ok(builder
        .body(Body::from_stream(teed))
        .expect("valid response"))
}

fn url_host(base: &str) -> String {
    base.trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}
