use crate::{error::ProxyError, event::UsageEvent, forward, modules::RequestCtx, tee, AppState};
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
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
    // Top-level relay entry never has a stronger, already-established
    // subject (that only exists inside a MITM-terminated CONNECT tunnel —
    // see `mitm::session::serve`), so identity resolution here is unchanged.
    respond(state, peer, req, None).await
}

/// The relay path proper (route -> forward -> tee -> ingest), without the
/// `CONNECT` dispatch above. Split out so the MITM terminate-and-serve path
/// (`mitm::session::serve`, which runs *inside* a CONNECT tunnel's spawned
/// task) can call straight into the relay logic instead of back through
/// `handle`: routing through `handle` would let this function's return type
/// depend on `handle_connect`'s, which depends right back on this task's own
/// future — a self-referential opaque-type cycle `tokio::spawn`'s `Send`
/// bound can't resolve. The decrypted stream a MITM session serves is plain
/// HTTP for the terminated host; it never carries a `CONNECT` request.
///
/// `subject_override`, when `Some`, is the subject already resolved at the
/// CONNECT layer (e.g. from a Kerberos `Proxy-Authorization: Negotiate`
/// principal) for a MITM-terminated tunnel; it takes precedence over
/// `state.identity.resolve(...)` for this one request so a client can't
/// evade CONNECT-layer policy by asserting a different identity inside the
/// decrypted session. `None` for ordinary (non-MITM) relay traffic.
///
/// `pub` (rather than `pub(crate)`) only so `tests/subject_override.rs` can
/// call it directly; not part of the supported public API.
#[doc(hidden)]
pub async fn respond(
    state: Arc<AppState>,
    peer: Option<std::net::IpAddr>,
    req: Request,
    subject_override: Option<String>,
) -> Response {
    match try_handle(state, peer, req, subject_override).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn try_handle(
    state: Arc<AppState>,
    peer: Option<std::net::IpAddr>,
    req: Request,
    subject_override: Option<String>,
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
    let app_source = extract_app_source(&in_headers);
    // Route first; never blind-forward. Identity resolution (which may
    // trigger an LDAP background fill on a cache miss) only runs below,
    // after routing, so unroutable 404s don't trigger it — they must not
    // be an amplification surface for directory lookups. This still runs
    // ahead of the policy decision below, since a `block` may key off
    // `subject:` rules and so needs identity resolved even for requests
    // that end up refused.
    let provider = state
        .catalog
        .route(&host, &path)
        .ok_or(ProxyError::Unroutable)?;
    // A subject already established at the CONNECT layer (Kerberos et al.,
    // threaded in via `subject_override`) always wins over re-resolving from
    // the inner request's headers — otherwise a client authenticated as one
    // principal at CONNECT time could assert a different `x-user-id` inside
    // the decrypted MITM tunnel and evade `subject:`-keyed policy rules.
    let subject_id = match subject_override {
        Some(s) => Some(s),
        None => state.identity.resolve(&crate::identity::IdentityInput {
            source_ip: peer,
            headers: in_headers.clone(),
        }),
    };
    let upstream_host = url_host(provider.upstream_base());
    let url = provider.upstream_url(&path);
    let tool_status = provider.tool_status();
    let provider_id = provider.id().to_string();
    let parser = provider.new_parser();
    let ctx = RequestCtx {
        host: upstream_host.clone(),
        app_source: app_source.clone(),
        subject_id: subject_id.clone(),
    };

    // Policy decision — in-memory, synchronous, no network I/O. A `block`
    // is an explicit, operator-configured refusal (403) audited via a
    // metadata-only event; it is never conflated with a fail-open error path.
    let action = state.policy.evaluate(&crate::policy::PolicyCtx {
        host: &upstream_host,
        classification: tool_status,
        subject: subject_id.as_deref(),
    });
    if action == crate::policy::Action::Block {
        return Ok(block_response(
            &state,
            &upstream_host,
            tool_status,
            &provider_id,
            app_source.as_deref(),
            subject_id.as_deref(),
        ));
    }

    // Buffer the request body (bounded).
    let body_bytes = axum::body::to_bytes(req.into_body(), BODY_CAP)
        .await
        .map_err(|_| ProxyError::BodyTooLarge)?;

    // Content capture (gated + DLP drop-and-never-persist; see `capture_content`).
    let is_sensitive = capture_content(&state, tool_status, &ctx, &body_bytes);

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
                reroute_action: (action == crate::policy::Action::Warn).then(|| "warn".to_string()),
                is_sensitive,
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

/// Returns `Some(true)` if the body was flagged Article-9 sensitive (dropped,
/// not shipped), `Some(false)` if captured+shipped, `None` if capture was not
/// active. Never blocks; never logs content.
fn capture_content(
    state: &AppState,
    tool_status: crate::event::ToolStatus,
    ctx: &RequestCtx,
    body: &[u8],
) -> Option<bool> {
    let sender = state.content.as_ref()?; // [content].enabled + ingest configured
    if state.mode.current() != crate::mode::Mode::Full {
        return None; // kill switch
    }
    if tool_status != crate::event::ToolStatus::Approved {
        return None; // sanctioned APIs only
    }
    // Bound the scanned/captured slice.
    let cap = state.content_max_bytes.min(body.len());
    let text = String::from_utf8_lossy(&body[..cap]).into_owned();
    let verdict = state.dlp.scan(&text);
    if verdict.sensitive {
        tracing::info!(
            host = %ctx.host,
            categories = ?verdict.categories,
            "content flagged sensitive — dropped, not persisted"
        );
        return Some(true); // derivative only; text NEVER leaves the process
    }
    sender.send(crate::content::ContentPayload {
        ts: super::now_ms(),
        host: ctx.host.clone(),
        subject_id: ctx.subject_id.clone(),
        app_source: ctx.app_source.clone(),
        content: text,
    });
    Some(false)
}

/// Builds the `403` returned for a policy-blocked request, auditing it via a
/// metadata-only event first.
fn block_response(
    state: &AppState,
    upstream_host: &str,
    tool_status: crate::event::ToolStatus,
    provider_id: &str,
    app_source: Option<&str>,
    subject_id: Option<&str>,
) -> Response {
    emit_block_event(
        state,
        upstream_host,
        tool_status,
        provider_id,
        app_source,
        subject_id,
    );
    tracing::info!(host = %upstream_host, "policy block — relay refused");
    (StatusCode::FORBIDDEN, "blocked by policy").into_response()
}

/// Audits a policy block on the relay path: a metadata-only `UsageEvent`
/// (host, classification, `rerouteAction=block`) — never tokens/content —
/// fire-and-forget, before the 403 is returned.
fn emit_block_event(
    state: &AppState,
    upstream_host: &str,
    tool_status: crate::event::ToolStatus,
    provider_id: &str,
    app_source: Option<&str>,
    subject_id: Option<&str>,
) {
    let mut ev = UsageEvent {
        ts: super::now_ms(),
        host: upstream_host.to_string(),
        tool_status,
        provider: Some(provider_id.to_string()),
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
        reroute_action: Some("block".into()),
        is_sensitive: None,
    };
    let ctx = RequestCtx {
        host: upstream_host.to_string(),
        app_source: app_source.map(String::from),
        subject_id: subject_id.map(String::from),
    };
    state.registry.on_measure(&mut ev, &ctx);
    if let Some(ing) = &state.ingest {
        ing.send(ev);
    }
}

/// Picks the client-declared app source (`x-app-source`), falling back to
/// `User-Agent`. Used to attribute usage without trusting either as identity.
fn extract_app_source(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("x-app-source")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| {
            headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        })
}

fn url_host(base: &str) -> String {
    base.trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}
