use aeryth_proxy_enterprise::{
    build_router,
    config::{Config, ContentConfig, IngestConfig},
    content::{ContentPayload, ContentSender},
    mode::Mode,
    AppState,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, Request},
    routing::{get, post},
    Json, Router,
};
use futures::StreamExt;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

#[tokio::test]
async fn posts_content_to_channel() {
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/w/:a/:k/content",
            post(
                |Path((a, k)): Path<(String, String)>,
                 State(s): State<Arc<Mutex<Vec<serde_json::Value>>>>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.lock()
                        .unwrap()
                        .push(serde_json::json!({"a": a, "k": k, "body": b}));
                    axum::http::StatusCode::ACCEPTED
                },
            ),
        )
        .with_state(seen.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let cfg = IngestConfig {
        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        account: "acct".into(),
        key_id: "key".into(),
        secret: "s".into(),
    };
    let cs = ContentSender::spawn(&cfg, reqwest::Client::new());
    cs.send(ContentPayload {
        ts: 1,
        host: "api.anthropic.com".into(),
        subject_id: Some("alice".into()),
        app_source: None,
        content: "the prompt text".into(),
    });

    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["a"], "acct");
    assert_eq!(got[0]["k"], "key");
    assert_eq!(got[0]["body"]["content"], "the prompt text");
    assert_eq!(got[0]["body"]["subjectId"], "alice");
}

type SeenEvents = Arc<Mutex<Vec<serde_json::Value>>>;
type SeenContent = Arc<Mutex<Vec<serde_json::Value>>>;

/// Fake upstream (the "real" `api.anthropic.com`) — plain HTTP, returns usage
/// JSON so the relay's tee'd parser produces a real `UsageEvent`.
async fn spawn_fake_upstream() -> std::net::SocketAddr {
    let up = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                "{\"model\":\"m\",\"usage\":{\"input_tokens\":11,\"output_tokens\":22}}",
            )
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, up).await.unwrap();
    });
    addr
}

/// Fake ingest server recording both `/events` (usage) and `/content`
/// (captured prompt), with `/mode` fixed to the given backend mode string
/// (`"full"` or `"rgpd"`) — the kill switch is driven by what this endpoint
/// reports on each poll.
async fn spawn_fake_ingest(mode: &'static str) -> (std::net::SocketAddr, SeenEvents, SeenContent) {
    let events: SeenEvents = Arc::new(Mutex::new(Vec::new()));
    let content: SeenContent = Arc::new(Mutex::new(Vec::new()));
    let ing =
        Router::new()
            .route(
                "/v1/w/:a/:k/events",
                post(
                    |Path(_): Path<(String, String)>,
                     State((ev, _)): State<(SeenEvents, SeenContent)>,
                     Json(b): Json<serde_json::Value>| async move {
                        ev.lock().unwrap().push(b);
                        axum::http::StatusCode::ACCEPTED
                    },
                ),
            )
            .route(
                "/v1/w/:a/:k/content",
                post(
                    |Path(_): Path<(String, String)>,
                     State((_, ct)): State<(SeenEvents, SeenContent)>,
                     Json(b): Json<serde_json::Value>| async move {
                        ct.lock().unwrap().push(b);
                        axum::http::StatusCode::ACCEPTED
                    },
                ),
            )
            .route(
                "/v1/w/:a/mode",
                get(move |Path(_): Path<String>| async move {
                    Json(serde_json::json!({ "mode": mode }))
                }),
            )
            .with_state((events.clone(), content.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, ing).await.unwrap();
    });
    (addr, events, content)
}

/// Waits (bounded) until `state.mode.current()` reaches `want`, mirroring the
/// mode-poll wait used by the mitm/mode e2e tests.
async fn wait_for_mode(state: &AppState, want: Mode) {
    for _ in 0..100 {
        if state.mode.current() == want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(state.mode.current(), want, "mode never reached {want:?}");
}

/// Waits (bounded) until at least one recorded event carries `tokensIn` —
/// i.e. the real (post-forward) usage event, not just an early metadata-only
/// observation.
async fn wait_for_usage_event(events: &SeenEvents) {
    for _ in 0..100 {
        if events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.get("tokensIn").is_some())
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Fully drains a relay response body. The tee'd usage-measurement callback
/// (which builds and ingests the `UsageEvent`) fires once the response
/// stream completes, so tests that assert on the emitted event must consume
/// the body first.
async fn drain(resp: axum::response::Response) {
    let mut s = resp.into_body().into_data_stream();
    while let Some(chunk) = s.next().await {
        chunk.unwrap();
    }
}

fn build_cfg(up_addr: std::net::SocketAddr, ing_addr: std::net::SocketAddr) -> Config {
    Config {
        anthropic_upstream: format!("http://127.0.0.1:{}", up_addr.port()),
        mode_poll_secs: 1,
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        content: ContentConfig {
            enabled: true,
            max_capture_bytes: 262_144,
        },
        ..Config::default()
    }
}

/// (a) Gate fully armed (`content.enabled` + `mode=full` + approved) and the
/// body is a neutral (non-Article-9) prompt: the exact body reaches the fake
/// `/content` endpoint, and the usage event does not carry `isSensitive=true`.
#[tokio::test]
async fn captures_neutral_content_when_full_and_enabled() {
    let up_addr = spawn_fake_upstream().await;
    let (ing_addr, events, content) = spawn_fake_ingest("full").await;
    let cfg = build_cfg(up_addr, ing_addr);

    let state = AppState::from_config(&cfg).unwrap();
    wait_for_mode(&state, Mode::Full).await;

    let app = build_router(state);
    let body = "please summarize this quarterly sales report";
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    // Drain the response: the tee'd usage-measurement callback fires only
    // once the response stream is fully consumed.
    drain(resp).await;

    // /content received the exact neutral body.
    for _ in 0..100 {
        if !content.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let got_content = content.lock().unwrap().clone();
    assert_eq!(
        got_content.len(),
        1,
        "expected exactly one captured payload"
    );
    assert_eq!(got_content[0]["content"], body);

    // the usage event does not flag isSensitive=true.
    wait_for_usage_event(&events).await;
    let got_events = events.lock().unwrap().clone();
    assert!(
        got_events.iter().any(|e| e.get("tokensIn").is_some()
            && !e
                .get("isSensitive")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)),
        "expected a usage event without isSensitive=true, got: {got_events:?}"
    );
}

/// (b) Article-9 / DLP drop-and-never-persist: a body containing a
/// special-category signal must NEVER reach `/content` (only a derivative —
/// `isSensitive=true` — rides the usage event).
#[tokio::test]
async fn article9_body_never_reaches_content_and_flags_event() {
    let up_addr = spawn_fake_upstream().await;
    let (ing_addr, events, content) = spawn_fake_ingest("full").await;
    let cfg = build_cfg(up_addr, ing_addr);

    let state = AppState::from_config(&cfg).unwrap();
    wait_for_mode(&state, Mode::Full).await;

    let app = build_router(state);
    let body = "patient diagnosed with cancer, needs medication";
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    drain(resp).await;

    // the usage event carries isSensitive=true.
    wait_for_usage_event(&events).await;
    let got_events = events.lock().unwrap().clone();
    assert!(
        got_events
            .iter()
            .any(|e| e.get("tokensIn").is_some() && e["isSensitive"] == true),
        "expected a usage event with isSensitive==true, got: {got_events:?}"
    );

    // /content must remain EMPTY — the sensitive text is never shipped.
    // Give the (would-be) fire-and-forget send a moment it would have used.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        content.lock().unwrap().is_empty(),
        "article-9 content must never reach the content channel"
    );
}

/// (c) Kill switch (FR13): with the backend reporting `mode=rgpd`, content
/// capture is a no-op even for an otherwise-neutral body and even though
/// `[content].enabled=true` — the mode gate alone must suppress it.
#[tokio::test]
async fn kill_switch_rgpd_blocks_capture() {
    let up_addr = spawn_fake_upstream().await;
    let (ing_addr, events, content) = spawn_fake_ingest("rgpd").await;
    let cfg = build_cfg(up_addr, ing_addr);

    let state = AppState::from_config(&cfg).unwrap();
    wait_for_mode(&state, Mode::Rgpd).await;

    let app = build_router(state);
    let body = "please summarize this quarterly sales report";
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    drain(resp).await;

    // the forward still proceeds (fail-open, observation not enforcement) —
    // wait for the usage event to make sure the request round-tripped fully
    // before asserting on the content channel.
    wait_for_usage_event(&events).await;

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        content.lock().unwrap().is_empty(),
        "mode=rgpd must stop all content capture (kill switch)"
    );
}
