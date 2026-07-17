use aeryth_proxy_enterprise::{
    build_router,
    config::{Config, IdentityConfig, IngestConfig},
    AppState,
};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

#[tokio::test]
async fn end_to_end_measures_and_forwards_gzip() {
    // fake upstream (anthropic) — returns gzipped SSE with usage
    let sse = b"event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":20}}\n\n";
    let body = gzip(sse);
    // Captures the Authorization header the upstream actually received, so
    // we can prove the client's credential was forwarded byte-for-byte.
    let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_auth_upstream = captured_auth.clone();
    let up = Router::new().route(
        "/v1/messages",
        post(move |headers: axum::http::HeaderMap| {
            let b = body.clone();
            let captured = captured_auth_upstream.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                *captured.lock().unwrap() = auth;
                (
                    [
                        (header::CONTENT_ENCODING, "gzip"),
                        (header::CONTENT_TYPE, "text/event-stream"),
                    ],
                    b,
                )
            }
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(up_listener, up).await.unwrap();
    });

    // fake ingestion server
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ing = Router::new()
        .route(
            "/v1/w/:a/:k/events",
            post(
                |Path(_): Path<(String, String)>,
                 State(s): State<Arc<Mutex<Vec<serde_json::Value>>>>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.lock().unwrap().push(b);
                    StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/v1/w/:a/mode",
            get(|Path(_): Path<String>| async { Json(serde_json::json!({"mode":"rgpd"})) }),
        )
        .with_state(seen.clone());
    let ing_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ing_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ing_listener, ing).await.unwrap();
    });

    // build proxy pointed at both fakes
    let cfg = Config {
        port: 0,
        anthropic_upstream: format!("http://127.0.0.1:{}", up_addr.port()),
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        mode_poll_secs: 3,
        identity: IdentityConfig::default(),
        ..Config::default()
    };
    let state = AppState::from_config(&cfg).unwrap();
    let app = build_router(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .header("x-user-id", "subj-9")
        .header(header::AUTHORIZATION, "Bearer client-key-123")
        .body(Body::from("{\"model\":\"claude-sonnet-4-6\"}"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    // the upstream received the client's Authorization header verbatim
    assert_eq!(
        captured_auth.lock().unwrap().as_deref(),
        Some("Bearer client-key-123")
    );

    // client receives decompressed SSE
    let mut got = Vec::new();
    let mut s = resp.into_body().into_data_stream();
    while let Some(c) = s.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert!(String::from_utf8_lossy(&got).contains("output_tokens"));

    // measurement delivered with correct tokens + subject
    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["tokensIn"], 10);
    assert_eq!(events[0]["tokensOut"], 20);
    assert_eq!(events[0]["provider"], "anthropic");
    assert_eq!(events[0]["subjectId"], "subj-9");
}
