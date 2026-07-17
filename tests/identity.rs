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
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

#[tokio::test]
async fn header_trust_attributes_subject() {
    // fake upstream returns minimal JSON usage
    let up = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                [(header::CONTENT_TYPE, "application/json")],
                "{\"model\":\"m\",\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}",
            )
        }),
    );
    let upl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upl, up).await.unwrap();
    });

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
    let ingl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ingl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ingl, ing).await.unwrap();
    });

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
        identity: IdentityConfig::default(), // order [header, ip]
        ..Config::default()
    };
    let app = build_router(AppState::from_config(&cfg).unwrap());
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .header("x-user-id", "alice")
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    // Drive the response stream to completion: the tee's on-ready callback
    // (which fires ingestion) only runs once the body is fully polled, same
    // as a real client reading the response.
    let mut s = resp.into_body().into_data_stream();
    while s.next().await.is_some() {}

    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["subjectId"], "alice");
}
