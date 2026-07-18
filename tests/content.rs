use aeryth_proxy_enterprise::{
    config::IngestConfig,
    content::{ContentPayload, ContentSender},
};
use axum::{
    extract::{Path, State},
    routing::post,
    Json, Router,
};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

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
