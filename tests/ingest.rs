use aeryth_proxy_enterprise::{
    config::IngestConfig,
    event::{ToolStatus, UsageEvent},
    ingest::Ingest,
};
use axum::{
    extract::{Path, State},
    routing::post,
    Json, Router,
};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

type SeenEvents = Arc<Mutex<Vec<(String, String, serde_json::Value)>>>;

#[tokio::test]
async fn posts_event_to_contract_v1_path() {
    let seen: SeenEvents = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/w/:account/:key/events",
            post(
                |Path((a, k)): Path<(String, String)>,
                 State(s): State<SeenEvents>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.lock().unwrap().push((a, k, b));
                    axum::http::StatusCode::ACCEPTED
                },
            ),
        )
        .with_state(seen.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = IngestConfig {
        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        account: "acct1".into(),
        key_id: "key1".into(),
        secret: "s3cr3t".into(),
    };
    let ingest = Ingest::spawn(&cfg, reqwest::Client::new());
    ingest.send(UsageEvent {
        ts: 1,
        host: "api.anthropic.com".into(),
        tool_status: ToolStatus::Approved,
        provider: Some("anthropic".into()),
        model: Some("m".into()),
        tokens_in: Some(3),
        tokens_out: Some(4),
        cache_creation: None,
        cache_read: None,
        latency_ms: Some(9),
        app_source: None,
        conversation_id: None,
        id: None,
        subject_id: None,
        reroute_action: None,
        is_sensitive: None,
    });

    // give the worker time to deliver
    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, "acct1");
    assert_eq!(got[0].1, "key1");
    assert_eq!(got[0].2["tokensIn"], 3);
    assert_eq!(got[0].2["toolStatus"], "approved");
}
