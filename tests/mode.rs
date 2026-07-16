use aeryth_proxy_enterprise::{
    config::{Config, IngestConfig},
    mode::{Mode, ModeController},
};
use axum::{extract::Path, routing::get, Json, Router};
use tokio::net::TcpListener;

#[tokio::test]
async fn defaults_to_rgpd_then_reflects_backend() {
    let app = Router::new().route(
        "/v1/w/:account/mode",
        get(|Path(_a): Path<String>| async { Json(serde_json::json!({"mode":"full"})) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = Config {
        mode_poll_secs: 1,
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
            account: "acct1".into(),
            key_id: "key1".into(),
            secret: "s".into(),
        }),
        ..Config::default()
    };
    let mc = ModeController::spawn(&cfg, reqwest::Client::new());
    assert_eq!(mc.current(), Mode::Rgpd); // before first poll

    for _ in 0..50 {
        if mc.current() == Mode::Full {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(mc.current(), Mode::Full);
}
