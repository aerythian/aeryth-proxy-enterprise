use aeryth_proxy_enterprise::{
    build_router,
    config::{Config, IngestConfig, ShadowConfig},
    AppState,
};
use axum::http::StatusCode;
use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn connect_tunnels_and_records_shadow() {
    // 1) fake upstream TCP echo server (stands in for the "shadow" destination)
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = sock.write_all(&buf[..n]).await;
                        }
                    }
                }
            });
        }
    });

    // 2) fake ingest server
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

    // 3) the proxy — classify 127.0.0.1 as shadow; allow the echo port for CONNECT
    let shadow = ShadowConfig {
        shadow_hosts: vec!["127.0.0.1".into()],
        ..ShadowConfig::default()
    };
    let cfg = Config {
        port: 0,
        anthropic_upstream: "https://api.anthropic.com".into(),
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        mode_poll_secs: 3,
        identity: aeryth_proxy_enterprise::config::IdentityConfig::default(),
        shadow,
        connect_allowed_ports: vec![echo_addr.port()],
        max_connect_tunnels: 512,
        // The echo server this test tunnels to is on 127.0.0.1 (loopback);
        // the default-deny-reserved guard would otherwise refuse it.
        connect_block_reserved: false,
    };
    let app = build_router(AppState::from_config(&cfg).unwrap());
    let proxyl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxyl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            proxyl,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // 4) client: raw CONNECT handshake to the proxy, targeting the echo server
    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{p} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n",
        p = echo_addr.port()
    );
    c.write_all(req.as_bytes()).await.unwrap();
    // read the status line (expect 200)
    let mut head = [0u8; 64];
    let n = c.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {head}"
    );

    // 5) tunnelled bytes round-trip through the echo server
    c.write_all(b"ping-through-tunnel").await.unwrap();
    let mut back = [0u8; 32];
    let n = c.read(&mut back).await.unwrap();
    assert_eq!(&back[..n], b"ping-through-tunnel");

    // 6) shadow event recorded
    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["toolStatus"], "shadow");
    assert!(events[0]["host"].as_str().unwrap().contains("127.0.0.1"));
    assert!(events[0].get("tokensIn").is_none()); // metadata only — no tokens on a tunnel
}
