use aeryth_proxy_enterprise::{
    build_router,
    config::{Config, IngestConfig, PolicyConfig, PolicyRuleCfg, ShadowConfig},
    AppState,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

fn base_cfg() -> Config {
    Config {
        port: 0,
        bind: "127.0.0.1".into(),
        anthropic_upstream: "https://api.anthropic.com".into(),
        ingest: None,
        mode_poll_secs: 3,
        identity: aeryth_proxy_enterprise::config::IdentityConfig::default(),
        shadow: ShadowConfig::default(),
        connect_allowed_ports: vec![443],
        max_connect_tunnels: 512,
        connect_block_reserved: false,
        policy: PolicyConfig::default(),
        mitm: aeryth_proxy_enterprise::config::MitmConfig::default(),
        content: aeryth_proxy_enterprise::config::ContentConfig::default(),
    }
}

#[tokio::test]
async fn policy_block_refuses_connect_tunnel() {
    // upstream echo the proxy must NOT reach when blocked
    let hits = Arc::new(AtomicUsize::new(0));
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            h.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"x").await;
        }
    });

    let mut cfg = base_cfg();
    cfg.shadow.shadow_hosts = vec!["127.0.0.1".into()]; // classify the echo host as shadow
    cfg.connect_allowed_ports = vec![echo_addr.port()];
    cfg.policy.rules = vec![PolicyRuleCfg {
        r#match: "classification:shadow".into(),
        action: "block".into(),
    }];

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

    let mut c = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{p} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n",
        p = echo_addr.port()
    );
    c.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 64];
    let n = c.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]);
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "expected 403, got: {head}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "blocked CONNECT must not reach upstream"
    );
}

#[tokio::test]
async fn policy_block_refuses_relay_forward() {
    // ingest sink (to observe the audit event) + NO real upstream: a block must 403 before forwarding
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

    let mut cfg = base_cfg();
    cfg.ingest = Some(IngestConfig {
        base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
        account: "a".into(),
        key_id: "k".into(),
        secret: "s".into(),
    });
    cfg.policy.rules = vec![PolicyRuleCfg {
        r#match: "host:api.anthropic.com".into(),
        action: "block".into(),
    }];

    let app = build_router(AppState::from_config(&cfg).unwrap());
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["rerouteAction"], "block");
    assert!(events[0].get("tokensIn").is_none()); // block emits metadata only, no usage
}

#[tokio::test]
async fn policy_warn_forwards_and_tags_usage_event() {
    // fake upstream: returns a non-streaming JSON body carrying usage, so the
    // relay actually forwards (unlike `block`) and the tee measures it.
    let upstream = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"model":"claude-opus-4","usage":{"input_tokens":5,"output_tokens":7}}"#,
            )
        }),
    );
    let upl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upl, upstream).await.unwrap();
    });

    // ingest sink to observe the audit event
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

    let mut cfg = base_cfg();
    cfg.anthropic_upstream = format!("http://127.0.0.1:{}", up_addr.port());
    cfg.ingest = Some(IngestConfig {
        base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
        account: "a".into(),
        key_id: "k".into(),
        secret: "s".into(),
    });
    // Policy evaluates against the *upstream* host (`anthropic_upstream`),
    // not the client-supplied `Host` header — mirror `policy_block_refuses_*`
    // but point the match at the fake upstream we're actually forwarding to.
    cfg.policy.rules = vec![PolicyRuleCfg {
        r#match: format!("host:{up_addr}"),
        action: "warn".into(),
    }];

    let app = build_router(AppState::from_config(&cfg).unwrap());
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(header::HOST, "api.anthropic.com")
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK); // warn forwards, unlike block
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8(body.to_vec()).unwrap(),
        r#"{"model":"claude-opus-4","usage":{"input_tokens":5,"output_tokens":7}}"#
    );

    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["rerouteAction"], "warn");
    assert_eq!(events[0]["tokensIn"], 5);
    assert_eq!(events[0]["tokensOut"], 7);
}
