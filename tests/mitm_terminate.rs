#![cfg(feature = "mitm")]
use aeryth_proxy_enterprise::mitm::{tls::server_config_for_leaf, CaManager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{rustls, TlsAcceptor, TlsConnector};

#[tokio::test]
async fn client_trusting_ca_completes_handshake_and_echoes() {
    let dir = std::env::temp_dir().join(format!("aeryth-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ca = CaManager::load_or_generate(&dir).unwrap();
    let leaf = ca.leaf_for("api.anthropic.com").unwrap();
    let server_cfg = server_config_for_leaf(&leaf).unwrap();

    // server: accept one TLS conn, echo one message
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.unwrap();
        tls.write_all(&buf).await.unwrap();
        tls.flush().await.unwrap();
    });

    // client: trust ONLY our CA, connect for "api.anthropic.com"
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca.ca_cert_pem().as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
    let mut tls = connector
        .connect(name, tcp)
        .await
        .expect("handshake must succeed against our leaf");
    tls.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    tls.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
async fn mitm_connect_measures_tokens_end_to_end() {
    use aeryth_proxy_enterprise::config::{Config, IngestConfig};
    use aeryth_proxy_enterprise::{build_router, AppState};
    use axum::{
        extract::{Path, State},
        routing::{get, post},
        Json, Router,
    };
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    // fake upstream (the "real" api.anthropic.com) — plain HTTP, returns usage JSON
    let up = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                "{\"model\":\"m\",\"usage\":{\"input_tokens\":11,\"output_tokens\":22}}",
            )
        }),
    );
    let upl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upl, up).await.unwrap();
    });

    // fake ingest + mode=full
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ing = Router::new()
        .route(
            "/v1/w/:a/:k/events",
            post(
                |Path(_): Path<(String, String)>,
                 State(s): State<Arc<Mutex<Vec<serde_json::Value>>>>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.lock().unwrap().push(b);
                    axum::http::StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/v1/w/:a/mode",
            get(|Path(_): Path<String>| async { Json(serde_json::json!({"mode":"full"})) }),
        )
        .with_state(seen.clone());
    let ingl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ingl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ingl, ing).await.unwrap();
    });

    // proxy: mitm enabled, upstream = fake http, ingest+mode from the fake
    let dir = std::env::temp_dir().join(format!("aeryth-mitm-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config {
        anthropic_upstream: format!("http://127.0.0.1:{}", up_addr.port()),
        mode_poll_secs: 1,
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        mitm: aeryth_proxy_enterprise::config::MitmConfig {
            enabled: true,
            ca_dir: dir.to_string_lossy().into_owned(),
        },
        ..Config::default()
    };

    let state = AppState::from_config(&cfg).unwrap();
    let ca_pem = {
        let ca = CaManager::load_or_generate(&dir).unwrap();
        ca.ca_cert_pem().to_string()
    };
    let app = build_router(state.clone());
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

    // wait for the mode poll to report full (so should_mitm passes)
    for _ in 0..60 {
        if state.mode.current() == aeryth_proxy_enterprise::mode::Mode::Full {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        state.mode.current(),
        aeryth_proxy_enterprise::mode::Mode::Full
    );

    // client: CONNECT api.anthropic.com:443, then TLS (trusting CA), then HTTP
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = tcp.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
    let mut tls = TlsConnector::from(Arc::new(ccfg))
        .connect(name, tcp)
        .await
        .expect("client trusts CA");

    // minimal HTTP/1.1 request over the terminated TLS
    tls.write_all(
        b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let resp = String::from_utf8_lossy(&resp);
    assert!(
        resp.contains("output_tokens"),
        "client should receive the upstream body, got: {resp}"
    );

    // usage event with real tokens was emitted (this is the whole point — CONNECT traffic now measured)
    // Two events are expected on this CONNECT: an early metadata-only shadow
    // observation (fired synchronously in `observe_and_decide`, before the
    // MITM session even starts), then the real usage event once the relay
    // handler's tee'd response stream completes. Wait for the *tokened* one
    // specifically — `!seen.is_empty()` would (flakily) stop at the first.
    for _ in 0..50 {
        if seen
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.get("tokensIn").is_some())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    assert!(
        events
            .iter()
            .any(|e| e["tokensIn"] == 11 && e["tokensOut"] == 22),
        "expected a usage event with tokens, got: {events:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Negative counterpart to `mitm_connect_measures_tokens_end_to_end`: proves
/// that even with mitm enabled and mode=full, a CONNECT to a shadow (not
/// approved / not catalog-routable) host is still BLIND-TUNNELLED, never
/// TLS-terminated. The "upstream" here is a raw TCP echo server (no TLS at
/// all) — if the proxy ever mistakenly tried to terminate TLS on this
/// CONNECT, it would read our raw bytes as a (garbage) `ClientHello` and the
/// handshake would stall until the FIX-3 timeout and then error out, so the
/// echo would never come back unchanged. Only a blind tunnel passes raw
/// bytes straight through.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mitm_gate_blind_tunnels_shadow_host_under_mode_full() {
    use aeryth_proxy_enterprise::config::{Config, IngestConfig, ShadowConfig};
    use aeryth_proxy_enterprise::{build_router, AppState};
    use axum::{
        extract::Path,
        routing::{get, post},
        Json, Router,
    };
    use std::net::SocketAddr;

    // Raw (non-TLS) echo "destination".
    let echol = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echol.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = echol.accept().await.unwrap();
        let mut buf = [0u8; 9];
        sock.read_exact(&mut buf).await.unwrap();
        sock.write_all(&buf).await.unwrap();
        sock.flush().await.unwrap();
    });

    // fake ingest: mode=full, so ca-set + mode=full both hold and the only
    // thing keeping this CONNECT blind-tunnelled is the shadow-classification
    // / catalog-routability side of the gate.
    let ing = Router::new()
        .route(
            "/v1/w/:a/:k/events",
            post(
                |Path(_): Path<(String, String)>, Json(_): Json<serde_json::Value>| async {
                    axum::http::StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/v1/w/:a/mode",
            get(|Path(_): Path<String>| async { Json(serde_json::json!({"mode":"full"})) }),
        );
    let ingl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ingl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ingl, ing).await.unwrap();
    });

    let dir = std::env::temp_dir().join(format!("aeryth-mitm-negative-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config {
        mode_poll_secs: 1,
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        mitm: aeryth_proxy_enterprise::config::MitmConfig {
            enabled: true,
            ca_dir: dir.to_string_lossy().into_owned(),
        },
        // Classify 127.0.0.1 as shadow (and leave the default approved_hosts,
        // which do NOT include it) so `classify()` reports `Shadow`, not
        // `Approved` — and it's also not a host the Catalog can route
        // (Anthropic-only today), so both the classify and routability
        // conditions of the gate independently keep this blind-tunnelled.
        shadow: ShadowConfig {
            shadow_hosts: vec!["127.0.0.1".to_string()],
            ..ShadowConfig::default()
        },
        connect_allowed_ports: vec![443, echo_addr.port()],
        // 127.0.0.1 is the test's own target, not an SSRF attempt — disable
        // the reserved-address guard so it doesn't mask what this test checks.
        connect_block_reserved: false,
        ..Config::default()
    };

    let state = AppState::from_config(&cfg).unwrap();
    let app = build_router(state.clone());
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

    // wait for the mode poll to report full (so the ca+mode part of the gate
    // is armed and the shadow/routability check is what's actually on trial)
    for _ in 0..60 {
        if state.mode.current() == aeryth_proxy_enterprise::mode::Mode::Full {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        state.mode.current(),
        aeryth_proxy_enterprise::mode::Mode::Full
    );
    assert!(
        state.ca.is_some(),
        "mitm must be armed for this to be a meaningful negative test"
    );

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = [0u8; 64];
    let n = tcp.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

    // RAW (non-TLS) bytes over the tunnel — a blind tunnel passes these
    // straight through unmodified; a terminated path would instead try (and
    // fail) to read this as a TLS ClientHello.
    tcp.write_all(b"hello-raw").await.unwrap();
    let mut back = [0u8; 9];
    tcp.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hello-raw");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Defense-in-depth check for `mitm::session::serve`'s trusted-header strip:
/// a client inside a MITM-terminated tunnel can never assert a subject via
/// the trusted identity header (`x-user-id` by default). The CONNECT itself
/// carries no `Proxy-Authorization`, so the CONNECT-layer identity resolves
/// to no subject (`subject_override` is `None`); the inner decrypted request
/// then tries to assert `x-user-id: attacker`. If the strip in `serve` were
/// removed, that header would survive into `respond`'s identity resolution
/// (the "header" resolver is first in the default chain) and the ingested
/// usage event would carry `subjectId: "attacker"`. With the strip in place,
/// the header never reaches identity resolution, the default identity chain
/// falls through "ip" with no configured `ip_rules`, and the event carries
/// no `subjectId` at all.
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
async fn mitm_strips_trusted_header_from_inner_request() {
    use aeryth_proxy_enterprise::config::{Config, IngestConfig};
    use aeryth_proxy_enterprise::{build_router, AppState};
    use axum::{
        extract::{Path, State},
        routing::{get, post},
        Json, Router,
    };
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    // fake upstream (the "real" api.anthropic.com) — plain HTTP, returns usage JSON
    let up = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                "{\"model\":\"m\",\"usage\":{\"input_tokens\":11,\"output_tokens\":22}}",
            )
        }),
    );
    let upl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upl, up).await.unwrap();
    });

    // fake ingest + mode=full
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ing = Router::new()
        .route(
            "/v1/w/:a/:k/events",
            post(
                |Path(_): Path<(String, String)>,
                 State(s): State<Arc<Mutex<Vec<serde_json::Value>>>>,
                 Json(b): Json<serde_json::Value>| async move {
                    s.lock().unwrap().push(b);
                    axum::http::StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/v1/w/:a/mode",
            get(|Path(_): Path<String>| async { Json(serde_json::json!({"mode":"full"})) }),
        )
        .with_state(seen.clone());
    let ingl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_addr = ingl.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(ingl, ing).await.unwrap();
    });

    // proxy: mitm enabled, upstream = fake http, ingest+mode from the fake
    let dir = std::env::temp_dir().join(format!("aeryth-mitm-hdr-strip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config {
        anthropic_upstream: format!("http://127.0.0.1:{}", up_addr.port()),
        mode_poll_secs: 1,
        ingest: Some(IngestConfig {
            base_url: format!("http://127.0.0.1:{}/v1", ing_addr.port()),
            account: "a".into(),
            key_id: "k".into(),
            secret: "s".into(),
        }),
        mitm: aeryth_proxy_enterprise::config::MitmConfig {
            enabled: true,
            ca_dir: dir.to_string_lossy().into_owned(),
        },
        ..Config::default()
    };

    let state = AppState::from_config(&cfg).unwrap();
    let ca_pem = {
        let ca = CaManager::load_or_generate(&dir).unwrap();
        ca.ca_cert_pem().to_string()
    };
    let app = build_router(state.clone());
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

    // wait for the mode poll to report full (so should_mitm passes)
    for _ in 0..60 {
        if state.mode.current() == aeryth_proxy_enterprise::mode::Mode::Full {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        state.mode.current(),
        aeryth_proxy_enterprise::mode::Mode::Full
    );

    // client: CONNECT api.anthropic.com:443 with NO Proxy-Authorization (so
    // the CONNECT-layer subject resolves to None), then TLS (trusting CA).
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = tcp.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
    let mut tls = TlsConnector::from(Arc::new(ccfg))
        .connect(name, tcp)
        .await
        .expect("client trusts CA");

    // Inner HTTP request over the terminated TLS carries x-user-id: attacker
    // — the default trusted identity header — trying to assert a subject
    // from inside the decrypted tunnel.
    let body = "{}";
    let req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-user-id: attacker\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let resp = String::from_utf8_lossy(&resp);
    assert!(
        resp.contains("output_tokens"),
        "client should receive the upstream body, got: {resp}"
    );

    // Wait for the tokened usage event (see the token-measurement test above
    // for why we wait for `tokensIn` specifically rather than `!seen.is_empty()`).
    for _ in 0..50 {
        if seen
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.get("tokensIn").is_some())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = seen.lock().unwrap().clone();
    let tokened = events
        .iter()
        .find(|e| e.get("tokensIn").is_some())
        .expect("expected a usage event with tokens");
    // The strip in `mitm::session::serve` must have removed x-user-id before
    // identity resolution ran; the default identity chain then falls through
    // to "ip" with no configured ip_rules, so the ingested event must carry
    // no subjectId at all — never the client-asserted "attacker".
    assert!(
        tokened.get("subjectId").is_none(),
        "trusted header asserted from inside a MITM tunnel must never be trusted as subject, got: {tokened:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
