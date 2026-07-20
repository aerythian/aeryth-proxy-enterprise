use crate::AppState;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::Request;
#[cfg(feature = "mitm")]
use axum::response::IntoResponse;
use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;

pub mod connect;
pub mod handler;

/// Millis since the Unix epoch, saturating on clock error or overflow.
/// Shared by the relay path (`handler`) and the CONNECT path (`connect`) so
/// timestamp derivation isn't duplicated.
pub(crate) fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Every request, any path, goes through the handler (fallback route) —
/// routing to a known provider (or 404) happens inside the handler itself.
/// The peer socket address (when available via `ConnectInfo`) is threaded
/// through as the request's source IP for identity resolution; it is absent
/// when the router is exercised without connect-info (e.g. `tower::oneshot`
/// in tests), in which case header-trust resolution still applies.
pub fn build_router(state: Arc<AppState>) -> Router {
    let router = Router::new();
    #[cfg(feature = "mitm")]
    let router = {
        let st = state.clone();
        router.route(
            "/_aeryth/ca.pem",
            axum::routing::get(move || {
                let st = st.clone();
                async move {
                    match &st.ca {
                        Some(ca) => (
                            [(axum::http::header::CONTENT_TYPE, "application/x-pem-file")],
                            ca.ca_cert_pem().to_string(),
                        )
                            .into_response(),
                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        )
    };
    router.fallback(
        move |connect: Option<ConnectInfo<SocketAddr>>, req: Request| {
            let st = state.clone();
            let peer = connect.map(|ci| ci.0.ip());
            async move { handler::handle(st, peer, req).await }
        },
    )
}

/// Bind the port and serve until Ctrl+C (in-flight requests drain).
///
/// # Errors
///
/// Returns an error if `AppState` fails to build (e.g. an unsafe upstream
/// URL, per the TLS-safe guardrail) or if the listener fails to bind.
pub async fn run(cfg: crate::Config) -> anyhow::Result<()> {
    crate::telemetry::init();
    let port = cfg.port;
    let bind = cfg.bind.clone();
    let state = AppState::from_config(&cfg)?;
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind((bind.as_str(), port)).await?;
    tracing::info!(bind = %bind, port, "aeryth listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
