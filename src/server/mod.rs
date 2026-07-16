use crate::AppState;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::Request;
use axum::Router;
use std::net::SocketAddr;
use std::sync::Arc;

pub mod handler;

/// Every request, any path, goes through the handler (fallback route) —
/// routing to a known provider (or 404) happens inside the handler itself.
/// The peer socket address (when available via `ConnectInfo`) is threaded
/// through as the request's source IP for identity resolution; it is absent
/// when the router is exercised without connect-info (e.g. `tower::oneshot`
/// in tests), in which case header-trust resolution still applies.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(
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
    let state = AppState::from_config(&cfg)?;
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "aeryth listening");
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
