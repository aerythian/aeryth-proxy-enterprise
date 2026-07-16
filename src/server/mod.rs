use crate::AppState;
use axum::extract::Request;
use axum::Router;
use std::sync::Arc;

pub mod handler;

/// Every request, any path, goes through the handler (fallback route) —
/// routing to a known provider (or 404) happens inside the handler itself.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(move |req: Request| {
        let st = state.clone();
        async move { handler::handle(st, req).await }
    })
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
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
