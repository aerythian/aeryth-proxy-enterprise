use crate::config::IngestConfig;
use crate::event::UsageEvent;
use std::time::Duration;
use tokio::sync::mpsc;

const QUEUE_CAP: usize = 1024;
const POST_TIMEOUT: Duration = Duration::from_secs(5);

/// Fire-and-forget handle onto a bounded, fail-open ingestion queue.
///
/// `send` never blocks the caller and never propagates errors: a full queue
/// drops the newest event, and a failed delivery is logged and discarded.
/// No retries — this is a best-effort side channel, never the hot path.
#[derive(Clone)]
pub struct Ingest {
    tx: mpsc::Sender<UsageEvent>,
}

impl Ingest {
    /// Starts a background worker draining a bounded queue. Fire-and-forget.
    #[must_use]
    pub fn spawn(cfg: &IngestConfig, client: reqwest::Client) -> Self {
        let (tx, mut rx) = mpsc::channel::<UsageEvent>(QUEUE_CAP);
        let url = format!(
            "{}/w/{}/{}/events",
            cfg.base_url.trim_end_matches('/'),
            cfg.account,
            cfg.key_id
        );
        let secret = cfg.secret.clone();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let req = client
                    .post(&url)
                    .bearer_auth(&secret)
                    .timeout(POST_TIMEOUT)
                    .json(&ev);
                match req.send().await {
                    Ok(r) if r.status().is_success() => {}
                    Ok(r) => tracing::warn!(status = %r.status(), "ingest rejected"),
                    Err(e) => tracing::warn!(error = %e, "ingest delivery failed"),
                }
            }
        });
        Self { tx }
    }

    /// Non-blocking. Full queue => drop the newest event (fail-open), never block.
    pub fn send(&self, ev: UsageEvent) {
        if self.tx.try_send(ev).is_err() {
            tracing::warn!("ingest queue full — measurement dropped");
        }
    }
}
