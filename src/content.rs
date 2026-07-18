use crate::config::IngestConfig;
use serde::Serialize;
use std::time::Duration;
use tokio::sync::mpsc;

const QUEUE_CAP: usize = 512;
const POST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPayload {
    pub ts: i64,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_source: Option<String>,
    pub content: String,
}

/// Ships captured prompt content to the encrypted content channel
/// (`.../content`) without blocking the request path. The server encrypts at
/// rest (AES-256-GCM, short retention). Full queue => drop the newest
/// (fail-open) — content capture is observation, never enforcement, and must
/// never affect the client-facing forward.
#[derive(Clone)]
pub struct ContentSender {
    tx: mpsc::Sender<ContentPayload>,
}

impl ContentSender {
    /// Starts a background worker draining a bounded queue. Fire-and-forget.
    #[must_use]
    pub fn spawn(cfg: &IngestConfig, client: reqwest::Client) -> Self {
        let (tx, mut rx) = mpsc::channel::<ContentPayload>(QUEUE_CAP);
        let url = format!(
            "{}/w/{}/{}/content",
            cfg.base_url.trim_end_matches('/'),
            cfg.account,
            cfg.key_id
        );
        let secret = cfg.secret.clone();
        tokio::spawn(async move {
            while let Some(p) = rx.recv().await {
                let req = client
                    .post(&url)
                    .bearer_auth(&secret)
                    .timeout(POST_TIMEOUT)
                    .json(&p);
                match req.send().await {
                    Ok(r) if r.status().is_success() => {}
                    Ok(r) => tracing::warn!(status = %r.status(), "content rejected"),
                    Err(e) => tracing::warn!(error = %e, "content delivery failed"),
                }
            }
        });
        Self { tx }
    }

    /// Non-blocking. Full queue => drop the newest payload (fail-open). Never
    /// logs the content.
    pub fn send(&self, payload: ContentPayload) {
        if self.tx.try_send(payload).is_err() {
            tracing::warn!("content queue full — capture dropped");
        }
    }
}
