use crate::config::Config;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rgpd,
    Full,
}

impl Mode {
    fn from_u8(v: u8) -> Self {
        if v == 1 {
            Mode::Full
        } else {
            Mode::Rgpd
        }
    }
    fn as_u8(self) -> u8 {
        u8::from(matches!(self, Mode::Full))
    }
}

#[derive(Clone)]
pub struct ModeController {
    state: Arc<AtomicU8>,
}

impl ModeController {
    /// Starts at [`Mode::Rgpd`]. Polls `GET {base}/w/{account}/mode` every
    /// `mode_poll_secs`. Any failure, or missing ingest config, keeps the
    /// current mode (safe fallback) — this must never block or fail startup.
    #[must_use]
    pub fn spawn(cfg: &Config, client: reqwest::Client) -> Self {
        let state = Arc::new(AtomicU8::new(Mode::Rgpd.as_u8()));
        if let Some(ing) = &cfg.ingest {
            let url = format!(
                "{}/w/{}/mode",
                ing.base_url.trim_end_matches('/'),
                ing.account
            );
            let interval = Duration::from_secs(cfg.mode_poll_secs.max(1));
            let st = state.clone();
            tokio::spawn(async move {
                loop {
                    match client
                        .get(&url)
                        .timeout(Duration::from_secs(5))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            match resp.json::<serde_json::Value>().await {
                                Ok(v) => {
                                    let m = match v.get("mode").and_then(serde_json::Value::as_str)
                                    {
                                        Some("full") => Mode::Full,
                                        _ => Mode::Rgpd,
                                    };
                                    st.store(m.as_u8(), Ordering::Relaxed);
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "mode poll: unparseable response");
                                }
                            }
                        }
                        Ok(resp) => {
                            tracing::warn!(status = %resp.status(), "mode poll: non-success status");
                        }
                        Err(e) => tracing::warn!(error = %e, "mode poll failed"),
                    }
                    tokio::time::sleep(interval).await;
                }
            });
        }
        Self { state }
    }

    #[must_use]
    pub fn current(&self) -> Mode {
        Mode::from_u8(self.state.load(Ordering::Relaxed))
    }
}
