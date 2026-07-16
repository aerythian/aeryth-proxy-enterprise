use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub anthropic_upstream: String,
    pub ingest: Option<IngestConfig>,
    pub mode_poll_secs: u64,
}

#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub base_url: String, // e.g. https://ingest.aeryth.com/v1
    pub account: String,
    pub key_id: String,
    pub secret: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 8080,
            anthropic_upstream: "https://api.anthropic.com".to_string(),
            ingest: None,
            mode_poll_secs: 3,
        }
    }
}

/// Only https, or http to localhost, may carry a secret.
pub fn is_tls_safe(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("https://") {
        return !rest.is_empty();
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        return matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    }
    false
}

fn env_map() -> HashMap<String, String> {
    std::env::vars().collect()
}

#[derive(serde::Deserialize, Default)]
struct FileConfig {
    port: Option<u16>,
    upstream: Option<String>,
    ingest_url: Option<String>,
    ingest_account: Option<String>,
    ingest_key_id: Option<String>,
    ingest_secret: Option<String>,
    mode_poll_secs: Option<u64>,
}

impl Config {
    pub fn load() -> anyhow::Result<Self> {
        let path = std::env::var("AERYTH_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".aeryth").join("config.toml")));
        let file = match &path {
            Some(p) if p.exists() => toml::from_str::<FileConfig>(&std::fs::read_to_string(p)?)?,
            _ => FileConfig::default(),
        };
        Self::from_sources(Some(file), env_map())
    }

    fn from_sources(
        file: Option<FileConfig>,
        env: HashMap<String, String>,
    ) -> anyhow::Result<Self> {
        let mut cfg = Config::default();
        if let Some(f) = file {
            if let Some(v) = f.port {
                cfg.port = v;
            }
            if let Some(v) = f.upstream {
                cfg.anthropic_upstream = v;
            }
            if let Some(v) = f.mode_poll_secs {
                cfg.mode_poll_secs = v;
            }
            cfg.ingest = build_ingest(
                f.ingest_url,
                f.ingest_account,
                f.ingest_key_id,
                f.ingest_secret,
            );
        }
        if let Some(v) = env.get("PROXY_PORT").or_else(|| env.get("AERYTH_PORT")) {
            cfg.port = v.parse()?;
        }
        if let Some(v) = env.get("AERYTH_UPSTREAM") {
            cfg.anthropic_upstream = v.clone();
        }
        if let Some(v) = env.get("AERYTH_MODE_POLL_SECS") {
            cfg.mode_poll_secs = v.parse()?;
        }
        let ienv = build_ingest(
            env.get("AERYTH_INGEST_URL").cloned(),
            env.get("AERYTH_INGEST_ACCOUNT").cloned(),
            env.get("AERYTH_INGEST_KEY_ID").cloned(),
            env.get("AERYTH_INGEST_SECRET").cloned(),
        );
        if ienv.is_some() {
            cfg.ingest = ienv;
        }

        // Guardrails: an unsafe upstream is fatal; an unsafe ingest URL is disabled.
        if !is_tls_safe(&cfg.anthropic_upstream) {
            anyhow::bail!("insecure upstream URL refused: {}", cfg.anthropic_upstream);
        }
        if let Some(i) = &cfg.ingest {
            if !is_tls_safe(&i.base_url) {
                tracing::warn!(url = %i.base_url, "insecure ingestion URL — ingestion disabled");
                cfg.ingest = None;
            }
        }
        Ok(cfg)
    }
}

fn build_ingest(
    url: Option<String>,
    account: Option<String>,
    key_id: Option<String>,
    secret: Option<String>,
) -> Option<IngestConfig> {
    match (url, account, key_id, secret) {
        (Some(base_url), Some(account), Some(key_id), Some(secret)) => Some(IngestConfig {
            base_url,
            account,
            key_id,
            secret,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_safe_accepts_https_and_localhost_http() {
        assert!(is_tls_safe("https://ingest.aeryth.com/v1"));
        assert!(is_tls_safe("http://localhost:3000"));
        assert!(is_tls_safe("http://127.0.0.1:3000"));
        assert!(!is_tls_safe("http://example.com"));
        assert!(!is_tls_safe("ftp://example.com"));
    }

    #[test]
    fn env_overrides_defaults() {
        std::env::set_var("PROXY_PORT", "9099");
        let cfg = Config::from_sources(None, env_map()).unwrap();
        assert_eq!(cfg.port, 9099);
        std::env::remove_var("PROXY_PORT");
    }
}
