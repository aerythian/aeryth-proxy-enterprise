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
///
/// Parses the URL properly (rather than splitting on punctuation) so that
/// userinfo tricks (`http://localhost:3000@evil.com`) and empty-host forms
/// (`https:///path`) can't smuggle a secret to an untrusted host.
#[must_use]
pub fn is_tls_safe(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    // Reject any embedded credentials — they'd mean the "host" a naive
    // parser reads isn't the host the request is actually sent to.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        // `Url::host_str` keeps the brackets on IPv6 literals (e.g. "[::1]").
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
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
    /// Loads config from defaults, then `~/.aeryth/config.toml` (or
    /// `AERYTH_CONFIG`), then environment variables, in that precedence.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file exists but cannot be read or
    /// parsed, if a numeric env var fails to parse, or if the resolved
    /// upstream URL is not TLS-safe (see [`is_tls_safe`]).
    pub fn load() -> anyhow::Result<Self> {
        let path = std::env::var("AERYTH_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".aeryth").join("config.toml")));
        let file = match &path {
            Some(p) if p.exists() => toml::from_str::<FileConfig>(&std::fs::read_to_string(p)?)?,
            _ => FileConfig::default(),
        };
        Self::from_sources(Some(file), &env_map())
    }

    fn from_sources(
        file: Option<FileConfig>,
        env: &HashMap<String, String>,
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
            v.clone_into(&mut cfg.anthropic_upstream);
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
    use std::sync::Mutex;

    // `from_sources` reads process-global env vars; the default test harness
    // runs tests on multiple threads, so any test that sets/removes an env
    // var must serialize against the others to avoid cross-test races.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn tls_safe_accepts_https_and_localhost_http() {
        assert!(is_tls_safe("https://ingest.aeryth.com/v1"));
        assert!(is_tls_safe("http://localhost:3000"));
        assert!(is_tls_safe("http://127.0.0.1:3000"));
        assert!(is_tls_safe("http://[::1]:3000"));
        assert!(!is_tls_safe("http://example.com"));
        assert!(!is_tls_safe("ftp://example.com"));
    }

    #[test]
    fn tls_safe_rejects_empty_host() {
        // Verified against reqwest::Url: "https"/"http" are WHATWG "special"
        // schemes, so an empty authority is a parse *error* ("empty host"),
        // not a URL with an empty host_str. `https:///path` is NOT such a
        // case — the url crate normalizes it to `https://path/` (host
        // "path", non-empty), so it's legitimately accepted, not a bypass.
        assert!(!is_tls_safe("https://"));
        assert!(!is_tls_safe("https:///"));
        assert!(!is_tls_safe("http://"));
    }

    #[test]
    fn tls_safe_rejects_userinfo_bypass() {
        // "localhost:3000" reads as username:password, host is "evil.com".
        assert!(!is_tls_safe("http://localhost:3000@evil.com"));
        assert!(!is_tls_safe("https://user:pass@ok.com"));
    }

    #[test]
    fn tls_safe_rejects_parse_failure() {
        assert!(!is_tls_safe("not a url"));
    }

    #[test]
    fn env_overrides_defaults() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("PROXY_PORT", "9099");
        let cfg = Config::from_sources(None, &env_map()).unwrap();
        std::env::remove_var("PROXY_PORT");
        assert_eq!(cfg.port, 9099);
    }

    #[test]
    fn from_sources_rejects_insecure_upstream() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("AERYTH_UPSTREAM", "http://evil.com");
        let result = Config::from_sources(None, &env_map());
        std::env::remove_var("AERYTH_UPSTREAM");
        assert!(result.is_err());
    }

    #[test]
    fn from_sources_disables_insecure_remote_ingest_without_erroring() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("AERYTH_UPSTREAM", "https://api.anthropic.com");
        std::env::set_var("AERYTH_INGEST_URL", "http://evil-ingest.com");
        std::env::set_var("AERYTH_INGEST_ACCOUNT", "acct");
        std::env::set_var("AERYTH_INGEST_KEY_ID", "key");
        std::env::set_var("AERYTH_INGEST_SECRET", "secret");
        let result = Config::from_sources(None, &env_map());
        std::env::remove_var("AERYTH_UPSTREAM");
        std::env::remove_var("AERYTH_INGEST_URL");
        std::env::remove_var("AERYTH_INGEST_ACCOUNT");
        std::env::remove_var("AERYTH_INGEST_KEY_ID");
        std::env::remove_var("AERYTH_INGEST_SECRET");
        let cfg = result.unwrap();
        assert!(cfg.ingest.is_none());
    }
}
