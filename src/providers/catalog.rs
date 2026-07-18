use super::{anthropic::Anthropic, Provider};
use crate::config::Config;

pub struct Catalog {
    providers: Vec<Box<dyn Provider>>,
}

impl Catalog {
    #[must_use]
    pub fn from_config(cfg: &Config) -> Self {
        let providers: Vec<Box<dyn Provider>> =
            vec![Box::new(Anthropic::new(cfg.anthropic_upstream.clone()))];
        Self { providers }
    }

    /// Never blind-forwards: unknown host/path returns None (handler -> 404).
    #[must_use]
    pub fn route(&self, host: &str, path: &str) -> Option<&dyn Provider> {
        self.providers
            .iter()
            .find(|p| p.matches(host, path))
            .map(Box::as_ref)
    }

    /// True iff some provider can relay this host (host-only probe, path-agnostic).
    #[must_use]
    pub fn routable_host(&self, host: &str) -> bool {
        self.route(host, "/").is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_anthropic_host_and_rejects_unknown() {
        let cat = Catalog::from_config(&Config::default());
        let p = cat
            .route("api.anthropic.com", "/v1/messages")
            .expect("anthropic");
        assert_eq!(p.id(), "anthropic");
        assert_eq!(
            p.upstream_url("/v1/messages"),
            "https://api.anthropic.com/v1/messages"
        );
        assert!(cat.route("evil.example.com", "/v1/messages").is_none());
    }

    #[test]
    fn routable_host_reflects_route_regardless_of_path() {
        let cat = Catalog::from_config(&Config::default());
        assert!(cat.routable_host("api.anthropic.com"));
        // api.openai.com is a default *approved* (Shadow-AI) host but the
        // Catalog only relays Anthropic today — it must not be reported
        // routable, or MITM would decrypt traffic it can't actually forward.
        assert!(!cat.routable_host("api.openai.com"));
        assert!(!cat.routable_host("evil.example.com"));
    }
}
