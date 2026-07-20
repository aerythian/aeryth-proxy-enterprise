use crate::config::Config;
use crate::event::ToolStatus;

/// Classifies an egress destination host as approved (known LLM API),
/// shadow (known consumer AI tool), or unknown. Matched on the domain
/// boundary of a lowercased host (`host == entry || host.ends_with(".{entry}")`,
/// see `host_matches`), not a raw substring. Approved wins over shadow.
pub struct ShadowCatalog {
    enabled: bool,
    approved: Vec<String>,
    shadow: Vec<String>,
}

impl ShadowCatalog {
    #[must_use]
    pub fn from_config(cfg: &Config) -> Self {
        let low = |v: &[String]| v.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
        Self {
            enabled: cfg.shadow.enabled,
            approved: low(&cfg.shadow.approved_hosts),
            shadow: low(&cfg.shadow.shadow_hosts),
        }
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub fn classify(&self, host: &str) -> ToolStatus {
        let h = host.trim_end_matches('.').to_lowercase();
        if self.approved.iter().any(|a| host_matches(&h, a)) {
            ToolStatus::Approved
        } else if self.shadow.iter().any(|s| host_matches(&h, s)) {
            ToolStatus::Shadow
        } else {
            ToolStatus::Unknown
        }
    }
}

/// True iff `host` *is* `entry`, or is a subdomain of it (`host` ends with
/// `.entry`). Both inputs are expected already-lowercased. A raw substring
/// match would let `chat.openai.com` match an approved entry `openai.com`
/// (false Approved) or `api.anthropic.com.evil.tld` match `anthropic.com`
/// (false positive on an attacker-controlled domain); this enforces the
/// label boundary instead.
fn host_matches(host: &str, entry: &str) -> bool {
    host == entry || host.ends_with(&format!(".{entry}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::event::ToolStatus;

    #[test]
    fn classifies_by_host() {
        let cat = ShadowCatalog::from_config(&Config::default());
        assert!(cat.enabled());
        assert!(matches!(
            cat.classify("api.anthropic.com"),
            ToolStatus::Approved
        ));
        assert!(matches!(
            cat.classify("API.ANTHROPIC.COM"),
            ToolStatus::Approved
        )); // case-insensitive
        assert!(matches!(cat.classify("claude.ai"), ToolStatus::Shadow));
        assert!(matches!(
            cat.classify("random.example.com"),
            ToolStatus::Unknown
        ));
    }

    #[test]
    fn classify_ignores_trailing_dot() {
        let cat = ShadowCatalog::from_config(&Config::default());
        // A trailing dot denotes an absolute FQDN and still resolves via DNS
        // (`lookup_host`), so it must not evade classification.
        assert!(matches!(
            cat.classify("api.anthropic.com."),
            ToolStatus::Approved
        ));
        assert!(matches!(cat.classify("claude.ai."), ToolStatus::Shadow));
    }

    #[test]
    fn classify_respects_domain_boundaries() {
        let cat = ShadowCatalog::from_config(&Config::default());
        // chat.openai.com is a shadow default host, not a subdomain of any
        // approved entry (approved hosts are API-specific, e.g. api.openai.com).
        assert!(matches!(
            cat.classify("chat.openai.com"),
            ToolStatus::Shadow
        ));
        assert!(matches!(
            cat.classify("api.openai.com"),
            ToolStatus::Approved
        ));
        assert!(matches!(
            cat.classify("resource.openai.azure.com"),
            ToolStatus::Approved
        ));
        // Neither a subdomain of an approved entry nor an exact/subdomain
        // match of a shadow entry — must NOT false-positive via substring.
        assert!(matches!(
            cat.classify("openai.company.com"),
            ToolStatus::Unknown
        ));
        assert!(matches!(
            cat.classify("api.anthropic.com.evil.tld"),
            ToolStatus::Unknown
        ));
    }
}
