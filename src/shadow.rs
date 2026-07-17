use crate::config::Config;
use crate::event::ToolStatus;

/// Classifies an egress destination host as approved (known LLM API),
/// shadow (known consumer AI tool), or unknown. Substring match on a
/// lowercased host. Approved wins over shadow.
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
        let h = host.to_lowercase();
        if self.approved.iter().any(|a| h.contains(a.as_str())) {
            ToolStatus::Approved
        } else if self.shadow.iter().any(|s| h.contains(s.as_str())) {
            ToolStatus::Shadow
        } else {
            ToolStatus::Unknown
        }
    }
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
}
