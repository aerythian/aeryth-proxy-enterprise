use super::{IdentityInput, IdentityResolver};
use crate::config::IpRule;
use ipnet::IpNet;

/// Maps a source IP to a subject via CIDR rules (first match wins).
pub struct IpSubnetResolver {
    rules: Vec<(IpNet, String)>,
}

impl IpSubnetResolver {
    #[must_use]
    pub fn new(rules: &[IpRule]) -> Self {
        let parsed = rules
            .iter()
            .filter_map(|r| match r.cidr.parse::<IpNet>() {
                Ok(net) => Some((net, r.subject.clone())),
                Err(e) => {
                    tracing::warn!(cidr = %r.cidr, error = %e, "skipping invalid CIDR rule");
                    None
                }
            })
            .collect();
        Self { rules: parsed }
    }
}

impl IdentityResolver for IpSubnetResolver {
    fn name(&self) -> &'static str {
        "ip"
    }
    fn resolve(&self, input: &IdentityInput) -> Option<String> {
        let ip = input.source_ip?;
        self.rules
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, s)| s.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IpRule;
    use crate::identity::{IdentityInput, IdentityResolver};
    use axum::http::HeaderMap;
    #[test]
    fn matches_cidr() {
        let rules = vec![IpRule {
            cidr: "10.0.0.0/8".into(),
            subject: "corp".into(),
        }];
        let r = IpSubnetResolver::new(&rules);
        let ip = |s: &str| IdentityInput {
            source_ip: Some(s.parse().unwrap()),
            headers: HeaderMap::new(),
        };
        assert_eq!(r.resolve(&ip("10.3.4.5")).as_deref(), Some("corp"));
        assert_eq!(r.resolve(&ip("192.168.1.1")), None);
        assert_eq!(
            r.resolve(&IdentityInput {
                source_ip: None,
                headers: HeaderMap::new()
            }),
            None
        );
    }
    #[test]
    fn skips_invalid_cidr() {
        let rules = vec![IpRule {
            cidr: "not-a-cidr".into(),
            subject: "x".into(),
        }];
        let r = IpSubnetResolver::new(&rules); // must not panic
        assert_eq!(
            r.resolve(&IdentityInput {
                source_ip: Some("10.0.0.1".parse().unwrap()),
                headers: HeaderMap::new()
            }),
            None
        );
    }
}
