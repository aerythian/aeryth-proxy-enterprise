use super::cache::SubjectCache;
use super::header::HeaderTrustResolver;
use super::ip::IpSubnetResolver;
use super::ldap::KeySource;
#[cfg(feature = "id-ldap")]
use super::ldap::LdapResolver;
use super::{IdentityInput, IdentityResolver};
use crate::config::Config;
use std::sync::Arc;
use std::time::Duration;

/// Ordered set of resolvers; the first to return `Some` wins.
pub struct IdentityChain {
    resolvers: Vec<Box<dyn IdentityResolver>>,
}

impl IdentityChain {
    #[must_use]
    pub fn from_config(cfg: &Config) -> Self {
        let id = &cfg.identity;
        let mut resolvers: Vec<Box<dyn IdentityResolver>> = Vec::new();
        for name in &id.order {
            match name.as_str() {
                "header" => resolvers.push(Box::new(HeaderTrustResolver::new(&id.trusted_header))),
                "ip" => resolvers.push(Box::new(IpSubnetResolver::new(&id.ip_rules))),
                "ldap" => {
                    if let Some(l) = build_ldap(id) {
                        resolvers.push(l);
                    } else {
                        tracing::warn!(
                            "identity order lists 'ldap' but no [identity.ldap] config / id-ldap feature; skipping"
                        );
                    }
                }
                other => {
                    tracing::warn!(resolver = %other, "unknown identity resolver in order; skipping");
                }
            }
        }
        Self { resolvers }
    }

    #[must_use]
    pub fn resolve(&self, input: &IdentityInput) -> Option<String> {
        self.resolvers.iter().find_map(|r| r.resolve(input))
    }
}

fn build_ldap(id: &crate::config::IdentityConfig) -> Option<Box<dyn IdentityResolver>> {
    let cfg = id.ldap.as_ref()?;
    let cache = Arc::new(SubjectCache::new(Duration::from_secs(cfg.cache_ttl_secs)));
    let key_source = parse_key_source(&cfg.key_source);
    #[cfg(feature = "id-ldap")]
    {
        let client = Arc::new(super::ldap::Ldap3Client { cfg: cfg.clone() });
        Some(Box::new(LdapResolver::new(client, cache, key_source)))
    }
    #[cfg(not(feature = "id-ldap"))]
    {
        let _ = (cache, key_source); // configured but the feature isn't compiled in
        tracing::warn!(
            "[identity.ldap] configured but binary built without the id-ldap feature; LDAP disabled"
        );
        None
    }
}

fn parse_key_source(s: &str) -> KeySource {
    if let Some(h) = s.strip_prefix("header:") {
        if let Ok(name) = axum::http::HeaderName::from_bytes(h.as_bytes()) {
            return KeySource::Header(name);
        }
    }
    if s != "ip" {
        tracing::warn!(
            key_source = %s,
            "malformed identity.ldap key_source (expected 'ip' or 'header:<name>'); defaulting to source IP"
        );
    }
    KeySource::SourceIp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, IpRule};
    use crate::identity::IdentityInput;
    use axum::http::HeaderMap;

    #[test]
    fn precedence_header_then_ip() {
        let mut cfg = Config::default(); // order ["header","ip"], trusted_header x-user-id
        cfg.identity.ip_rules = vec![IpRule {
            cidr: "10.0.0.0/8".into(),
            subject: "corp".into(),
        }];
        let chain = IdentityChain::from_config(&cfg);

        // header wins when present
        let mut h = HeaderMap::new();
        h.insert("x-user-id", "alice".parse().unwrap());
        let got = chain.resolve(&IdentityInput {
            source_ip: Some("10.0.0.9".parse().unwrap()),
            headers: h,
        });
        assert_eq!(got.as_deref(), Some("alice"));

        // falls through to ip when header absent
        let got = chain.resolve(&IdentityInput {
            source_ip: Some("10.0.0.9".parse().unwrap()),
            headers: HeaderMap::new(),
        });
        assert_eq!(got.as_deref(), Some("corp"));

        // neither -> None
        let got = chain.resolve(&IdentityInput {
            source_ip: Some("8.8.8.8".parse().unwrap()),
            headers: HeaderMap::new(),
        });
        assert_eq!(got, None);
    }
}
