pub mod cache;
pub mod chain;
pub mod header;
pub mod ip;
pub mod kerberos;
pub mod ldap;

/// What a resolver may look at to attribute a request.
pub struct IdentityInput {
    pub source_ip: Option<std::net::IpAddr>,
    pub headers: axum::http::HeaderMap,
}

/// Resolves a request to a directory subject id. `resolve` is on the hot path,
/// so implementations MUST return from in-memory state only — any network
/// lookup happens off-path (see `ldap::LdapResolver`).
pub trait IdentityResolver: Send + Sync {
    fn name(&self) -> &'static str;
    fn resolve(&self, input: &IdentityInput) -> Option<String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixed;
    impl IdentityResolver for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn resolve(&self, _i: &IdentityInput) -> Option<String> {
            Some("subj".into())
        }
    }
    #[test]
    fn resolver_trait_object_works() {
        let r: Box<dyn IdentityResolver> = Box::new(Fixed);
        let input = IdentityInput {
            source_ip: None,
            headers: axum::http::HeaderMap::new(),
        };
        assert_eq!(r.resolve(&input).as_deref(), Some("subj"));
        assert_eq!(r.name(), "fixed");
    }
}
