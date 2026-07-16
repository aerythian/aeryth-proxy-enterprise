use super::{IdentityInput, IdentityResolver};
use axum::http::HeaderName;

/// Trusts an identity header injected by the upstream network auth layer
/// (e.g. `x-user-id`). Only sound when clients cannot set this header
/// directly — document that the proxy must strip it from raw client traffic
/// when the deployment relies on it. (Stripping is a later hardening task.)
pub struct HeaderTrustResolver {
    header: HeaderName,
}

impl HeaderTrustResolver {
    #[must_use]
    pub fn new(header_name: &str) -> Self {
        let header = HeaderName::from_bytes(header_name.as_bytes()).unwrap_or_else(|e| {
            tracing::warn!(
                header = %header_name,
                error = %e,
                "invalid identity trusted_header name; falling back to x-user-id"
            );
            HeaderName::from_static("x-user-id")
        });
        Self { header }
    }
}

impl IdentityResolver for HeaderTrustResolver {
    fn name(&self) -> &'static str {
        "header"
    }
    fn resolve(&self, input: &IdentityInput) -> Option<String> {
        input
            .headers
            .get(&self.header)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(String::from)
    }
}

#[cfg(test)]
mod tests {
    use crate::identity::{IdentityInput, IdentityResolver};
    use axum::http::HeaderMap;

    #[test]
    fn reads_trusted_header() {
        let r = super::HeaderTrustResolver::new("x-user-id");
        let mut h = HeaderMap::new();
        h.insert("x-user-id", "alice".parse().unwrap());
        let out = r.resolve(&IdentityInput {
            source_ip: None,
            headers: h,
        });
        assert_eq!(out.as_deref(), Some("alice"));
        // absent header -> None
        assert_eq!(
            r.resolve(&IdentityInput {
                source_ip: None,
                headers: HeaderMap::new(),
            }),
            None
        );
    }
}
