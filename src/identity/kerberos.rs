use super::{IdentityInput, IdentityResolver};
use base64::Engine;
use std::sync::Arc;

/// Validates a SPNEGO/Negotiate token and returns the authenticated principal
/// (e.g. `user@REALM`), or `None` if the token is invalid/rejected. The real
/// implementation is GSSAPI (`Krb5Acceptor`, feature `id-kerberos`); tests use
/// a fake.
pub trait GssAcceptor: Send + Sync {
    fn accept(&self, token: &[u8]) -> Option<String>;
}

/// Resolves the subject from a forward-proxy client's
/// `Proxy-Authorization: Negotiate <base64>` header. Fail-closed on auth (an
/// absent header, wrong scheme, undecodable token, or an acceptor rejection
/// all yield `None`); never crashes and never itself blocks traffic — that is
/// the policy engine's job, this slice only resolves identity.
pub struct KerberosResolver {
    acceptor: Arc<dyn GssAcceptor>,
}

impl KerberosResolver {
    #[must_use]
    pub fn new(acceptor: Arc<dyn GssAcceptor>) -> Self {
        Self { acceptor }
    }
}

impl IdentityResolver for KerberosResolver {
    fn name(&self) -> &'static str {
        "kerberos"
    }

    fn resolve(&self, input: &IdentityInput) -> Option<String> {
        let value = input.headers.get("proxy-authorization")?.to_str().ok()?;
        // "Negotiate <base64>" (scheme case-insensitive per RFC 7235). NOTE:
        // never log `value`/the decoded token — they are credential material.
        let (scheme, rest) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("negotiate") {
            return None;
        }
        let token = base64::engine::general_purpose::STANDARD
            .decode(rest.trim())
            .ok()?;
        self.acceptor.accept(&token)
    }
}

/// Real GSSAPI acceptor: validates the Negotiate token against the proxy's
/// service keytab and returns the client principal. Compiled only with
/// `id-kerberos`. Not unit-tested (requires a KDC); the real path is
/// validated at deployment, exactly like the real LDAP client.
#[cfg(feature = "id-kerberos")]
pub struct Krb5Acceptor {
    pub spn: Option<String>,
    pub keytab: Option<String>,
}

#[cfg(feature = "id-kerberos")]
impl GssAcceptor for Krb5Acceptor {
    fn accept(&self, token: &[u8]) -> Option<String> {
        match accept_gss(self, token) {
            Ok(principal) => Some(principal),
            Err(e) => {
                // `e` (anyhow) never carries the token/keytab bytes, only
                // GSSAPI status text; safe to log at warn.
                tracing::warn!(error = %e, "kerberos accept failed");
                None
            }
        }
    }
}

/// Runs a single-leg SPNEGO accept against the configured (or default)
/// keytab/SPN and returns the client principal on success.
///
/// Multi-leg SPNEGO continuation is out of scope for this slice (deferred,
/// per plan); a token that doesn't complete the handshake in one step is
/// treated as a failure (fail-closed, `None`).
#[cfg(feature = "id-kerberos")]
fn accept_gss(cfg: &Krb5Acceptor, token: &[u8]) -> anyhow::Result<String> {
    use cross_krb5::{AcceptFlags, K5Ctx, K5ServerCtx, ServerCtx, Step};

    // If a keytab path is configured, point GSSAPI at it (process-wide env
    // the krb5 libs read). SSPI (Windows) ignores this and uses the
    // machine/service credentials instead.
    if let Some(kt) = &cfg.keytab {
        std::env::set_var("KRB5_KTNAME", kt);
    }
    let pending = ServerCtx::new(AcceptFlags::empty(), cfg.spn.as_deref())?;
    match pending.step(token)? {
        Step::Finished((mut ctx, _reply_token)) => {
            let principal = K5ServerCtx::client(&mut ctx)?;
            // Drop the fully-negotiated context's TTL/wrap capability
            // explicitly rather than let an unused-var lint fire; we only
            // need the principal for identity resolution.
            let _ = K5Ctx::ttl(&mut ctx);
            Ok(principal)
        }
        Step::Continue(_) => {
            anyhow::bail!("multi-leg SPNEGO continuation not supported")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityInput, IdentityResolver};
    use axum::http::HeaderMap;
    use base64::Engine;
    use std::sync::Arc;

    struct FakeAcceptor;
    impl GssAcceptor for FakeAcceptor {
        fn accept(&self, token: &[u8]) -> Option<String> {
            (token == b"good-ticket").then(|| "alice@CORP.EXAMPLE".to_string())
        }
    }

    fn input_with_proxy_auth(value: &str) -> IdentityInput {
        let mut h = HeaderMap::new();
        h.insert("proxy-authorization", value.parse().unwrap());
        IdentityInput {
            source_ip: None,
            headers: h,
        }
    }

    #[test]
    fn resolves_principal_from_negotiate_token() {
        let r = KerberosResolver::new(Arc::new(FakeAcceptor));
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"good-ticket");
        let out = r.resolve(&input_with_proxy_auth(&format!("Negotiate {b64}")));
        assert_eq!(out.as_deref(), Some("alice@CORP.EXAMPLE"));
        // case-insensitive scheme
        let out = r.resolve(&input_with_proxy_auth(&format!("negotiate {b64}")));
        assert_eq!(out.as_deref(), Some("alice@CORP.EXAMPLE"));
    }

    #[test]
    fn none_when_absent_wrong_scheme_or_bad_token() {
        let r = KerberosResolver::new(Arc::new(FakeAcceptor));
        assert_eq!(
            r.resolve(&IdentityInput {
                source_ip: None,
                headers: HeaderMap::new(),
            }),
            None
        );
        assert_eq!(r.resolve(&input_with_proxy_auth("Basic Zm9v")), None); // wrong scheme
        assert_eq!(
            r.resolve(&input_with_proxy_auth("Negotiate !!!not-base64")),
            None
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"bad-ticket");
        assert_eq!(
            r.resolve(&input_with_proxy_auth(&format!("Negotiate {b64}"))),
            None
        ); // acceptor rejects
    }
}
