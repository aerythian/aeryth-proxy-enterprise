use super::cache::SubjectCache;
use super::{IdentityInput, IdentityResolver};
use axum::http::HeaderName;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

pub type LookupFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>;

/// Abstracts the directory lookup so the resolver is testable without a live
/// server. The real impl (`Ldap3Client`) is compiled only with `id-ldap`.
pub trait DirectoryClient: Send + Sync {
    fn lookup(&self, key: String) -> LookupFuture;
}

pub enum KeySource {
    Header(HeaderName),
    SourceIp,
}

/// Ensures `key` is removed from `pending` when the background fill task
/// ends, whatever the reason (normal completion, panic, or cancellation), so
/// a subject can never be stuck unretryable. Uses a poison-tolerant lock:
/// even if some other lock holder panicked, we still clear our own key.
struct PendingGuard {
    pending: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Resolves a subject via a directory, hot-path-safe: a cache HIT returns the
/// subject; a MISS returns `None` and fires a background lookup (`tokio::spawn`)
/// that fills the cache, so later requests for the same key attribute. A
/// per-key `pending` guard prevents duplicate in-flight lookups.
pub struct LdapResolver {
    client: Arc<dyn DirectoryClient>,
    cache: Arc<SubjectCache>,
    pending: Arc<Mutex<HashSet<String>>>,
    key_source: KeySource,
}

impl LdapResolver {
    #[must_use]
    pub fn new(
        client: Arc<dyn DirectoryClient>,
        cache: Arc<SubjectCache>,
        key_source: KeySource,
    ) -> Self {
        Self {
            client,
            cache,
            pending: Arc::new(Mutex::new(HashSet::new())),
            key_source,
        }
    }

    fn key(&self, input: &IdentityInput) -> Option<String> {
        match &self.key_source {
            KeySource::Header(h) => input
                .headers
                .get(h)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .map(String::from),
            KeySource::SourceIp => input.source_ip.map(|ip| ip.to_string()),
        }
    }
}

impl IdentityResolver for LdapResolver {
    fn name(&self) -> &'static str {
        "ldap"
    }
    fn resolve(&self, input: &IdentityInput) -> Option<String> {
        let key = self.key(input)?;
        if let Some(subj) = self.cache.get(&key) {
            return Some(subj);
        }
        // Miss: schedule a background fill if one isn't already in flight.
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.insert(key.clone()) {
            let client = self.client.clone();
            let cache = self.cache.clone();
            let pending2 = self.pending.clone();
            let k = key.clone();
            tokio::spawn(async move {
                // Constructed before the await so the key is cleared from
                // `pending` on normal completion, panic, OR cancellation.
                let _guard = PendingGuard {
                    pending: pending2,
                    key: k.clone(),
                };
                if let Some(subject) = client.lookup(k.clone()).await {
                    cache.put(k, subject);
                }
            });
        }
        None // this request is unattributed by ldap; fail-open
    }
}

/// Real ldap3-backed directory client. Compiled only with `id-ldap`.
#[cfg(feature = "id-ldap")]
pub struct Ldap3Client {
    pub cfg: crate::config::LdapConfig,
}

#[cfg(feature = "id-ldap")]
impl DirectoryClient for Ldap3Client {
    fn lookup(&self, key: String) -> LookupFuture {
        let cfg = self.cfg.clone();
        Box::pin(async move {
            match ldap_lookup(&cfg, &key).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "ldap lookup failed");
                    None
                }
            }
        })
    }
}

#[cfg(feature = "id-ldap")]
async fn ldap_lookup(cfg: &crate::config::LdapConfig, key: &str) -> anyhow::Result<Option<String>> {
    use ldap3::{LdapConnAsync, Scope, SearchEntry};
    let (conn, mut ldap) = LdapConnAsync::new(&cfg.url).await?;
    ldap3::drive!(conn);
    if let (Some(dn), Some(pw)) = (&cfg.bind_dn, &cfg.bind_password) {
        ldap.simple_bind(dn, pw).await?.success()?;
    }
    let filter = cfg.filter.replace("{key}", &ldap3::ldap_escape(key));
    let (rs, _res) = ldap
        .search(
            &cfg.base_dn,
            Scope::Subtree,
            &filter,
            vec![cfg.attribute.as_str()],
        )
        .await?
        .success()?;
    let subject = rs.into_iter().next().and_then(|e| {
        SearchEntry::construct(e)
            .attrs
            .get(&cfg.attribute)
            .and_then(|vals| vals.first().cloned())
    });
    let _ = ldap.unbind().await;
    Ok(subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{cache::SubjectCache, IdentityInput, IdentityResolver};
    use axum::http::{HeaderMap, HeaderName};
    use std::sync::Arc;
    use std::time::Duration;

    struct FakeDir;
    impl DirectoryClient for FakeDir {
        fn lookup(&self, key: String) -> LookupFuture {
            Box::pin(async move {
                if key == "alice" {
                    Some("alice@corp".into())
                } else {
                    None
                }
            })
        }
    }

    fn input_with(header: &str, val: &str) -> IdentityInput {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_bytes(header.as_bytes()).unwrap(),
            val.parse().unwrap(),
        );
        IdentityInput {
            source_ip: None,
            headers: h,
        }
    }

    #[tokio::test]
    async fn miss_then_background_fill_then_hit() {
        let cache = Arc::new(SubjectCache::new(Duration::from_mins(1)));
        let r = LdapResolver::new(
            Arc::new(FakeDir),
            cache.clone(),
            KeySource::Header(HeaderName::from_static("x-remote-user")),
        );
        let input = input_with("x-remote-user", "alice");
        // First call: cache miss -> None now, but a background fill is triggered.
        assert_eq!(r.resolve(&input), None);
        // Let the spawned fill run.
        for _ in 0..50 {
            if cache.get("alice").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Second call: cache hit.
        assert_eq!(r.resolve(&input).as_deref(), Some("alice@corp"));
    }

    #[tokio::test]
    async fn pending_is_cleared_after_fill_so_retries_are_scheduled() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingDir(Arc<AtomicUsize>);
        impl DirectoryClient for CountingDir {
            fn lookup(&self, _key: String) -> LookupFuture {
                let counter = self.0.clone();
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    None
                })
            }
        }

        let counter = Arc::new(AtomicUsize::new(0));
        let cache = Arc::new(SubjectCache::new(Duration::from_mins(1)));
        let r = LdapResolver::new(
            Arc::new(CountingDir(counter.clone())),
            cache,
            KeySource::Header(HeaderName::from_static("x-remote-user")),
        );
        let input = input_with("x-remote-user", "bob");

        // First call: cache miss -> schedules the first lookup.
        assert_eq!(r.resolve(&input), None);
        for _ in 0..50 {
            if counter.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        // The lookup returned None, so the cache is still empty and the key
        // would be stuck in `pending` forever under the old code (removed
        // only on the spawned task's last line). Retry `resolve` until the
        // `PendingGuard` drop clears the key and a second lookup is
        // scheduled, proving the subject is retryable.
        for _ in 0..50 {
            r.resolve(&input);
            if counter.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }
}
