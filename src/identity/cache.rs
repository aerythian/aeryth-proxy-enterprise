use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A tiny TTL cache mapping a lookup key to a resolved subject id.
pub struct SubjectCache {
    ttl: Duration,
    map: Mutex<HashMap<String, (String, Instant)>>,
}

impl SubjectCache {
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the cached subject for `key`, or `None` if absent or expired.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (a prior panic while holding
    /// the lock).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<String> {
        let mut map = self.map.lock().expect("cache lock");
        match map.get(key) {
            Some((v, at)) if at.elapsed() < self.ttl => Some(v.clone()),
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    /// Inserts or refreshes the cached subject for `key`.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (a prior panic while holding
    /// the lock).
    pub fn put(&self, key: String, subject: String) {
        self.map
            .lock()
            .expect("cache lock")
            .insert(key, (subject, Instant::now()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn stores_and_expires() {
        let c = SubjectCache::new(Duration::from_millis(30));
        assert_eq!(c.get("k"), None);
        c.put("k".into(), "subj".into());
        assert_eq!(c.get("k").as_deref(), Some("subj"));
        std::thread::sleep(Duration::from_millis(45));
        assert_eq!(c.get("k"), None); // expired
    }
}
