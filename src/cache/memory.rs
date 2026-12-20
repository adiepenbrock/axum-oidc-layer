//! In-memory cache implementation using standard library types.

use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

use super::JwksCache;

/// Default time between two sweeps for expired entries.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Default maximum number of entries.
const MAX_ENTRIES: usize = 10_000;

/// Default in-memory implementation of `JwksCache` using standard library types.
///
/// This implementation provides a simple, thread-safe cache. Reads only take a shared lock,
/// so concurrent requests do not wait for each other. Expired entries are never returned,
/// and they are swept out by writes: at most once per cleanup interval, and whenever the
/// cache is full.
///
/// The cache holds at most a fixed number of entries. When it is full of live entries, new
/// entries are dropped, which only costs a cache miss. It is suitable for single-instance
/// deployments where cache persistence across restarts is not required.
#[derive(Debug)]
pub struct InMemoryCache {
    storage: RwLock<Storage>,
    cleanup_interval: Duration,
    max_entries: usize,
}

#[derive(Debug)]
struct Storage {
    entries: HashMap<String, CacheEntry>,
    last_cleanup: Instant,
}

/// Internal cache entry with expiration tracking.
#[derive(Debug, Clone)]
struct CacheEntry {
    data: String,
    expires_at: Instant,
}

impl Default for InMemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCache {
    /// Creates a new in-memory cache instance.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(CLEANUP_INTERVAL, MAX_ENTRIES)
    }

    /// Creates a cache with a custom cleanup interval and entry limit.
    fn with_limits(cleanup_interval: Duration, max_entries: usize) -> Self {
        Self {
            storage: RwLock::new(Storage {
                entries: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
            cleanup_interval,
            max_entries,
        }
    }
}

impl JwksCache for InMemoryCache {
    fn get(&self, key: &str) -> Option<String> {
        let storage = self.storage.read().ok()?;
        storage
            .entries
            .get(key)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.data.clone())
    }

    fn set(&self, key: &str, value: String, ttl: Duration) {
        let Ok(mut storage) = self.storage.write() else {
            return;
        };
        let now = Instant::now();

        let full = storage.entries.len() >= self.max_entries;
        if full || now.duration_since(storage.last_cleanup) >= self.cleanup_interval {
            storage.entries.retain(|_, entry| entry.expires_at > now);
            storage.last_cleanup = now;
        }

        // A full cache keeps its live entries. Replacing an existing key does not grow it.
        if storage.entries.len() >= self.max_entries && !storage.entries.contains_key(key) {
            return;
        }

        storage.entries.insert(
            key.to_string(),
            CacheEntry {
                data: value,
                expires_at: now + ttl,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(3600);

    #[test]
    fn stores_and_returns_a_value() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), LONG);
        assert_eq!(cache.get("a"), Some("1".to_string()));
        assert_eq!(cache.get("missing"), None);
    }

    #[test]
    fn expired_entries_are_not_returned() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), Duration::ZERO);
        assert_eq!(cache.get("a"), None);
    }

    #[test]
    fn setting_a_key_again_replaces_the_value() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), LONG);
        cache.set("a", "2".to_string(), LONG);
        assert_eq!(cache.get("a"), Some("2".to_string()));
    }

    #[test]
    fn a_cache_full_of_live_entries_drops_new_ones() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), LONG);
        cache.set("b", "2".to_string(), LONG);
        cache.set("c", "3".to_string(), LONG);
        assert_eq!(cache.get("a"), Some("1".to_string()));
        assert_eq!(cache.get("b"), Some("2".to_string()));
        assert_eq!(cache.get("c"), None);
    }

    #[test]
    fn a_full_cache_still_accepts_an_update_of_an_existing_key() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), LONG);
        cache.set("b", "2".to_string(), LONG);
        cache.set("a", "updated".to_string(), LONG);
        assert_eq!(cache.get("a"), Some("updated".to_string()));
    }

    #[test]
    fn a_full_cache_makes_room_by_sweeping_expired_entries() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), Duration::ZERO);
        cache.set("b", "2".to_string(), Duration::ZERO);
        cache.set("c", "3".to_string(), LONG);
        assert_eq!(cache.get("c"), Some("3".to_string()));
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
    }

    #[test]
    fn expired_entries_are_swept_after_the_cleanup_interval() {
        let cache = InMemoryCache::with_limits(Duration::ZERO, 100);
        cache.set("a", "1".to_string(), Duration::ZERO);
        cache.set("b", "2".to_string(), LONG);
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
        assert_eq!(cache.get("b"), Some("2".to_string()));
    }

    #[test]
    fn reads_do_not_sweep() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 100);
        cache.set("a", "1".to_string(), Duration::ZERO);
        assert_eq!(cache.get("a"), None);
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
    }
}
