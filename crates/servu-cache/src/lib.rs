//! Sharded HTTP response cache (`proxy_cache_path`) with disk persistence, singleflight
//! request coalescing (`proxy_cache_lock`), `proxy_cache_use_stale`, and NGINX+ `PURGE`.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use servu_config::CachePathConfig;
use servu_core::telemetry::{CacheZoneStats, TelemetryRegistry};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

#[inline]
fn saturating_sub_atomic(atom: &std::sync::atomic::AtomicU64, delta: u64) {
    let mut cur = atom.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(delta);
        match atom.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}

/// Cached HTTP response representation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedResponse {
    pub key: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "bytes_serde")]
    pub body: Bytes,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
}

mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(b: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        b.as_ref().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        Ok(Bytes::from(v))
    }
}

impl CachedResponse {
    #[inline]
    pub fn is_fresh(&self, ts_ms: u64) -> bool {
        ts_ms < self.expires_ms
    }

    #[inline]
    pub fn approx_bytes(&self) -> u64 {
        (self.body.len() + self.key.len() + self.headers.len() * 48) as u64
    }
}

/// Outcome of probing a cache zone prior to contacting an upstream backend.
#[derive(Debug)]
pub enum CacheLookup {
    Hit(Arc<CachedResponse>),
    Miss {
        stale_candidate: Option<Arc<CachedResponse>>,
        lock_owner: Option<CacheLockGuard>,
    },
}

/// RAII guard for singleflight `proxy_cache_lock` request coalescing.
#[derive(Debug)]
pub struct CacheLockGuard {
    zone: Arc<CacheZone>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for CacheLockGuard {
    fn drop(&mut self) {
        self.zone.inflight_locks.remove(&self.key);
        self.notify.notify_waiters();
    }
}

/// Individual cache zone (`keys_zone=NAME:SIZE`).
#[derive(Debug)]
pub struct CacheZone {
    pub config: CachePathConfig,
    pub stats: Arc<CacheZoneStats>,
    entries: DashMap<String, Arc<CachedResponse>, RandomState>,
    inflight_locks: DashMap<String, Arc<Notify>, RandomState>,
}

impl CacheZone {
    pub fn new(config: CachePathConfig, stats: Arc<CacheZoneStats>) -> Arc<Self> {
        stats
            .max_size_bytes
            .store(config.max_size_bytes, Ordering::Relaxed);
        let _ = fs::create_dir_all(&config.path);
        Arc::new(Self {
            config,
            stats,
            entries: DashMap::default(),
            inflight_locks: DashMap::default(),
        })
    }

    fn disk_path(&self, key: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        let hex = servu_core::variables::hex_encode(&hasher.finalize());
        self.config
            .path
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{hex}.cache"))
    }

    /// Look up `key`, optionally coalescing concurrent cold misses via `use_lock`.
    pub async fn lookup(
        self: &Arc<Self>,
        key: &str,
        use_lock: bool,
        lock_timeout: Duration,
    ) -> CacheLookup {
        let ts = now_ms();

        if let Some(found) = self.get_raw_or_disk(key) {
            if found.is_fresh(ts) {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .bytes_served
                    .fetch_add(found.body.len() as u64, Ordering::Relaxed);
                return CacheLookup::Hit(found);
            }
            self.stats.expired.fetch_add(1, Ordering::Relaxed);
            let lock_owner = if use_lock {
                self.acquire_or_wait_lock(key, lock_timeout).await
            } else {
                None
            };
            // Re-check if another coalesced leader populated a fresh entry while we waited!
            if lock_owner.is_none()
                && use_lock
                && let Some(refreshed) = self.entries.get(key).map(|e| Arc::clone(e.value()))
                && refreshed.is_fresh(now_ms())
            {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .bytes_served
                    .fetch_add(refreshed.body.len() as u64, Ordering::Relaxed);
                return CacheLookup::Hit(refreshed);
            }
            return CacheLookup::Miss {
                stale_candidate: Some(found),
                lock_owner,
            };
        }

        let lock_owner = if use_lock {
            let guard = self.acquire_or_wait_lock(key, lock_timeout).await;
            if guard.is_none()
                && let Some(populated) = self.entries.get(key).map(|e| Arc::clone(e.value()))
                && populated.is_fresh(now_ms())
            {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .bytes_served
                    .fetch_add(populated.body.len() as u64, Ordering::Relaxed);
                return CacheLookup::Hit(populated);
            }
            guard
        } else {
            None
        };

        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        CacheLookup::Miss {
            stale_candidate: None,
            lock_owner,
        }
    }

    fn get_raw_or_disk(&self, key: &str) -> Option<Arc<CachedResponse>> {
        if let Some(entry) = self.entries.get(key) {
            return Some(Arc::clone(entry.value()));
        }
        let p = self.disk_path(key);
        if let Ok(bytes) = fs::read(&p)
            && let Ok(decoded) = serde_json::from_slice::<CachedResponse>(&bytes)
        {
            let arc = Arc::new(decoded);
            self.entries.insert(key.to_owned(), Arc::clone(&arc));
            return Some(arc);
        }
        None
    }

    async fn acquire_or_wait_lock(
        self: &Arc<Self>,
        key: &str,
        timeout: Duration,
    ) -> Option<CacheLockGuard> {
        if let Some(existing_notify) = self.inflight_locks.get(key).map(|n| Arc::clone(n.value())) {
            let _ = tokio::time::timeout(timeout, existing_notify.notified()).await;
            return None;
        }
        let notify = Arc::new(Notify::new());
        match self.inflight_locks.entry(key.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                let wait_on = Arc::clone(occ.get());
                drop(occ);
                let _ = tokio::time::timeout(timeout, wait_on.notified()).await;
                None
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(Arc::clone(&notify));
                Some(CacheLockGuard {
                    zone: Arc::clone(self),
                    key: key.to_owned(),
                    notify,
                })
            }
        }
    }

    /// Store a cacheable upstream response in memory (and asynchronously mirror to disk if writable).
    pub fn put(&self, entry: CachedResponse) {
        let added_bytes = entry.approx_bytes();
        self.evict_if_needed(added_bytes);

        let key = entry.key.clone();
        let disk_target = self.disk_path(&key);
        let serialized = serde_json::to_vec(&entry).ok();

        if let Some(prev) = self.entries.insert(key, Arc::new(entry)) {
            saturating_sub_atomic(&self.stats.size_bytes, prev.approx_bytes());
        }
        self.stats
            .size_bytes
            .fetch_add(added_bytes, Ordering::Relaxed);
        self.stats
            .bytes_written
            .fetch_add(added_bytes, Ordering::Relaxed);

        if let Some(buf) = serialized {
            tokio::task::spawn_blocking(move || {
                if let Some(parent) = disk_target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(disk_target, buf);
            });
        }
    }

    fn evict_if_needed(&self, incoming_bytes: u64) {
        let cur = self.stats.size_bytes.load(Ordering::Relaxed);
        if cur + incoming_bytes <= self.config.max_size_bytes {
            return;
        }
        let ts = now_ms();
        // Pass 1: Evict expired items
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|e| !e.value().is_fresh(ts))
            .take(64)
            .map(|e| e.key().clone())
            .collect();
        for k in expired_keys {
            self.remove_single(&k);
        }

        // Pass 2: If still over limit, evict oldest entries
        if self.stats.size_bytes.load(Ordering::Relaxed) + incoming_bytes
            > self.config.max_size_bytes
        {
            let mut sample: Vec<(u64, String)> = self
                .entries
                .iter()
                .take(64)
                .map(|e| (e.value().created_ms, e.key().clone()))
                .collect();
            sample.sort_unstable_by_key(|(created, _)| *created);
            for (_, k) in sample.into_iter().take(16) {
                self.remove_single(&k);
            }
        }
    }

    fn remove_single(&self, key: &str) -> bool {
        let disk = self.disk_path(key);
        let _ = fs::remove_file(disk);
        if let Some((_, removed)) = self.entries.remove(key) {
            saturating_sub_atomic(&self.stats.size_bytes, removed.approx_bytes());
            true
        } else {
            false
        }
    }

    /// NGINX Plus `PURGE` support: removes exact key or all keys matching prefix before `*`.
    pub fn purge(&self, key_or_pattern: &str) -> usize {
        if let Some(prefix) = key_or_pattern.strip_suffix('*') {
            let matching: Vec<String> = self
                .entries
                .iter()
                .filter(|e| e.key().starts_with(prefix))
                .map(|e| e.key().clone())
                .collect();
            let count = matching.len();
            for k in matching {
                if self.remove_single(&k) {
                    self.stats.purged.fetch_add(1, Ordering::Relaxed);
                }
            }
            count
        } else if self.remove_single(key_or_pattern) {
            self.stats.purged.fetch_add(1, Ordering::Relaxed);
            1
        } else {
            0
        }
    }
}

/// Registry of all configured `proxy_cache_path` zones.
#[derive(Debug, Default)]
pub struct CacheManager {
    pub zones: DashMap<String, Arc<CacheZone>, RandomState>,
}

impl CacheManager {
    pub fn from_configs(
        configs: &HashMap<String, CachePathConfig>,
        telemetry: &TelemetryRegistry,
    ) -> Arc<Self> {
        let mgr = Self::default();
        for (name, cfg) in configs {
            let stats = telemetry.cache_zone(name);
            mgr.zones
                .insert(name.clone(), CacheZone::new(cfg.clone(), stats));
        }
        Arc::new(mgr)
    }

    #[inline]
    pub fn zone(&self, name: &str) -> Option<Arc<CacheZone>> {
        self.zones.get(name).map(|z| Arc::clone(z.value()))
    }
}

/// Compute TTL from location `proxy_cache_valid` rules or upstream `Cache-Control: max-age=N`.
pub fn resolve_cache_ttl(
    status: u16,
    cache_control_header: Option<&str>,
    rules: &[(Vec<u16>, Duration)],
) -> Option<Duration> {
    if let Some(cc) = cache_control_header {
        let low = cc.to_ascii_lowercase();
        if low.contains("no-store") || low.contains("private") {
            return None;
        }
        for directive in low.split(',') {
            let d = directive.trim();
            if let Some(sec_str) = d
                .strip_prefix("s-maxage=")
                .or_else(|| d.strip_prefix("max-age="))
                && let Ok(secs) = sec_str.parse::<u64>()
            {
                return if secs > 0 {
                    Some(Duration::from_secs(secs))
                } else {
                    None
                };
            }
        }
    }

    for (codes, dur) in rules {
        if codes.contains(&status) {
            return Some(*dur);
        }
    }
    None
}
