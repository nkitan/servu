//! Sharded HTTP response cache (`proxy_cache_path`) with disk persistence, singleflight
//! request coalescing (`proxy_cache_lock`), `proxy_cache_use_stale`, and NGINX+ `PURGE`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use servu_config::CachePathConfig;
use servu_core::telemetry::{CacheZoneStats, TelemetryRegistry};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

const CACHE_DISK_MAGIC: &[u8; 4] = b"SVC1";
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedMeta {
    key: String,
    status: u16,
    headers: Vec<(String, String)>,
    etag: Option<String>,
    last_modified: Option<String>,
    created_ms: u64,
    expires_ms: u64,
}

fn encode_disk_entry(entry: &CachedResponse) -> Option<Vec<u8>> {
    let meta = CachedMeta {
        key: entry.key.clone(),
        status: entry.status,
        headers: entry.headers.clone(),
        etag: entry.etag.clone(),
        last_modified: entry.last_modified.clone(),
        created_ms: entry.created_ms,
        expires_ms: entry.expires_ms,
    };
    let meta_bytes = serde_json::to_vec(&meta).ok()?;
    let meta_len = u32::try_from(meta_bytes.len()).ok()?;
    let mut out = Vec::with_capacity(8 + meta_bytes.len() + entry.body.len());
    out.extend_from_slice(CACHE_DISK_MAGIC);
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&entry.body);
    Some(out)
}

fn decode_disk_entry(raw: &[u8]) -> Option<CachedResponse> {
    if raw.len() >= 8 && &raw[..4] == CACHE_DISK_MAGIC {
        let meta_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let body_offset = 8_usize.checked_add(meta_len)?;
        if raw.len() < body_offset {
            return None;
        }
        let meta: CachedMeta = serde_json::from_slice(&raw[8..body_offset]).ok()?;
        return Some(CachedResponse {
            key: meta.key,
            status: meta.status,
            headers: meta.headers,
            body: Bytes::copy_from_slice(&raw[body_offset..]),
            etag: meta.etag,
            last_modified: meta.last_modified,
            created_ms: meta.created_ms,
            expires_ms: meta.expires_ms,
        });
    }
    // Backward-compatibility fallback for legacy JSON cache files
    serde_json::from_slice::<CachedResponse>(raw).ok()
}

fn decode_disk_meta(raw: &[u8]) -> Option<CachedMeta> {
    if raw.len() >= 8 && &raw[..4] == CACHE_DISK_MAGIC {
        let meta_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let body_offset = 8_usize.checked_add(meta_len)?;
        if raw.len() < body_offset {
            return None;
        }
        return serde_json::from_slice::<CachedMeta>(&raw[8..body_offset]).ok();
    }
    serde_json::from_slice::<CachedResponse>(raw)
        .ok()
        .map(|r| CachedMeta {
            key: r.key,
            status: r.status,
            headers: r.headers,
            etag: r.etag,
            last_modified: r.last_modified,
            created_ms: r.created_ms,
            expires_ms: r.expires_ms,
        })
}

fn atomic_write_file(target: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = target.with_extension(format!("cache.tmp.{seq}"));
    fs::write(&tmp, data)?;
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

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
        self.zone
            .inflight_locks
            .remove_if(&self.key, |_, v| Arc::ptr_eq(v, &self.notify));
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

        if let Some(found) = self.get_raw_or_disk(key).await {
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

    async fn get_raw_or_disk(&self, key: &str) -> Option<Arc<CachedResponse>> {
        if let Some(entry) = self.entries.get(key) {
            return Some(Arc::clone(entry.value()));
        }
        let p = self.disk_path(key);
        let expected_key = key.to_owned();
        let decoded = tokio::task::spawn_blocking(move || {
            let bytes = fs::read(&p).ok()?;
            let entry = decode_disk_entry(&bytes)?;
            if entry.key == expected_key {
                Some(entry)
            } else {
                None
            }
        })
        .await
        .ok()
        .flatten()?;

        let added = decoded.approx_bytes();
        let arc = Arc::new(decoded);
        if let Some(prev) = self.entries.insert(key.to_owned(), Arc::clone(&arc)) {
            saturating_sub_atomic(&self.stats.size_bytes, prev.approx_bytes());
        }
        self.stats.size_bytes.fetch_add(added, Ordering::Relaxed);
        Some(arc)
    }

    async fn acquire_or_wait_lock(
        self: &Arc<Self>,
        key: &str,
        timeout: Duration,
    ) -> Option<CacheLockGuard> {
        let existing = if let Some(n) = self.inflight_locks.get(key) {
            Some(Arc::clone(n.value()))
        } else {
            let notify = Arc::new(Notify::new());
            match self.inflight_locks.entry(key.to_owned()) {
                dashmap::mapref::entry::Entry::Occupied(occ) => Some(Arc::clone(occ.get())),
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    vac.insert(Arc::clone(&notify));
                    return Some(CacheLockGuard {
                        zone: Arc::clone(self),
                        key: key.to_owned(),
                        notify,
                    });
                }
            }
        };

        if let Some(wait_on) = existing {
            let notified = wait_on.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // Re-check whether the leader already finished before `enable()` registered us
            let still_inflight = self
                .inflight_locks
                .get(key)
                .is_some_and(|cur| Arc::ptr_eq(cur.value(), &wait_on));
            if still_inflight {
                let _ = tokio::time::timeout(timeout, notified).await;
            }
        }
        None
    }

    /// Store a cacheable upstream response in memory (and asynchronously mirror to disk if writable).
    pub fn put(&self, entry: CachedResponse) {
        let added_bytes = entry.approx_bytes();
        if self.config.max_size_bytes > 0 && added_bytes > self.config.max_size_bytes {
            return;
        }
        self.evict_if_needed(added_bytes);

        let key = entry.key.clone();
        let disk_target = self.disk_path(&key);
        let serialized = encode_disk_entry(&entry);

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
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = atomic_write_file(&disk_target, &buf);
                });
            } else {
                let _ = atomic_write_file(&disk_target, &buf);
            }
        }
    }

    fn evict_if_needed(&self, incoming_bytes: u64) {
        if self.config.max_size_bytes == 0 {
            return;
        }
        let ts = now_ms();
        while self
            .stats
            .size_bytes
            .load(Ordering::Relaxed)
            .saturating_add(incoming_bytes)
            > self.config.max_size_bytes
        {
            if self.entries.is_empty() {
                break;
            }
            // Pass 1: Evict expired items
            let expired_keys: Vec<String> = self
                .entries
                .iter()
                .filter(|e| !e.value().is_fresh(ts))
                .take(64)
                .map(|e| e.key().clone())
                .collect();
            let mut removed_any = false;
            for k in expired_keys {
                if self.remove_single(&k) {
                    removed_any = true;
                }
            }
            if self
                .stats
                .size_bytes
                .load(Ordering::Relaxed)
                .saturating_add(incoming_bytes)
                <= self.config.max_size_bytes
            {
                break;
            }

            // Pass 2: Evict oldest entries
            let mut sample: Vec<(u64, String)> = self
                .entries
                .iter()
                .take(64)
                .map(|e| (e.value().created_ms, e.key().clone()))
                .collect();
            sample.sort_unstable_by_key(|(created, _)| *created);
            for (_, k) in sample.into_iter().take(16) {
                if self.remove_single(&k) {
                    removed_any = true;
                }
            }
            if !removed_any {
                break;
            }
        }
    }

    fn remove_single(&self, key: &str) -> bool {
        let disk = self.disk_path(key);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _ = fs::remove_file(disk);
            });
        } else {
            let _ = fs::remove_file(disk);
        }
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
            let mut count = 0_usize;
            for k in matching {
                if self.remove_single(&k) {
                    self.stats.purged.fetch_add(1, Ordering::Relaxed);
                    count += 1;
                }
            }
            // Also purge any disk-only entries matching the prefix
            let disk_removed = purge_disk_prefix(&self.config.path, prefix);
            if disk_removed > 0 {
                self.stats
                    .purged
                    .fetch_add(disk_removed as u64, Ordering::Relaxed);
                count += disk_removed;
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

fn purge_disk_prefix(root: &Path, prefix: &str) -> usize {
    let mut removed = 0;
    let Ok(l1) = fs::read_dir(root) else {
        return 0;
    };
    for e1 in l1.flatten() {
        let Ok(l2) = fs::read_dir(e1.path()) else {
            continue;
        };
        for e2 in l2.flatten() {
            let Ok(files) = fs::read_dir(e2.path()) else {
                continue;
            };
            for f in files.flatten() {
                let path = f.path();
                if path.extension().and_then(|s| s.to_str()) != Some("cache") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Some(meta) = decode_disk_meta(&raw)
                    && meta.key.starts_with(prefix)
                    && fs::remove_file(&path).is_ok()
                {
                    removed += 1;
                }
            }
        }
    }
    removed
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

/// Compute TTL from location `proxy_cache_valid` rules or upstream `Cache-Control` directives.
/// Per RFC 9111, `no-store`, `private`, and `no-cache` prevent shared caching, and `s-maxage`
/// takes precedence over `max-age` regardless of directive order.
pub fn resolve_cache_ttl(
    status: u16,
    cache_control_header: Option<&str>,
    rules: &[(Vec<u16>, Duration)],
) -> Option<Duration> {
    if let Some(cc) = cache_control_header {
        let mut s_maxage: Option<u64> = None;
        let mut max_age: Option<u64> = None;
        for raw_dir in cc.split(',') {
            let d = raw_dir.trim();
            if d.is_empty() {
                continue;
            }
            let (name, val) = match d.split_once('=') {
                Some((k, v)) => (
                    k.trim().to_ascii_lowercase(),
                    Some(v.trim().trim_matches('"')),
                ),
                None => (d.to_ascii_lowercase(), None),
            };
            match name.as_str() {
                "no-store" | "private" | "no-cache" => return None,
                "s-maxage" => {
                    if let Some(v) = val
                        && let Ok(secs) = v.parse::<u64>()
                    {
                        s_maxage = Some(secs);
                    }
                }
                "max-age" => {
                    if let Some(v) = val
                        && let Ok(secs) = v.parse::<u64>()
                    {
                        max_age = Some(secs);
                    }
                }
                _ => {}
            }
        }
        if let Some(secs) = s_maxage.or(max_age) {
            return if secs > 0 {
                Some(Duration::from_secs(secs))
            } else {
                None
            };
        }
    }

    for (codes, dur) in rules {
        if codes.contains(&status) {
            return Some(*dur);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control_precedence_and_restrictions() {
        let rules = vec![(vec![200], Duration::from_secs(60))];
        assert_eq!(
            resolve_cache_ttl(200, Some("no-store, max-age=60"), &rules),
            None
        );
        assert_eq!(
            resolve_cache_ttl(200, Some("private, max-age=60"), &rules),
            None
        );
        assert_eq!(resolve_cache_ttl(200, Some("no-cache"), &rules), None);
        assert_eq!(
            resolve_cache_ttl(200, Some("max-age=10, s-maxage=\"120\""), &rules),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            resolve_cache_ttl(200, Some("public, max-age=\"45\""), &rules),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            resolve_cache_ttl(200, None, &rules),
            Some(Duration::from_secs(60))
        );
    }

    #[tokio::test]
    async fn cache_disk_roundtrip_eviction_and_wildcard_purge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let telemetry = TelemetryRegistry::new();
        let zone = CacheZone::new(
            CachePathConfig {
                name: "test".into(),
                path: dir.path().to_path_buf(),
                max_size_bytes: 512,
                keys_zone_bytes: 4096,
                inactive: Duration::from_secs(60),
                use_temp_path: false,
            },
            telemetry.cache_zone("test"),
        );

        let now = now_ms();
        zone.put(CachedResponse {
            key: "GET:/items/1".into(),
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: Bytes::from_static(b"hello-cache"),
            etag: None,
            last_modified: None,
            created_ms: now,
            expires_ms: now + 60_000,
        });
        // Wait briefly for background atomic disk write
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Clear RAM and verify disk reload + size_bytes accounting
        zone.entries.clear();
        zone.stats.size_bytes.store(0, Ordering::Relaxed);
        match zone
            .lookup("GET:/items/1", false, Duration::from_secs(1))
            .await
        {
            CacheLookup::Hit(resp) => assert_eq!(resp.body, Bytes::from_static(b"hello-cache")),
            _ => panic!("expected disk cache hit"),
        }
        assert!(zone.stats.size_bytes.load(Ordering::Relaxed) > 0);

        // Clear RAM again and verify wildcard purge removes disk-only file
        zone.entries.clear();
        assert_eq!(zone.purge("GET:/items/*"), 1);
        match zone
            .lookup("GET:/items/1", false, Duration::from_secs(1))
            .await
        {
            CacheLookup::Miss { .. } => {}
            _ => panic!("expected miss after wildcard disk purge"),
        }
    }
}
