//! Lock-free, cache-line padded telemetry counters powering Angie `/status/*`,
//! NGINX Plus `/api/9/*`, HAProxy `/stats`, and Prometheus `/metrics`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ahash::RandomState;
use chrono::Utc;
use crossbeam_utils::CachePadded;
use dashmap::DashMap;
use serde::Serialize;

const SHARD_COUNT: usize = 64;
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static TLS_SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (SHARD_COUNT - 1);
}

#[inline]
fn current_shard() -> usize {
    TLS_SHARD.with(|&s| s)
}

/// 64-stripe cache-line-padded atomic counter eliminating cross-core MESI contention on hot paths.
#[derive(Debug)]
pub struct ShardedCounter {
    stripes: Box<[CachePadded<AtomicU64>; SHARD_COUNT]>,
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self {
            stripes: Box::new(std::array::from_fn(|_| CachePadded::new(AtomicU64::new(0)))),
        }
    }
}

impl ShardedCounter {
    #[inline]
    pub fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        self.stripes[current_shard()].fetch_add(val, order)
    }

    #[inline]
    pub fn load(&self, order: Ordering) -> u64 {
        let mut total = 0_u64;
        for s in self.stripes.iter() {
            total = total.wrapping_add(s.load(order));
        }
        total
    }
}

/// Global connection & SSL statistics across all worker tasks.
#[derive(Debug)]
pub struct GlobalStats {
    pub start_epoch_ms: u64,
    pub reload_generation: CachePadded<AtomicU64>,
    pub last_reload_epoch_ms: CachePadded<AtomicU64>,
    pub config_reload_failures: CachePadded<AtomicU64>,

    pub connections_accepted: CachePadded<AtomicU64>,
    pub connections_dropped: CachePadded<AtomicU64>,
    pub connections_active: CachePadded<AtomicU64>,
    pub connections_idle: CachePadded<AtomicU64>,

    pub requests_total: ShardedCounter,
    pub requests_current: CachePadded<AtomicU64>,

    pub ssl_handshakes: CachePadded<AtomicU64>,
    pub ssl_handshakes_failed: CachePadded<AtomicU64>,
    pub ssl_session_reuses: CachePadded<AtomicU64>,
}

impl Default for GlobalStats {
    fn default() -> Self {
        let now = Utc::now().timestamp_millis().max(0) as u64;
        Self {
            start_epoch_ms: now,
            reload_generation: CachePadded::new(AtomicU64::new(1)),
            last_reload_epoch_ms: CachePadded::new(AtomicU64::new(now)),
            config_reload_failures: CachePadded::new(AtomicU64::new(0)),
            connections_accepted: CachePadded::new(AtomicU64::new(0)),
            connections_dropped: CachePadded::new(AtomicU64::new(0)),
            connections_active: CachePadded::new(AtomicU64::new(0)),
            connections_idle: CachePadded::new(AtomicU64::new(0)),
            requests_total: ShardedCounter::default(),
            requests_current: CachePadded::new(AtomicU64::new(0)),
            ssl_handshakes: CachePadded::new(AtomicU64::new(0)),
            ssl_handshakes_failed: CachePadded::new(AtomicU64::new(0)),
            ssl_session_reuses: CachePadded::new(AtomicU64::new(0)),
        }
    }
}

/// Per-HTTP `status_zone` counters (shared schema for `server_zones` and `location_zones`).
#[derive(Debug)]
pub struct HttpZoneStats {
    pub processing: CachePadded<AtomicU64>,
    pub requests: ShardedCounter,
    pub responses_1xx: CachePadded<AtomicU64>,
    pub responses_2xx: ShardedCounter,
    pub responses_3xx: CachePadded<AtomicU64>,
    pub responses_4xx: CachePadded<AtomicU64>,
    pub responses_5xx: CachePadded<AtomicU64>,
    pub responses_total: ShardedCounter,
    pub discarded: CachePadded<AtomicU64>,
    pub received_bytes: ShardedCounter,
    pub sent_bytes: ShardedCounter,
    status_codes_flat: Box<[AtomicU64; 500]>,
}

impl Default for HttpZoneStats {
    fn default() -> Self {
        Self {
            processing: CachePadded::new(AtomicU64::new(0)),
            requests: ShardedCounter::default(),
            responses_1xx: CachePadded::new(AtomicU64::new(0)),
            responses_2xx: ShardedCounter::default(),
            responses_3xx: CachePadded::new(AtomicU64::new(0)),
            responses_4xx: CachePadded::new(AtomicU64::new(0)),
            responses_5xx: CachePadded::new(AtomicU64::new(0)),
            responses_total: ShardedCounter::default(),
            discarded: CachePadded::new(AtomicU64::new(0)),
            received_bytes: ShardedCounter::default(),
            sent_bytes: ShardedCounter::default(),
            status_codes_flat: Box::new(std::array::from_fn(|_| AtomicU64::new(0))),
        }
    }
}

impl HttpZoneStats {
    /// Record an incoming request entering this zone.
    #[inline]
    pub fn on_request_start(&self, req_bytes: u64) {
        self.processing.fetch_add(1, Ordering::Relaxed);
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.received_bytes.fetch_add(req_bytes, Ordering::Relaxed);
    }

    /// Record completion of a request with HTTP `status` and `resp_bytes`.
    #[inline]
    pub fn on_request_finish(&self, status: u16, resp_bytes: u64) {
        self.processing.fetch_sub(1, Ordering::Relaxed);
        self.responses_total.fetch_add(1, Ordering::Relaxed);
        self.sent_bytes.fetch_add(resp_bytes, Ordering::Relaxed);
        match status {
            100..=199 => {
                self.responses_1xx.fetch_add(1, Ordering::Relaxed);
            }
            200..=299 => {
                self.responses_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.responses_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.responses_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.responses_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.discarded.fetch_add(1, Ordering::Relaxed);
            }
        }
        if (100..=599).contains(&status) {
            self.status_codes_flat[(status - 100) as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Produce a serializable snapshot matching Angie / NGINX+ JSON schema.
    pub fn snapshot(&self) -> HttpZoneSnapshot {
        let mut codes = std::collections::BTreeMap::new();
        for (idx, atom) in self.status_codes_flat.iter().enumerate() {
            let val = atom.load(Ordering::Relaxed);
            if val > 0 {
                codes.insert((idx + 100).to_string(), val);
            }
        }
        HttpZoneSnapshot {
            processing: self.processing.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            responses: HttpResponseCounts {
                r1xx: self.responses_1xx.load(Ordering::Relaxed),
                r2xx: self.responses_2xx.load(Ordering::Relaxed),
                r3xx: self.responses_3xx.load(Ordering::Relaxed),
                r4xx: self.responses_4xx.load(Ordering::Relaxed),
                r5xx: self.responses_5xx.load(Ordering::Relaxed),
                total: self.responses_total.load(Ordering::Relaxed),
                codes,
            },
            discarded: self.discarded.load(Ordering::Relaxed),
            received: self.received_bytes.load(Ordering::Relaxed),
            sent: self.sent_bytes.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpZoneSnapshot {
    pub processing: u64,
    pub requests: u64,
    pub responses: HttpResponseCounts,
    pub discarded: u64,
    pub received: u64,
    pub sent: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpResponseCounts {
    #[serde(rename = "1xx")]
    pub r1xx: u64,
    #[serde(rename = "2xx")]
    pub r2xx: u64,
    #[serde(rename = "3xx")]
    pub r3xx: u64,
    #[serde(rename = "4xx")]
    pub r4xx: u64,
    #[serde(rename = "5xx")]
    pub r5xx: u64,
    pub total: u64,
    pub codes: std::collections::BTreeMap<String, u64>,
}

/// Cache zone statistics (`proxy_cache_path`).
#[derive(Debug, Default)]
pub struct CacheZoneStats {
    pub size_bytes: CachePadded<AtomicU64>,
    pub max_size_bytes: AtomicU64,
    pub hits: CachePadded<AtomicU64>,
    pub misses: CachePadded<AtomicU64>,
    pub expired: CachePadded<AtomicU64>,
    pub stale: CachePadded<AtomicU64>,
    pub updating: CachePadded<AtomicU64>,
    pub revalidated: CachePadded<AtomicU64>,
    pub bypass: CachePadded<AtomicU64>,
    pub purged: CachePadded<AtomicU64>,
    pub bytes_served: CachePadded<AtomicU64>,
    pub bytes_written: CachePadded<AtomicU64>,
}

/// Rate limit zone statistics (`limit_req_zone`).
#[derive(Debug, Default)]
pub struct LimitReqZoneStats {
    pub passed: CachePadded<AtomicU64>,
    pub delayed: CachePadded<AtomicU64>,
    pub rejected: CachePadded<AtomicU64>,
    pub delayed_dry_run: CachePadded<AtomicU64>,
    pub rejected_dry_run: CachePadded<AtomicU64>,
}

/// Connection limit zone statistics (`limit_conn_zone`).
#[derive(Debug, Default)]
pub struct LimitConnZoneStats {
    pub passed: CachePadded<AtomicU64>,
    pub rejected: CachePadded<AtomicU64>,
    pub rejected_dry_run: CachePadded<AtomicU64>,
}

/// L4 TCP/UDP Stream `status_zone` counters.
#[derive(Debug, Default)]
pub struct StreamZoneStats {
    pub processing: CachePadded<AtomicU64>,
    pub connections: CachePadded<AtomicU64>,
    pub sessions_2xx: CachePadded<AtomicU64>,
    pub sessions_4xx: CachePadded<AtomicU64>,
    pub sessions_5xx: CachePadded<AtomicU64>,
    pub discarded: CachePadded<AtomicU64>,
    pub received_bytes: CachePadded<AtomicU64>,
    pub sent_bytes: CachePadded<AtomicU64>,
}

impl StreamZoneStats {
    pub fn snapshot(&self) -> StreamZoneSnapshot {
        let s2 = self.sessions_2xx.load(Ordering::Relaxed);
        let s4 = self.sessions_4xx.load(Ordering::Relaxed);
        let s5 = self.sessions_5xx.load(Ordering::Relaxed);
        StreamZoneSnapshot {
            processing: self.processing.load(Ordering::Relaxed),
            connections: self.connections.load(Ordering::Relaxed),
            sessions: StreamSessionCounts {
                s2xx: s2,
                s4xx: s4,
                s5xx: s5,
                total: s2.saturating_add(s4).saturating_add(s5),
            },
            discarded: self.discarded.load(Ordering::Relaxed),
            received: self.received_bytes.load(Ordering::Relaxed),
            sent: self.sent_bytes.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamZoneSnapshot {
    pub processing: u64,
    pub connections: u64,
    pub sessions: StreamSessionCounts,
    pub discarded: u64,
    pub received: u64,
    pub sent: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamSessionCounts {
    #[serde(rename = "2xx")]
    pub s2xx: u64,
    #[serde(rename = "4xx")]
    pub s4xx: u64,
    #[serde(rename = "5xx")]
    pub s5xx: u64,
    pub total: u64,
}

/// Central telemetry registry shared across all listeners, workers, and status APIs.
#[derive(Debug, Default)]
pub struct TelemetryRegistry {
    pub global: GlobalStats,
    pub http_server_zones: DashMap<String, Arc<HttpZoneStats>, RandomState>,
    pub http_location_zones: DashMap<String, Arc<HttpZoneStats>, RandomState>,
    pub cache_zones: DashMap<String, Arc<CacheZoneStats>, RandomState>,
    pub limit_req_zones: DashMap<String, Arc<LimitReqZoneStats>, RandomState>,
    pub limit_conn_zones: DashMap<String, Arc<LimitConnZoneStats>, RandomState>,
    pub stream_server_zones: DashMap<String, Arc<StreamZoneStats>, RandomState>,
}

impl TelemetryRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[inline]
    pub fn server_zone(&self, name: &str) -> Arc<HttpZoneStats> {
        if let Some(z) = self.http_server_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.http_server_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(HttpZoneStats::default()))
                .value(),
        )
    }

    #[inline]
    pub fn location_zone(&self, name: &str) -> Arc<HttpZoneStats> {
        if let Some(z) = self.http_location_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.http_location_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(HttpZoneStats::default()))
                .value(),
        )
    }

    #[inline]
    pub fn cache_zone(&self, name: &str) -> Arc<CacheZoneStats> {
        if let Some(z) = self.cache_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.cache_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(CacheZoneStats::default()))
                .value(),
        )
    }

    #[inline]
    pub fn limit_req_zone(&self, name: &str) -> Arc<LimitReqZoneStats> {
        if let Some(z) = self.limit_req_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.limit_req_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(LimitReqZoneStats::default()))
                .value(),
        )
    }

    #[inline]
    pub fn limit_conn_zone(&self, name: &str) -> Arc<LimitConnZoneStats> {
        if let Some(z) = self.limit_conn_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.limit_conn_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(LimitConnZoneStats::default()))
                .value(),
        )
    }

    #[inline]
    pub fn stream_zone(&self, name: &str) -> Arc<StreamZoneStats> {
        if let Some(z) = self.stream_server_zones.get(name) {
            return Arc::clone(z.value());
        }
        Arc::clone(
            self.stream_server_zones
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(StreamZoneStats::default()))
                .value(),
        )
    }
}
