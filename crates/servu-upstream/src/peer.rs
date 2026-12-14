//! Lock-free runtime state and telemetry for an individual upstream backend peer.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_utils::CachePadded;
use serde::{Deserialize, Serialize};
use servu_config::UpstreamServerConfig;

/// Current monotonic-ish epoch milliseconds for fast atomic deadline comparisons.
#[inline]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}

/// Live state and cache-line padded counters for a single backend server in an `upstream` pool.
#[derive(Debug)]
pub struct UpstreamPeer {
    pub id: u64,
    pub address: String,
    pub route_token: String,
    pub weight: AtomicU32,
    pub max_conns: AtomicU32,
    pub max_fails: AtomicU32,
    pub fail_timeout_ms: AtomicU64,
    pub slow_start_ms: AtomicU64,
    pub backup: AtomicBool,
    pub admin_down: AtomicBool,
    pub draining: AtomicBool,

    // Hot path counters (cache-line padded to avoid false sharing across Tokio worker threads)
    pub active_conns: CachePadded<AtomicU64>,
    pub selected_total: CachePadded<AtomicU64>,
    pub sent_bytes: CachePadded<AtomicU64>,
    pub received_bytes: CachePadded<AtomicU64>,
    pub current_weight: CachePadded<AtomicI64>,

    // HTTP status class counters
    pub responses_1xx: AtomicU64,
    pub responses_2xx: AtomicU64,
    pub responses_3xx: AtomicU64,
    pub responses_4xx: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub responses_total: AtomicU64,

    // Latency EWMA (microseconds)
    pub ewma_latency_us: AtomicU64,
    pub last_header_time_us: AtomicU64,
    pub last_response_time_us: AtomicU64,

    // Passive health & slow-start tracking
    pub passive_fails: AtomicU32,
    pub passive_first_fail_ms: AtomicU64,
    pub passive_unhealthy_until_ms: AtomicU64,
    pub fails_total: AtomicU64,
    pub unavail_total: AtomicU64,
    pub recovered_at_ms: AtomicU64,
    pub downstart_ms: AtomicU64,
    pub downtime_accum_ms: AtomicU64,

    // Active health probe tracking
    pub active_healthy: AtomicBool,
    pub hc_consecutive_fails: AtomicU32,
    pub hc_consecutive_passes: AtomicU32,
    pub hc_checks_total: AtomicU64,
    pub hc_fails_total: AtomicU64,
    pub hc_unhealthy_transitions: AtomicU64,
    pub hc_last_passed: AtomicBool,

    // Envoy Outlier Detection tracking
    pub outlier_consecutive_5xx: AtomicU32,
    pub outlier_consecutive_gw_fail: AtomicU32,
    pub outlier_ejection_count: AtomicU32,
    pub outlier_ejected_until_ms: AtomicU64,
    pub outlier_ejections_total: AtomicU64,
}

impl UpstreamPeer {
    pub fn from_config(id: u64, cfg: &UpstreamServerConfig, mandatory_active_hc: bool) -> Self {
        let now = now_epoch_ms();
        let route_token = cfg.route.clone().unwrap_or_else(|| format!("srv-{id:04x}"));
        Self {
            id,
            address: cfg.address.clone(),
            route_token,
            weight: AtomicU32::new(cfg.weight.max(1)),
            max_conns: AtomicU32::new(cfg.max_conns),
            max_fails: AtomicU32::new(cfg.max_fails),
            fail_timeout_ms: AtomicU64::new(cfg.fail_timeout.as_millis() as u64),
            slow_start_ms: AtomicU64::new(cfg.slow_start.as_millis() as u64),
            backup: AtomicBool::new(cfg.backup),
            admin_down: AtomicBool::new(cfg.down),
            draining: AtomicBool::new(cfg.drain),
            active_conns: CachePadded::new(AtomicU64::new(0)),
            selected_total: CachePadded::new(AtomicU64::new(0)),
            sent_bytes: CachePadded::new(AtomicU64::new(0)),
            received_bytes: CachePadded::new(AtomicU64::new(0)),
            current_weight: CachePadded::new(AtomicI64::new(0)),
            responses_1xx: AtomicU64::new(0),
            responses_2xx: AtomicU64::new(0),
            responses_3xx: AtomicU64::new(0),
            responses_4xx: AtomicU64::new(0),
            responses_5xx: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            ewma_latency_us: AtomicU64::new(1_000),
            last_header_time_us: AtomicU64::new(0),
            last_response_time_us: AtomicU64::new(0),
            passive_fails: AtomicU32::new(0),
            passive_first_fail_ms: AtomicU64::new(0),
            passive_unhealthy_until_ms: AtomicU64::new(0),
            fails_total: AtomicU64::new(0),
            unavail_total: AtomicU64::new(0),
            recovered_at_ms: AtomicU64::new(0),
            downstart_ms: AtomicU64::new(if cfg.down { now } else { 0 }),
            downtime_accum_ms: AtomicU64::new(0),
            active_healthy: AtomicBool::new(!mandatory_active_hc),
            hc_consecutive_fails: AtomicU32::new(0),
            hc_consecutive_passes: AtomicU32::new(0),
            hc_checks_total: AtomicU64::new(0),
            hc_fails_total: AtomicU64::new(0),
            hc_unhealthy_transitions: AtomicU64::new(0),
            hc_last_passed: AtomicBool::new(!mandatory_active_hc),
            outlier_consecutive_5xx: AtomicU32::new(0),
            outlier_consecutive_gw_fail: AtomicU32::new(0),
            outlier_ejection_count: AtomicU32::new(0),
            outlier_ejected_until_ms: AtomicU64::new(0),
            outlier_ejections_total: AtomicU64::new(0),
        }
    }

    /// Carry over accumulated lifetime counters from a previous peer instance across `SIGHUP` reload.
    pub fn copy_counters_from(&self, prev: &Self) {
        self.selected_total.store(
            prev.selected_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.sent_bytes
            .store(prev.sent_bytes.load(Ordering::Relaxed), Ordering::Relaxed);
        self.received_bytes.store(
            prev.received_bytes.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_1xx.store(
            prev.responses_1xx.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_2xx.store(
            prev.responses_2xx.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_3xx.store(
            prev.responses_3xx.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_4xx.store(
            prev.responses_4xx.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_5xx.store(
            prev.responses_5xx.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.responses_total.store(
            prev.responses_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.ewma_latency_us.store(
            prev.ewma_latency_us.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.last_header_time_us.store(
            prev.last_header_time_us.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.last_response_time_us.store(
            prev.last_response_time_us.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.fails_total
            .store(prev.fails_total.load(Ordering::Relaxed), Ordering::Relaxed);
        self.unavail_total.store(
            prev.unavail_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.downtime_accum_ms.store(
            prev.downtime_accum_ms.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.hc_checks_total.store(
            prev.hc_checks_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.hc_fails_total.store(
            prev.hc_fails_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.hc_unhealthy_transitions.store(
            prev.hc_unhealthy_transitions.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.outlier_ejections_total.store(
            prev.outlier_ejections_total.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }

    /// Export peer back into `UpstreamServerConfig` for Angie/NGINX+ `state` persistence.
    pub fn to_server_config(&self) -> UpstreamServerConfig {
        UpstreamServerConfig {
            address: self.address.clone(),
            weight: self.weight.load(Ordering::Relaxed),
            max_conns: self.max_conns.load(Ordering::Relaxed),
            max_fails: self.max_fails.load(Ordering::Relaxed),
            fail_timeout: Duration::from_millis(self.fail_timeout_ms.load(Ordering::Relaxed)),
            slow_start: Duration::from_millis(self.slow_start_ms.load(Ordering::Relaxed)),
            backup: self.backup.load(Ordering::Relaxed),
            down: self.admin_down.load(Ordering::Relaxed),
            drain: self.draining.load(Ordering::Relaxed),
            route: Some(self.route_token.clone()),
            resolve: false,
            service: None,
        }
    }

    /// True if peer is healthy and not ejected/down (ignores `max_conns` saturation).
    #[inline]
    pub fn is_healthy(&self, now_ms: u64) -> bool {
        if self.admin_down.load(Ordering::Relaxed) {
            return false;
        }
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        if now_ms < self.passive_unhealthy_until_ms.load(Ordering::Relaxed) {
            return false;
        }
        if now_ms < self.outlier_ejected_until_ms.load(Ordering::Relaxed) {
            return false;
        }
        true
    }

    /// True if peer can accept a new connection right now.
    #[inline]
    pub fn is_selectable(&self, now_ms: u64, allow_draining: bool) -> bool {
        if !self.is_healthy(now_ms) {
            return false;
        }
        if !allow_draining && self.draining.load(Ordering::Relaxed) {
            return false;
        }
        let max_c = self.max_conns.load(Ordering::Relaxed) as u64;
        !(max_c > 0 && self.active_conns.load(Ordering::Relaxed) >= max_c)
    }

    /// Effective weight factoring in NGINX+/HAProxy `slow_start` linear warm-up ramp.
    #[inline]
    pub fn effective_weight(&self, now_ms: u64) -> u32 {
        let base = self.weight.load(Ordering::Relaxed).max(1);
        let slow_ms = self.slow_start_ms.load(Ordering::Relaxed);
        if slow_ms == 0 {
            return base;
        }
        let rec = self.recovered_at_ms.load(Ordering::Relaxed);
        if rec == 0 {
            return base;
        }
        let elapsed = now_ms.saturating_sub(rec);
        if elapsed >= slow_ms {
            base
        } else {
            (((base as u64) * elapsed) / slow_ms).max(1) as u32
        }
    }

    /// Update Peak EWMA latency estimate (alpha = 0.25 for responsive adaptation).
    #[inline]
    pub fn observe_latency(&self, latency_us: u64) {
        let sample = latency_us.max(50);
        self.last_response_time_us.store(sample, Ordering::Relaxed);
        self.last_header_time_us.store(sample, Ordering::Relaxed);
        let mut prev = self.ewma_latency_us.load(Ordering::Relaxed);
        loop {
            // Fast decay on recovery, sharper rise on latency spike (Peak-EWMA bias)
            let next = if sample > prev {
                (prev + sample) / 2
            } else {
                (prev * 3 + sample) / 4
            };
            match self.ewma_latency_us.compare_exchange_weak(
                prev,
                next.max(50),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Human-readable Angie/NGINX+ peer state string (`up`, `down`, `draining`, `unavail`, `unhealthy`).
    pub fn state_label(&self, now_ms: u64) -> &'static str {
        if self.admin_down.load(Ordering::Relaxed) {
            "down"
        } else if !self.active_healthy.load(Ordering::Relaxed) {
            "unhealthy"
        } else if now_ms < self.passive_unhealthy_until_ms.load(Ordering::Relaxed)
            || now_ms < self.outlier_ejected_until_ms.load(Ordering::Relaxed)
        {
            "unavail"
        } else if self.draining.load(Ordering::Relaxed) {
            "draining"
        } else if self.slow_start_ms.load(Ordering::Relaxed) > 0
            && now_ms.saturating_sub(self.recovered_at_ms.load(Ordering::Relaxed))
                < self.slow_start_ms.load(Ordering::Relaxed)
        {
            "recovering"
        } else {
            "up"
        }
    }

    /// Snapshot matching Angie `/status/http/upstreams` & NGINX Plus `/api/9/http/upstreams`.
    pub fn snapshot(&self, now_ms: u64) -> PeerSnapshot {
        let down_since = self.downstart_ms.load(Ordering::Relaxed);
        let live_downtime = if down_since > 0 && !self.is_healthy(now_ms) {
            now_ms.saturating_sub(down_since)
        } else {
            0
        };
        PeerSnapshot {
            id: self.id,
            server: self.address.clone(),
            name: self.address.clone(),
            backup: self.backup.load(Ordering::Relaxed),
            weight: self.weight.load(Ordering::Relaxed),
            effective_weight: self.effective_weight(now_ms),
            state: self.state_label(now_ms).to_owned(),
            active: self.active_conns.load(Ordering::Relaxed),
            max_conns: self.max_conns.load(Ordering::Relaxed),
            requests: self.selected_total.load(Ordering::Relaxed),
            header_time_ms: self.last_header_time_us.load(Ordering::Relaxed) / 1_000,
            response_time_ms: self.last_response_time_us.load(Ordering::Relaxed) / 1_000,
            ewma_latency_us: self.ewma_latency_us.load(Ordering::Relaxed),
            responses: PeerResponsesSnapshot {
                r1xx: self.responses_1xx.load(Ordering::Relaxed),
                r2xx: self.responses_2xx.load(Ordering::Relaxed),
                r3xx: self.responses_3xx.load(Ordering::Relaxed),
                r4xx: self.responses_4xx.load(Ordering::Relaxed),
                r5xx: self.responses_5xx.load(Ordering::Relaxed),
                total: self.responses_total.load(Ordering::Relaxed),
            },
            sent: self.sent_bytes.load(Ordering::Relaxed),
            received: self.received_bytes.load(Ordering::Relaxed),
            fails: self.fails_total.load(Ordering::Relaxed),
            unavail: self.unavail_total.load(Ordering::Relaxed),
            outlier_ejections: self.outlier_ejections_total.load(Ordering::Relaxed),
            health_checks: PeerHealthChecksSnapshot {
                checks: self.hc_checks_total.load(Ordering::Relaxed),
                fails: self.hc_fails_total.load(Ordering::Relaxed),
                unhealthy: self.hc_unhealthy_transitions.load(Ordering::Relaxed),
                last_passed: self.hc_last_passed.load(Ordering::Relaxed),
            },
            downtime: self.downtime_accum_ms.load(Ordering::Relaxed) + live_downtime,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerSnapshot {
    pub id: u64,
    pub server: String,
    pub name: String,
    pub backup: bool,
    pub weight: u32,
    pub effective_weight: u32,
    pub state: String,
    pub active: u64,
    pub max_conns: u32,
    pub requests: u64,
    pub header_time_ms: u64,
    pub response_time_ms: u64,
    pub ewma_latency_us: u64,
    pub responses: PeerResponsesSnapshot,
    pub sent: u64,
    pub received: u64,
    pub fails: u64,
    pub unavail: u64,
    pub outlier_ejections: u64,
    pub health_checks: PeerHealthChecksSnapshot,
    pub downtime: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerResponsesSnapshot {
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
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerHealthChecksSnapshot {
    pub checks: u64,
    pub fails: u64,
    pub unhealthy: u64,
    pub last_passed: bool,
}

/// JSON PATCH payload accepted by NGINX Plus `PATCH /api/9/http/upstreams/{name}/servers/{id}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PeerPatch {
    pub weight: Option<u32>,
    pub max_conns: Option<u32>,
    pub max_fails: Option<u32>,
    pub fail_timeout: Option<String>,
    pub slow_start: Option<String>,
    pub down: Option<bool>,
    pub drain: Option<bool>,
    pub backup: Option<bool>,
}
