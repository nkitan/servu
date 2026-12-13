//! Upstream cluster load balancer implementing all 7+ algorithms, Ketama consistent hash ring
//! with bounded load, surge queue, Envoy circuit breakers & outlier detection, sticky affinity,
//! and NGINX Plus / Angie dynamic state persistence.

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ahash::RandomState;
use crossbeam_utils::CachePadded;
use dashmap::DashMap;
use md5::{Digest, Md5};
use parking_lot::RwLock;
use rand::Rng;
use serde::Serialize;
use servu_config::{
    ActiveHealthCheckConfig, CircuitBreakerConfig, LoadBalanceMethod, OutlierDetectionConfig,
    RandomSubStrategy, StickyConfig, UpstreamConfig, UpstreamServerConfig,
};
use servu_core::net::parse_duration;
use servu_core::{Result, ServuError};
use tokio::sync::Notify;

use crate::peer::{PeerPatch, PeerSnapshot, UpstreamPeer, now_epoch_ms};

/// Pre-computed Ketama consistent hash ring (`(hash_point, peer_id)` sorted ascending).
#[derive(Debug, Default)]
struct KetamaRing {
    points: Vec<(u32, u64)>,
}

impl KetamaRing {
    const POINTS_PER_WEIGHT: u32 = 40; // 40 MD5 digests * 4 points each = 160 vnodes per weight unit!

    fn build(peers: &[Arc<UpstreamPeer>]) -> Self {
        let mut points = Vec::with_capacity(peers.len() * 160);
        for peer in peers {
            if peer.backup.load(Ordering::Relaxed) {
                continue;
            }
            let w = peer.weight.load(Ordering::Relaxed).clamp(1, 64);
            let iterations = Self::POINTS_PER_WEIGHT * w;
            for idx in 0..iterations {
                let mut hasher = Md5::new();
                hasher.update(format!("{}-{idx}", peer.address).as_bytes());
                let digest = hasher.finalize();
                for chunk in 0..4 {
                    let base = chunk * 4;
                    let h = u32::from_le_bytes([
                        digest[base],
                        digest[base + 1],
                        digest[base + 2],
                        digest[base + 3],
                    ]);
                    points.push((h, peer.id));
                }
            }
        }
        points.sort_unstable_by_key(|&(h, _)| h);
        Self { points }
    }

    fn hash_key(key: &str) -> u32 {
        let mut hasher = Md5::new();
        hasher.update(key.as_bytes());
        let d = hasher.finalize();
        u32::from_le_bytes([d[0], d[1], d[2], d[3]])
    }
}

/// Request metadata supplied to `UpstreamCluster::acquire_peer` for hash/IP/sticky selection.
#[derive(Debug, Clone, Default)]
pub struct SelectionInput<'a> {
    pub client_ip: Option<IpAddr>,
    pub hash_key: Option<&'a str>,
    pub sticky_token: Option<&'a str>,
    pub excluded_peer_ids: &'a [u64],
}

/// RAII lease representing an in-flight connection/request to a selected upstream peer.
/// Automatically releases peer and circuit-breaker concurrency slots when dropped.
#[derive(Debug)]
pub struct PeerLease {
    pub peer: Arc<UpstreamPeer>,
    pub cluster: Arc<UpstreamCluster>,
    pub set_sticky_cookie: Option<String>,
}

impl Drop for PeerLease {
    fn drop(&mut self) {
        self.peer.active_conns.fetch_sub(1, Ordering::Relaxed);
        self.cluster
            .cb_in_flight_conns
            .fetch_sub(1, Ordering::Relaxed);
        self.cluster
            .cb_in_flight_reqs
            .fetch_sub(1, Ordering::Relaxed);
        self.cluster.queue_notify.notify_one();
    }
}

/// Runtime cluster managing a pool of `UpstreamPeer`s.
#[derive(Debug)]
pub struct UpstreamCluster {
    pub name: String,
    pub zone_name: Option<String>,
    pub state_file: Option<PathBuf>,
    pub method: LoadBalanceMethod,
    pub hash_balance_factor: u32,
    pub keepalive_idle_pool: usize,
    pub queue_max: usize,
    pub queue_timeout: Duration,
    pub sticky: Option<StickyConfig>,
    pub health_check: ActiveHealthCheckConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub outlier_detection: OutlierDetectionConfig,

    next_peer_id: AtomicU64,
    peers: RwLock<Vec<Arc<UpstreamPeer>>>,
    ring: RwLock<KetamaRing>,
    learned_sessions: DashMap<String, u64, RandomState>,

    // Envoy Circuit Breaker & Surge Queue counters
    pub cb_in_flight_conns: CachePadded<AtomicU64>,
    pub cb_pending_reqs: CachePadded<AtomicU64>,
    pub cb_in_flight_reqs: CachePadded<AtomicU64>,
    pub cb_active_retries: CachePadded<AtomicU64>,
    pub cb_overflow_total: CachePadded<AtomicU64>,
    pub queue_overflow_total: CachePadded<AtomicU64>,
    queue_notify: Notify,
}

impl UpstreamCluster {
    pub fn from_config(cfg: &UpstreamConfig) -> Arc<Self> {
        let mandatory_hc = cfg.health_check.enabled && cfg.health_check.mandatory;
        let server_defs = Self::load_persisted_or_configured(cfg);

        let mut peers = Vec::with_capacity(server_defs.len());
        let mut id_gen = 1_u64;
        for s in &server_defs {
            peers.push(Arc::new(UpstreamPeer::from_config(id_gen, s, mandatory_hc)));
            id_gen += 1;
        }
        let ring = KetamaRing::build(&peers);

        Arc::new(Self {
            name: cfg.name.clone(),
            zone_name: cfg.zone_name.clone(),
            state_file: cfg.state_file.clone(),
            method: cfg.method.clone(),
            hash_balance_factor: cfg.hash_balance_factor,
            keepalive_idle_pool: cfg.keepalive_idle_pool,
            queue_max: cfg.queue_max,
            queue_timeout: cfg.queue_timeout,
            sticky: cfg.sticky.clone(),
            health_check: cfg.health_check.clone(),
            circuit_breaker: cfg.circuit_breaker.clone(),
            outlier_detection: cfg.outlier_detection.clone(),
            next_peer_id: AtomicU64::new(id_gen),
            peers: RwLock::new(peers),
            ring: RwLock::new(ring),
            learned_sessions: DashMap::default(),
            cb_in_flight_conns: CachePadded::new(AtomicU64::new(0)),
            cb_pending_reqs: CachePadded::new(AtomicU64::new(0)),
            cb_in_flight_reqs: CachePadded::new(AtomicU64::new(0)),
            cb_active_retries: CachePadded::new(AtomicU64::new(0)),
            cb_overflow_total: CachePadded::new(AtomicU64::new(0)),
            queue_overflow_total: CachePadded::new(AtomicU64::new(0)),
            queue_notify: Notify::new(),
        })
    }

    fn load_persisted_or_configured(cfg: &UpstreamConfig) -> Vec<UpstreamServerConfig> {
        if let Some(ref path) = cfg.state_file
            && let Ok(raw) = fs::read_to_string(path)
            && let Ok(saved) = serde_json::from_str::<Vec<UpstreamServerConfig>>(&raw)
            && !saved.is_empty()
        {
            return saved;
        }
        cfg.servers.clone()
    }

    fn persist_state(&self) {
        if let Some(ref path) = self.state_file {
            let list: Vec<UpstreamServerConfig> = self
                .peers
                .read()
                .iter()
                .map(|p| p.to_server_config())
                .collect();
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&list) {
                let _ = fs::write(path, json);
            }
        }
    }

    pub fn peers_snapshot_list(&self) -> Vec<Arc<UpstreamPeer>> {
        self.peers.read().clone()
    }

    /// Acquire a healthy, non-saturated peer (respecting circuit breakers and optional surge queue).
    pub async fn acquire_peer(self: &Arc<Self>, input: SelectionInput<'_>) -> Result<PeerLease> {
        // 1. Envoy Circuit Breaker admission checks
        let cur_conns = self.cb_in_flight_conns.load(Ordering::Relaxed);
        let cur_reqs = self.cb_in_flight_reqs.load(Ordering::Relaxed);
        if cur_conns >= self.circuit_breaker.max_connections
            || cur_reqs >= self.circuit_breaker.max_requests
        {
            self.cb_overflow_total.fetch_add(1, Ordering::Relaxed);
            return Err(ServuError::CircuitBreakerOpen(self.name.clone()));
        }

        // 2. Fast-path immediate selection
        if let Some(lease) = self.try_select_once(&input) {
            return Ok(lease);
        }

        // 3. Surge queue if configured (`queue <max> timeout=<dur>`)
        if self.queue_max > 0 {
            let pending = self.cb_pending_reqs.fetch_add(1, Ordering::Relaxed) + 1;
            if pending as usize > self.queue_max
                || pending > self.circuit_breaker.max_pending_requests
            {
                self.cb_pending_reqs.fetch_sub(1, Ordering::Relaxed);
                self.queue_overflow_total.fetch_add(1, Ordering::Relaxed);
                return Err(ServuError::Upstream {
                    upstream: self.name.clone(),
                    message: "upstream surge queue full".into(),
                });
            }

            let deadline = tokio::time::Instant::now() + self.queue_timeout;
            loop {
                let notified = self.queue_notify.notified();
                if let Some(lease) = self.try_select_once(&input) {
                    self.cb_pending_reqs.fetch_sub(1, Ordering::Relaxed);
                    return Ok(lease);
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    self.cb_pending_reqs.fetch_sub(1, Ordering::Relaxed);
                    self.queue_overflow_total.fetch_add(1, Ordering::Relaxed);
                    return Err(ServuError::Upstream {
                        upstream: self.name.clone(),
                        message: "timed out waiting in upstream surge queue".into(),
                    });
                }
                let _ = tokio::time::timeout(deadline - now, notified).await;
            }
        }

        Err(ServuError::Upstream {
            upstream: self.name.clone(),
            message: "no healthy upstream servers available".into(),
        })
    }

    /// Try to acquire a retry budget slot under Envoy's cluster `max_retries` circuit breaker.
    pub fn try_acquire_retry_slot(&self) -> bool {
        let cur = self.cb_active_retries.load(Ordering::Relaxed);
        if cur >= self.circuit_breaker.max_retries {
            self.cb_overflow_total.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.cb_active_retries.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn release_retry_slot(&self) {
        self.cb_active_retries.fetch_sub(1, Ordering::Relaxed);
    }

    fn try_select_once(self: &Arc<Self>, input: &SelectionInput<'_>) -> Option<PeerLease> {
        let now_ms = now_epoch_ms();
        let peers_guard = self.peers.read();
        if peers_guard.is_empty() {
            return None;
        }

        // 1. Check Sticky Session affinity first (draining peers still serve pinned sticky clients!)
        if let Some(token) = input.sticky_token
            && !token.is_empty()
            && let Some(peer) =
                self.find_sticky_peer(&peers_guard, token, now_ms, input.excluded_peer_ids)
        {
            return Some(self.finalize_lease(peer, false));
        }

        // 2. Partition selectable primary peers vs backup peers
        let primaries: Vec<Arc<UpstreamPeer>> = peers_guard
            .iter()
            .filter(|p| {
                !p.backup.load(Ordering::Relaxed)
                    && !input.excluded_peer_ids.contains(&p.id)
                    && p.is_selectable(now_ms, false)
            })
            .cloned()
            .collect();

        let candidates = if !primaries.is_empty() {
            primaries
        } else {
            peers_guard
                .iter()
                .filter(|p| {
                    p.backup.load(Ordering::Relaxed)
                        && !input.excluded_peer_ids.contains(&p.id)
                        && p.is_selectable(now_ms, false)
                })
                .cloned()
                .collect()
        };

        drop(peers_guard);

        if candidates.is_empty() {
            return None;
        }

        let chosen = self.pick_from_candidates(&candidates, input, now_ms)?;
        Some(self.finalize_lease(chosen, true))
    }

    fn find_sticky_peer(
        &self,
        peers: &[Arc<UpstreamPeer>],
        token: &str,
        now_ms: u64,
        excluded: &[u64],
    ) -> Option<Arc<UpstreamPeer>> {
        if let Some(StickyConfig::Learn { .. }) = self.sticky
            && let Some(peer_id) = self.learned_sessions.get(token).map(|r| *r.value())
        {
            return peers
                .iter()
                .find(|p| {
                    p.id == peer_id && !excluded.contains(&p.id) && p.is_selectable(now_ms, true)
                })
                .cloned();
        }
        peers
            .iter()
            .find(|p| {
                p.route_token == token && !excluded.contains(&p.id) && p.is_selectable(now_ms, true)
            })
            .cloned()
    }

    fn finalize_lease(self: &Arc<Self>, peer: Arc<UpstreamPeer>, issue_cookie: bool) -> PeerLease {
        peer.active_conns.fetch_add(1, Ordering::Relaxed);
        peer.selected_total.fetch_add(1, Ordering::Relaxed);
        self.cb_in_flight_conns.fetch_add(1, Ordering::Relaxed);
        self.cb_in_flight_reqs.fetch_add(1, Ordering::Relaxed);

        let set_sticky_cookie = if issue_cookie {
            self.build_sticky_cookie(&peer)
        } else {
            None
        };

        PeerLease {
            peer,
            cluster: Arc::clone(self),
            set_sticky_cookie,
        }
    }

    fn build_sticky_cookie(&self, peer: &UpstreamPeer) -> Option<String> {
        if let Some(StickyConfig::Cookie {
            ref name,
            expires,
            ref domain,
            ref path,
            httponly,
            secure,
            ref samesite,
        }) = self.sticky
        {
            let mut hdr = format!("{name}={}; Path={path}", peer.route_token);
            if let Some(dur) = expires {
                hdr.push_str(&format!("; Max-Age={}", dur.as_secs()));
            }
            if let Some(dom) = domain {
                hdr.push_str(&format!("; Domain={dom}"));
            }
            if httponly {
                hdr.push_str("; HttpOnly");
            }
            if secure {
                hdr.push_str("; Secure");
            }
            if let Some(ss) = samesite {
                hdr.push_str(&format!("; SameSite={ss}"));
            }
            Some(hdr)
        } else {
            None
        }
    }

    /// Record a learned session ID (`sticky learn`) mapping to `peer_id` (bounded at 65,536 entries).
    pub fn record_learned_session(&self, session_token: String, peer_id: u64) {
        if self.learned_sessions.len() >= 65_536
            && !self.learned_sessions.contains_key(&session_token)
            && let Some(first) = self.learned_sessions.iter().next().map(|e| e.key().clone())
        {
            self.learned_sessions.remove(&first);
        }
        self.learned_sessions.insert(session_token, peer_id);
    }

    fn pick_from_candidates(
        &self,
        candidates: &[Arc<UpstreamPeer>],
        input: &SelectionInput<'_>,
        now_ms: u64,
    ) -> Option<Arc<UpstreamPeer>> {
        if candidates.len() == 1 {
            return Some(Arc::clone(&candidates[0]));
        }

        match &self.method {
            LoadBalanceMethod::RoundRobin => Some(Self::pick_smooth_wrr(candidates, now_ms)),
            LoadBalanceMethod::LeastConn => Some(Self::pick_least_conn(candidates, now_ms)),
            LoadBalanceMethod::IpHash => {
                Some(Self::pick_ip_hash(candidates, input.client_ip, now_ms))
            }
            LoadBalanceMethod::Hash { consistent, .. } => {
                let key = input.hash_key.unwrap_or("");
                if *consistent {
                    Some(self.pick_ketama_bounded(candidates, key, now_ms))
                } else {
                    Some(Self::pick_modulo_hash(candidates, key))
                }
            }
            LoadBalanceMethod::Random { two, sub_strategy } => {
                Some(Self::pick_random(candidates, *two, *sub_strategy, now_ms))
            }
            LoadBalanceMethod::PeakEwma => Some(Self::pick_peak_ewma(candidates, now_ms)),
            LoadBalanceMethod::First => Some(Arc::clone(&candidates[0])),
        }
    }

    /// NGINX Smooth Weighted Round-Robin (`ngx_http_upstream_get_peer`).
    fn pick_smooth_wrr(candidates: &[Arc<UpstreamPeer>], now_ms: u64) -> Arc<UpstreamPeer> {
        let mut total_weight: i64 = 0;
        let mut best_idx = 0;
        let mut best_cw = i64::MIN;

        for (idx, peer) in candidates.iter().enumerate() {
            let ew = peer.effective_weight(now_ms) as i64;
            total_weight += ew;
            let cw = peer.current_weight.fetch_add(ew, Ordering::Relaxed) + ew;
            if cw > best_cw {
                best_cw = cw;
                best_idx = idx;
            }
        }

        candidates[best_idx]
            .current_weight
            .fetch_sub(total_weight, Ordering::Relaxed);
        Arc::clone(&candidates[best_idx])
    }

    /// Weighted Least Active Connections (`active_conns / effective_weight`).
    fn pick_least_conn(candidates: &[Arc<UpstreamPeer>], now_ms: u64) -> Arc<UpstreamPeer> {
        let mut best = &candidates[0];
        let mut best_active = best.active_conns.load(Ordering::Relaxed);
        let mut best_weight = best.effective_weight(now_ms) as u64;

        for peer in &candidates[1..] {
            let act = peer.active_conns.load(Ordering::Relaxed);
            let w = peer.effective_weight(now_ms) as u64;
            // Cross-multiply `act / w < best_active / best_weight` to avoid floating point division
            if act * best_weight < best_active * w
                || (act * best_weight == best_active * w && w > best_weight)
            {
                best = peer;
                best_active = act;
                best_weight = w;
            }
        }
        Arc::clone(best)
    }

    /// NGINX-compatible `/24` IPv4 & IPv6 multiplicative IP hash (`hash = (hash * 113 + octet) % 6271`).
    fn pick_ip_hash(
        candidates: &[Arc<UpstreamPeer>],
        client_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Arc<UpstreamPeer> {
        let Some(ip) = client_ip else {
            return Self::pick_smooth_wrr(candidates, now_ms);
        };
        let mut hash: u64 = 89;
        match servu_core::net::normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                for &b in &octets[..3] {
                    hash = (hash * 113 + u64::from(b)) % 6271;
                }
            }
            IpAddr::V6(v6) => {
                for &b in &v6.octets() {
                    hash = (hash * 113 + u64::from(b)) % 6271;
                }
            }
        }

        let total_weight: u64 = candidates
            .iter()
            .map(|p| u64::from(p.effective_weight(now_ms)))
            .sum();
        if total_weight == 0 {
            return Arc::clone(&candidates[0]);
        }
        let mut target = hash % total_weight;
        for peer in candidates {
            let w = u64::from(peer.effective_weight(now_ms));
            if target < w {
                return Arc::clone(peer);
            }
            target -= w;
        }
        Arc::clone(&candidates[0])
    }

    fn pick_modulo_hash(candidates: &[Arc<UpstreamPeer>], key: &str) -> Arc<UpstreamPeer> {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in key.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        let idx = (h as usize) % candidates.len();
        Arc::clone(&candidates[idx])
    }

    /// Ketama Consistent Hashing with HAProxy/Envoy Bounded-Load overflow (`hash_balance_factor`).
    fn pick_ketama_bounded(
        &self,
        candidates: &[Arc<UpstreamPeer>],
        key: &str,
        now_ms: u64,
    ) -> Arc<UpstreamPeer> {
        if key.is_empty() {
            return Self::pick_smooth_wrr(candidates, now_ms);
        }
        let ring = self.ring.read();
        if ring.points.is_empty() {
            return Self::pick_modulo_hash(candidates, key);
        }

        let h = KetamaRing::hash_key(key);
        let start_idx = match ring.points.binary_search_by_key(&h, |&(pt, _)| pt) {
            Ok(i) => i,
            Err(i) => {
                if i >= ring.points.len() {
                    0
                } else {
                    i
                }
            }
        };

        // Compute bounded-load cap if `hash_balance_factor >= 100` (e.g. 125 = 1.25x average active conns)
        let max_allowed_load = if self.hash_balance_factor >= 100 {
            let total_in_flight: u64 = candidates
                .iter()
                .map(|p| p.active_conns.load(Ordering::Relaxed))
                .sum::<u64>()
                + 1;
            let avg = (total_in_flight as f64) / (candidates.len() as f64);
            Some((avg * (f64::from(self.hash_balance_factor) / 100.0)).ceil() as u64)
        } else {
            None
        };

        let len = ring.points.len();
        let mut first_candidate_match: Option<Arc<UpstreamPeer>> = None;

        for offset in 0..len.min(256) {
            let (_, peer_id) = ring.points[(start_idx + offset) % len];
            if let Some(peer) = candidates.iter().find(|p| p.id == peer_id) {
                if first_candidate_match.is_none() {
                    first_candidate_match = Some(Arc::clone(peer));
                }
                if let Some(cap) = max_allowed_load {
                    if peer.active_conns.load(Ordering::Relaxed) < cap {
                        return Arc::clone(peer);
                    }
                } else {
                    return Arc::clone(peer);
                }
            }
        }

        first_candidate_match.unwrap_or_else(|| Self::pick_least_conn(candidates, now_ms))
    }

    /// Uniform random or Power-of-Two-Random-Choices (`random two [least_conn|peak_ewma]`).
    fn pick_random(
        candidates: &[Arc<UpstreamPeer>],
        two: bool,
        sub: RandomSubStrategy,
        now_ms: u64,
    ) -> Arc<UpstreamPeer> {
        let mut rng = rand::thread_rng();
        let i1 = rng.gen_range(0..candidates.len());
        if !two || candidates.len() < 2 {
            return Arc::clone(&candidates[i1]);
        }
        let mut i2 = rng.gen_range(0..candidates.len() - 1);
        if i2 >= i1 {
            i2 += 1;
        }
        let a = &candidates[i1];
        let b = &candidates[i2];

        let cost = |p: &UpstreamPeer| -> u128 {
            let act = u128::from(p.active_conns.load(Ordering::Relaxed) + 1);
            let w = u128::from(p.effective_weight(now_ms).max(1));
            match sub {
                RandomSubStrategy::LeastConn => (act * 1_000_000) / w,
                RandomSubStrategy::PeakEwma => {
                    let lat = u128::from(p.ewma_latency_us.load(Ordering::Relaxed).max(50));
                    (act * lat) / w
                }
            }
        };

        if cost(a) <= cost(b) {
            Arc::clone(a)
        } else {
            Arc::clone(b)
        }
    }

    /// Envoy / Finagle Peak-EWMA & NGINX+ `least_time` latency-aware selection.
    fn pick_peak_ewma(candidates: &[Arc<UpstreamPeer>], now_ms: u64) -> Arc<UpstreamPeer> {
        let mut best = &candidates[0];
        let score = |p: &UpstreamPeer| -> u128 {
            let act = u128::from(p.active_conns.load(Ordering::Relaxed) + 1);
            let lat = u128::from(p.ewma_latency_us.load(Ordering::Relaxed).max(50));
            let w = u128::from(p.effective_weight(now_ms).max(1));
            (act * lat) / w
        };
        let mut best_score = score(best);
        for peer in &candidates[1..] {
            let sc = score(peer);
            if sc < best_score {
                best = peer;
                best_score = sc;
            }
        }
        Arc::clone(best)
    }

    /// Record outcome of a proxied request/session for passive health, latency EWMA,
    /// response counters, and Envoy Outlier Detection.
    pub fn record_outcome(
        &self,
        peer: &UpstreamPeer,
        status: Option<u16>,
        latency: Duration,
        sent_bytes: u64,
        received_bytes: u64,
        transport_failed: bool,
    ) {
        let now_ms = now_epoch_ms();
        peer.sent_bytes.fetch_add(sent_bytes, Ordering::Relaxed);
        peer.received_bytes
            .fetch_add(received_bytes, Ordering::Relaxed);

        if let Some(code) = status {
            peer.observe_latency(latency.as_micros() as u64);
            peer.responses_total.fetch_add(1, Ordering::Relaxed);
            match code {
                100..=199 => {
                    peer.responses_1xx.fetch_add(1, Ordering::Relaxed);
                }
                200..=299 => {
                    peer.responses_2xx.fetch_add(1, Ordering::Relaxed);
                }
                300..=399 => {
                    peer.responses_3xx.fetch_add(1, Ordering::Relaxed);
                }
                400..=499 => {
                    peer.responses_4xx.fetch_add(1, Ordering::Relaxed);
                }
                500..=599 => {
                    peer.responses_5xx.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }

        let is_gateway_failure = transport_failed || matches!(status, Some(502..=504));
        let is_5xx = transport_failed || matches!(status, Some(500..=599));

        if transport_failed {
            self.on_passive_transport_failure(peer, now_ms);
        } else if matches!(status, Some(100..=499)) {
            peer.passive_fails.store(0, Ordering::Relaxed);
            peer.outlier_consecutive_5xx.store(0, Ordering::Relaxed);
            peer.outlier_consecutive_gw_fail.store(0, Ordering::Relaxed);
        }

        // Envoy Outlier Detection
        if is_5xx && self.outlier_detection.consecutive_5xx > 0 {
            let c5 = peer.outlier_consecutive_5xx.fetch_add(1, Ordering::Relaxed) + 1;
            let cgw = if is_gateway_failure {
                peer.outlier_consecutive_gw_fail
                    .fetch_add(1, Ordering::Relaxed)
                    + 1
            } else {
                0
            };

            let trigger_5xx = c5 >= self.outlier_detection.consecutive_5xx;
            let trigger_gw = self.outlier_detection.consecutive_gateway_failure > 0
                && cgw >= self.outlier_detection.consecutive_gateway_failure;

            if trigger_5xx || trigger_gw {
                self.try_eject_outlier(peer, now_ms);
            }
        }
    }

    fn on_passive_transport_failure(&self, peer: &UpstreamPeer, now_ms: u64) {
        peer.fails_total.fetch_add(1, Ordering::Relaxed);
        let max_f = peer.max_fails.load(Ordering::Relaxed);
        if max_f == 0 {
            return;
        }
        let fails = peer.passive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= max_f {
            peer.passive_fails.store(0, Ordering::Relaxed);
            let timeout_ms = peer.fail_timeout_ms.load(Ordering::Relaxed);
            peer.passive_unhealthy_until_ms
                .store(now_ms + timeout_ms, Ordering::Relaxed);
            peer.recovered_at_ms
                .store(now_ms + timeout_ms, Ordering::Relaxed);
            peer.unavail_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn try_eject_outlier(&self, peer: &UpstreamPeer, now_ms: u64) {
        let peers = self.peers.read();
        let total = peers.len().max(1);
        let currently_ejected = peers
            .iter()
            .filter(|p| now_ms < p.outlier_ejected_until_ms.load(Ordering::Relaxed))
            .count();
        drop(peers);

        let next_pct = (((currently_ejected + 1) * 100) / total) as u32;
        if next_pct > self.outlier_detection.max_ejection_percent {
            return;
        }

        peer.outlier_consecutive_5xx.store(0, Ordering::Relaxed);
        peer.outlier_consecutive_gw_fail.store(0, Ordering::Relaxed);
        let mult = peer.outlier_ejection_count.fetch_add(1, Ordering::Relaxed) + 1;
        let base_ms = self.outlier_detection.base_ejection_time.as_millis() as u64;
        let max_ms = self.outlier_detection.max_ejection_time.as_millis() as u64;
        let eject_ms = base_ms
            .saturating_mul(u64::from(mult))
            .min(max_ms.max(base_ms));

        peer.outlier_ejected_until_ms
            .store(now_ms + eject_ms, Ordering::Relaxed);
        peer.recovered_at_ms
            .store(now_ms + eject_ms, Ordering::Relaxed);
        peer.outlier_ejections_total.fetch_add(1, Ordering::Relaxed);
    }

    // --- NGINX Plus Dynamic Upstream Management API ---

    /// Dynamically add a new backend server to this cluster (NGINX+ `POST /api/9/http/upstreams/{name}/servers`).
    pub fn add_dynamic_peer(&self, cfg: UpstreamServerConfig) -> PeerSnapshot {
        let id = self.next_peer_id.fetch_add(1, Ordering::Relaxed);
        let mandatory = self.health_check.enabled && self.health_check.mandatory;
        let peer = Arc::new(UpstreamPeer::from_config(id, &cfg, mandatory));
        let snap = peer.snapshot(now_epoch_ms());

        {
            let mut peers = self.peers.write();
            peers.push(peer);
            *self.ring.write() = KetamaRing::build(&peers);
        }
        self.persist_state();
        snap
    }

    /// Dynamically modify an existing backend server (NGINX+ `PATCH /api/9/http/upstreams/{name}/servers/{id}`).
    pub fn patch_dynamic_peer(&self, id: u64, patch: PeerPatch) -> Result<Option<PeerSnapshot>> {
        let now_ms = now_epoch_ms();
        let peers = self.peers.read();
        let Some(peer) = peers.iter().find(|p| p.id == id) else {
            return Ok(None);
        };

        let mut rebuild_ring = false;
        if let Some(w) = patch.weight {
            peer.weight.store(w.max(1), Ordering::Relaxed);
            rebuild_ring = true;
        }
        if let Some(mc) = patch.max_conns {
            peer.max_conns.store(mc, Ordering::Relaxed);
        }
        if let Some(mf) = patch.max_fails {
            peer.max_fails.store(mf, Ordering::Relaxed);
        }
        if let Some(ref ft) = patch.fail_timeout {
            let dur = parse_duration(ft)?;
            peer.fail_timeout_ms
                .store(dur.as_millis() as u64, Ordering::Relaxed);
        }
        if let Some(ref ss) = patch.slow_start {
            let dur = parse_duration(ss)?;
            peer.slow_start_ms
                .store(dur.as_millis() as u64, Ordering::Relaxed);
        }
        if let Some(b) = patch.backup {
            peer.backup.store(b, Ordering::Relaxed);
            rebuild_ring = true;
        }
        if let Some(dr) = patch.drain {
            peer.draining.store(dr, Ordering::Relaxed);
        }
        if let Some(dn) = patch.down {
            let was_down = peer.admin_down.swap(dn, Ordering::Relaxed);
            if dn && !was_down {
                peer.downstart_ms.store(now_ms, Ordering::Relaxed);
            } else if !dn && was_down {
                let start = peer.downstart_ms.swap(0, Ordering::Relaxed);
                if start > 0 {
                    peer.downtime_accum_ms
                        .fetch_add(now_ms.saturating_sub(start), Ordering::Relaxed);
                }
                peer.recovered_at_ms.store(now_ms, Ordering::Relaxed);
            }
        }

        let snap = peer.snapshot(now_ms);
        if rebuild_ring {
            *self.ring.write() = KetamaRing::build(&peers);
        }
        drop(peers);
        self.persist_state();
        Ok(Some(snap))
    }

    /// Dynamically remove a backend server (NGINX+ `DELETE /api/9/http/upstreams/{name}/servers/{id}`).
    pub fn remove_dynamic_peer(&self, id: u64) -> bool {
        let mut peers = self.peers.write();
        let before = peers.len();
        peers.retain(|p| p.id != id);
        let removed = peers.len() < before;
        if removed {
            *self.ring.write() = KetamaRing::build(&peers);
            drop(peers);
            self.persist_state();
        }
        removed
    }

    /// Replace endpoints dynamically (used by Envoy file-based EDS / xDS dynamic discovery).
    pub fn sync_endpoints(&self, endpoints: Vec<UpstreamServerConfig>) {
        let mandatory = self.health_check.enabled && self.health_check.mandatory;
        let mut new_peers = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let id = self.next_peer_id.fetch_add(1, Ordering::Relaxed);
            new_peers.push(Arc::new(UpstreamPeer::from_config(id, &ep, mandatory)));
        }
        let new_ring = KetamaRing::build(&new_peers);
        *self.peers.write() = new_peers;
        *self.ring.write() = new_ring;
        self.persist_state();
    }

    /// Snapshot matching Angie `/status/http/upstreams/{name}` and NGINX Plus `/api/9/http/upstreams/{name}`.
    pub fn snapshot(&self) -> ClusterSnapshot {
        let now_ms = now_epoch_ms();
        let peers = self
            .peers
            .read()
            .iter()
            .map(|p| p.snapshot(now_ms))
            .collect();
        ClusterSnapshot {
            peers,
            keepalive: self.keepalive_idle_pool,
            zombies: 0,
            zone: self.zone_name.clone().unwrap_or_else(|| self.name.clone()),
            queue: ClusterQueueSnapshot {
                size: self.cb_pending_reqs.load(Ordering::Relaxed),
                max_size: self.queue_max,
                overflows: self.queue_overflow_total.load(Ordering::Relaxed),
            },
            circuit_breaker: ClusterCircuitBreakerSnapshot {
                in_flight_connections: self.cb_in_flight_conns.load(Ordering::Relaxed),
                max_connections: self.circuit_breaker.max_connections,
                in_flight_requests: self.cb_in_flight_reqs.load(Ordering::Relaxed),
                max_requests: self.circuit_breaker.max_requests,
                active_retries: self.cb_active_retries.load(Ordering::Relaxed),
                max_retries: self.circuit_breaker.max_retries,
                overflows: self.cb_overflow_total.load(Ordering::Relaxed),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterSnapshot {
    pub peers: Vec<PeerSnapshot>,
    pub keepalive: usize,
    pub zombies: usize,
    pub zone: String,
    pub queue: ClusterQueueSnapshot,
    pub circuit_breaker: ClusterCircuitBreakerSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterQueueSnapshot {
    pub size: u64,
    pub max_size: usize,
    pub overflows: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterCircuitBreakerSnapshot {
    pub in_flight_connections: u64,
    pub max_connections: u64,
    pub in_flight_requests: u64,
    pub max_requests: u64,
    pub active_retries: u64,
    pub max_retries: u64,
    pub overflows: u64,
}
