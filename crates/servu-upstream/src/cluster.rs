//! Upstream cluster load balancer implementing all 7+ algorithms, Ketama consistent hash ring
//! with bounded load, surge queue, Envoy circuit breakers & outlier detection, sticky affinity,
//! and NGINX Plus / Angie dynamic state persistence.

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ahash::RandomState;
use crossbeam_utils::CachePadded;
use dashmap::DashMap;
use md5::{Digest, Md5};
use parking_lot::{Mutex, RwLock};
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
    learned_sessions: DashMap<String, (u64, u64), RandomState>, // (peer_id, expires_ms)
    wrr_lock: Mutex<()>,
    outlier_lock: Mutex<()>,
    tie_break_cursor: AtomicUsize,
    state_write_seq: AtomicU64,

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
            wrr_lock: Mutex::new(()),
            outlier_lock: Mutex::new(()),
            tie_break_cursor: AtomicUsize::new(0),
            state_write_seq: AtomicU64::new(0),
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
            let Ok(json) = serde_json::to_string_pretty(&list) else {
                return;
            };
            let target = path.clone();
            let seq = self.state_write_seq.fetch_add(1, Ordering::Relaxed);
            let write_fn = move || {
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let tmp = target.with_extension(format!("state.tmp.{seq}"));
                if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, &target).is_err() {
                    let _ = fs::remove_file(&tmp);
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(write_fn);
            } else {
                write_fn();
            }
        }
    }

    pub fn peers_snapshot_list(&self) -> Vec<Arc<UpstreamPeer>> {
        self.peers.read().clone()
    }

    /// Carry over non-expired learned sessions across `SIGHUP` reload.
    pub fn carry_over_learned_sessions_from(&self, old: &Self) {
        let now_ms = now_epoch_ms();
        let old_peers = old.peers.read();
        let new_peers = self.peers.read();
        for entry in old.learned_sessions.iter() {
            let (old_id, expires_ms) = *entry.value();
            if expires_ms != 0 && now_ms >= expires_ms {
                continue;
            }
            if let Some(old_addr) = old_peers
                .iter()
                .find(|p| p.id == old_id)
                .map(|p| &p.address)
                && let Some(new_peer) = new_peers.iter().find(|p| &p.address == old_addr)
            {
                self.learned_sessions
                    .insert(entry.key().clone(), (new_peer.id, expires_ms));
            }
        }
    }

    /// Acquire a healthy, non-saturated peer (respecting circuit breakers and optional surge queue).
    pub async fn acquire_peer(self: &Arc<Self>, input: SelectionInput<'_>) -> Result<PeerLease> {
        // 1. Fast-path immediate selection (atomically enforces circuit breaker + max_conns)
        match self.try_select_once(&input) {
            Ok(Some(lease)) => return Ok(lease),
            Err(e) => return Err(e),
            Ok(None) => {}
        }

        // 2. Surge queue if configured (`queue <max> timeout=<dur>`)
        if self.queue_max > 0 {
            let max_pending =
                (self.queue_max as u64).min(self.circuit_breaker.max_pending_requests);
            let reserved = self
                .cb_pending_reqs
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                    if cur < max_pending {
                        Some(cur + 1)
                    } else {
                        None
                    }
                })
                .is_ok();
            if !reserved {
                self.queue_overflow_total.fetch_add(1, Ordering::Relaxed);
                return Err(ServuError::Upstream {
                    upstream: self.name.clone(),
                    message: "upstream surge queue full".into(),
                });
            }

            // RAII drop guard guarantees `cb_pending_reqs` decrements even if this future is cancelled.
            struct PendingGuard<'a>(&'a UpstreamCluster);
            impl Drop for PendingGuard<'_> {
                fn drop(&mut self) {
                    self.0.cb_pending_reqs.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _pending_guard = PendingGuard(self);

            let deadline = tokio::time::Instant::now() + self.queue_timeout;
            loop {
                let notified = self.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                match self.try_select_once(&input) {
                    Ok(Some(lease)) => return Ok(lease),
                    Err(e) => return Err(e),
                    Ok(None) => {}
                }

                let now = tokio::time::Instant::now();
                if now >= deadline {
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
        let max_retries = self.circuit_breaker.max_retries;
        let ok = self
            .cb_active_retries
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                if cur < max_retries {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .is_ok();
        if !ok {
            self.cb_overflow_total.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub fn release_retry_slot(&self) {
        self.cb_active_retries.fetch_sub(1, Ordering::AcqRel);
    }

    fn try_reserve_cb(&self) -> bool {
        let max_conns = self.circuit_breaker.max_connections;
        let max_reqs = self.circuit_breaker.max_requests;
        let ok_conn = self
            .cb_in_flight_conns
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |c| {
                if c < max_conns { Some(c + 1) } else { None }
            })
            .is_ok();
        if !ok_conn {
            self.cb_overflow_total.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let ok_req = self
            .cb_in_flight_reqs
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |r| {
                if r < max_reqs { Some(r + 1) } else { None }
            })
            .is_ok();
        if !ok_req {
            self.cb_in_flight_conns.fetch_sub(1, Ordering::AcqRel);
            self.cb_overflow_total.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn release_cb(&self) {
        self.cb_in_flight_conns.fetch_sub(1, Ordering::AcqRel);
        self.cb_in_flight_reqs.fetch_sub(1, Ordering::AcqRel);
    }

    fn try_reserve_peer_conn(peer: &UpstreamPeer) -> bool {
        let max_c = peer.max_conns.load(Ordering::Relaxed) as u64;
        if max_c == 0 {
            peer.active_conns.fetch_add(1, Ordering::AcqRel);
            return true;
        }
        peer.active_conns
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                if cur < max_c { Some(cur + 1) } else { None }
            })
            .is_ok()
    }

    fn try_select_once(self: &Arc<Self>, input: &SelectionInput<'_>) -> Result<Option<PeerLease>> {
        if !self.try_reserve_cb() {
            return Err(ServuError::CircuitBreakerOpen(self.name.clone()));
        }

        let now_ms = now_epoch_ms();
        let peers_guard = self.peers.read();
        if peers_guard.is_empty() {
            drop(peers_guard);
            self.release_cb();
            return Ok(None);
        }

        // 1. Check Sticky Session affinity first (draining peers still serve pinned sticky clients!)
        if let Some(token) = input.sticky_token
            && !token.is_empty()
            && let Some(peer) =
                self.find_sticky_peer(&peers_guard, token, now_ms, input.excluded_peer_ids)
            && Self::try_reserve_peer_conn(&peer)
        {
            drop(peers_guard);
            return Ok(Some(self.finalize_reserved_lease(peer, false)));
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

        let mut candidates = if !primaries.is_empty() {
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

        while !candidates.is_empty() {
            let Some(chosen) = self.pick_from_candidates(&candidates, input, now_ms) else {
                break;
            };
            if Self::try_reserve_peer_conn(&chosen) {
                return Ok(Some(self.finalize_reserved_lease(chosen, true)));
            }
            let saturated_id = chosen.id;
            candidates.retain(|p| p.id != saturated_id);
        }

        self.release_cb();
        Ok(None)
    }

    fn find_sticky_peer(
        &self,
        peers: &[Arc<UpstreamPeer>],
        token: &str,
        now_ms: u64,
        excluded: &[u64],
    ) -> Option<Arc<UpstreamPeer>> {
        if let Some(StickyConfig::Learn { .. }) = self.sticky {
            let entry = self.learned_sessions.get(token).map(|r| *r.value());
            if let Some((peer_id, expires_ms)) = entry {
                if expires_ms != 0 && now_ms >= expires_ms {
                    self.learned_sessions.remove(token);
                    return None;
                }
                return peers
                    .iter()
                    .find(|p| {
                        p.id == peer_id
                            && !excluded.contains(&p.id)
                            && p.is_selectable(now_ms, true)
                    })
                    .cloned();
            }
            return None;
        }
        peers
            .iter()
            .find(|p| {
                p.route_token == token && !excluded.contains(&p.id) && p.is_selectable(now_ms, true)
            })
            .cloned()
    }

    fn finalize_reserved_lease(
        self: &Arc<Self>,
        peer: Arc<UpstreamPeer>,
        issue_cookie: bool,
    ) -> PeerLease {
        peer.selected_total.fetch_add(1, Ordering::Relaxed);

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
            if peer
                .route_token
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == b';')
            {
                return None;
            }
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

    /// Record a learned session ID (`sticky learn`) mapping to `peer_id` with configured TTL.
    pub fn record_learned_session(&self, session_token: String, peer_id: u64) {
        let now_ms = now_epoch_ms();
        let timeout_ms = match &self.sticky {
            Some(StickyConfig::Learn { timeout, .. }) => timeout.as_millis() as u64,
            _ => 600_000,
        };
        let expires_ms = if timeout_ms > 0 {
            now_ms.saturating_add(timeout_ms)
        } else {
            0
        };
        if self.learned_sessions.len() >= 65_536
            && !self.learned_sessions.contains_key(&session_token)
        {
            // Evict expired sessions first, otherwise evict one arbitrary entry
            let expired: Vec<String> = self
                .learned_sessions
                .iter()
                .filter(|e| {
                    let (_, exp) = *e.value();
                    exp != 0 && now_ms >= exp
                })
                .take(64)
                .map(|e| e.key().clone())
                .collect();
            if !expired.is_empty() {
                for k in expired {
                    self.learned_sessions.remove(&k);
                }
            } else if let Some(first) = self.learned_sessions.iter().next().map(|e| e.key().clone())
            {
                self.learned_sessions.remove(&first);
            }
        }
        self.learned_sessions
            .insert(session_token, (peer_id, expires_ms));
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
            LoadBalanceMethod::RoundRobin => Some(self.pick_smooth_wrr(candidates, now_ms)),
            LoadBalanceMethod::LeastConn => Some(self.pick_least_conn(candidates, now_ms)),
            LoadBalanceMethod::IpHash => {
                Some(self.pick_ip_hash(candidates, input.client_ip, now_ms))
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
    fn pick_smooth_wrr(&self, candidates: &[Arc<UpstreamPeer>], now_ms: u64) -> Arc<UpstreamPeer> {
        let _guard = self.wrr_lock.lock();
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

    /// Weighted Least Active Connections (`active_conns / effective_weight`) with rotating tie-break.
    fn pick_least_conn(&self, candidates: &[Arc<UpstreamPeer>], now_ms: u64) -> Arc<UpstreamPeer> {
        let len = candidates.len();
        let start = self.tie_break_cursor.fetch_add(1, Ordering::Relaxed) % len;
        let mut best = &candidates[start];
        let mut best_active = u128::from(best.active_conns.load(Ordering::Relaxed));
        let mut best_weight = u128::from(best.effective_weight(now_ms));

        for offset in 1..len {
            let peer = &candidates[(start + offset) % len];
            let act = u128::from(peer.active_conns.load(Ordering::Relaxed));
            let w = u128::from(peer.effective_weight(now_ms));
            // Cross-multiply `act / w < best_active / best_weight` using u128 to prevent overflow
            let lhs = act * best_weight;
            let rhs = best_active * w;
            if lhs < rhs || (lhs == rhs && w > best_weight) {
                best = peer;
                best_active = act;
                best_weight = w;
            }
        }
        Arc::clone(best)
    }

    /// NGINX-compatible `/24` IPv4 & IPv6 multiplicative IP hash (`hash = (hash * 113 + octet) % 6271`).
    fn pick_ip_hash(
        &self,
        candidates: &[Arc<UpstreamPeer>],
        client_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Arc<UpstreamPeer> {
        let Some(ip) = client_ip else {
            return self.pick_smooth_wrr(candidates, now_ms);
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
            return self.pick_smooth_wrr(candidates, now_ms);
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
        let mut visited_ids: Vec<u64> = Vec::with_capacity(candidates.len());

        for offset in 0..len {
            let (_, peer_id) = ring.points[(start_idx + offset) % len];
            if visited_ids.contains(&peer_id) {
                continue;
            }
            visited_ids.push(peer_id);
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
            if visited_ids.len() >= candidates.len() && first_candidate_match.is_some() {
                break;
            }
        }

        first_candidate_match.unwrap_or_else(|| self.pick_least_conn(candidates, now_ms))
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
        if is_5xx {
            let trigger_5xx = if self.outlier_detection.consecutive_5xx > 0 {
                let c5 = peer.outlier_consecutive_5xx.fetch_add(1, Ordering::Relaxed) + 1;
                c5 >= self.outlier_detection.consecutive_5xx
            } else {
                false
            };
            let trigger_gw = if is_gateway_failure {
                let cgw = peer
                    .outlier_consecutive_gw_fail
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                self.outlier_detection.consecutive_gateway_failure > 0
                    && cgw >= self.outlier_detection.consecutive_gateway_failure
            } else {
                peer.outlier_consecutive_gw_fail.store(0, Ordering::Relaxed);
                false
            };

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
        let timeout_ms = peer.fail_timeout_ms.load(Ordering::Relaxed);
        let first_ms = peer.passive_first_fail_ms.load(Ordering::Relaxed);
        if first_ms == 0 || (timeout_ms > 0 && now_ms.saturating_sub(first_ms) > timeout_ms) {
            peer.passive_first_fail_ms.store(now_ms, Ordering::Relaxed);
            peer.passive_fails.store(0, Ordering::Relaxed);
        }
        let fails = peer.passive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= max_f {
            peer.passive_fails.store(0, Ordering::Relaxed);
            peer.passive_first_fail_ms.store(0, Ordering::Relaxed);
            peer.passive_unhealthy_until_ms
                .store(now_ms + timeout_ms, Ordering::Relaxed);
            peer.recovered_at_ms
                .store(now_ms + timeout_ms, Ordering::Relaxed);
            peer.unavail_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn try_eject_outlier(&self, peer: &UpstreamPeer, now_ms: u64) {
        let _guard = self.outlier_lock.lock();
        if now_ms < peer.outlier_ejected_until_ms.load(Ordering::Relaxed) {
            return;
        }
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
        {
            let mut peers = self.peers.write();
            *peers = new_peers;
            *self.ring.write() = new_ring;
        }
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
