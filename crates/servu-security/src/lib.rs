//! Security & traffic shaping engine: lock-free/sharded GCRA rate limiting (`limit_req`),
//! concurrency limits (`limit_conn`), CIDR ACLs (`allow`/`deny`), Basic Auth (`htpasswd`),
//! NGINX Plus JWT verification (`HS256`/`HS384`/`HS512`), HAProxy stick tables, and Edge WAF.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::RandomState;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use servu_config::{LimitConnZoneConfig, LimitReqZoneConfig, StickTableConfig};
use servu_core::telemetry::{LimitConnZoneStats, LimitReqZoneStats, TelemetryRegistry};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha384, Sha512};

/// Decision returned by the GCRA rate limiter (`limit_req`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Delayed(Duration),
    Rejected,
}

/// GCRA (Generic Cell Rate Algorithm) rate limit zone (`limit_req_zone`).
#[derive(Debug)]
pub struct RateLimitZone {
    pub config: LimitReqZoneConfig,
    pub stats: Arc<LimitReqZoneStats>,
    origin: Instant,
    emission_interval_ns: u64,
    max_entries: usize,
    /// Per-key Theoretical Arrival Time (`TAT`) in nanoseconds since `self.origin`.
    tats: DashMap<String, AtomicU64, RandomState>,
}

impl RateLimitZone {
    pub fn new(config: LimitReqZoneConfig, stats: Arc<LimitReqZoneStats>) -> Arc<Self> {
        let interval_ns =
            ((1_000_000_000.0 / config.rate_per_sec.max(0.001)).round() as u64).max(1);
        let max_entries = ((config.max_size_bytes / 128) as usize).clamp(4_096, 1_000_000);
        Arc::new(Self {
            config,
            stats,
            origin: Instant::now(),
            emission_interval_ns: interval_ns,
            max_entries,
            tats: DashMap::default(),
        })
    }

    /// Evaluate a request against GCRA with `burst` and `nodelay` / `dry_run`.
    pub fn check(&self, key: &str, burst: u32, nodelay: bool, dry_run: bool) -> RateLimitDecision {
        let now_ns = self.origin.elapsed().as_nanos() as u64;
        let t = self.emission_interval_ns;
        let burst_allowance_ns = u64::from(burst).saturating_mul(t);

        // Fast path: existing key under shared read lock (zero heap allocation)
        if let Some(existing) = self.tats.get(key) {
            return self.update_tat(
                existing.value(),
                now_ns,
                t,
                burst_allowance_ns,
                nodelay,
                dry_run,
            );
        }

        if self.tats.len() >= self.max_entries {
            let stale: Vec<String> = self
                .tats
                .iter()
                .filter(|e| e.value().load(Ordering::Relaxed) <= now_ns)
                .take(128)
                .map(|e| e.key().clone())
                .collect();
            let mut evicted = 0_usize;
            for k in stale {
                if self.tats.remove(&k).is_some() {
                    evicted += 1;
                }
            }
            if evicted == 0 && self.tats.len() >= self.max_entries {
                // Hard cap: evict oldest-looking sampled key so unique-key floods cannot OOM.
                if let Some(victim) = self
                    .tats
                    .iter()
                    .take(32)
                    .min_by_key(|e| e.value().load(Ordering::Relaxed))
                    .map(|e| e.key().clone())
                {
                    self.tats.remove(&victim);
                }
            }
        }

        let entry = self
            .tats
            .entry(key.to_owned())
            .or_insert_with(|| AtomicU64::new(0));
        self.update_tat(
            entry.value(),
            now_ns,
            t,
            burst_allowance_ns,
            nodelay,
            dry_run,
        )
    }

    #[inline]
    fn update_tat(
        &self,
        tat_atom: &AtomicU64,
        now_ns: u64,
        t: u64,
        burst_allowance_ns: u64,
        nodelay: bool,
        dry_run: bool,
    ) -> RateLimitDecision {
        let mut prev_tat = tat_atom.load(Ordering::Relaxed);
        loop {
            let base_tat = prev_tat.max(now_ns);
            let new_tat = base_tat.saturating_add(t);
            let wait_ns = base_tat.saturating_sub(now_ns);

            if wait_ns > burst_allowance_ns {
                if dry_run {
                    self.stats.rejected_dry_run.fetch_add(1, Ordering::Relaxed);
                    return RateLimitDecision::Allowed;
                }
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return RateLimitDecision::Rejected;
            }

            match tat_atom.compare_exchange_weak(
                prev_tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if wait_ns == 0 || nodelay {
                        self.stats.passed.fetch_add(1, Ordering::Relaxed);
                        return RateLimitDecision::Allowed;
                    }
                    if dry_run {
                        self.stats.delayed_dry_run.fetch_add(1, Ordering::Relaxed);
                        return RateLimitDecision::Allowed;
                    }
                    self.stats.delayed.fetch_add(1, Ordering::Relaxed);
                    return RateLimitDecision::Delayed(Duration::from_nanos(wait_ns));
                }
                Err(actual) => prev_tat = actual,
            }
        }
    }
}

/// Sharded concurrency limit zone (`limit_conn_zone`).
#[derive(Debug)]
pub struct ConnLimitZone {
    pub config: LimitConnZoneConfig,
    pub stats: Arc<LimitConnZoneStats>,
    max_entries: usize,
    counts: DashMap<String, Arc<AtomicU64>, RandomState>,
}

/// RAII guard releasing an active `limit_conn` slot on drop.
#[derive(Debug)]
pub struct ConnLimitGuard {
    counter: Option<Arc<AtomicU64>>,
}

impl Drop for ConnLimitGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.counter {
            c.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl ConnLimitZone {
    pub fn new(config: LimitConnZoneConfig, stats: Arc<LimitConnZoneStats>) -> Arc<Self> {
        let max_entries = ((config.max_size_bytes / 128) as usize).clamp(4_096, 1_000_000);
        Arc::new(Self {
            config,
            stats,
            max_entries,
            counts: DashMap::default(),
        })
    }

    pub fn try_acquire(&self, key: &str, max_conns: u32, dry_run: bool) -> Option<ConnLimitGuard> {
        let counter = if let Some(existing) = self.counts.get(key) {
            Arc::clone(existing.value())
        } else {
            if self.counts.len() >= self.max_entries {
                let idle: Vec<String> = self
                    .counts
                    .iter()
                    .filter(|e| {
                        e.value().load(Ordering::Acquire) == 0 && Arc::strong_count(e.value()) == 1
                    })
                    .take(128)
                    .map(|e| e.key().clone())
                    .collect();
                let mut evicted = 0_usize;
                for k in idle {
                    if self
                        .counts
                        .remove_if(&k, |_, v| {
                            v.load(Ordering::Acquire) == 0 && Arc::strong_count(v) == 1
                        })
                        .is_some()
                    {
                        evicted += 1;
                    }
                }
                if evicted == 0 && self.counts.len() >= self.max_entries {
                    if dry_run {
                        self.stats.rejected_dry_run.fetch_add(1, Ordering::Relaxed);
                        return Some(ConnLimitGuard { counter: None });
                    }
                    self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            Arc::clone(
                self.counts
                    .entry(key.to_owned())
                    .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                    .value(),
            )
        };
        let cur = counter.fetch_add(1, Ordering::AcqRel) + 1;
        if cur > u64::from(max_conns) {
            counter.fetch_sub(1, Ordering::AcqRel);
            if dry_run {
                self.stats.rejected_dry_run.fetch_add(1, Ordering::Relaxed);
                return Some(ConnLimitGuard { counter: None });
            }
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.stats.passed.fetch_add(1, Ordering::Relaxed);
        Some(ConnLimitGuard {
            counter: Some(counter),
        })
    }
}

/// HAProxy-compatible Stick Table entry (`stick_table` / `stick_on`).
#[derive(Debug, Default)]
pub struct StickEntry {
    pub total_requests: AtomicU64,
    pub http_errors: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub last_seen_epoch_ms: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StickEntrySnapshot {
    pub key: String,
    pub total_requests: u64,
    pub http_errors: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub last_seen_epoch_ms: u64,
}

#[derive(Debug)]
pub struct StickTable {
    pub config: StickTableConfig,
    entries: DashMap<String, Arc<StickEntry>, RandomState>,
}

impl StickTable {
    pub fn new(config: StickTableConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            entries: DashMap::default(),
        })
    }

    pub fn record(&self, key: &str, status: u16, req_bytes: u64, resp_bytes: u64) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis() as u64;
        let item = if let Some(existing) = self.entries.get(key) {
            Arc::clone(existing.value())
        } else {
            if self.entries.len() >= self.config.max_entries {
                let expire_ms = self.config.expire.as_millis() as u64;
                let expired: Vec<String> = self
                    .entries
                    .iter()
                    .filter(|e| {
                        expire_ms > 0
                            && now_ms.saturating_sub(
                                e.value().last_seen_epoch_ms.load(Ordering::Relaxed),
                            ) >= expire_ms
                    })
                    .take(64)
                    .map(|e| e.key().clone())
                    .collect();
                let mut evicted = 0_usize;
                for k in expired {
                    if self.entries.remove(&k).is_some() {
                        evicted += 1;
                    }
                }
                if evicted == 0
                    && let Some(oldest) = self
                        .entries
                        .iter()
                        .take(32)
                        .min_by_key(|e| e.value().last_seen_epoch_ms.load(Ordering::Relaxed))
                        .map(|e| e.key().clone())
                {
                    self.entries.remove(&oldest);
                }
            }
            Arc::clone(
                self.entries
                    .entry(key.to_owned())
                    .or_insert_with(|| Arc::new(StickEntry::default()))
                    .value(),
            )
        };
        item.total_requests.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            item.http_errors.fetch_add(1, Ordering::Relaxed);
        }
        item.bytes_in.fetch_add(req_bytes, Ordering::Relaxed);
        item.bytes_out.fetch_add(resp_bytes, Ordering::Relaxed);
        item.last_seen_epoch_ms.store(now_ms, Ordering::Relaxed);
    }

    pub fn dump(&self) -> Vec<StickEntrySnapshot> {
        self.entries
            .iter()
            .take(500)
            .map(|e| StickEntrySnapshot {
                key: e.key().clone(),
                total_requests: e.value().total_requests.load(Ordering::Relaxed),
                http_errors: e.value().http_errors.load(Ordering::Relaxed),
                bytes_in: e.value().bytes_in.load(Ordering::Relaxed),
                bytes_out: e.value().bytes_out.load(Ordering::Relaxed),
                last_seen_epoch_ms: e.value().last_seen_epoch_ms.load(Ordering::Relaxed),
            })
            .collect()
    }
}

/// Verify HTTP `Authorization: Basic <b64>` against an `htpasswd` file (`{SHA}`, `{SHA256}`, or `{PLAIN}`).
/// Unrecognized hash formats (such as `$2y$` bcrypt or `$apr1$`) are rejected rather than falling back to plaintext.
pub fn verify_basic_auth(auth_header: Option<&str>, user_file: &Path) -> bool {
    let Some(hdr) = auth_header else {
        return false;
    };
    let Some((scheme, b64)) = hdr.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded_bytes) = B64_STD.decode(b64.trim()) else {
        return false;
    };
    let Ok(creds) = String::from_utf8(decoded_bytes) else {
        return false;
    };
    let Some((user, password)) = creds.split_once(':') else {
        return false;
    };
    let Ok(file_content) = fs::read_to_string(user_file) else {
        return false;
    };

    for line in file_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((u, stored_hash)) = trimmed.split_once(':') else {
            continue;
        };
        if u != user {
            continue;
        }
        if let Some(expected_b64) = stored_hash.strip_prefix("{SHA}") {
            let mut sha = Sha1::new();
            sha.update(password.as_bytes());
            let actual_b64 = B64_STD.encode(sha.finalize());
            return constant_time_eq(actual_b64.as_bytes(), expected_b64.as_bytes());
        } else if let Some(expected_hex) = stored_hash.strip_prefix("{SHA256}") {
            let mut sha = Sha256::new();
            sha.update(password.as_bytes());
            let actual_hex = servu_core::variables::hex_encode(&sha.finalize());
            let expected_lower = expected_hex.to_ascii_lowercase();
            return constant_time_eq(actual_hex.as_bytes(), expected_lower.as_bytes());
        } else if let Some(plain) = stored_hash.strip_prefix("{PLAIN}") {
            return constant_time_eq(password.as_bytes(), plain.as_bytes());
        } else {
            // Reject unrecognized hash schemes instead of comparing raw hash text as plaintext.
            return false;
        }
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
}

/// Verified JWT claims extracted by NGINX Plus `auth_jwt`.
#[derive(Debug, Clone, Default)]
pub struct VerifiedJwtClaims {
    pub sub: Option<String>,
    pub iss: Option<String>,
    pub raw_claims: HashMap<String, serde_json::Value>,
}

/// Verify an RFC 7519 `Bearer <jwt>` token using `HS256`, `HS384`, or `HS512` and check `exp`/`nbf`.
pub fn verify_jwt_bearer(auth_header: Option<&str>, secret: &[u8]) -> Option<VerifiedJwtClaims> {
    if secret.is_empty() {
        return None;
    }
    let hdr = auth_header?;
    let (scheme, token) = hdr.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();

    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let header_bytes = B64_URL.decode(header_b64).ok()?;
    let jwt_hdr: JwtHeader = serde_json::from_slice(&header_bytes).ok()?;
    let sig_bytes = B64_URL.decode(sig_b64).ok()?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let sig_ok = match jwt_hdr.alg.as_str() {
        "HS256" => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&sig_bytes).is_ok()
        }
        "HS384" => {
            let mut mac = Hmac::<Sha384>::new_from_slice(secret).ok()?;
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&sig_bytes).is_ok()
        }
        "HS512" => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret).ok()?;
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&sig_bytes).is_ok()
        }
        _ => false,
    };
    if !sig_ok {
        return None;
    }

    let payload_bytes = B64_URL.decode(payload_b64).ok()?;
    let raw_claims: HashMap<String, serde_json::Value> =
        serde_json::from_slice(&payload_bytes).ok()?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs_f64();

    if let Some(exp_val) = raw_claims.get("exp") {
        let exp = exp_val.as_f64().filter(|v| v.is_finite())?;
        if now_secs >= exp {
            return None;
        }
    }
    if let Some(nbf_val) = raw_claims.get("nbf") {
        let nbf = nbf_val.as_f64().filter(|v| v.is_finite())?;
        if now_secs < nbf {
            return None;
        }
    }

    let sub = raw_claims
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let iss = raw_claims
        .get("iss")
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    Some(VerifiedJwtClaims {
        sub,
        iss,
        raw_claims,
    })
}

/// Pre-compiled Edge WAF signature engine (`waf on;`).
#[derive(Debug)]
pub struct EdgeWaf {
    signatures: Option<RegexSet>,
    rule_names: Vec<&'static str>,
}

impl Default for EdgeWaf {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeWaf {
    pub fn new() -> Self {
        let patterns = [
            r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)",
            r"(?i)(union\s+all\s+select|union\s+select|\bor\s+1=1\b|information_schema\.tables)",
            r"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=)",
            r"(?i)(\$\{jndi:(ldap|rmi|dns|iiop)://)",
            r"(?i)(/etc/passwd|/etc/shadow|cmd\.exe|/bin/sh\b)",
        ];
        let rule_names = vec![
            "path-traversal",
            "sql-injection",
            "cross-site-scripting",
            "log4shell-jndi",
            "os-command-probe",
        ];
        // Static patterns are covered by unit tests; keep construction panic-free in production.
        let signatures = RegexSet::new(patterns).ok();
        Self {
            signatures,
            rule_names,
        }
    }

    /// Inspect request URI, query string (including URL-decoded forms), and user-agent.
    /// Returns matched rule name if malicious.
    #[inline]
    pub fn inspect(&self, uri_and_query: &str, user_agent: Option<&str>) -> Option<&'static str> {
        let signatures = self.signatures.as_ref()?;
        if let Some(idx) = signatures.matches(uri_and_query).into_iter().next() {
            return Some(self.rule_names[idx]);
        }
        if uri_and_query.contains('%') {
            let dec1 = percent_encoding::percent_decode_str(uri_and_query).decode_utf8_lossy();
            if let Some(idx) = signatures.matches(dec1.as_ref()).into_iter().next() {
                return Some(self.rule_names[idx]);
            }
            if dec1.contains('%') {
                let dec2 = percent_encoding::percent_decode_str(dec1.as_ref()).decode_utf8_lossy();
                if let Some(idx) = signatures.matches(dec2.as_ref()).into_iter().next() {
                    return Some(self.rule_names[idx]);
                }
            }
        }
        if let Some(ua) = user_agent
            && let Some(idx) = signatures.matches(ua).into_iter().next()
        {
            return Some(self.rule_names[idx]);
        }
        None
    }
}

/// Unified security state manager shared across HTTP and Stream proxies.
#[derive(Debug)]
pub struct SecurityManager {
    pub rate_zones: DashMap<String, Arc<RateLimitZone>, RandomState>,
    pub conn_zones: DashMap<String, Arc<ConnLimitZone>, RandomState>,
    pub stick_tables: DashMap<String, Arc<StickTable>, RandomState>,
    pub waf: EdgeWaf,
}

impl SecurityManager {
    pub fn from_configs(
        rate_cfgs: &HashMap<String, LimitReqZoneConfig>,
        conn_cfgs: &HashMap<String, LimitConnZoneConfig>,
        stick_cfgs: &HashMap<String, StickTableConfig>,
        telemetry: &TelemetryRegistry,
    ) -> Arc<Self> {
        let rate_zones = DashMap::default();
        for (name, cfg) in rate_cfgs {
            let stats = telemetry.limit_req_zone(name);
            rate_zones.insert(name.clone(), RateLimitZone::new(cfg.clone(), stats));
        }

        let conn_zones = DashMap::default();
        for (name, cfg) in conn_cfgs {
            let stats = telemetry.limit_conn_zone(name);
            conn_zones.insert(name.clone(), ConnLimitZone::new(cfg.clone(), stats));
        }

        let stick_tables = DashMap::default();
        for (name, cfg) in stick_cfgs {
            stick_tables.insert(name.clone(), StickTable::new(cfg.clone()));
        }

        Arc::new(Self {
            rate_zones,
            conn_zones,
            stick_tables,
            waf: EdgeWaf::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcra_rate_limiter_enforces_burst_and_rejection() {
        let telemetry = TelemetryRegistry::new();
        let zone = RateLimitZone::new(
            LimitReqZoneConfig {
                name: "api".into(),
                key_template: "$remote_addr".into(),
                max_size_bytes: 1024 * 1024,
                rate_per_sec: 10.0, // 100ms interval
            },
            telemetry.limit_req_zone("api"),
        );

        // First request + burst of 2 with nodelay = 3 allowed immediately, 4th rejected
        assert_eq!(
            zone.check("1.2.3.4", 2, true, false),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            zone.check("1.2.3.4", 2, true, false),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            zone.check("1.2.3.4", 2, true, false),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            zone.check("1.2.3.4", 2, true, false),
            RateLimitDecision::Rejected
        );
    }

    #[test]
    fn jwt_hs256_verification_and_waf_detection() {
        let secret = b"super-secret-servu-key";
        let hdr = B64_URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = B64_URL.encode(r#"{"sub":"alice","iss":"servu","exp":4102444800}"#);
        let input = format!("{hdr}.{payload}");
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac");
        mac.update(input.as_bytes());
        let sig = B64_URL.encode(mac.finalize().into_bytes());
        let bearer = format!("Bearer {input}.{sig}");

        let claims = verify_jwt_bearer(Some(&bearer), secret).expect("valid jwt");
        assert_eq!(claims.sub.as_deref(), Some("alice"));
        assert!(verify_jwt_bearer(Some(&bearer), b"wrong-secret").is_none());

        let waf = EdgeWaf::new();
        assert_eq!(waf.inspect("/api/v1/items?id=42", None), None);
        assert_eq!(waf.inspect("/search?q=for%201=1", None), None);
        assert_eq!(
            waf.inspect("/download?file=../../etc/passwd", None),
            Some("path-traversal")
        );
        assert_eq!(
            waf.inspect("/search?q=%3cscript%3ealert(1)%3c/script%3e", None),
            Some("cross-site-scripting")
        );
        assert_eq!(
            waf.inspect("/search?q=%252e%252e%252fetc/passwd", None),
            Some("path-traversal")
        );

        // JWT rejects empty secret and expired float exp
        assert!(verify_jwt_bearer(Some(&bearer), b"").is_none());
        let exp_float_payload = B64_URL.encode(r#"{"sub":"alice","exp":1000.5}"#);
        let exp_input = format!("{hdr}.{exp_float_payload}");
        let mut mac2 = Hmac::<Sha256>::new_from_slice(secret).expect("hmac");
        mac2.update(exp_input.as_bytes());
        let exp_sig = B64_URL.encode(mac2.finalize().into_bytes());
        assert!(
            verify_jwt_bearer(Some(&format!("BEARER {exp_input}.{exp_sig}")), secret).is_none()
        );
    }

    #[test]
    fn basic_auth_rejects_unknown_hash_schemes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let htpasswd = dir.path().join("htpasswd");
        let mut sha = Sha256::new();
        sha.update(b"s3cr3t");
        let sha256_hex = servu_core::variables::hex_encode(&sha.finalize());
        fs::write(
            &htpasswd,
            format!("alice:{{SHA256}}{sha256_hex}\nbob:$2y$10$abcdef1234567890\n"),
        )
        .expect("write htpasswd");

        let ok_hdr = format!("BASIC {}", B64_STD.encode("alice:s3cr3t"));
        assert!(verify_basic_auth(Some(&ok_hdr), &htpasswd));

        // Unknown bcrypt hash must NOT match raw hash text as plaintext!
        let bypass_hdr = format!("Basic {}", B64_STD.encode("bob:$2y$10$abcdef1234567890"));
        assert!(!verify_basic_auth(Some(&bypass_hdr), &htpasswd));
    }
}
