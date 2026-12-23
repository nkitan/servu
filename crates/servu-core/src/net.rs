//! Unit parsers and CIDR network utilities shared across Servu crates.

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{Result, ServuError};

/// Access control rule (`allow` or `deny`) matching NGINX `ngx_http_access_module` semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRule {
    pub allow: bool,
    pub target: AccessTarget,
}

/// Target address specification for an `allow` or `deny` directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessTarget {
    All,
    Unix,
    Ip(IpAddr),
    Net(IpNet),
}

impl AccessTarget {
    /// Parse an NGINX `allow`/`deny` argument (`all`, `unix:`, single IP, or CIDR network).
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        if trimmed.eq_ignore_ascii_case("unix:") {
            return Ok(Self::Unix);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            return Ok(Self::Net(net));
        }
        Err(format!("invalid IP/CIDR target '{trimmed}'"))
    }

    /// Check whether `addr` matches this rule target.
    #[inline]
    pub fn matches(&self, addr: IpAddr) -> bool {
        match self {
            Self::All => true,
            Self::Unix => false,
            Self::Ip(expected) => normalize_ip(addr) == normalize_ip(*expected),
            Self::Net(net) => {
                if net.contains(&addr) || net.contains(&normalize_ip(addr)) {
                    return true;
                }
                // Match IPv4 clients against IPv4-mapped IPv6 networks (e.g. ::ffff:10.0.0.0/104).
                matches!(
                    normalize_ip(addr),
                    IpAddr::V4(v4) if net.contains(&IpAddr::V6(v4.to_ipv6_mapped()))
                )
            }
        }
    }
}

/// Evaluate ordered NGINX `allow`/`deny` rules. First match wins; defaults to allow.
#[inline]
pub fn evaluate_access_rules(rules: &[AccessRule], client_ip: IpAddr) -> bool {
    for rule in rules {
        if rule.target.matches(client_ip) {
            return rule.allow;
        }
    }
    true
}

/// Convert IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into canonical IPv4 so CIDR checks match.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Parse NGINX/HAProxy byte size strings (`512`, `64k`, `16m`, `2g`, `1024b`).
pub fn parse_size_bytes(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ServuError::ConfigValidation("empty byte size value".into()));
    }
    let lower = s.to_ascii_lowercase();
    let (num_str, mult) =
        if let Some(v) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
            (v, 1024_u64)
        } else if let Some(v) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
            (v, 1024_u64 * 1024)
        } else if let Some(v) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
            (v, 1024_u64 * 1024 * 1024)
        } else if let Some(v) = lower.strip_suffix('b') {
            (v, 1_u64)
        } else {
            (lower.as_str(), 1_u64)
        };
    let val = num_str.trim().parse::<u64>().map_err(|_| {
        ServuError::ConfigValidation(format!("invalid byte size specification '{raw}'"))
    })?;
    val.checked_mul(mult)
        .ok_or_else(|| ServuError::ConfigValidation(format!("byte size overflow in '{raw}'")))
}

/// Parse NGINX/HAProxy/Envoy duration literals (`500ms`, `30s`, `5m`, `2h`, `7d`, `1y`, or composite `1m30s`).
pub fn parse_duration(raw: &str) -> Result<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ServuError::ConfigValidation("empty duration value".into()));
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }

    let mut total_ms: u128 = 0;
    let bytes = s.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let num_start = idx;
        while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
            idx += 1;
        }
        if num_start == idx {
            return Err(ServuError::ConfigValidation(format!(
                "invalid duration specification '{raw}'"
            )));
        }
        let num: f64 = s[num_start..idx].parse().map_err(|_| {
            ServuError::ConfigValidation(format!("invalid number in duration '{raw}'"))
        })?;
        if !num.is_finite() || num < 0.0 {
            return Err(ServuError::ConfigValidation(format!(
                "invalid number in duration '{raw}'"
            )));
        }

        let unit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let mult_ms: f64 = match unit {
            "us" => 0.001,
            "ms" => 1.0,
            "" | "s" => 1_000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            "w" => 604_800_000.0,
            "M" => 2_592_000_000.0,
            "y" => 31_536_000_000.0,
            _ => {
                return Err(ServuError::ConfigValidation(format!(
                    "unsupported time unit '{unit}' in duration '{raw}'"
                )));
            }
        };
        let term_ms = (num * mult_ms).round();
        if !term_ms.is_finite() || term_ms < 0.0 || term_ms > u64::MAX as f64 {
            return Err(ServuError::ConfigValidation(format!(
                "duration too large in '{raw}'"
            )));
        }
        total_ms = total_ms.checked_add(term_ms as u128).ok_or_else(|| {
            ServuError::ConfigValidation(format!("duration too large in '{raw}'"))
        })?;
    }

    let millis = u64::try_from(total_ms)
        .map_err(|_| ServuError::ConfigValidation(format!("duration too large in '{raw}'")))?;
    Ok(Duration::from_millis(millis))
}

/// Parse NGINX `rate=100r/s` or `rate=60r/m` into requests per second (`f64`).
pub fn parse_rate_per_sec(raw: &str) -> Result<f64> {
    let s = raw.trim().strip_prefix("rate=").unwrap_or(raw.trim());
    if let Some(num) = s.strip_suffix("r/s") {
        let val: f64 = num
            .parse()
            .map_err(|_| ServuError::ConfigValidation(format!("invalid rate '{raw}'")))?;
        if !val.is_finite() || val <= 0.0 {
            return Err(ServuError::ConfigValidation(format!(
                "rate must be positive in '{raw}'"
            )));
        }
        Ok(val)
    } else if let Some(num) = s.strip_suffix("r/m") {
        let val: f64 = num
            .parse()
            .map_err(|_| ServuError::ConfigValidation(format!("invalid rate '{raw}'")))?;
        if !val.is_finite() || val <= 0.0 {
            return Err(ServuError::ConfigValidation(format!(
                "rate must be positive in '{raw}'"
            )));
        }
        Ok(val / 60.0)
    } else {
        Err(ServuError::ConfigValidation(format!(
            "rate '{raw}' must end in 'r/s' or 'r/m'"
        )))
    }
}
