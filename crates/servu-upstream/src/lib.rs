//! Upstream cluster manager, load-balancing algorithms, Envoy circuit breakers & outlier
//! detection, active/passive health probes, and dynamic NGINX+/Angie state persistence.

pub mod cluster;
pub mod health;
pub mod peer;

use std::collections::HashMap;
use std::sync::Arc;

use ahash::RandomState;
use dashmap::DashMap;
use servu_config::UpstreamConfig;

pub use cluster::{ClusterSnapshot, PeerLease, SelectionInput, UpstreamCluster};
pub use health::spawn_health_checkers;
pub use peer::{PeerPatch, PeerSnapshot, UpstreamPeer, now_epoch_ms};

/// Registry of named HTTP and Stream upstream clusters.
#[derive(Debug, Default)]
pub struct UpstreamManager {
    pub http_clusters: DashMap<String, Arc<UpstreamCluster>, RandomState>,
    pub stream_clusters: DashMap<String, Arc<UpstreamCluster>, RandomState>,
}

impl UpstreamManager {
    pub fn from_configs(
        http_upstreams: &HashMap<String, UpstreamConfig>,
        stream_upstreams: &HashMap<String, UpstreamConfig>,
    ) -> Arc<Self> {
        let mgr = Self::default();
        for (name, cfg) in http_upstreams {
            mgr.http_clusters
                .insert(name.clone(), UpstreamCluster::from_config(cfg));
        }
        for (name, cfg) in stream_upstreams {
            mgr.stream_clusters
                .insert(name.clone(), UpstreamCluster::from_config(cfg));
        }
        Arc::new(mgr)
    }

    /// Rebuild upstream clusters on `SIGHUP` reload while preserving accumulated peer
    /// telemetry counters (`requests`, `bytes`, `responses`, `ewma`, `fails`, `hc_*`, `outlier_*`).
    pub fn reload_from_configs(
        prev: &Self,
        http_upstreams: &HashMap<String, UpstreamConfig>,
        stream_upstreams: &HashMap<String, UpstreamConfig>,
    ) -> Arc<Self> {
        let next = Self::from_configs(http_upstreams, stream_upstreams);
        for entry in next.http_clusters.iter() {
            if let Some(old_cluster) = prev.get_http(entry.key()) {
                carry_over_cluster_stats(&old_cluster, entry.value());
            }
        }
        for entry in next.stream_clusters.iter() {
            if let Some(old_cluster) = prev.get_stream(entry.key()) {
                carry_over_cluster_stats(&old_cluster, entry.value());
            }
        }
        next
    }

    #[inline]
    pub fn get_http(&self, name: &str) -> Option<Arc<UpstreamCluster>> {
        self.http_clusters.get(name).map(|c| Arc::clone(c.value()))
    }

    #[inline]
    pub fn get_stream(&self, name: &str) -> Option<Arc<UpstreamCluster>> {
        self.stream_clusters
            .get(name)
            .map(|c| Arc::clone(c.value()))
    }
}

fn carry_over_cluster_stats(old: &UpstreamCluster, new: &UpstreamCluster) {
    let old_peers = old.peers_snapshot_list();
    let new_peers = new.peers_snapshot_list();
    for np in &new_peers {
        if let Some(op) = old_peers.iter().find(|p| p.address == np.address) {
            np.copy_counters_from(op);
            if new.health_check.persistent {
                np.active_healthy.store(
                    op.active_healthy.load(std::sync::atomic::Ordering::Relaxed),
                    std::sync::atomic::Ordering::Relaxed,
                );
                np.hc_last_passed.store(
                    op.hc_last_passed.load(std::sync::atomic::Ordering::Relaxed),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
        }
    }
    new.carry_over_learned_sessions_from(old);
}

#[cfg(test)]
mod tests {
    use super::*;
    use servu_config::{
        ActiveHealthCheckConfig, CircuitBreakerConfig, LoadBalanceMethod, OutlierDetectionConfig,
        UpstreamConfig, UpstreamServerConfig,
    };
    use std::time::Duration;

    fn sample_cluster(method: LoadBalanceMethod) -> Arc<UpstreamCluster> {
        let mut s1 = UpstreamServerConfig::new("10.0.0.1:8080");
        s1.weight = 3;
        let mut s2 = UpstreamServerConfig::new("10.0.0.2:8080");
        s2.weight = 1;
        let mut s3 = UpstreamServerConfig::new("10.0.0.3:8080");
        s3.backup = true;

        UpstreamCluster::from_config(&UpstreamConfig {
            name: "test_pool".into(),
            zone_name: Some("test_pool".into()),
            zone_size_bytes: 1024 * 1024,
            state_file: None,
            method,
            hash_balance_factor: 125,
            servers: vec![s1, s2, s3],
            keepalive_idle_pool: 32,
            keepalive_requests: 1000,
            keepalive_timeout: Duration::from_secs(60),
            queue_max: 0,
            queue_timeout: Duration::from_secs(1),
            sticky: None,
            health_check: ActiveHealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            outlier_detection: OutlierDetectionConfig {
                consecutive_5xx: 2,
                ..OutlierDetectionConfig::default()
            },
        })
    }

    #[tokio::test]
    async fn smooth_weighted_round_robin_and_backup_failover() {
        let cluster = sample_cluster(LoadBalanceMethod::RoundRobin);
        let mut counts = HashMap::new();
        for _ in 0..8 {
            let lease = cluster
                .acquire_peer(SelectionInput::default())
                .await
                .expect("acquire");
            *counts.entry(lease.peer.address.clone()).or_insert(0) += 1;
        }
        assert_eq!(counts.get("10.0.0.1:8080").copied(), Some(6));
        assert_eq!(counts.get("10.0.0.2:8080").copied(), Some(2));
        assert_eq!(counts.get("10.0.0.3:8080").copied(), None);

        // Mark both primaries down -> backup must take over automatically
        cluster
            .patch_dynamic_peer(
                1,
                PeerPatch {
                    down: Some(true),
                    ..PeerPatch::default()
                },
            )
            .expect("patch 1");
        cluster
            .patch_dynamic_peer(
                2,
                PeerPatch {
                    down: Some(true),
                    ..PeerPatch::default()
                },
            )
            .expect("patch 2");

        let lease = cluster
            .acquire_peer(SelectionInput::default())
            .await
            .expect("backup failover");
        assert_eq!(lease.peer.address, "10.0.0.3:8080");
    }

    #[tokio::test]
    async fn ketama_consistent_hashing_and_outlier_ejection() {
        let cluster = sample_cluster(LoadBalanceMethod::Hash {
            key_template: "$request_uri".into(),
            consistent: true,
        });

        let l1 = cluster
            .acquire_peer(SelectionInput {
                hash_key: Some("/users/42"),
                ..SelectionInput::default()
            })
            .await
            .expect("hash 1");
        let addr1 = l1.peer.address.clone();
        drop(l1);

        let l2 = cluster
            .acquire_peer(SelectionInput {
                hash_key: Some("/users/42"),
                ..SelectionInput::default()
            })
            .await
            .expect("hash 2");
        assert_eq!(l2.peer.address, addr1);

        // Trigger Envoy Outlier Detection consecutive 5xx ejection on chosen peer
        cluster.record_outcome(
            &l2.peer,
            Some(503),
            Duration::from_millis(5),
            100,
            100,
            false,
        );
        cluster.record_outcome(
            &l2.peer,
            Some(502),
            Duration::from_millis(5),
            100,
            100,
            false,
        );
        drop(l2);

        let l3 = cluster
            .acquire_peer(SelectionInput {
                hash_key: Some("/users/42"),
                ..SelectionInput::default()
            })
            .await
            .expect("rerouted after ejection");
        assert_ne!(l3.peer.address, addr1);
    }
}
