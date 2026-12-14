//! Comprehensive typed configuration schema unifying NGINX Plus, Angie, HAProxy, and Envoy
//! parameters across main/`server.conf`, `events`, `http`, `upstream`, `server`, `location`,
//! and `stream` blocks.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use servu_core::net::AccessRule;

/// Complete compiled configuration for a Servu instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServuConfig {
    pub root_file: PathBuf,
    pub loaded_files: BTreeMap<String, String>,
    pub global: GlobalConfig,
    pub events: EventsConfig,
    pub http: HttpConfig,
    pub stream: StreamConfig,
    /// Arbitrary vendor/module extension directives preserved without loss.
    pub custom_directives: BTreeMap<String, Vec<Vec<String>>>,
}

/// Top-level & `server.conf` global runtime, OS, HAProxy, and Envoy engine parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalConfig {
    pub user: String,
    pub group: String,
    pub worker_processes: WorkerProcesses,
    pub worker_cpu_affinity: Option<String>,
    pub worker_priority: i32,
    pub worker_rlimit_nofile: u64,
    pub worker_shutdown_timeout: Duration,
    pub daemon: bool,
    pub master_process: bool,
    pub pid_file: PathBuf,
    pub lock_file: PathBuf,
    pub working_directory: Option<PathBuf>,
    pub error_log: PathBuf,
    pub error_log_level: String,
    pub pcre_jit: bool,
    pub timer_resolution: Option<Duration>,
    pub env_vars: Vec<String>,
    pub loaded_modules: Vec<PathBuf>,
    pub strict_directives: bool,

    // HAProxy global engine parameters (configurable in server.conf)
    pub maxconn: usize,
    pub nbthread: usize,
    pub tune_bufsize: usize,
    pub tune_maxrewrite: usize,
    pub tune_ssl_default_dh_param: u32,
    pub ulimit_n: u64,
    pub stats_socket: Option<PathBuf>,
    pub stats_timeout: Duration,

    // Envoy mesh & overload manager global parameters (configurable in server.conf)
    pub envoy_node_id: String,
    pub envoy_cluster_name: String,
    pub envoy_zone: String,
    pub envoy_sub_zone: String,
    pub xds_bootstrap_file: Option<PathBuf>,
    pub dynamic_endpoints_file: Option<PathBuf>,
    pub overload_max_heap_bytes: u64,
    pub overload_max_active_downstream_connections: usize,
    pub adaptive_concurrency_enabled: bool,
    pub adaptive_concurrency_min_rtt: Duration,
    pub layered_runtime_admin_enabled: bool,

    // Docker / Podman container discovery & live config generation
    #[serde(default)]
    pub docker_socket: Option<String>,
    #[serde(default)]
    pub docker_exposed_by_default: bool,
    #[serde(default)]
    pub docker_network: Option<String>,
    #[serde(default)]
    pub docker_default_listen: Option<ListenConfig>,
    #[serde(default = "default_true")]
    pub docker_watch: bool,
    #[serde(default = "default_docker_poll_interval")]
    pub docker_poll_interval: Duration,
}

fn default_true() -> bool {
    true
}

fn default_docker_poll_interval() -> Duration {
    Duration::from_secs(5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerProcesses {
    Auto,
    Count(usize),
}

impl WorkerProcesses {
    pub fn resolve(self) -> usize {
        match self {
            Self::Auto => std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
            Self::Count(n) => n.max(1),
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            user: "servu".into(),
            group: "servu".into(),
            worker_processes: WorkerProcesses::Auto,
            worker_cpu_affinity: None,
            worker_priority: 0,
            worker_rlimit_nofile: 1_048_576,
            worker_shutdown_timeout: Duration::from_secs(30),
            daemon: false,
            master_process: false,
            pid_file: PathBuf::from("/run/servu.pid"),
            lock_file: PathBuf::from("/run/servu.lock"),
            working_directory: None,
            error_log: PathBuf::from("/var/log/servu/error.log"),
            error_log_level: "notice".into(),
            pcre_jit: true,
            timer_resolution: None,
            env_vars: Vec::new(),
            loaded_modules: Vec::new(),
            strict_directives: false,
            maxconn: 262_144,
            nbthread: 0,
            tune_bufsize: 32_768,
            tune_maxrewrite: 4_096,
            tune_ssl_default_dh_param: 2048,
            ulimit_n: 1_048_576,
            stats_socket: None,
            stats_timeout: Duration::from_secs(30),
            envoy_node_id: "servu-node-1".into(),
            envoy_cluster_name: "servu-edge-cluster".into(),
            envoy_zone: "default-zone".into(),
            envoy_sub_zone: "default-subzone".into(),
            xds_bootstrap_file: None,
            dynamic_endpoints_file: None,
            overload_max_heap_bytes: 0,
            overload_max_active_downstream_connections: 262_144,
            adaptive_concurrency_enabled: false,
            adaptive_concurrency_min_rtt: Duration::from_millis(5),
            layered_runtime_admin_enabled: true,
            docker_socket: None,
            docker_exposed_by_default: false,
            docker_network: None,
            docker_default_listen: None,
            docker_watch: true,
            docker_poll_interval: Duration::from_secs(5),
        }
    }
}

/// `events { ... }` I/O multiplexer tuning parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsConfig {
    pub worker_connections: usize,
    pub io_mechanism: String,
    pub multi_accept: bool,
    pub accept_mutex: bool,
    pub accept_mutex_delay: Duration,
    pub worker_aio_requests: usize,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            worker_connections: 65_535,
            io_mechanism: "epoll".into(),
            multi_accept: true,
            accept_mutex: false,
            accept_mutex_delay: Duration::from_millis(50),
            worker_aio_requests: 128,
        }
    }
}

/// `http { ... }` subsystem configuration (including defaults from `server.conf`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpConfig {
    pub mime_types: HashMap<String, String>,
    pub default_type: String,
    pub types_hash_max_size: usize,
    pub server_names_hash_bucket_size: usize,
    pub server_names_hash_max_size: usize,
    pub variables_hash_max_size: usize,
    pub server_tokens: ServerTokens,

    // TCP & Socket zero-copy / buffer parameters
    pub sendfile: bool,
    pub sendfile_max_chunk: u64,
    pub tcp_nopush: bool,
    pub tcp_nodelay: bool,
    pub aio: bool,
    pub directio_threshold: Option<u64>,
    pub reset_timedout_connection: bool,

    // Timeouts & buffer sizes (NGINX + HAProxy unified)
    pub client_header_timeout: Duration,
    pub client_body_timeout: Duration,
    pub client_max_body_size: u64,
    pub client_body_buffer_size: usize,
    pub client_header_buffer_size: usize,
    pub large_client_header_buffer_count: usize,
    pub large_client_header_buffer_size: usize,
    pub send_timeout: Duration,
    pub keepalive_timeout: Duration,
    pub keepalive_requests: u64,
    pub keepalive_time: Duration,
    pub lingering_close: String,
    pub lingering_time: Duration,
    pub lingering_timeout: Duration,
    pub underscores_in_headers: bool,
    pub ignore_invalid_headers: bool,
    pub merge_slashes: bool,

    // HAProxy HTTP defaults (from server.conf)
    pub timeout_connect: Duration,
    pub timeout_client: Duration,
    pub timeout_server: Duration,
    pub timeout_queue: Duration,
    pub timeout_tunnel: Duration,
    pub timeout_http_request: Duration,
    pub timeout_http_keep_alive: Duration,
    pub default_retries: usize,
    pub redispatch: bool,
    pub option_httplog: bool,
    pub option_dontlognull: bool,
    pub option_forwardfor: bool,
    pub option_http_server_close: bool,

    // HTTP/2 & HTTP/3 QUIC global defaults
    pub http2_enabled: bool,
    pub http2_max_concurrent_streams: u32,
    pub http2_recv_buffer_size: usize,
    pub http2_body_preread_size: usize,
    pub http2_keepalive_interval: Duration,
    pub http3_enabled: bool,
    pub http3_max_concurrent_streams: u32,
    pub http3_stream_buffer_size: usize,
    pub quic_retry: bool,
    pub quic_gso: bool,
    pub quic_active_connection_id_limit: u64,

    // Global TLS defaults
    pub ssl_protocols: Vec<String>,
    pub ssl_ciphers: String,
    pub ssl_prefer_server_ciphers: bool,
    pub ssl_session_cache: String,
    pub ssl_session_timeout: Duration,
    pub ssl_session_tickets: bool,
    pub ssl_stapling: bool,
    pub ssl_stapling_verify: bool,
    pub ssl_early_data: bool,
    pub ssl_buffer_size: usize,
    pub ssl_ecdh_curve: String,

    // Compression (gzip / brotli / zstd)
    pub gzip: bool,
    pub gzip_vary: bool,
    pub gzip_proxied: String,
    pub gzip_comp_level: u32,
    pub gzip_min_length: usize,
    pub gzip_types: Vec<String>,
    pub brotli: bool,
    pub zstd: bool,

    // Envoy Tracing & Resilience defaults
    pub tracing_provider: String,
    pub tracing_propagate_w3c: bool,
    pub tracing_propagate_b3: bool,
    pub generate_request_id: bool,
    pub preserve_external_request_id: bool,
    pub default_retry_budget_percent: f64,
    pub default_retry_min_concurrency: u32,
    pub default_circuit_breaker: CircuitBreakerConfig,
    pub default_outlier_detection: OutlierDetectionConfig,

    // Logging
    pub log_formats: HashMap<String, LogFormatConfig>,
    pub access_log: AccessLogTarget,

    // Resolvers & Angie ACME
    pub resolvers: Vec<String>,
    pub resolver_timeout: Duration,
    pub acme_clients: HashMap<String, AcmeClientConfig>,

    // Dynamic tables: map, geo, split_clients, keyval_zone
    pub maps: Vec<MapConfig>,
    pub geos: Vec<GeoConfig>,
    pub split_clients: Vec<SplitClientsConfig>,
    pub keyval_zones: HashMap<String, KeyValZoneConfig>,
    pub keyval_bindings: Vec<KeyValBinding>,

    // Rate limit, conn limit, stick tables, and cache zones
    pub limit_req_zones: HashMap<String, LimitReqZoneConfig>,
    pub limit_conn_zones: HashMap<String, LimitConnZoneConfig>,
    pub stick_tables: HashMap<String, StickTableConfig>,
    pub cache_paths: HashMap<String, CachePathConfig>,
    pub health_matches: HashMap<String, HealthMatchConfig>,

    // Upstreams & Virtual Hosts
    pub upstreams: HashMap<String, UpstreamConfig>,
    pub servers: Vec<HttpServerConfig>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        let mut log_formats = HashMap::new();
        log_formats.insert(
            "combined".into(),
            LogFormatConfig {
                name: "combined".into(),
                escape: "default".into(),
                template: "$remote_addr - - [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"".into(),
            },
        );
        log_formats.insert(
            "main".into(),
            LogFormatConfig {
                name: "main".into(),
                escape: "default".into(),
                template: "$remote_addr - - [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\" rt=$request_time uct=$upstream_response_time uaddr=$upstream_addr rid=$request_id".into(),
            },
        );

        let mut mime_types = HashMap::new();
        for (ext, mime) in [
            ("html", "text/html"),
            ("htm", "text/html"),
            ("shtml", "text/html"),
            ("css", "text/css"),
            ("xml", "text/xml"),
            ("gif", "image/gif"),
            ("jpeg", "image/jpeg"),
            ("jpg", "image/jpeg"),
            ("js", "application/javascript"),
            ("mjs", "application/javascript"),
            ("json", "application/json"),
            ("wasm", "application/wasm"),
            ("txt", "text/plain"),
            ("png", "image/png"),
            ("svg", "image/svg+xml"),
            ("ico", "image/x-icon"),
            ("webp", "image/webp"),
            ("woff", "font/woff"),
            ("woff2", "font/woff2"),
            ("pdf", "application/pdf"),
            ("zip", "application/zip"),
        ] {
            mime_types.insert(ext.into(), mime.into());
        }

        Self {
            mime_types,
            default_type: "application/octet-stream".into(),
            types_hash_max_size: 2048,
            server_names_hash_bucket_size: 128,
            server_names_hash_max_size: 1024,
            variables_hash_max_size: 2048,
            server_tokens: ServerTokens::On,
            sendfile: true,
            sendfile_max_chunk: 2 * 1024 * 1024,
            tcp_nopush: true,
            tcp_nodelay: true,
            aio: true,
            directio_threshold: None,
            reset_timedout_connection: true,
            client_header_timeout: Duration::from_secs(60),
            client_body_timeout: Duration::from_secs(60),
            client_max_body_size: 64 * 1024 * 1024,
            client_body_buffer_size: 128 * 1024,
            client_header_buffer_size: 4096,
            large_client_header_buffer_count: 4,
            large_client_header_buffer_size: 16 * 1024,
            send_timeout: Duration::from_secs(60),
            keepalive_timeout: Duration::from_secs(75),
            keepalive_requests: 10_000,
            keepalive_time: Duration::from_secs(3600),
            lingering_close: "on".into(),
            lingering_time: Duration::from_secs(30),
            lingering_timeout: Duration::from_secs(5),
            underscores_in_headers: false,
            ignore_invalid_headers: true,
            merge_slashes: true,
            timeout_connect: Duration::from_secs(5),
            timeout_client: Duration::from_secs(60),
            timeout_server: Duration::from_secs(60),
            timeout_queue: Duration::from_secs(10),
            timeout_tunnel: Duration::from_secs(3600),
            timeout_http_request: Duration::from_secs(15),
            timeout_http_keep_alive: Duration::from_secs(75),
            default_retries: 3,
            redispatch: true,
            option_httplog: true,
            option_dontlognull: true,
            option_forwardfor: true,
            option_http_server_close: false,
            http2_enabled: true,
            http2_max_concurrent_streams: 256,
            http2_recv_buffer_size: 256 * 1024,
            http2_body_preread_size: 64 * 1024,
            http2_keepalive_interval: Duration::from_secs(20),
            http3_enabled: false,
            http3_max_concurrent_streams: 256,
            http3_stream_buffer_size: 256 * 1024,
            quic_retry: false,
            quic_gso: true,
            quic_active_connection_id_limit: 4,
            ssl_protocols: vec!["TLSv1.2".into(), "TLSv1.3".into()],
            ssl_ciphers: "HIGH:!aNULL:!MD5".into(),
            ssl_prefer_server_ciphers: true,
            ssl_session_cache: "shared:SSL:50m".into(),
            ssl_session_timeout: Duration::from_secs(86_400),
            ssl_session_tickets: true,
            ssl_stapling: false,
            ssl_stapling_verify: false,
            ssl_early_data: false,
            ssl_buffer_size: 16 * 1024,
            ssl_ecdh_curve: "X25519:P-256:P-384".into(),
            gzip: true,
            gzip_vary: true,
            gzip_proxied: "any".into(),
            gzip_comp_level: 5,
            gzip_min_length: 256,
            gzip_types: vec![
                "text/plain".into(),
                "text/css".into(),
                "text/xml".into(),
                "application/json".into(),
                "application/javascript".into(),
                "application/xml".into(),
                "image/svg+xml".into(),
            ],
            brotli: false,
            zstd: false,
            tracing_provider: "w3c".into(),
            tracing_propagate_w3c: true,
            tracing_propagate_b3: true,
            generate_request_id: true,
            preserve_external_request_id: true,
            default_retry_budget_percent: 20.0,
            default_retry_min_concurrency: 10,
            default_circuit_breaker: CircuitBreakerConfig::default(),
            default_outlier_detection: OutlierDetectionConfig::default(),
            log_formats,
            access_log: AccessLogTarget::File {
                path: PathBuf::from("/var/log/servu/access.log"),
                format_name: "main".into(),
            },
            resolvers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            resolver_timeout: Duration::from_secs(5),
            acme_clients: HashMap::new(),
            maps: Vec::new(),
            geos: Vec::new(),
            split_clients: Vec::new(),
            keyval_zones: HashMap::new(),
            keyval_bindings: Vec::new(),
            limit_req_zones: HashMap::new(),
            limit_conn_zones: HashMap::new(),
            stick_tables: HashMap::new(),
            cache_paths: HashMap::new(),
            health_matches: HashMap::new(),
            upstreams: HashMap::new(),
            servers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerTokens {
    On,
    Off,
    Build,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFormatConfig {
    pub name: String,
    pub escape: String,
    pub template: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AccessLogTarget {
    Off,
    File { path: PathBuf, format_name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeClientConfig {
    pub name: String,
    pub directory_url: String,
    pub email: Option<String>,
    pub state_path: PathBuf,
    pub challenge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapConfig {
    pub source_template: String,
    pub target_var: String,
    pub default_value: Option<String>,
    pub hostnames: bool,
    pub entries: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoConfig {
    pub source_var: String,
    pub target_var: String,
    pub default_value: Option<String>,
    pub ranges: Vec<(IpNet, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitClientsConfig {
    pub seed_template: String,
    pub target_var: String,
    /// `(percentage_0_to_100, assigned_value)`
    pub buckets: Vec<(f64, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValZoneConfig {
    pub name: String,
    pub max_size_bytes: u64,
    pub state_file: Option<PathBuf>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValBinding {
    pub key_template: String,
    pub target_var: String,
    pub zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitReqZoneConfig {
    pub name: String,
    pub key_template: String,
    pub max_size_bytes: u64,
    pub rate_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitConnZoneConfig {
    pub name: String,
    pub key_template: String,
    pub max_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StickTableConfig {
    pub name: String,
    pub key_type: String,
    pub max_entries: usize,
    pub expire: Duration,
    pub counters: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachePathConfig {
    pub name: String,
    pub path: PathBuf,
    pub max_size_bytes: u64,
    pub keys_zone_bytes: u64,
    pub inactive: Duration,
    pub use_temp_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthMatchConfig {
    pub name: String,
    pub expect_status_min: u16,
    pub expect_status_max: u16,
    pub expect_status_negated: bool,
    pub required_headers: Vec<(String, Option<String>)>,
    pub body_regex: Option<String>,
}

impl Default for HealthMatchConfig {
    fn default() -> Self {
        Self {
            name: "default".into(),
            expect_status_min: 200,
            expect_status_max: 399,
            expect_status_negated: false,
            required_headers: Vec::new(),
            body_regex: None,
        }
    }
}

/// Envoy Circuit Breaker parameters (cluster-level or global default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    pub max_connections: u64,
    pub max_pending_requests: u64,
    pub max_requests: u64,
    pub max_retries: u64,
    pub track_remaining: bool,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_connections: 16_384,
            max_pending_requests: 4_096,
            max_requests: 32_768,
            max_retries: 512,
            track_remaining: true,
        }
    }
}

/// Envoy Outlier Detection parameters (passive ejection of degraded hosts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlierDetectionConfig {
    pub consecutive_5xx: u32,
    pub consecutive_gateway_failure: u32,
    pub interval: Duration,
    pub base_ejection_time: Duration,
    pub max_ejection_time: Duration,
    pub max_ejection_percent: u32,
    pub enforcing_consecutive_5xx: u32,
}

impl Default for OutlierDetectionConfig {
    fn default() -> Self {
        Self {
            consecutive_5xx: 5,
            consecutive_gateway_failure: 5,
            interval: Duration::from_secs(10),
            base_ejection_time: Duration::from_secs(30),
            max_ejection_time: Duration::from_secs(300),
            max_ejection_percent: 50,
            enforcing_consecutive_5xx: 100,
        }
    }
}

/// Load balancing algorithms uniting NGINX+, Angie, HAProxy, and Envoy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadBalanceMethod {
    /// Smooth Weighted Round-Robin (NGINX/Angie default)
    RoundRobin,
    /// Weighted Least Active Connections
    LeastConn,
    /// NGINX IPv4 `/24` & IPv6 client IP hash
    IpHash,
    /// Deterministic or Ketama Consistent Hashing (`consistent = true`), optionally bounded load
    Hash {
        key_template: String,
        consistent: bool,
    },
    /// Random or Power-of-Two-Random-Choices (`two = true`)
    Random {
        two: bool,
        sub_strategy: RandomSubStrategy,
    },
    /// NGINX+ `least_time` & Envoy/Finagle Peak EWMA latency-weighted selection
    PeakEwma,
    /// HAProxy `balance first` (pack servers up to `max_conns` in order)
    First,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RandomSubStrategy {
    LeastConn,
    PeakEwma,
}

/// Sticky session affinity modes (NGINX+ / Angie / HAProxy).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StickyConfig {
    Cookie {
        name: String,
        expires: Option<Duration>,
        domain: Option<String>,
        path: String,
        httponly: bool,
        secure: bool,
        samesite: Option<String>,
    },
    Route {
        variables: Vec<String>,
    },
    Learn {
        lookup_var: String,
        create_var: String,
        timeout: Duration,
    },
}

/// Active upstream health probe settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveHealthCheckConfig {
    pub enabled: bool,
    pub interval: Duration,
    pub jitter: Duration,
    pub timeout: Duration,
    pub fails: u32,
    pub passes: u32,
    pub uri: String,
    pub port: Option<u16>,
    pub match_name: Option<String>,
    pub mandatory: bool,
    pub persistent: bool,
}

impl Default for ActiveHealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: Duration::from_secs(5),
            jitter: Duration::ZERO,
            timeout: Duration::from_secs(2),
            fails: 3,
            passes: 2,
            uri: "/".into(),
            port: None,
            match_name: None,
            mandatory: false,
            persistent: false,
        }
    }
}

/// Single upstream peer (`server 10.0.0.1:8080 weight=5 max_conns=1000 slow_start=10s ...`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamServerConfig {
    pub address: String,
    pub weight: u32,
    pub max_conns: u32,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    pub slow_start: Duration,
    pub backup: bool,
    pub down: bool,
    pub drain: bool,
    pub route: Option<String>,
    pub resolve: bool,
    pub service: Option<String>,
}

impl UpstreamServerConfig {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            weight: 1,
            max_conns: 0,
            max_fails: 3,
            fail_timeout: Duration::from_secs(10),
            slow_start: Duration::ZERO,
            backup: false,
            down: false,
            drain: false,
            route: None,
            resolve: false,
            service: None,
        }
    }
}

/// `upstream <name> { ... }` cluster configuration (shared across HTTP and Stream).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub name: String,
    pub zone_name: Option<String>,
    pub zone_size_bytes: u64,
    pub state_file: Option<PathBuf>,
    pub method: LoadBalanceMethod,
    /// Bounded-load consistent hash factor in percent (e.g. `125` = 1.25x average load). `0` = unbounded.
    pub hash_balance_factor: u32,
    pub servers: Vec<UpstreamServerConfig>,
    pub keepalive_idle_pool: usize,
    pub keepalive_requests: u64,
    pub keepalive_timeout: Duration,
    pub queue_max: usize,
    pub queue_timeout: Duration,
    pub sticky: Option<StickyConfig>,
    pub health_check: ActiveHealthCheckConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub outlier_detection: OutlierDetectionConfig,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            zone_name: None,
            zone_size_bytes: 0,
            state_file: None,
            method: LoadBalanceMethod::RoundRobin,
            hash_balance_factor: 0,
            servers: Vec::new(),
            keepalive_idle_pool: 64,
            keepalive_requests: 10_000,
            keepalive_timeout: Duration::from_secs(60),
            queue_max: 0,
            queue_timeout: Duration::from_secs(10),
            sticky: None,
            health_check: ActiveHealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            outlier_detection: OutlierDetectionConfig::default(),
        }
    }
}

/// Listener binding (`listen 0.0.0.0:443 ssl http2 reuseport proxy_protocol backlog=4096;`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenConfig {
    pub addr: SocketAddr,
    pub default_server: bool,
    pub ssl: bool,
    pub http2: bool,
    pub http3: bool,
    pub reuseport: bool,
    pub proxy_protocol: bool,
    pub udp: bool,
    pub backlog: i32,
    pub rcvbuf: Option<usize>,
    pub sndbuf: Option<usize>,
    pub so_keepalive: bool,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            addr: SocketAddr::from(([0, 0, 0, 0], 80)),
            default_server: false,
            ssl: false,
            http2: false,
            http3: false,
            reuseport: false,
            proxy_protocol: false,
            udp: false,
            backlog: 4096,
            rcvbuf: None,
            sndbuf: None,
            so_keepalive: true,
        }
    }
}

/// HTTP Virtual Host (`server { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpServerConfig {
    pub listens: Vec<ListenConfig>,
    pub server_names: Vec<String>,
    pub status_zone: Option<String>,
    pub acme_client: Option<String>,

    // TLS per-vhost
    pub ssl_certificate: Option<PathBuf>,
    pub ssl_certificate_key: Option<PathBuf>,
    pub ssl_client_certificate: Option<PathBuf>,
    pub ssl_verify_client: String,
    pub ssl_protocols: Vec<String>,
    pub ssl_ciphers: Option<String>,
    pub ssl_stapling: Option<bool>,
    pub ssl_stapling_file: Option<PathBuf>,
    pub ssl_stapling_responder: Option<String>,

    // File serving & routing defaults
    pub root: Option<PathBuf>,
    pub index: Vec<String>,
    pub error_pages: HashMap<u16, String>,
    pub auto_redirect: bool,
    pub client_max_body_size: Option<u64>,

    // Server-wide security & headers
    pub access_rules: Vec<AccessRule>,
    pub auth_basic_realm: Option<String>,
    pub auth_basic_user_file: Option<PathBuf>,
    pub auth_jwt_realm: Option<String>,
    pub auth_jwt_secret: Option<String>,
    pub auth_jwt_key_file: Option<PathBuf>,
    pub limit_req: Option<LimitReqBinding>,
    pub limit_conn: Option<LimitConnBinding>,
    pub waf_enabled: bool,
    pub waf_block_mode: bool,
    pub add_headers: Vec<AddHeaderConfig>,
    pub set_vars: Vec<(String, String)>,
    pub rewrites: Vec<RewriteRule>,
    pub return_action: Option<ReturnAction>,
    pub access_log: Option<AccessLogTarget>,

    pub locations: Vec<LocationConfig>,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            listens: Vec::new(),
            server_names: Vec::new(),
            status_zone: None,
            acme_client: None,
            ssl_certificate: None,
            ssl_certificate_key: None,
            ssl_client_certificate: None,
            ssl_verify_client: "off".into(),
            ssl_protocols: vec!["TLSv1.2".into(), "TLSv1.3".into()],
            ssl_ciphers: None,
            ssl_stapling: None,
            ssl_stapling_file: None,
            ssl_stapling_responder: None,
            root: None,
            index: vec!["index.html".into(), "index.htm".into()],
            error_pages: HashMap::new(),
            auto_redirect: false,
            client_max_body_size: None,
            access_rules: Vec::new(),
            auth_basic_realm: None,
            auth_basic_user_file: None,
            auth_jwt_realm: None,
            auth_jwt_secret: None,
            auth_jwt_key_file: None,
            limit_req: None,
            limit_conn: None,
            waf_enabled: false,
            waf_block_mode: true,
            add_headers: Vec::new(),
            set_vars: Vec::new(),
            rewrites: Vec::new(),
            return_action: None,
            access_log: None,
            locations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddHeaderConfig {
    pub name: String,
    pub value_template: String,
    pub always: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitReqBinding {
    pub zone: String,
    pub burst: u32,
    pub nodelay: bool,
    pub dry_run: bool,
    pub status_code: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitConnBinding {
    pub zone: String,
    pub max_conns: u32,
    pub dry_run: bool,
    pub status_code: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewriteFlag {
    None,
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    pub regex: String,
    pub replacement: String,
    pub flag: RewriteFlag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnAction {
    pub status: u16,
    pub body_or_url: Option<String>,
}

/// NGINX `location` match modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationModifier {
    /// Standard prefix `location /api`
    Prefix,
    /// Exact match `location = /healthz`
    Exact,
    /// Preferential prefix (skips regex checks) `location ^~ /static/`
    PreferentialPrefix,
    /// Case-sensitive regex `location ~ \.php$`
    RegexCaseSensitive,
    /// Case-insensitive regex `location ~* \.(jpg|png)$`
    RegexCaseInsensitive,
    /// Internal named location `location @fallback`
    Named,
}

/// Built-in management/observability handlers attachable to a `location`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecialHandler {
    /// Angie `/status/` JSON monitoring API
    AngieStatus,
    /// NGINX Plus `/api/` REST management API (`write = true` enables POST/PATCH/DELETE)
    NginxPlusApi { write: bool },
    /// Prometheus `/metrics` OpenMetrics exporter
    PrometheusMetrics,
    /// HAProxy `/stats` JSON/HTML dashboard
    HaproxyStats,
    /// Classic NGINX `stub_status` text metrics
    StubStatus,
    /// Instant `200 OK` health endpoint
    HealthEndpoint,
    /// HAProxy `tarpit` (delay then 500/503)
    Tarpit { delay: Duration, status: u16 },
}

/// `location [modifier] <pattern> { ... }` route configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationConfig {
    pub modifier: LocationModifier,
    pub pattern: String,
    pub status_zone: Option<String>,
    pub internal: bool,

    // Static file serving
    pub root: Option<PathBuf>,
    pub alias: Option<PathBuf>,
    pub index: Vec<String>,
    pub try_files: Vec<String>,
    pub autoindex: bool,
    pub autoindex_format: String,
    pub etag: bool,
    pub expires: Option<String>,
    pub client_max_body_size: Option<u64>,

    // Reverse Proxy (`proxy_pass` / `grpc_pass` / `fastcgi_pass`)
    pub proxy_pass: Option<String>,
    pub grpc_pass: Option<String>,
    pub fastcgi_pass: Option<String>,
    pub fastcgi_index: Option<String>,
    pub fastcgi_params: Vec<(String, String)>,
    pub fastcgi_keep_conn: bool,
    pub proxy_http_version: String,
    pub proxy_set_headers: Vec<(String, String)>,
    pub proxy_hide_headers: Vec<String>,
    pub proxy_pass_headers: Vec<String>,
    pub proxy_connect_timeout: Duration,
    pub proxy_send_timeout: Duration,
    pub proxy_read_timeout: Duration,
    pub proxy_buffering: bool,
    pub proxy_next_upstream: Vec<String>,
    pub proxy_next_upstream_tries: usize,
    pub proxy_next_upstream_timeout: Duration,
    pub proxy_intercept_errors: bool,
    pub proxy_ssl_verify: bool,
    pub proxy_ssl_name: Option<String>,
    pub proxy_protocol_outbound: OutboundProxyProtocol,

    // Caching
    pub proxy_cache_zone: Option<String>,
    pub proxy_cache_key: String,
    pub proxy_cache_valid: Vec<(Vec<u16>, Duration)>,
    pub proxy_cache_methods: Vec<String>,
    pub proxy_cache_use_stale: Vec<String>,
    pub proxy_cache_lock: bool,
    pub proxy_cache_lock_timeout: Duration,
    pub proxy_cache_bypass_vars: Vec<String>,
    pub proxy_no_cache_vars: Vec<String>,
    pub proxy_cache_purge: bool,

    // Envoy Service Mesh per-route features
    pub retry_budget_percent: Option<f64>,
    pub retry_backoff_base: Duration,
    pub retry_backoff_max: Duration,
    pub hedged_requests: bool,
    pub hedge_delay: Duration,
    pub mirror_uri: Option<String>,
    pub mirror_request_body: bool,
    pub shadow_sample_percent: f64,
    pub fault_delay_percent: f64,
    pub fault_delay_duration: Duration,
    pub fault_abort_percent: f64,
    pub fault_abort_status: u16,
    pub cors_allow_origin: Option<String>,
    pub cors_allow_methods: Option<String>,
    pub cors_allow_headers: Option<String>,
    pub cors_max_age: Option<u64>,

    // Response rewriting (`sub_filter`) & subrequest auth (`auth_request`)
    pub sub_filters: Vec<(String, String)>,
    pub sub_filter_once: bool,
    pub sub_filter_types: Vec<String>,
    pub sub_filter_last_modified: bool,
    pub auth_request_uri: Option<String>,
    pub auth_request_set: Vec<(String, String)>,

    // Security, Limits, Rewrites, Headers
    pub access_rules: Vec<AccessRule>,
    pub auth_basic_realm: Option<String>,
    pub auth_basic_user_file: Option<PathBuf>,
    pub auth_jwt_realm: Option<String>,
    pub auth_jwt_secret: Option<String>,
    pub auth_jwt_key_file: Option<PathBuf>,
    pub limit_req: Option<LimitReqBinding>,
    pub limit_conn: Option<LimitConnBinding>,
    pub stick_table_track: Option<String>,
    pub waf_enabled: Option<bool>,
    pub waf_block_mode: Option<bool>,
    pub add_headers: Vec<AddHeaderConfig>,
    pub set_vars: Vec<(String, String)>,
    pub rewrites: Vec<RewriteRule>,
    pub return_action: Option<ReturnAction>,
    pub health_check: Option<ActiveHealthCheckConfig>,
    pub special_handler: Option<SpecialHandler>,
}

impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            modifier: LocationModifier::Prefix,
            pattern: "/".into(),
            status_zone: None,
            internal: false,
            root: None,
            alias: None,
            index: Vec::new(),
            try_files: Vec::new(),
            autoindex: false,
            autoindex_format: "html".into(),
            etag: true,
            expires: None,
            client_max_body_size: None,
            proxy_pass: None,
            grpc_pass: None,
            fastcgi_pass: None,
            fastcgi_index: None,
            fastcgi_params: Vec::new(),
            fastcgi_keep_conn: false,
            proxy_http_version: "1.1".into(),
            proxy_set_headers: Vec::new(),
            proxy_hide_headers: Vec::new(),
            proxy_pass_headers: Vec::new(),
            proxy_connect_timeout: Duration::from_secs(5),
            proxy_send_timeout: Duration::from_secs(60),
            proxy_read_timeout: Duration::from_secs(60),
            proxy_buffering: true,
            proxy_next_upstream: vec!["error".into(), "timeout".into()],
            proxy_next_upstream_tries: 3,
            proxy_next_upstream_timeout: Duration::ZERO,
            proxy_intercept_errors: false,
            proxy_ssl_verify: false,
            proxy_ssl_name: None,
            proxy_protocol_outbound: OutboundProxyProtocol::Off,
            proxy_cache_zone: None,
            proxy_cache_key: "$scheme$proxy_host$request_uri".into(),
            proxy_cache_valid: Vec::new(),
            proxy_cache_methods: vec!["GET".into(), "HEAD".into()],
            proxy_cache_use_stale: Vec::new(),
            proxy_cache_lock: false,
            proxy_cache_lock_timeout: Duration::from_secs(5),
            proxy_cache_bypass_vars: Vec::new(),
            proxy_no_cache_vars: Vec::new(),
            proxy_cache_purge: false,
            retry_budget_percent: None,
            retry_backoff_base: Duration::from_millis(25),
            retry_backoff_max: Duration::from_millis(250),
            hedged_requests: false,
            hedge_delay: Duration::from_millis(50),
            mirror_uri: None,
            mirror_request_body: true,
            shadow_sample_percent: 100.0,
            fault_delay_percent: 0.0,
            fault_delay_duration: Duration::ZERO,
            fault_abort_percent: 0.0,
            fault_abort_status: 503,
            cors_allow_origin: None,
            cors_allow_methods: None,
            cors_allow_headers: None,
            cors_max_age: None,
            sub_filters: Vec::new(),
            sub_filter_once: true,
            sub_filter_types: vec!["text/html".into()],
            sub_filter_last_modified: false,
            auth_request_uri: None,
            auth_request_set: Vec::new(),
            access_rules: Vec::new(),
            auth_basic_realm: None,
            auth_basic_user_file: None,
            auth_jwt_realm: None,
            auth_jwt_secret: None,
            auth_jwt_key_file: None,
            limit_req: None,
            limit_conn: None,
            stick_table_track: None,
            waf_enabled: None,
            waf_block_mode: None,
            add_headers: Vec::new(),
            set_vars: Vec::new(),
            rewrites: Vec::new(),
            return_action: None,
            health_check: None,
            special_handler: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundProxyProtocol {
    Off,
    V1,
    V2,
}

/// `stream { ... }` L4 TCP/UDP proxy configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamConfig {
    pub upstreams: HashMap<String, UpstreamConfig>,
    pub servers: Vec<StreamServerConfig>,
    pub sni_routes: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamServerConfig {
    pub listens: Vec<ListenConfig>,
    pub status_zone: Option<String>,
    pub proxy_pass: String,
    pub sni_map: HashMap<String, String>,
    pub ssl_preread: bool,
    pub proxy_connect_timeout: Duration,
    pub proxy_timeout: Duration,
    pub proxy_buffer_size: usize,
    pub proxy_protocol_outbound: OutboundProxyProtocol,
    pub proxy_responses: Option<u32>,
    pub access_rules: Vec<AccessRule>,
    pub limit_conn: Option<LimitConnBinding>,
}

impl Default for StreamServerConfig {
    fn default() -> Self {
        Self {
            listens: Vec::new(),
            status_zone: None,
            proxy_pass: String::new(),
            sni_map: HashMap::new(),
            ssl_preread: false,
            proxy_connect_timeout: Duration::from_secs(5),
            proxy_timeout: Duration::from_secs(600),
            proxy_buffer_size: 16 * 1024,
            proxy_protocol_outbound: OutboundProxyProtocol::Off,
            proxy_responses: None,
            access_rules: Vec::new(),
            limit_conn: None,
        }
    }
}
