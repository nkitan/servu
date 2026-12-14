//! Configuration AST, lexer, `include` expander, and NGINX+/Angie/HAProxy/Envoy compiler.

pub mod ast;
pub mod compiler;
pub mod lexer;
pub mod schema;

use std::path::Path;

use servu_core::Result;

pub use ast::{ExpandedAst, load_and_expand, parse_str_with_base};
pub use compiler::compile_ast;
pub use schema::*;

/// Convenience entry point to load, expand `include`s, apply `-g` overrides, and compile `ServuConfig`.
pub fn load_config(
    root_conf_path: &Path,
    prefix_dir: Option<&Path>,
    global_override: Option<&str>,
) -> Result<(ServuConfig, ExpandedAst)> {
    let ast = load_and_expand(root_conf_path, prefix_dir, global_override)?;
    let compiled = compile_ast(ast.clone())?;
    Ok((compiled, ast))
}

/// Compile an in-memory config snippet (resolving relative includes against `base_dir`).
pub fn compile_str(source: &str, base_dir: &Path) -> Result<ServuConfig> {
    let ast = parse_str_with_base(source, base_dir)?;
    compile_ast(ast)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_includes_regex_quantifiers_and_unified_directives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sites_enabled = dir.path().join("sites-enabled");
        fs::create_dir_all(&sites_enabled).expect("mkdir");

        fs::write(
            dir.path().join("server.conf"),
            r#"
            maxconn 500000;
            envoy_node_id edge-01;
            default_retry_budget_percent 25%;
            circuit_breaker_default_max_connections 8192;
            outlier_default_consecutive_5xx 3;
            tcp_nodelay on;
            http2 on;
            http3 on;
            gzip on;
            "#,
        )
        .expect("write server.conf");

        fs::write(
            sites_enabled.join("app.conf"),
            r#"
            upstream backend_pool {
                zone backend_pool 1m;
                peak_ewma;
                circuit_breaker_max_connections 4096;
                outlier_consecutive_5xx 4;
                health_check interval=3s fails=2 passes=2 uri=/healthz;
                server 127.0.0.1:9001 weight=5 max_conns=500 slow_start=10s;
                server 127.0.0.1:9002 weight=3 backup;
            }

            server {
                listen 8080 default_server reuseport;
                server_name example.com *.example.com;
                status_zone main_vhost;

                location ~ ^/v[0-9]{1,2}/items/([0-9]{1,8})$ {
                    limit_req zone=api_rate burst=50 nodelay;
                    proxy_cache edge_cache;
                    proxy_cache_valid 200 302 5m;
                    proxy_cache_lock on;
                    hedged_requests on;
                    hedge_delay 40ms;
                    proxy_pass http://backend_pool;
                }

                location /status/ {
                    status;
                }

                location /api/ {
                    api write=on;
                }
            }
            "#,
        )
        .expect("write app.conf");

        let root_conf = dir.path().join("servu.conf");
        fs::write(
            &root_conf,
            r#"
            worker_processes auto;
            include server.conf;
            events {
                worker_connections 65535;
                multi_accept on;
            }
            http {
                limit_req_zone $binary_remote_addr zone=api_rate:10m rate=250r/s;
                proxy_cache_path /tmp/servu-cache keys_zone=edge_cache:10m max_size=256m inactive=30m;
                include sites-enabled/*.conf;
            }
            "#,
        )
        .expect("write servu.conf");

        let (cfg, ast) = load_config(&root_conf, None, Some("daemon off;")).expect("compile");
        assert_eq!(ast.loaded_files.len(), 3);
        assert_eq!(cfg.global.maxconn, 500_000);
        assert_eq!(cfg.global.envoy_node_id, "edge-01");
        assert!(!cfg.global.daemon);
        assert!(cfg.http.http3_enabled);
        assert_eq!(cfg.http.servers.len(), 1);
        let u = cfg.http.upstreams.get("backend_pool").expect("upstream");
        assert_eq!(u.method, LoadBalanceMethod::PeakEwma);
        assert_eq!(u.circuit_breaker.max_connections, 4096);
        assert_eq!(u.servers.len(), 2);
        assert!(u.health_check.enabled);
    }

    #[test]
    fn enforces_strict_directives_depth_and_validation() {
        let base = Path::new(".");
        // Strict directives rejected inside nested location block
        let res = compile_str(
            r#"
            strict_directives on;
            http {
                server {
                    listen 127.0.0.1:8080;
                    location / {
                        totally_bogus_directive 123;
                    }
                }
            }
            "#,
            base,
        );
        assert!(res.is_err());

        // Invalid percentage rejected
        let bad_pct = compile_str(
            r#"
            http {
                server {
                    listen 127.0.0.1:8080;
                    location / {
                        fault_abort_percent 150%;
                    }
                }
            }
            "#,
            base,
        );
        assert!(bad_pct.is_err());

        // Invalid health match status rejected
        let bad_match = compile_str(
            r#"
            http {
                match ok {
                    status not_a_code;
                }
                server { listen 127.0.0.1:8080; }
            }
            "#,
            base,
        );
        assert!(bad_match.is_err());

        // Excessive nesting depth rejected instead of overflowing stack
        let mut deep = String::new();
        for _ in 0..80 {
            deep.push_str("a { ");
        }
        for _ in 0..80 {
            deep.push_str("} ");
        }
        assert!(compile_str(&deep, base).is_err());
    }
}
