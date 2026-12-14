//! Pure-Rust `rustls` TLS 1.2 / 1.3 multi-cert SNI resolver (backed by `rustls-rustcrypto`),
//! OCSP stapling (`ssl_stapling` / `ssl_stapling_file`), hot-swappable ACME certificates,
//! and QUIC/HTTP/3 TLS configuration.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use parking_lot::RwLock;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use servu_config::HttpConfig;
use servu_core::{Result, ServuError};
use tracing::warn;

/// Pure-Rust RustCrypto `CryptoProvider` (zero OpenSSL, zero `ring` C/ASM for TLS).
pub fn pure_rust_crypto_provider() -> CryptoProvider {
    rustls_rustcrypto::provider()
}

/// Multi-certificate SNI resolver selecting per-vhost `CertifiedKey`s with wildcard,
/// OCSP stapling, runtime ACME certificate injection, and ephemeral self-signed fallback.
#[derive(Debug)]
pub struct SniCertResolver {
    exact: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    wildcards: RwLock<Vec<(String, Arc<CertifiedKey>)>>,
    fallback: RwLock<Arc<CertifiedKey>>,
}

impl SniCertResolver {
    pub fn from_http_config(http: &HttpConfig) -> Result<Arc<Self>> {
        let _ = pure_rust_crypto_provider().install_default();
        let fallback = Arc::new(generate_self_signed_certified_key(&[
            "localhost".to_owned(),
            "servu.local".to_owned(),
        ])?);

        let mut exact = HashMap::new();
        let mut wildcards = Vec::new();
        let mut default_override: Option<Arc<CertifiedKey>> = None;

        for srv in &http.servers {
            let has_ssl_listen = srv.listens.iter().any(|l| l.ssl || l.http3);
            if !has_ssl_listen && srv.ssl_certificate.is_none() {
                continue;
            }

            let mut ck_val = match (&srv.ssl_certificate, &srv.ssl_certificate_key) {
                (Some(cert_path), Some(key_path)) if cert_path.exists() && key_path.exists() => {
                    load_certified_key_from_pem(cert_path, key_path)?
                }
                (Some(cert_path), _) => {
                    warn!(
                        cert = %cert_path.display(),
                        "TLS certificate file not found on disk; using ephemeral self-signed certificate"
                    );
                    let names: Vec<String> = srv
                        .server_names
                        .iter()
                        .filter(|n| *n != "_" && !n.starts_with('~') && !n.contains('*'))
                        .cloned()
                        .collect();
                    let subject_names = if names.is_empty() {
                        vec!["localhost".to_owned()]
                    } else {
                        names
                    };
                    generate_self_signed_certified_key(&subject_names)?
                }
                _ => (*fallback).clone(),
            };

            // Attach DER OCSP stapling response if `ssl_stapling on;` and `ssl_stapling_file` is present
            if (http.ssl_stapling || srv.ssl_stapling.unwrap_or(false))
                && let Some(ref ocsp_path) = srv.ssl_stapling_file
            {
                match fs::read(ocsp_path) {
                    Ok(der) if !der.is_empty() => {
                        ck_val.ocsp = Some(der);
                    }
                    Ok(_) => {
                        warn!(path = %ocsp_path.display(), "OCSP stapling file is empty");
                    }
                    Err(e) => {
                        warn!(
                            path = %ocsp_path.display(),
                            error = %e,
                            "Could not read ssl_stapling_file"
                        );
                    }
                }
            }

            let ck = Arc::new(ck_val);

            if default_override.is_none() || srv.listens.iter().any(|l| l.default_server && l.ssl) {
                default_override = Some(Arc::clone(&ck));
            }

            for name in &srv.server_names {
                if name == "_" || name.starts_with('~') {
                    continue;
                }
                if let Some(rest) = name.strip_prefix("*.") {
                    wildcards.push((format!(".{}", rest.to_ascii_lowercase()), Arc::clone(&ck)));
                } else {
                    exact.insert(name.to_ascii_lowercase(), Arc::clone(&ck));
                }
            }
        }

        wildcards.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        Ok(Arc::new(Self {
            exact: RwLock::new(exact),
            wildcards: RwLock::new(wildcards),
            fallback: RwLock::new(default_override.unwrap_or(fallback)),
        }))
    }

    /// Hot-install a freshly issued ACME (or reloaded) PEM certificate + key for `domains`.
    pub fn install_pem_cert(
        &self,
        domains: &[String],
        cert_pem: &[u8],
        key_pem: &[u8],
        ocsp_der: Option<Vec<u8>>,
    ) -> Result<()> {
        let mut ck = load_certified_key_from_pem_bytes(cert_pem, key_pem)?;
        ck.ocsp = ocsp_der;
        let arc = Arc::new(ck);
        let mut exact = self.exact.write();
        for d in domains {
            exact.insert(d.to_ascii_lowercase(), Arc::clone(&arc));
        }
        Ok(())
    }

    /// Hot-update the stapled OCSP DER response for a domain without dropping connections.
    pub fn update_ocsp_for_domain(&self, domain: &str, ocsp_der: Vec<u8>) {
        let mut exact = self.exact.write();
        if let Some(existing) = exact.get(&domain.to_ascii_lowercase()) {
            let mut cloned = (**existing).clone();
            cloned.ocsp = Some(ocsp_der);
            exact.insert(domain.to_ascii_lowercase(), Arc::new(cloned));
        }
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let lower = sni.to_ascii_lowercase();
            if let Some(ck) = self.exact.read().get(&lower) {
                return Some(Arc::clone(ck));
            }
            for (suffix, ck) in self.wildcards.read().iter() {
                if lower.ends_with(suffix.as_str()) && lower.len() > suffix.len() {
                    return Some(Arc::clone(ck));
                }
            }
        }
        Some(Arc::clone(&self.fallback.read()))
    }
}

pub fn load_certified_key_from_pem(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    let cert_file = File::open(cert_path).map_err(|e| {
        ServuError::io(
            format!("opening ssl_certificate '{}'", cert_path.display()),
            e,
        )
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ServuError::Tls(format!("invalid PEM cert '{}': {e}", cert_path.display())))?;
    if certs.is_empty() {
        return Err(ServuError::Tls(format!(
            "no certificates found in '{}'",
            cert_path.display()
        )));
    }

    let key_file = File::open(key_path).map_err(|e| {
        ServuError::io(
            format!("opening ssl_certificate_key '{}'", key_path.display()),
            e,
        )
    })?;
    let mut key_reader = BufReader::new(key_file);
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| ServuError::Tls(format!("invalid PEM key '{}': {e}", key_path.display())))?
        .ok_or_else(|| {
            ServuError::Tls(format!("no private key found in '{}'", key_path.display()))
        })?;

    let signing_key = pure_rust_crypto_provider()
        .key_provider
        .load_private_key(priv_key)
        .map_err(|e| ServuError::Tls(format!("loading private key failed: {e}")))?;

    Ok(CertifiedKey::new(certs, signing_key))
}

pub fn load_certified_key_from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ServuError::Tls(format!("invalid PEM cert bytes: {e}")))?;
    if certs.is_empty() {
        return Err(ServuError::Tls("empty PEM certificate chain".into()));
    }

    let mut key_reader = BufReader::new(key_pem);
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| ServuError::Tls(format!("invalid PEM key bytes: {e}")))?
        .ok_or_else(|| ServuError::Tls("no private key in PEM bytes".into()))?;

    let signing_key = pure_rust_crypto_provider()
        .key_provider
        .load_private_key(priv_key)
        .map_err(|e| ServuError::Tls(format!("loading private key failed: {e}")))?;

    Ok(CertifiedKey::new(certs, signing_key))
}

fn generate_self_signed_certified_key(subject_alt_names: &[String]) -> Result<CertifiedKey> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| ServuError::Tls(format!("rcgen self-signed cert failed: {e}")))?;
    let cert_der = CertificateDer::from(certified.cert);
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let signing_key = pure_rust_crypto_provider()
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| ServuError::Tls(format!("loading generated key failed: {e}")))?;
    Ok(CertifiedKey::new(vec![cert_der], signing_key))
}

/// Build `rustls::ServerConfig` for TCP HTTPS listeners (ALPN `h2`, `http/1.1`).
pub fn build_tcp_tls_config(
    resolver: Arc<dyn ResolvesServerCert>,
    enable_http2: bool,
) -> Arc<ServerConfig> {
    let provider = Arc::new(pure_rust_crypto_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS 1.2/1.3 protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    cfg.alpn_protocols = if enable_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Arc::new(cfg)
}

/// Build `rustls::ServerConfig` for QUIC / HTTP/3 UDP listeners (TLS 1.3 + ALPN `h3`).
/// Uses the QUIC-capable cipher suite provider required by `quinn-proto`.
#[allow(deprecated)]
pub fn build_quic_tls_config(resolver: Arc<dyn ResolvesServerCert>) -> Result<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ServuError::Tls(format!("TLS 1.3 setup for QUIC failed: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.max_early_data_size = u32::MAX;
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

/// Dynamic `ResolvesServerCert` delegator backed by `ArcSwap<SniCertResolver>` so `SIGHUP`
/// hot-reloads TLS certificates and OCSP staples on unchanged TCP and QUIC listeners.
#[derive(Debug)]
pub struct DynamicSniResolver {
    inner: Arc<arc_swap::ArcSwap<SniCertResolver>>,
}

impl DynamicSniResolver {
    pub fn new(initial: Arc<SniCertResolver>) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(arc_swap::ArcSwap::from(initial)),
        })
    }

    pub fn swap(&self, next: Arc<SniCertResolver>) {
        self.inner.store(next);
    }
}

impl ResolvesServerCert for DynamicSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.inner.load().resolve(client_hello)
    }
}

/// Build an outbound `rustls::ClientConfig` for HTTPS upstream backends (`proxy_pass https://...`).
pub fn build_upstream_tls_client_config(verify_certs: bool) -> Arc<ClientConfig> {
    let provider = Arc::new(pure_rust_crypto_provider());
    if verify_certs {
        let roots = RootCertStore::empty();
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS client versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    } else {
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyUpstreamCert))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

/// Permissive certificate verifier used when `proxy_ssl_verify off;` (NGINX default).
#[derive(Debug)]
struct NoVerifyUpstreamCert;

impl rustls::client::danger::ServerCertVerifier for NoVerifyUpstreamCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &pure_rust_crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pure_rust_crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        pure_rust_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
