//! Pure-Rust RFC 8555 ACME v2 client (`acme_client` / `acme`) supporting ECDSA P-256
//! JWS signing (`p256`), directory discovery, account registration, order creation,
//! HTTP-01 challenge publishing to Servu's live challenge directory, CSR finalization,
//! and hot-installing the issued certificate into `SniCertResolver`.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde::Deserialize;
use serde_json::{Value, json};
use servu_config::AcmeClientConfig;
use servu_core::{Result, ServuError};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::tls::SniCertResolver;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrderResponse {
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthzResponse {
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: String,
}

/// Validate an RFC 8555 HTTP-01 challenge token (base64url characters only, no path separators).
#[inline]
pub fn is_valid_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Pure-Rust ACME v2 client instance bound to a single `acme_client` configuration block.
#[derive(Debug)]
pub struct AcmeClient {
    config: AcmeClientConfig,
    account_key: SigningKey,
    http_client: Client<HttpConnector, Full<Bytes>>,
}

impl AcmeClient {
    pub fn new(config: AcmeClientConfig) -> Self {
        let mut rng = rand::thread_rng();
        let account_key = SigningKey::random(&mut rng);
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        let http_client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            config,
            account_key,
            http_client,
        }
    }

    /// Compute RFC 7638 JWK JSON and thumbprint (`SHA-256` base64url) for the P-256 account key.
    fn jwk_and_thumbprint(&self) -> (Value, String) {
        let verifying = self.account_key.verifying_key();
        let encoded = verifying.to_encoded_point(false);
        let x = B64_URL.encode(encoded.x().expect("P-256 x coord"));
        let y = B64_URL.encode(encoded.y().expect("P-256 y coord"));
        // RFC 7638 canonical key order: crv, kty, x, y
        let canonical = format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}");
        let thumb = B64_URL.encode(Sha256::digest(canonical.as_bytes()));
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
        });
        (jwk, thumb)
    }

    /// Build a flattened RFC 8555 JWS (`ES256`) body signed by `self.account_key`.
    fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Bytes {
        let protected = match kid {
            Some(k) => json!({
                "alg": "ES256",
                "kid": k,
                "nonce": nonce,
                "url": url,
            }),
            None => {
                let (jwk, _) = self.jwk_and_thumbprint();
                json!({
                    "alg": "ES256",
                    "jwk": jwk,
                    "nonce": nonce,
                    "url": url,
                })
            }
        };
        let protected_b64 = B64_URL.encode(protected.to_string().as_bytes());
        let payload_b64 = match payload {
            Some(v) => B64_URL.encode(v.to_string().as_bytes()),
            None => String::new(), // POST-as-GET per RFC 8555 §6.3
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig: Signature = self.account_key.sign(signing_input.as_bytes());
        let sig_b64 = B64_URL.encode(sig.to_bytes());
        let body = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": sig_b64,
        });
        Bytes::from(body.to_string())
    }

    async fn http_req(
        &self,
        method: Method,
        url: &str,
        body: Bytes,
        content_type: Option<&str>,
    ) -> Result<(http::StatusCode, http::HeaderMap, Bytes)> {
        let uri: Uri = url
            .parse()
            .map_err(|e| ServuError::Tls(format!("invalid ACME URL '{url}': {e}")))?;
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        let req = builder
            .body(Full::new(body))
            .map_err(|e| ServuError::Tls(format!("ACME request build error: {e}")))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let resp = tokio::time::timeout_at(deadline, self.http_client.request(req))
            .await
            .map_err(|_| ServuError::Tls(format!("ACME request to '{url}' timed out")))?
            .map_err(|e| ServuError::Tls(format!("ACME HTTP error for '{url}': {e}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let limited = http_body_util::Limited::new(resp.into_body(), 4 * 1024 * 1024);
        let data = tokio::time::timeout_at(deadline, limited.collect())
            .await
            .map_err(|_| ServuError::Tls(format!("ACME response body read for '{url}' timed out")))?
            .map_err(|e| ServuError::Tls(format!("ACME response body read failed: {e}")))?
            .to_bytes();
        Ok((status, headers, data))
    }

    async fn fetch_nonce(&self, new_nonce_url: &str) -> Result<String> {
        let (_, hdrs, _) = self
            .http_req(Method::HEAD, new_nonce_url, Bytes::new(), None)
            .await?;
        hdrs.get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| ServuError::Tls("ACME server did not return Replay-Nonce".into()))
    }

    /// Execute a full RFC 8555 HTTP-01 issuance flow for `domains`, writing challenge tokens
    /// into `<state_path>/challenges/<token>`, persisting the issued PEM cert/key, and
    /// hot-installing them into `resolver`.
    pub async fn issue_certificate(
        &self,
        domains: &[String],
        resolver: &SniCertResolver,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        if domains.is_empty() {
            return Err(ServuError::Tls(
                "ACME order requires at least one domain".into(),
            ));
        }

        // 1. Directory discovery
        let (_, _, dir_bytes) = self
            .http_req(Method::GET, &self.config.directory_url, Bytes::new(), None)
            .await?;
        let dir: AcmeDirectory = serde_json::from_slice(&dir_bytes)
            .map_err(|e| ServuError::Tls(format!("invalid ACME directory JSON: {e}")))?;

        let mut nonce = self.fetch_nonce(&dir.new_nonce).await?;

        // 2. Register account (`newAccount`)
        let contact: Vec<String> = self
            .config
            .email
            .iter()
            .map(|e| format!("mailto:{e}"))
            .collect();
        let acct_payload = json!({
            "termsOfServiceAgreed": true,
            "contact": contact,
        });
        let acct_jws = self.sign_jws(&dir.new_account, &nonce, None, Some(&acct_payload));
        let (st, hdrs, _) = self
            .http_req(
                Method::POST,
                &dir.new_account,
                acct_jws,
                Some("application/jose+json"),
            )
            .await?;
        if !st.is_success() {
            return Err(ServuError::Tls(format!("ACME newAccount failed: {st}")));
        }
        if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            nonce = n.to_owned();
        }
        let account_kid = hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| ServuError::Tls("ACME newAccount missing Location kid".into()))?;

        // 3. Create order (`newOrder`)
        let identifiers: Vec<Value> = domains
            .iter()
            .map(|d| json!({ "type": "dns", "value": d }))
            .collect();
        let order_jws = self.sign_jws(
            &dir.new_order,
            &nonce,
            Some(&account_kid),
            Some(&json!({ "identifiers": identifiers })),
        );
        let (st, hdrs, order_bytes) = self
            .http_req(
                Method::POST,
                &dir.new_order,
                order_jws,
                Some("application/jose+json"),
            )
            .await?;
        if !st.is_success() {
            return Err(ServuError::Tls(format!("ACME newOrder failed: {st}")));
        }
        if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            nonce = n.to_owned();
        }
        let order_url = hdrs
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let order: AcmeOrderResponse = serde_json::from_slice(&order_bytes)
            .map_err(|e| ServuError::Tls(format!("invalid ACME order JSON: {e}")))?;

        // 4. Fulfill HTTP-01 authorizations
        let (_, thumbprint) = self.jwk_and_thumbprint();
        let challenges_dir = self.config.state_path.join("challenges");
        let _ = fs::create_dir_all(&challenges_dir);

        for authz_url in &order.authorizations {
            let authz_jws = self.sign_jws(authz_url, &nonce, Some(&account_kid), None);
            let (_, hdrs, authz_bytes) = self
                .http_req(
                    Method::POST,
                    authz_url,
                    authz_jws,
                    Some("application/jose+json"),
                )
                .await?;
            if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                nonce = n.to_owned();
            }
            let authz: AcmeAuthzResponse = serde_json::from_slice(&authz_bytes)
                .map_err(|e| ServuError::Tls(format!("invalid ACME authz JSON: {e}")))?;
            if authz.status == "valid" {
                continue;
            }
            let http01 = authz
                .challenges
                .iter()
                .find(|c| c.kind == "http-01")
                .ok_or_else(|| ServuError::Tls("ACME authz has no http-01 challenge".into()))?;
            if !is_valid_acme_token(&http01.token) {
                return Err(ServuError::Tls(format!(
                    "ACME server returned invalid HTTP-01 token '{}'",
                    http01.token
                )));
            }
            let key_auth = format!("{}.{thumbprint}", http01.token);
            let token_path = challenges_dir.join(&http01.token);
            fs::write(&token_path, key_auth.as_bytes()).map_err(|e| {
                ServuError::io(
                    format!("writing ACME challenge '{}'", token_path.display()),
                    e,
                )
            })?;

            // Trigger challenge validation
            let trig_jws = self.sign_jws(&http01.url, &nonce, Some(&account_kid), Some(&json!({})));
            let (_, hdrs, _) = self
                .http_req(
                    Method::POST,
                    &http01.url,
                    trig_jws,
                    Some("application/jose+json"),
                )
                .await?;
            if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                nonce = n.to_owned();
            }

            // Poll authorization status
            let mut authz_valid = false;
            for _ in 0..30 {
                let poll_jws = self.sign_jws(authz_url, &nonce, Some(&account_kid), None);
                let (_, hdrs, body) = self
                    .http_req(
                        Method::POST,
                        authz_url,
                        poll_jws,
                        Some("application/jose+json"),
                    )
                    .await?;
                if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                    nonce = n.to_owned();
                }
                if let Ok(a) = serde_json::from_slice::<AcmeAuthzResponse>(&body) {
                    if a.status == "valid" {
                        authz_valid = true;
                        break;
                    }
                    if a.status == "invalid" {
                        let _ = fs::remove_file(&token_path);
                        return Err(ServuError::Tls("ACME HTTP-01 challenge failed".into()));
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let _ = fs::remove_file(&token_path);
            if !authz_valid {
                return Err(ServuError::Tls(
                    "ACME HTTP-01 authorization timed out before becoming valid".into(),
                ));
            }
        }

        // 5. Generate CSR & finalize order
        let key_pair = rcgen::KeyPair::generate()
            .map_err(|e| ServuError::Tls(format!("CSR keypair generation failed: {e}")))?;
        let params = rcgen::CertificateParams::new(domains.to_vec())
            .map_err(|e| ServuError::Tls(format!("CSR params error: {e}")))?;
        let csr = params
            .serialize_request(&key_pair)
            .map_err(|e| ServuError::Tls(format!("CSR serialization failed: {e}")))?;
        let csr_b64 = B64_URL.encode(csr.der());
        let key_pem = key_pair.serialize_pem().into_bytes();

        let fin_jws = self.sign_jws(
            &order.finalize,
            &nonce,
            Some(&account_kid),
            Some(&json!({ "csr": csr_b64 })),
        );
        let (st, hdrs, fin_bytes) = self
            .http_req(
                Method::POST,
                &order.finalize,
                fin_jws,
                Some("application/jose+json"),
            )
            .await?;
        if !st.is_success() {
            return Err(ServuError::Tls(format!("ACME finalize failed: {st}")));
        }
        if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            nonce = n.to_owned();
        }
        let mut final_order: AcmeOrderResponse = serde_json::from_slice(&fin_bytes)
            .map_err(|e| ServuError::Tls(format!("invalid finalize response: {e}")))?;

        if final_order.certificate.is_none()
            && let Some(ref o_url) = order_url
        {
            for _ in 0..10 {
                let pj = self.sign_jws(o_url, &nonce, Some(&account_kid), None);
                let (_, hdrs, b) = self
                    .http_req(Method::POST, o_url, pj, Some("application/jose+json"))
                    .await?;
                if let Some(n) = hdrs.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                    nonce = n.to_owned();
                }
                if let Ok(o) = serde_json::from_slice::<AcmeOrderResponse>(&b)
                    && o.certificate.is_some()
                {
                    final_order = o;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }

        let cert_url = final_order.certificate.ok_or_else(|| {
            ServuError::Tls("ACME order completed without certificate URL".into())
        })?;

        // 6. Download PEM certificate chain
        let cert_jws = self.sign_jws(&cert_url, &nonce, Some(&account_kid), None);
        let (st, _, cert_pem_bytes) = self
            .http_req(
                Method::POST,
                &cert_url,
                cert_jws,
                Some("application/jose+json"),
            )
            .await?;
        if !st.is_success() {
            return Err(ServuError::Tls(format!("ACME cert download failed: {st}")));
        }

        let cert_pem = cert_pem_bytes.to_vec();
        persist_cert_files(&self.config.state_path, &domains[0], &cert_pem, &key_pem);
        resolver.install_pem_cert(domains, &cert_pem, &key_pem, None)?;
        info!(domains = ?domains, "ACME certificate issued and hot-installed");
        Ok((cert_pem, key_pem))
    }
}

fn persist_cert_files(state_dir: &Path, primary: &str, cert_pem: &[u8], key_pem: &[u8]) {
    let safe_name: String = primary
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe_name.is_empty() || safe_name == "." || safe_name == ".." {
        return;
    }
    let dir = state_dir.join(safe_name);
    if fs::create_dir_all(&dir).is_ok() {
        let _ = fs::write(dir.join("fullchain.pem"), cert_pem);
        let key_path = dir.join("privkey.pem");
        if fs::write(&key_path, key_pem).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

/// Spawn background ACME issuance tasks for any vhost specifying `acme <client_name>;`.
pub fn spawn_acme_workers(
    http: &servu_config::HttpConfig,
    resolver: Arc<SniCertResolver>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    for srv in &http.servers {
        let Some(ref client_name) = srv.acme_client else {
            continue;
        };
        let Some(acme_cfg) = http.acme_clients.get(client_name).cloned() else {
            warn!(
                client = client_name,
                "vhost references undefined acme_client"
            );
            continue;
        };
        let domains: Vec<String> = srv
            .server_names
            .iter()
            .filter(|n| *n != "_" && !n.starts_with('~') && !n.contains('*'))
            .cloned()
            .collect();
        if domains.is_empty() {
            continue;
        }
        let res = Arc::clone(&resolver);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let client = AcmeClient::new(acme_cfg);
            loop {
                if *rx.borrow() {
                    break;
                }
                if let Err(e) = client.issue_certificate(&domains, &res).await {
                    warn!(domains = ?domains, error = %e, "ACME issuance attempt failed; will retry");
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(12 * 3600)) => {}
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }
    let _ = shutdown_rx.borrow_and_update();
}
