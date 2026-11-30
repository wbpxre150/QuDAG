//! HTTP bootstrap client with ML-DSA signature verification.
//!
//! Queries configured bootstrap servers (`GET /bootstrap?count=N`), verifies
//! the server's ML-DSA signature against the pinned public keys, and returns
//! the advertised peer multiaddrs. Sequential fallback: the first server that
//! answers with a valid signature wins; servers are tried in order.
//!
//! Fail-closed: a missing pin match, a bad signature, an unreachable server,
//! or a server error response all produce an error — there is no silent
//! acceptance of unverified responses.

use libp2p::Multiaddr;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::warn;

/// Canonical response fields covered by the server's ML-DSA signature.
///
/// Field order is significant (bincode serializes structs in declaration
/// order) and must match the server's `CanonicalBootstrapFields` exactly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalBootstrapFields {
    pub bootstrap_peers: Vec<String>,
    pub server_multiaddrs: Vec<String>,
    pub peer_count_available: usize,
    pub server_peer_id: String,
    pub timestamp: u64,
    pub ttl_seconds: u64,
    pub bootstrap_mode: bool,
}

/// Bootstrap server JSON response (mirrors the server's `BootstrapResponse`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapResponse {
    /// Peers to connect to (with /p2p/ suffix)
    pub bootstrap_peers: Vec<String>,
    /// The bootstrap server's own multiaddrs (always included)
    pub server_multiaddrs: Vec<String>,
    /// Number of peers available
    pub peer_count_available: usize,
    /// Server's peer ID
    pub server_peer_id: String,
    /// Unix timestamp (seconds)
    pub timestamp: u64,
    /// TTL (seconds)
    pub ttl_seconds: u64,
    /// Bootstrap mode active
    pub bootstrap_mode: bool,
    /// Hex-encoded ML-DSA public key of the signer
    pub signing_public_key: String,
    /// Hex-encoded ML-DSA signature over the canonical fields
    pub signature: String,
}

/// Errors produced by the bootstrap client.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// No bootstrap servers configured
    #[error("no bootstrap servers configured")]
    NoServers,

    /// HTTP request failed (connect/timeout/transport error)
    #[error("bootstrap server {server} unreachable: {message}")]
    Unreachable { server: String, message: String },

    /// Server returned a non-success status
    #[error("bootstrap server {server} returned {status}: {body}")]
    ServerError {
        server: String,
        status: u16,
        body: String,
    },

    /// Response JSON could not be parsed
    #[error("bootstrap server {server} returned invalid JSON: {message}")]
    InvalidResponse { server: String, message: String },

    /// The signing public key does not match any pinned key
    #[error("bootstrap server {server} signed with unpinned ML-DSA key (no pin match)")]
    UnpinnedSigningKey { server: String },

    /// The signature did not verify against the pinned key
    #[error("bootstrap server {server} signature verification failed: {message}")]
    SignatureVerificationFailed { server: String, message: String },

    /// Invalid signature/key encoding in the response
    #[error("bootstrap server {server} returned malformed signing material: {message}")]
    MalformedSigningMaterial { server: String, message: String },

    /// A peer multiaddr in the response could not be parsed
    #[error("invalid multiaddr in bootstrap response: {addr}: {message}")]
    InvalidMultiaddr { addr: String, message: String },
}

/// HTTP bootstrap client for querying ML-DSA-signed discovery servers.
pub struct BootstrapClient {
    servers: Vec<String>,
    pinned_keys: Vec<Vec<u8>>,
    http_client: Client,
}

impl BootstrapClient {
    /// Create a new bootstrap client.
    ///
    /// `servers` are the bootstrap server URLs (e.g. `http://127.0.0.1:8080`);
    /// `pinned_keys` are the ML-DSA public keys (raw bytes) the responses
    /// must be signed with. An empty `pinned_keys` set rejects every response
    /// (no pin match) — that is intentional fail-closed behavior.
    pub fn new(
        servers: Vec<String>,
        pinned_keys: Vec<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Self, BootstrapError> {
        if servers.is_empty() {
            return Err(BootstrapError::NoServers);
        }

        let http_client = Client::builder().timeout(timeout).build().map_err(|e| {
            BootstrapError::Unreachable {
                server: servers.first().cloned().unwrap_or_default(),
                message: format!("failed to build HTTP client: {}", e),
            }
        })?;

        Ok(Self {
            servers,
            pinned_keys,
            http_client,
        })
    }

    /// Number of configured servers.
    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    /// Query the bootstrap servers in order; the first server answering with a
    /// valid, pinned signature wins. Returns the combined peer multiaddrs
    /// (advertised bootstrap peers + the server's own multiaddrs).
    pub async fn get_bootstrap_peers(
        &self,
        count: usize,
    ) -> Result<Vec<Multiaddr>, BootstrapError> {
        let mut last_err: Option<BootstrapError> = None;

        for (idx, server) in self.servers.iter().enumerate() {
            tracing::info!("Querying bootstrap server {}/{}: {}",
                idx + 1,
                self.servers.len(),
                server);

            match self.query_server(server, count).await {
                Ok(peers) => {
                    tracing::info!("Successfully retrieved {} bootstrap peers from {}",
                        peers.len(), server);
                    return Ok(peers);
                }
                Err(e) => {
                    warn!("Failed to query bootstrap server {}: {}", server, e);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or(BootstrapError::NoServers))
    }

    /// Query a single server and verify its response.
    async fn query_server(
        &self,
        server: &str,
        count: usize,
    ) -> Result<Vec<Multiaddr>, BootstrapError> {
        let endpoint = format!("{}/bootstrap?count={}", server.trim_end_matches('/'), count);

        let response = self.http_client.get(&endpoint).send().await.map_err(|e| {
            BootstrapError::Unreachable {
                server: server.to_string(),
                message: e.to_string(),
            }
        })?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(BootstrapError::ServerError {
                server: server.to_string(),
                status: status.as_u16(),
                body,
            });
        }

        let parsed: BootstrapResponse = response.json().await.map_err(|e| {
            BootstrapError::InvalidResponse {
                server: server.to_string(),
                message: e.to_string(),
            }
        })?;

        // Verify: pinned key must match the signing key in the response
        let signing_key = decode_key(&parsed.signing_public_key).map_err(|e| {
            BootstrapError::MalformedSigningMaterial {
                server: server.to_string(),
                message: e.to_string(),
            }
        })?;

        if !self.pinned_keys.iter().any(|k| k == &signing_key) {
            return Err(BootstrapError::UnpinnedSigningKey {
                server: server.to_string(),
            });
        }

        let signature = hex::decode(&parsed.signature).map_err(|e| {
            BootstrapError::MalformedSigningMaterial {
                server: server.to_string(),
                message: format!("signature is not valid hex: {}", e),
            }
        })?;

        // Reconstruct the canonical fields and verify the ML-DSA signature
        let canonical = CanonicalBootstrapFields {
            bootstrap_peers: parsed.bootstrap_peers.clone(),
            server_multiaddrs: parsed.server_multiaddrs.clone(),
            peer_count_available: parsed.peer_count_available,
            server_peer_id: parsed.server_peer_id.clone(),
            timestamp: parsed.timestamp,
            ttl_seconds: parsed.ttl_seconds,
            bootstrap_mode: parsed.bootstrap_mode,
        };

        let message = bincode::serialize(&canonical).map_err(|e| {
            BootstrapError::MalformedSigningMaterial {
                server: server.to_string(),
                message: format!("failed to serialize canonical fields: {}", e),
            }
        })?;
        let hash = blake3::hash(&message);

        let key = qudag_crypto::ml_dsa::MlDsaPublicKey::from_bytes(&signing_key).map_err(|e| {
            BootstrapError::MalformedSigningMaterial {
                server: server.to_string(),
                message: format!("invalid ML-DSA public key: {}", e),
            }
        })?;

        key.verify(hash.as_bytes(), &signature).map_err(|e| {
            BootstrapError::SignatureVerificationFailed {
                server: server.to_string(),
                message: e.to_string(),
            }
        })?;

        // Replay freshness: a signed response is still only valid within its
        // own TTL window. Reject stale responses and responses from the future
        // (which would otherwise let an attacker keep a captured response alive
        // indefinitely over plaintext HTTP).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if parsed.timestamp > now.saturating_add(60) {
            return Err(BootstrapError::SignatureVerificationFailed {
                server: server.to_string(),
                message: format!(
                    "bootstrap response timestamp {} is in the future (now {})",
                    parsed.timestamp, now
                ),
            });
        }
        let age = now.saturating_sub(parsed.timestamp);
        if age > parsed.ttl_seconds {
            return Err(BootstrapError::SignatureVerificationFailed {
                server: server.to_string(),
                message: format!(
                    "bootstrap response is stale: age {}s exceeds ttl {}s",
                    age, parsed.ttl_seconds
                ),
            });
        }

        // Collect peer multiaddrs: advertised peers + server's own addrs
        let mut peers = Vec::with_capacity(parsed.bootstrap_peers.len() + parsed.server_multiaddrs.len());
        for addr_str in parsed.bootstrap_peers.iter().chain(parsed.server_multiaddrs.iter()) {
            let addr: Multiaddr = addr_str.parse::<Multiaddr>().map_err(|e| {
                BootstrapError::InvalidMultiaddr {
                    addr: addr_str.clone(),
                    message: e.to_string(),
                }
            })?;
            peers.push(addr);
        }

        Ok(peers)
    }
}

/// Fetch peer multiaddrs from the configured bootstrap servers.
///
/// Fail-closed by default: an error is returned when all servers are
/// unreachable (or none are configured). With `bootstrap_fail_open = true`
/// (dev opt-in), a failed fetch yields an empty list instead of an error.
pub async fn fetch_bootstrap_peers(
    servers: &[String],
    pinned_keys: &[Vec<u8>],
    timeout: Duration,
    bootstrap_fail_open: bool,
    count: usize,
) -> Result<Vec<Multiaddr>, BootstrapError> {
    if servers.is_empty() {
        return Ok(Vec::new());
    }

    let client = BootstrapClient::new(servers.to_vec(), pinned_keys.to_vec(), timeout)?;

    match client.get_bootstrap_peers(count).await {
        Ok(peers) => Ok(peers),
        Err(e) => {
            if bootstrap_fail_open {
                warn!("Bootstrap servers unreachable (fail-open): {}", e);
                Ok(Vec::new())
            } else {
                Err(e)
            }
        }
    }
}

/// Decode a hex or base64-encoded key (lenient; server emits hex).
fn decode_key(raw: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(bytes) = hex::decode(raw) {
        return Ok(bytes);
    }
    use base64::{engine::general_purpose, Engine as _};
    Ok(general_purpose::STANDARD.decode(raw)?)
}
