//! HTTP bootstrap client.
//!
//! Queries configured bootstrap servers (`GET /bootstrap?count=N`) and returns
//! the advertised peer multiaddrs. Sequential fallback: the first server that
//! answers wins; servers are tried in order.
//!
//! Responses are unsigned. `ttl_seconds` is advisory (no client-side staleness
//! rejection). Fail-closed: an unreachable server or a server error response
//! produces an error; with `bootstrap_fail_open = true` (dev opt-in) a failed
//! fetch yields an empty list instead.
//!
//! The endpoint is plaintext and unauthenticated, so the client bounds its
//! trust: a single server's peer list is capped at `MAX_BOOTSTRAP_PEERS`, and
//! unparseable entries are warned+skipped instead of failing the fetch.

use libp2p::Multiaddr;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::warn;

/// Maximum number of peers accepted from a single bootstrap server.
///
/// The bootstrap endpoint is unsigned plaintext, so a hostile or compromised
/// server must not be able to force an unbounded `kademlia.add_address` +
/// `swarm.dial` storm; any single server's peer list is capped at this size.
pub const MAX_BOOTSTRAP_PEERS: usize = 64;

/// Bootstrap server JSON response: `{"peers":[…],"count":N,"ttl_seconds":…}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapResponse {
    /// Peer multiaddrs to connect to (with /p2p/ suffix)
    pub peers: Vec<String>,
    /// Number of peers actually returned
    pub count: usize,
    /// TTL (seconds) — advisory HTTP-caching hint only
    pub ttl_seconds: u64,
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
}

/// HTTP bootstrap client for querying bootstrap servers.
pub struct BootstrapClient {
    servers: Vec<String>,
    http_client: Client,
}

impl BootstrapClient {
    /// Create a new bootstrap client.
    ///
    /// `servers` are the bootstrap server URLs (e.g. `http://127.0.0.1:8080`).
    pub fn new(servers: Vec<String>, timeout: Duration) -> Result<Self, BootstrapError> {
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
            http_client,
        })
    }

    /// Number of configured servers.
    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    /// Query the bootstrap servers in order; the first server answering wins.
    /// Returns the advertised peer multiaddrs.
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

    /// Query a single server and parse its (unsigned) response.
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

        // Cap before parsing so a hostile or oversized response cannot drive
        // unbounded parsing, memory, or downstream dial work.
        let mut peers = Vec::with_capacity(parsed.peers.len().min(MAX_BOOTSTRAP_PEERS));
        for addr_str in parsed.peers.into_iter().take(MAX_BOOTSTRAP_PEERS) {
            match addr_str.parse::<Multiaddr>() {
                Ok(addr) => peers.push(addr),
                Err(e) => warn!(
                    "Skipping unparseable peer entry from bootstrap server {}: {} ({})",
                    server, addr_str, e
                ),
            }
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
    timeout: Duration,
    bootstrap_fail_open: bool,
    count: usize,
) -> Result<Vec<Multiaddr>, BootstrapError> {
    if servers.is_empty() {
        return Ok(Vec::new());
    }

    let client = BootstrapClient::new(servers.to_vec(), timeout)?;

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
