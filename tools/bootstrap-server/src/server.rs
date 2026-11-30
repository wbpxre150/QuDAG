//! HTTP server for the bootstrap service.
//!
//! Exposes `GET /bootstrap?count=N` and `GET /health` returning JSON responses.
//! Responses are signed with the server's ML-DSA keypair (see `signing.rs`).
//! Per the fail-closed posture, every error response is a JSON body.

use axum::{
    extract::{RawQuery, State},
    http::StatusCode,
    response::Json,
    routing::get,
    Router,
};
use libp2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::health_registry::HealthRegistry;
use crate::signing::{sign_canonical_fields, CanonicalBootstrapFields};
use qudag_crypto::ml_dsa::MlDsaKeyPair;

/// Default number of peers to advertise when `count` is omitted.
pub const DEFAULT_COUNT: usize = 3;

/// Application state shared across handlers.
#[derive(Clone)]
pub struct AppState {
    /// Shared health registry (async lock)
    pub health_registry: Arc<tokio::sync::RwLock<HealthRegistry>>,
    /// Server's own peer ID
    pub server_peer_id: PeerId,
    /// Server's own listen addresses (always advertised)
    pub server_multiaddrs: Vec<Multiaddr>,
    /// ML-DSA signing keypair
    pub signing_keypair: Arc<MlDsaKeyPair>,
    /// TTL (seconds) advertised in /bootstrap responses
    pub ttl_seconds: u64,
}

/// Build the axum router. No CORS layer — the service is internal/pinned.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/bootstrap", get(bootstrap_handler))
        .route("/health", get(health_handler))
        .with_state(state)
}

/// Response type for /bootstrap endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapResponse {
    /// Peers the client may connect to (with /p2p/ suffix)
    pub bootstrap_peers: Vec<String>,
    /// The bootstrap server's own multiaddrs (always included; cold-start fix)
    pub server_multiaddrs: Vec<String>,
    /// Number of peers available for bootstrap
    pub peer_count_available: usize,
    /// Server's peer ID
    pub server_peer_id: String,
    /// Unix timestamp (seconds)
    pub timestamp: u64,
    /// TTL (seconds) for caching
    pub ttl_seconds: u64,
    /// Bootstrap mode active (server below threshold)
    pub bootstrap_mode: bool,
    /// Hex-encoded ML-DSA public key of the signer
    pub signing_public_key: String,
    /// Hex-encoded ML-DSA signature over the canonical fields
    pub signature: String,
}

/// Response type for /health endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    /// "healthy" | "degraded" | "unhealthy" | "bootstrapping" | "waiting_for_peers"
    pub status: String,
    /// Total peers tracked
    pub peer_count: usize,
    /// Connected peers
    pub connected_peers: usize,
    /// Healthy peers (score >= 2)
    pub healthy_peers: usize,
    /// Bootstrap mode active
    pub bootstrap_mode: bool,
}

/// JSON error body emitted on failures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    /// Machine-readable error code
    pub error: String,
    /// Human-readable message
    pub message: String,
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Parse the `count` query parameter (default `DEFAULT_COUNT`).
fn parse_count(raw: Option<&str>) -> Result<usize, (StatusCode, Json<ErrorResponse>)> {
    let raw = raw.unwrap_or("");
    let params: std::collections::HashMap<&str, &str> = raw
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| kv.split_once('='))
        .collect();

    let Some(raw_count) = params.get("count") else {
        return Ok(DEFAULT_COUNT);
    };
    raw_count
        .parse::<usize>()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_count".to_string(),
                    message: format!("count parameter '{}' is not a valid non-negative integer", raw_count),
                }),
            )
        })
}

/// GET /bootstrap
///
/// Returns healthy peers plus the server's own multiaddrs (always, so the
/// server is always a rendezvous point in cold start). The response is signed
/// over the bincode+BLAKE3 canonical fields.
async fn bootstrap_handler(
    State(state): State<Arc<AppState>>,
    raw_query: RawQuery,
) -> Result<Json<BootstrapResponse>, (StatusCode, Json<ErrorResponse>)> {
    let count = parse_count(raw_query.0.as_deref())?;

    let registry = state.health_registry.read().await;

    let bootstrap_mode = registry.is_bootstrap_mode();
    let stats = registry.get_stats();

    // Peers to advertise (health score >= 2, or all connected in bootstrap mode)
    let peers = registry.get_random_healthy_peers(count);
    let bootstrap_peers: Vec<String> = peers
        .iter()
        .map(|addr| addr.to_string())
        .collect();

    // Always include the server's own multiaddrs (cold-start fix)
    let server_multiaddrs: Vec<String> = state
        .server_multiaddrs
        .iter()
        .map(|addr| {
            let mut full_addr = addr.clone();
            full_addr.push(libp2p::multiaddr::Protocol::P2p(state.server_peer_id));
            full_addr.to_string()
        })
        .collect();

    // Available = connected in bootstrap mode, healthy otherwise
    let peer_count_available = if bootstrap_mode {
        stats.connected_peers
    } else {
        stats.healthy_peers
    };

    let timestamp = current_timestamp();

    let canonical = CanonicalBootstrapFields {
        bootstrap_peers: bootstrap_peers.clone(),
        server_multiaddrs: server_multiaddrs.clone(),
        peer_count_available,
        server_peer_id: state.server_peer_id.to_string(),
        timestamp,
        ttl_seconds: state.ttl_seconds,
        bootstrap_mode,
    };

    drop(registry);

    let signature = sign_canonical_fields(&state.signing_keypair, &canonical).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "signing_failed".to_string(),
                message: format!("Failed to sign bootstrap response: {}", e),
            }),
        )
    })?;

    let response = BootstrapResponse {
        bootstrap_peers,
        server_multiaddrs,
        peer_count_available,
        server_peer_id: canonical.server_peer_id.clone(),
        timestamp,
        ttl_seconds: state.ttl_seconds,
        bootstrap_mode,
        signing_public_key: hex::encode(state.signing_keypair.public_key()),
        signature: hex::encode(signature),
    };

    Ok(Json(response))
}

/// GET /health
/// Returns server health status (bootstrap-mode aware)
async fn health_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<HealthResponse>, (StatusCode, Json<ErrorResponse>)> {
    let registry = state.health_registry.read().await;
    let stats = registry.get_stats();

    let status = if stats.bootstrap_mode {
        if stats.connected_peers > 0 {
            "bootstrapping"
        } else {
            "waiting_for_peers"
        }
    } else if stats.healthy_peers >= 3 {
        "healthy"
    } else if stats.healthy_peers > 0 {
        "degraded"
    } else {
        "unhealthy"
    };

    Ok(Json(HealthResponse {
        status: status.to_string(),
        peer_count: stats.total_peers,
        connected_peers: stats.connected_peers,
        healthy_peers: stats.healthy_peers,
        bootstrap_mode: stats.bootstrap_mode,
    }))
}
