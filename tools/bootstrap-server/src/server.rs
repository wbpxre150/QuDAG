//! HTTP server for the bootstrap service.
//!
//! Exposes `GET /`, `GET /bootstrap?count=N` and `GET /health` returning JSON
//! responses. Responses are unsigned; per the fail-closed posture, every error
//! response is a JSON body.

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

/// Default number of peers to advertise when `count` is omitted.
pub const DEFAULT_COUNT: usize = 3;

/// Application state shared across handlers.
#[derive(Clone)]
pub struct AppState {
    /// Shared health registry (async lock)
    pub health_registry: Arc<tokio::sync::RwLock<HealthRegistry>>,
    /// Server's own peer ID
    pub server_peer_id: PeerId,
    /// The server's own advertised multiaddr, once known (filled by the DHT
    /// participant wiring; `None` until then)
    pub own_advertised_addr: Arc<tokio::sync::RwLock<Option<Multiaddr>>>,
    /// TTL (seconds) advertised in /bootstrap responses
    pub ttl_seconds: u64,
}

/// Build the axum router. No CORS layer — the service is internal.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(bootstrap_handler))
        .route("/bootstrap", get(bootstrap_handler))
        .route("/health", get(health_handler))
        .with_state(state)
}

/// Response type for the /bootstrap (and /) endpoints — unsigned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapResponse {
    /// Peers the client may connect to (with /p2p/ suffix)
    pub peers: Vec<String>,
    /// Number of peers actually returned
    pub count: usize,
    /// TTL (seconds) for caching (advisory)
    pub ttl_seconds: u64,
}

/// Response type for /health endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    /// "healthy" | "degraded" | "unhealthy" | "bootstrapping" | "waiting_for_peers"
    pub status: String,
    /// Total peers discovered
    pub peer_count: usize,
    /// Connected peers
    pub connected_peers: usize,
}

/// JSON error body emitted on failures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    /// Machine-readable error code
    pub error: String,
    /// Human-readable message
    pub message: String,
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

/// True if the multiaddr contains an unspecified address (0.0.0.0 / ::).
fn is_unspecified(addr: &Multiaddr) -> bool {
    addr.iter().any(|proto| match proto {
        libp2p::multiaddr::Protocol::Ip4(ip) => ip.is_unspecified(),
        libp2p::multiaddr::Protocol::Ip6(ip) => ip.is_unspecified(),
        _ => false,
    })
}

/// GET / and GET /bootstrap
///
/// Returns the server's own advertised address (when known, prepended) plus a
/// random sample of connected peers, deduped by string and never containing an
/// unspecified address. The response is unsigned.
async fn bootstrap_handler(
    State(state): State<Arc<AppState>>,
    raw_query: RawQuery,
) -> Result<Json<BootstrapResponse>, (StatusCode, Json<ErrorResponse>)> {
    let count = parse_count(raw_query.0.as_deref())?;

    let mut peers: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    // The server's own advertised address (when known) is prepended.
    if let Some(own) = state.own_advertised_addr.read().await.clone() {
        if !is_unspecified(&own) {
            let s = own.to_string();
            if seen.insert(s.clone()) {
                peers.push(s);
            }
        }
    }

    {
        let registry = state.health_registry.read().await;
        for addr in registry.get_random_healthy_peers(count, state.server_peer_id) {
            if is_unspecified(&addr) {
                continue;
            }
            let s = addr.to_string();
            if seen.insert(s.clone()) {
                peers.push(s);
            }
        }
    }

    let response = BootstrapResponse {
        count: peers.len(),
        peers,
        ttl_seconds: state.ttl_seconds,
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
    let peer_count = registry.peer_count();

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
        peer_count,
        connected_peers: stats.connected_peers,
    }))
}