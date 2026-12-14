//! Bootstrap client tests: unsigned response acceptance and fail-closed /
//! fail-open behavior.
//!
//! The server is spun up in-process on an ephemeral port using the real
//! `qudag-bootstrap-server` router, so the client consumes responses produced
//! by the real (unsigned) contract.

use std::sync::Arc;
use std::time::Duration;

use qudag_bootstrap_server::health_registry::HealthRegistry;
use qudag_bootstrap_server::server::{router, AppState};
use qudag_network::bootstrap::{
    fetch_bootstrap_peers, BootstrapClient, BootstrapError, MAX_BOOTSTRAP_PEERS,
};
use qudag_network::p2p::{NetworkConfig, P2PNode};

/// Build an AppState and serve it on an ephemeral port; return the base URL
/// and the registry handle.
async fn spawn_server(
    ttl_seconds: u64,
) -> (String, Arc<tokio::sync::RwLock<HealthRegistry>>) {
    let registry = Arc::new(tokio::sync::RwLock::new(HealthRegistry::with_threshold(10)));

    let state = Arc::new(AppState {
        health_registry: registry.clone(),
        server_peer_id: libp2p::PeerId::random(),
        own_advertised_addr: Arc::new(tokio::sync::RwLock::new(None)),
        ttl_seconds,
    });

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{}", addr), registry)
}

#[tokio::test]
async fn test_accepts_unsigned_response_from_real_server() {
    let (url, registry) = spawn_server(300).await;

    // Seed one connected peer so the response is non-empty
    let peer_id = libp2p::PeerId::random();
    {
        let mut reg = registry.write().await;
        reg.add_peer(peer_id, "/ip4/127.0.0.1/tcp/18083".parse().unwrap());
    }

    let client = BootstrapClient::new(vec![url], Duration::from_secs(10)).unwrap();
    let peers = client.get_bootstrap_peers(3).await.unwrap();

    assert_eq!(peers.len(), 1, "expected exactly the seeded peer");
    assert_eq!(
        peers[0].to_string(),
        format!("/ip4/127.0.0.1/tcp/18083/p2p/{}", peer_id)
    );
}

#[tokio::test]
async fn test_fails_closed_when_all_servers_unreachable() {
    // Two ports that are definitely closed (bound then dropped)
    fn dead_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    let servers: Vec<String> = [dead_port(), dead_port()]
        .iter()
        .map(|p| format!("http://127.0.0.1:{}", p))
        .collect();

    // Default (fail-closed) config: all servers unreachable => error
    let err = fetch_bootstrap_peers(&servers, Duration::from_secs(2), false, 3).await;
    assert!(err.is_err(), "expected fail-closed error, got: {:?}", err);

    // Dev opt-in (fail-open): start with an empty list
    let empty = fetch_bootstrap_peers(&servers, Duration::from_secs(2), true, 3).await;
    assert!(
        matches!(empty, Ok(ref v) if v.is_empty()),
        "expected Ok(vec![]) under fail-open, got: {:?}",
        empty
    );

    // Same behavior through P2PNode::start (the fail-closed wiring)
    let default_config = NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        bootstrap_servers: servers.clone(),
        bootstrap_fail_open: false,
        ..Default::default()
    };
    let (mut node, _handle) = P2PNode::new(default_config).await.unwrap();
    let start_err = node.start().await;
    assert!(start_err.is_err(), "expected fail-closed start error");

    let fail_open_config = NetworkConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        enable_mdns: false,
        bootstrap_servers: servers.clone(),
        bootstrap_fail_open: true,
        ..Default::default()
    };
    let (mut node, _handle) = P2PNode::new(fail_open_config).await.unwrap();
    node.start().await.expect("fail-open start must succeed");
}

#[tokio::test]
async fn test_malformed_json_returns_invalid_response() {
    // A server that answers 200 with a non-JSON body
    let app = axum::Router::new().route(
        "/bootstrap",
        axum::routing::get(|| async move { "this is not json" }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client =
        BootstrapClient::new(vec![format!("http://{}", addr)], Duration::from_secs(10)).unwrap();

    let err = client.get_bootstrap_peers(3).await.unwrap_err();
    assert!(
        matches!(err, BootstrapError::InvalidResponse { .. }),
        "expected InvalidResponse, got: {:?}",
        err
    );
}

/// Serve `body` as JSON at `/bootstrap` on an ephemeral port; return the base URL.
async fn spawn_json_server(body: String) -> String {
    let app = axum::Router::new().route(
        "/bootstrap",
        axum::routing::get(move || {
            let body = body.clone();
            async move {
                (
                    axum::http::StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{}", addr)
}

#[tokio::test]
async fn test_bootstrap_peer_list_capped_at_max() {
    // A hostile (or merely oversized) response must not be trusted beyond the cap.
    let peer_strs: Vec<String> = (0..100)
        .map(|i| format!("/ip4/127.0.0.1/tcp/{}", 40000 + i))
        .collect();
    let body = serde_json::json!({
        "peers": peer_strs,
        "count": peer_strs.len(),
        "ttl_seconds": 300
    })
    .to_string();

    let url = spawn_json_server(body).await;
    let client = BootstrapClient::new(vec![url], Duration::from_secs(10)).unwrap();
    let peers = client.get_bootstrap_peers(3).await.unwrap();

    assert_eq!(
        peers.len(),
        MAX_BOOTSTRAP_PEERS,
        "client must cap a single server's peer list"
    );
    assert_eq!(peers.len(), 64);
    // The first MAX_BOOTSTRAP_PEERS entries win, order preserved.
    assert_eq!(peers[0].to_string(), "/ip4/127.0.0.1/tcp/40000");
    assert_eq!(peers[63].to_string(), "/ip4/127.0.0.1/tcp/40063");
}

#[tokio::test]
async fn test_unparseable_peer_entries_skipped() {
    // Two valid entries around one malformed string: the malformed entry is
    // warned+skipped and the fetch still succeeds with the valid peers.
    let body = serde_json::json!({
        "peers": [
            "/ip4/127.0.0.1/tcp/18081",
            "not-a-valid-multiaddr",
            "/ip4/127.0.0.1/tcp/18082"
        ],
        "count": 3,
        "ttl_seconds": 300
    })
    .to_string();

    let url = spawn_json_server(body).await;
    let client = BootstrapClient::new(vec![url], Duration::from_secs(10)).unwrap();
    let peers = client.get_bootstrap_peers(3).await.unwrap();

    assert_eq!(peers.len(), 2, "malformed entry must be skipped, not fatal");
    assert_eq!(peers[0].to_string(), "/ip4/127.0.0.1/tcp/18081");
    assert_eq!(peers[1].to_string(), "/ip4/127.0.0.1/tcp/18082");
}
